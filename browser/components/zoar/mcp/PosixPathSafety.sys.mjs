/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Producer-side POSIX ownership, mode, symlink, and path-confinement checks
 * for Zoar local MCP IPC (SEC-B3 / SEC-B4).
 *
 * Security invariants:
 * - Uses Linux x86-64 glibc lstat(2) + getuid(2) via ctypes.sys.mjs so symlinks
 *   are NEVER followed and owner UID + restrictive mode bits are verified.
 * - Never auto-chmods or auto-chowns pre-existing foreign files/directories.
 * - Confines managed runtime socket paths strictly inside verified $XDG_RUNTIME_DIR
 *   or sticky /tmp under a managed `zm-*` leaf directory containing `ipc.sock`.
 * - Residual limitation documented explicitly: user-space lstat + open/unlink
 *   always retains a narrow POSIX TOCTOU window against a malicious same-UID process.
 */

import { AppConstants } from "resource://gre/modules/AppConstants.sys.mjs";
import { ctypes } from "resource://gre/modules/ctypes.sys.mjs";

const S_IFMT = 0o170000;
const S_IFDIR = 0o040000;
const S_IFREG = 0o100000;
const S_IFLNK = 0o120000;
const S_IFSOCK = 0o140000;
const S_ISVTX = 0o1000;

const MANAGED_RUNTIME_DIR_RE = /^zm-[0-9a-f]{6}-[0-9a-f]{8}(?:-\d+)?$/;
const MANAGED_SOCKET_BASENAME = "ipc.sock";
const MAX_UNIX_SOCKET_PATH_BYTES = 96;
const utf8Encoder = new TextEncoder();

let libcState = null;

function initPosixLibc() {
  if (libcState !== null) {
    return libcState;
  }
  if (AppConstants.platform !== "linux") {
    libcState = { supported: false };
    return libcState;
  }
  try {
    const lib = ctypes.open("libc.so.6");
    const getuid = lib.declare("getuid", ctypes.default_abi, ctypes.uint32_t);
    let lstatDirect = null;
    let lxstat = null;
    try {
      lstatDirect = lib.declare(
        "lstat",
        ctypes.default_abi,
        ctypes.int,
        ctypes.char.ptr,
        ctypes.uint8_t.ptr
      );
    } catch {
      lxstat = lib.declare(
        "__lxstat",
        ctypes.default_abi,
        ctypes.int,
        ctypes.int,
        ctypes.char.ptr,
        ctypes.uint8_t.ptr
      );
    }
    libcState = {
      supported: true,
      lib,
      getuid,
      lstatDirect,
      lxstat,
      StatBuf: ctypes.uint8_t.array(256),
    };
  } catch (err) {
    libcState = { supported: false, error: String(err) };
  }
  return libcState;
}

export function getCurrentUid() {
  const posix = initPosixLibc();
  if (!posix.supported) {
    return null;
  }
  return posix.getuid();
}

/**
 * Performs non-following lstat(2) on Linux x86-64.
 * Returns { exists: false } if ENOENT, or
 * { exists: true, mode, perms, uid, isSymlink, isDir, isFile, isSocket, isSticky }.
 */
export function posixLstat(filePath) {
  const posix = initPosixLibc();
  if (!posix.supported) {
    // Fallback for non-Linux platforms (documented limitation: no UID check).
    const f = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
    f.initWithPath(filePath);
    if (!f.exists()) {
      return { exists: false };
    }
    const isSymlink = f.isSymlink();
    const isDir = !isSymlink && f.isDirectory();
    const isFile = !isSymlink && f.isFile();
    const perms = f.permissions & 0o777;
    return {
      exists: true,
      mode: perms,
      perms,
      uid: null,
      uidVerified: false,
      isSymlink,
      isDir,
      isFile,
      isSocket: !isSymlink && !isDir && !isFile,
      isSticky: false,
    };
  }

  const buf = new posix.StatBuf();
  const rc = posix.lstatDirect
    ? posix.lstatDirect(filePath, buf)
    : posix.lxstat(1, filePath, buf);
  if (rc !== 0) {
    return { exists: false };
  }

  // Linux x86-64 struct stat: st_mode is uint32 LE at offset 24, st_uid is uint32 LE at offset 28.
  const u32 = offset =>
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0;
  const mode = u32(24);
  const uid = u32(28);
  const ftype = mode & S_IFMT;
  return {
    exists: true,
    mode,
    perms: mode & 0o777,
    uid,
    uidVerified: true,
    isSymlink: ftype === S_IFLNK,
    isDir: ftype === S_IFDIR,
    isFile: ftype === S_IFREG,
    isSocket: ftype === S_IFSOCK,
    isSticky: (mode & S_ISVTX) !== 0,
  };
}

/**
 * Verifies that an existing path is NOT a symlink, has the expected file type,
 * is owned by the current OS user UID, and (when required) has no group/other
 * permission bits set (mode & 0o077 === 0). Never modifies foreign files.
 */
export function verifyOwnedNonSymlink(
  filePath,
  { expectedType, requireRestrictiveMode = true }
) {
  if (!filePath || typeof filePath !== "string") {
    return { ok: false, reason: "invalid_path" };
  }
  const st = posixLstat(filePath);
  if (!st.exists) {
    return { ok: false, reason: "not_found" };
  }
  if (st.isSymlink) {
    return { ok: false, reason: "symlink_forbidden" };
  }
  if (expectedType === "dir" && !st.isDir) {
    return { ok: false, reason: "not_directory" };
  }
  if (expectedType === "file" && !st.isFile) {
    return { ok: false, reason: "not_regular_file" };
  }
  if (expectedType === "socket" && !st.isSocket) {
    return { ok: false, reason: "not_socket" };
  }
  const expectedUid = getCurrentUid();
  if (expectedUid !== null && st.uidVerified && st.uid !== expectedUid) {
    return { ok: false, reason: "wrong_owner_uid" };
  }
  if (requireRestrictiveMode && (st.perms & 0o077) !== 0) {
    return { ok: false, reason: "overly_permissive_mode" };
  }
  return { ok: true, stat: st };
}

/**
 * Pure lexical POSIX path canonicalization (NEVER resolves symlinks via realpath).
 * Rejects non-absolute paths, NUL bytes, and `.` / `..` traversal segments.
 */
export function canonicalizePosixPath(rawPath) {
  if (
    typeof rawPath !== "string" ||
    !rawPath.startsWith("/") ||
    rawPath.includes("\0")
  ) {
    return null;
  }
  const parts = rawPath.split("/").filter(seg => seg.length > 0);
  for (const seg of parts) {
    if (seg === "." || seg === "..") {
      return null;
    }
  }
  return "/" + parts.join("/");
}

/**
 * Verifies every path segment from leafPath up to (and including) stopAtDir
 * is non-symlink (prevents symlinked intermediate ancestor directories).
 */
export function verifyNoSymlinkAncestors(leafPath, stopAtDir = "/") {
  const normLeaf = canonicalizePosixPath(leafPath);
  const normStop = canonicalizePosixPath(stopAtDir);
  if (!normLeaf || !normStop) {
    return { ok: false, reason: "invalid_path" };
  }
  let cur = normLeaf;
  let guard = 0;
  while (cur && guard < 64) {
    guard += 1;
    const st = posixLstat(cur);
    if (st.exists && st.isSymlink) {
      return { ok: false, reason: "ancestor_symlink_forbidden", path: cur };
    }
    if (cur === normStop || cur === "/") {
      break;
    }
    const parent = PathUtils.parent(cur);
    if (!parent || parent === cur) {
      break;
    }
    cur = parent;
  }
  return { ok: true };
}

/**
 * Returns verified candidate runtime roots where Zoar may allocate a private
 * 0o700 `zm-*` socket directory:
 *  1) $XDG_RUNTIME_DIR (must be real dir, non-symlink, owned by current UID, mode & 0o077 === 0)
 *  2) /tmp (must be real dir, non-symlink, sticky bit set or owned by current UID)
 */
export function getSafeRuntimeRoots() {
  const env = Cc["@mozilla.org/process/environment;1"].getService(
    Ci.nsIEnvironment
  );
  const roots = [];
  const xdgRuntime = env.exists("XDG_RUNTIME_DIR")
    ? env.get("XDG_RUNTIME_DIR")
    : "";
  if (xdgRuntime) {
    const normXdg = canonicalizePosixPath(xdgRuntime);
    if (normXdg) {
      const check = verifyOwnedNonSymlink(normXdg, {
        expectedType: "dir",
        requireRestrictiveMode: true,
      });
      if (check.ok && verifyNoSymlinkAncestors(normXdg, "/").ok) {
        roots.push(normXdg);
      }
    }
  }
  const tmpStat = posixLstat("/tmp");
  const curUid = getCurrentUid();
  if (
    tmpStat.exists &&
    !tmpStat.isSymlink &&
    tmpStat.isDir &&
    (tmpStat.isSticky || (curUid !== null && tmpStat.uid === curUid))
  ) {
    roots.push("/tmp");
  }
  return roots;
}

/**
 * Validates that a candidate socketPath is strictly confined inside a managed
 * `zm-*` directory under one of the safe runtime roots with basename `ipc.sock`
 * and length <= 96 UTF-8 bytes (safely under Linux sun_path 108-byte limit).
 */
export function validateConfinedSocketPath(socketPath) {
  if (
    typeof socketPath !== "string" ||
    !socketPath.startsWith("/") ||
    socketPath.includes("\0") ||
    socketPath.includes("..")
  ) {
    return { ok: false, reason: "invalid_socket_path" };
  }
  if (utf8Encoder.encode(socketPath).byteLength > MAX_UNIX_SOCKET_PATH_BYTES) {
    return { ok: false, reason: "socket_path_too_long" };
  }
  const norm = canonicalizePosixPath(socketPath);
  if (!norm || norm !== socketPath) {
    return { ok: false, reason: "non_canonical_socket_path" };
  }
  if (PathUtils.filename(norm) !== MANAGED_SOCKET_BASENAME) {
    return { ok: false, reason: "unexpected_socket_basename" };
  }
  const socketDir = PathUtils.parent(norm);
  if (!socketDir) {
    return { ok: false, reason: "missing_socket_dir" };
  }
  const dirName = PathUtils.filename(socketDir);
  if (!MANAGED_RUNTIME_DIR_RE.test(dirName)) {
    return { ok: false, reason: "unmanaged_socket_dir_name" };
  }
  const runtimeRoot = PathUtils.parent(socketDir);
  const allowedRoots = getSafeRuntimeRoots();
  if (!runtimeRoot || !allowedRoots.includes(runtimeRoot)) {
    return { ok: false, reason: "unconfined_runtime_root" };
  }
  return {
    ok: true,
    socketPath: norm,
    socketDir,
    runtimeRoot,
  };
}

export { MAX_UNIX_SOCKET_PATH_BYTES, MANAGED_SOCKET_BASENAME };
