/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Local IPC transport abstraction + Linux/POSIX Unix Domain Socket transport
 * using pinned Firefox ESR 153.9.0 nsIServerSocket.initWithFilename.
 *
 * Security & lifecycle invariants:
 * - Zero TCP/IP network listener — Unix domain socket only (0o600 socket inside
 *   a 0o700 non-symlink directory, guaranteed sun_path <= 96 bytes).
 * - Non-secret endpoint descriptor (<profile>/zoar-mcp/endpoint.json, 0o600)
 *   contains ONLY transport metadata (protocolVersion, transport, socketPath,
 *   instanceId, profileHash) — NEVER credentials or secrets.
 * - Pre-allocation bounded frame decoding via IpcFrameDecoder (MAX 64 KiB).
 * - Synchronous cleanup removes socket file, socket directory, and endpoint
 *   descriptor on disable or browser shutdown.
 */

import {
  IpcFrameDecoder,
  IpcFrameError,
  IPC_PROTOCOL_VERSION,
  MAX_IPC_FRAME_BYTES,
  encodeIpcFrame,
} from "moz-src:///browser/components/zoar/mcp/IpcFraming.sys.mjs";
import { randomHex } from "moz-src:///browser/components/zoar/mcp/CredentialService.sys.mjs";

const MAX_READ_CHUNK_BYTES = 16_384;
const MAX_UNIX_SOCKET_PATH_BYTES = 96; // safely below Linux sun_path 108-byte cap
const utf8Encoder = new TextEncoder();

function makeLocalFile(pathStr) {
  const file = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
  file.initWithPath(pathStr);
  return file;
}

function safeRemoveSync(pathStr, recursive = false) {
  if (!pathStr) {
    return;
  }
  try {
    const f = makeLocalFile(pathStr);
    if (f.exists()) {
      f.remove(recursive);
    }
  } catch {
    // Ignore races during shutdown teardown.
  }
}

function chooseSafeSocketDir(shortId) {
  const env = Cc["@mozilla.org/process/environment;1"].getService(
    Ci.nsIEnvironment
  );
  const candidates = [];
  const xdgRuntime = env.exists("XDG_RUNTIME_DIR")
    ? env.get("XDG_RUNTIME_DIR")
    : "";
  if (xdgRuntime) {
    candidates.push(PathUtils.join(xdgRuntime, `zm-${shortId}`));
  }
  candidates.push(PathUtils.join("/tmp", `zm-${shortId}`));

  for (const dirPath of candidates) {
    const sockPath = PathUtils.join(dirPath, "ipc.sock");
    if (utf8Encoder.encode(sockPath).byteLength <= MAX_UNIX_SOCKET_PATH_BYTES) {
      return { dirPath, sockPath };
    }
  }
  throw new Error("Unable to allocate Unix socket path within sun_path limit.");
}

function ensurePrivateDirectorySync(dirPath) {
  const dir = makeLocalFile(dirPath);
  if (dir.exists()) {
    if (dir.isSymlink() || !dir.isDirectory()) {
      throw new Error(
        `Refusing to use non-directory or symlink path for IPC: ${dirPath}`
      );
    }
    try {
      dir.permissions = 0o700;
    } catch {
      // Ignore if platform rejects chmod on existing dir.
    }
  } else {
    dir.create(Ci.nsIFile.DIRECTORY_TYPE, 0o700);
  }
  return dir;
}

/**
 * Per-connection async reader/writer wrapping a single accepted nsISocketTransport.
 */
class SocketConnection {
  #connectionId;
  #transport;
  #rawInput;
  #binInput;
  #rawOutput;
  #binOutput;
  #decoder;
  #onMessage;
  #onClose;
  #writeQueue = [];
  #writing = false;
  #closed = false;

  constructor({ connectionId, transport, onMessage, onClose }) {
    this.#connectionId = connectionId;
    this.#transport = transport;
    this.#onMessage = onMessage;
    this.#onClose = onClose;
    this.#decoder = new IpcFrameDecoder(MAX_IPC_FRAME_BYTES);

    this.#rawInput = transport
      .openInputStream(0, 0, 0)
      .QueryInterface(Ci.nsIAsyncInputStream);
    this.#binInput = Cc["@mozilla.org/binaryinputstream;1"].createInstance(
      Ci.nsIBinaryInputStream
    );
    this.#binInput.setInputStream(this.#rawInput);

    this.#rawOutput = transport
      .openOutputStream(0, 0, 0)
      .QueryInterface(Ci.nsIAsyncOutputStream);
    this.#binOutput = Cc["@mozilla.org/binaryoutputstream;1"].createInstance(
      Ci.nsIBinaryOutputStream
    );
    this.#binOutput.setOutputStream(this.#rawOutput);

    this.#armRead();
  }

  get connectionId() {
    return this.#connectionId;
  }

  #armRead() {
    if (this.#closed) {
      return;
    }
    try {
      this.#rawInput.asyncWait(this, 0, 0, Services.tm.currentThread);
    } catch {
      this.close();
    }
  }

  onInputStreamReady(stream) {
    if (this.#closed) {
      return;
    }
    let available = 0;
    try {
      available = stream.available();
    } catch {
      this.close();
      return;
    }

    if (available === 0) {
      this.#armRead();
      return;
    }

    try {
      let remaining = available;
      while (remaining > 0 && !this.#closed) {
        const toRead = Math.min(remaining, MAX_READ_CHUNK_BYTES);
        const rawArr = this.#binInput.readByteArray(toRead);
        remaining -= rawArr.length;
        const messages = this.#decoder.push(Uint8Array.from(rawArr));
        for (const msg of messages) {
          if (this.#closed) {
            break;
          }
          this.#onMessage(this, msg);
        }
      }
    } catch (err) {
      if (err instanceof IpcFrameError) {
        this.send({
          v: IPC_PROTOCOL_VERSION,
          id: null,
          ok: false,
          error: {
            code: err.code,
            message: err.message,
          },
        });
      }
      this.close();
      return;
    }

    this.#armRead();
  }

  send(payloadObj) {
    if (this.#closed) {
      return false;
    }
    let frame;
    try {
      frame = encodeIpcFrame(payloadObj);
    } catch {
      return false;
    }
    this.#writeQueue.push({ bytes: frame, offset: 0 });
    this.#flushWrites();
    return true;
  }

  #flushWrites() {
    if (this.#closed || this.#writing || this.#writeQueue.length === 0) {
      return;
    }
    this.#writing = true;
    try {
      while (this.#writeQueue.length > 0 && !this.#closed) {
        const head = this.#writeQueue[0];
        const remaining = head.bytes.subarray(head.offset);
        this.#binOutput.writeByteArray(Array.from(remaining));
        this.#rawOutput.flush();
        this.#writeQueue.shift();
      }
    } catch (err) {
      if (err?.result === Cr.NS_BASE_STREAM_WOULD_BLOCK) {
        this.#writing = false;
        try {
          this.#rawOutput.asyncWait(
            {
              onOutputStreamReady: () => {
                this.#flushWrites();
              },
            },
            0,
            0,
            Services.tm.currentThread
          );
        } catch {
          this.close();
        }
        return;
      }
      this.close();
    } finally {
      this.#writing = false;
    }
  }

  close() {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#writeQueue.length = 0;
    this.#decoder.reset();
    try {
      this.#rawInput.close();
    } catch {
      // Ignore already closed stream.
    }
    try {
      this.#rawOutput.close();
    } catch {
      // Ignore already closed stream.
    }
    try {
      this.#transport.close(Cr.NS_OK);
    } catch {
      // Ignore already closed transport.
    }
    this.#onClose(this.#connectionId);
  }
}

/**
 * Unix Domain Socket server transport (Linux/POSIX).
 * Designed behind a minimal start()/stop()/getDescriptor() abstraction so
 * Windows named-pipe or platform-specific transports can plug in on M6-02.
 */
export class UnixSocketTransport {
  #instanceId;
  #profileHash;
  #profileDir;
  #onAccept;
  #onMessage;
  #onDisconnect;
  #serverSocket = null;
  #socketDirPath = null;
  #socketPath = null;
  #endpointDirPath = null;
  #endpointFilePath = null;
  #running = false;
  #connections = new Map();

  constructor({
    instanceId,
    profileHash,
    profileDir = PathUtils.profileDir,
    onAccept,
    onMessage,
    onDisconnect,
  }) {
    this.#instanceId = instanceId;
    this.#profileHash = profileHash;
    this.#profileDir = profileDir;
    this.#onAccept = onAccept;
    this.#onMessage = onMessage;
    this.#onDisconnect = onDisconnect;
  }

  get running() {
    return this.#running;
  }

  getDescriptor() {
    if (!this.#running || !this.#socketPath) {
      return null;
    }
    return Object.freeze({
      protocolVersion: IPC_PROTOCOL_VERSION,
      transport: "unix",
      socketPath: this.#socketPath,
      endpointPath: this.#endpointFilePath,
      instanceId: this.#instanceId,
      profileHash: this.#profileHash,
    });
  }

  async start() {
    if (this.#running) {
      return this.getDescriptor();
    }

    const shortId = `${this.#profileHash.slice(0, 6)}-${randomHex(4)}`;
    const { dirPath, sockPath } = chooseSafeSocketDir(shortId);
    ensurePrivateDirectorySync(dirPath);
    safeRemoveSync(sockPath, false);

    const sockFile = makeLocalFile(sockPath);
    const server = Cc["@mozilla.org/network/server-socket;1"].createInstance(
      Ci.nsIServerSocket
    );
    server.initWithFilename(sockFile, 0o600, 16);

    this.#socketDirPath = dirPath;
    this.#socketPath = sockPath;
    this.#serverSocket = server;
    this.#running = true;

    const listener = {
      onSocketAccepted: (_serv, transport) => {
        if (!this.#running) {
          try {
            transport.close(Cr.NS_OK);
          } catch {
            // Ignore.
          }
          return;
        }
        const connectionId = `conn-${randomHex(8)}`;
        const conn = new SocketConnection({
          connectionId,
          transport,
          onMessage: (c, msg) => this.#onMessage(c, msg),
          onClose: id => {
            this.#connections.delete(id);
            this.#onDisconnect(id);
          },
        });
        this.#connections.set(connectionId, conn);
        const accepted = this.#onAccept(conn);
        if (!accepted) {
          conn.send({
            v: IPC_PROTOCOL_VERSION,
            id: null,
            ok: false,
            error: {
              code: "BUSY",
              message: "Maximum concurrent IPC connections exceeded.",
            },
          });
          conn.close();
        }
      },
      onStopListening: () => {
        // Handled cleanly via stop().
      },
    };
    server.asyncListen(listener);

    // Write non-secret discovery descriptor atomically inside isolated profile.
    if (this.#profileDir) {
      this.#endpointDirPath = PathUtils.join(this.#profileDir, "zoar-mcp");
      ensurePrivateDirectorySync(this.#endpointDirPath);
      this.#endpointFilePath = PathUtils.join(
        this.#endpointDirPath,
        "endpoint.json"
      );
      const descriptor = {
        protocolVersion: IPC_PROTOCOL_VERSION,
        transport: "unix",
        socketPath: this.#socketPath,
        instanceId: this.#instanceId,
        profileHash: this.#profileHash,
      };
      await IOUtils.writeJSON(this.#endpointFilePath, descriptor, {
        tmpPath: `${this.#endpointFilePath}.tmp`,
      });
      try {
        await IOUtils.setPermissions(this.#endpointFilePath, 0o600);
      } catch {
        // Ignore on filesystems without POSIX mode support.
      }
    }

    return this.getDescriptor();
  }

  stop() {
    if (!this.#running && !this.#serverSocket) {
      return;
    }
    this.#running = false;
    for (const conn of [...this.#connections.values()]) {
      conn.close();
    }
    this.#connections.clear();
    if (this.#serverSocket) {
      try {
        this.#serverSocket.close();
      } catch {
        // Ignore close errors.
      }
      this.#serverSocket = null;
    }
    safeRemoveSync(this.#socketPath, false);
    safeRemoveSync(this.#socketDirPath, true);
    safeRemoveSync(this.#endpointFilePath, false);
    this.#socketPath = null;
    this.#socketDirPath = null;
    this.#endpointFilePath = null;
  }
}
