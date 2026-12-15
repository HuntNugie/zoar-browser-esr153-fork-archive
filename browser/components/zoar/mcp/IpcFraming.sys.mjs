/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Bounded length-prefixed binary framing & strict request schema validation
 * for Zoar Browser local IPC v1.
 *
 * Frame wire format:
 *   [4-byte uint32 big-endian payloadLength][UTF-8 JSON payload]
 *
 * Security invariant:
 *   `payloadLength` is validated against MAX_IPC_FRAME_BYTES (64 KiB) BEFORE
 *   allocating or buffering the payload bytes, preventing oversized frame
 *   memory exhaustion attacks.
 */

export const IPC_PROTOCOL_VERSION = 1;
export const MAX_IPC_FRAME_BYTES = 65_536; // 64 KiB strict upper bound
export const FRAME_HEADER_BYTES = 4;

const MAX_ID_LENGTH = 64;
const MAX_LABEL_LENGTH = 64;
const MAX_VERSION_LENGTH = 32;
const MAX_CREDENTIAL_LENGTH = 128;
const MAX_NONCE_LENGTH = 64;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const ALLOWED_IPC_OPS = Object.freeze(
  new Set([
    "pair.request",
    "connection.status",
    "connection.ping",
    "connection.disconnect",
  ])
);

export const DEFERRED_METADATA_OPS = Object.freeze(
  new Set([
    "workspace_list",
    "folder_list",
    "tab_list",
    "tab_get",
    "workspace.list",
    "folder.list",
    "tab.list",
    "tab.get",
  ])
);

export class IpcFrameError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "IpcFrameError";
    this.code = code;
  }
}

export function encodeIpcFrame(payloadObj) {
  const json = JSON.stringify(payloadObj);
  const body = encoder.encode(json);
  if (body.byteLength === 0 || body.byteLength > MAX_IPC_FRAME_BYTES) {
    throw new IpcFrameError(
      "INVALID_INPUT",
      `Outgoing IPC frame size (${body.byteLength}) exceeds limit (${MAX_IPC_FRAME_BYTES}).`
    );
  }
  const frame = new Uint8Array(FRAME_HEADER_BYTES + body.byteLength);
  const view = new DataView(frame.buffer, frame.byteOffset, FRAME_HEADER_BYTES);
  view.setUint32(0, body.byteLength, false);
  frame.set(body, FRAME_HEADER_BYTES);
  return frame;
}

/**
 * Incremental length-prefixed frame decoder with pre-allocation size checks.
 */
export class IpcFrameDecoder {
  #maxBytes;
  #headerBuf = new Uint8Array(FRAME_HEADER_BYTES);
  #headerFilled = 0;
  #expectedBodyLen = -1;
  #bodyBuf = null;
  #bodyFilled = 0;

  constructor(maxBytes = MAX_IPC_FRAME_BYTES) {
    this.#maxBytes = maxBytes;
  }

  get hasPartialFrame() {
    return this.#headerFilled > 0 || this.#expectedBodyLen >= 0;
  }

  reset() {
    this.#headerFilled = 0;
    this.#expectedBodyLen = -1;
    this.#bodyBuf = null;
    this.#bodyFilled = 0;
  }

  /**
   * Feeds a raw byte chunk and returns an array of decoded JSON values.
   * Throws IpcFrameError immediately if header declares 0 or > maxBytes,
   * BEFORE allocating a payload buffer.
   */
  push(chunk) {
    const bytes =
      chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    const messages = [];
    let offset = 0;

    while (offset < bytes.byteLength) {
      if (this.#expectedBodyLen < 0) {
        const need = FRAME_HEADER_BYTES - this.#headerFilled;
        const take = Math.min(need, bytes.byteLength - offset);
        this.#headerBuf.set(bytes.subarray(offset, offset + take), this.#headerFilled);
        this.#headerFilled += take;
        offset += take;

        if (this.#headerFilled === FRAME_HEADER_BYTES) {
          const view = new DataView(
            this.#headerBuf.buffer,
            this.#headerBuf.byteOffset,
            FRAME_HEADER_BYTES
          );
          const declaredLen = view.getUint32(0, false);
          this.#headerFilled = 0;

          if (declaredLen === 0 || declaredLen > this.#maxBytes) {
            this.reset();
            throw new IpcFrameError(
              "INVALID_INPUT",
              `IPC frame length ${declaredLen} outside allowed range 1..${this.#maxBytes}.`
            );
          }
          // Safe to allocate only AFTER declaredLen <= maxBytes is verified.
          this.#expectedBodyLen = declaredLen;
          this.#bodyBuf = new Uint8Array(declaredLen);
          this.#bodyFilled = 0;
        }
      } else {
        const need = this.#expectedBodyLen - this.#bodyFilled;
        const take = Math.min(need, bytes.byteLength - offset);
        this.#bodyBuf.set(bytes.subarray(offset, offset + take), this.#bodyFilled);
        this.#bodyFilled += take;
        offset += take;

        if (this.#bodyFilled === this.#expectedBodyLen) {
          const completed = this.#bodyBuf;
          this.reset();
          let text;
          try {
            text = decoder.decode(completed);
          } catch {
            throw new IpcFrameError(
              "INVALID_INPUT",
              "IPC frame payload is not valid UTF-8."
            );
          }
          let parsed;
          try {
            parsed = JSON.parse(text);
          } catch {
            throw new IpcFrameError(
              "INVALID_INPUT",
              "IPC frame payload is malformed JSON."
            );
          }
          messages.push(parsed);
        }
      }
    }

    return messages;
  }
}

function isNonEmptyBoundedString(val, maxLen, pattern = null) {
  if (typeof val !== "string") {
    return false;
  }
  if (val.length === 0 || val.length > maxLen) {
    return false;
  }
  if (pattern && !pattern.test(val)) {
    return false;
  }
  return true;
}

export function sanitizeClaimedLabel(raw) {
  if (typeof raw !== "string") {
    return "";
  }
  // Strip control characters and collapse whitespace cleanly.
  return raw
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_LABEL_LENGTH);
}

const ID_RE = /^[a-zA-Z0-9._:-]+$/;
const HEX_TOKEN_RE = /^[a-fA-F0-9]+$/;

/**
 * Validates an incoming IPC v1 message strictly against allowed operations.
 * Returns { ok: true, request } or { ok: false, code, message, id }.
 */
export function validateIpcRequest(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      ok: false,
      id: null,
      code: "INVALID_INPUT",
      message: "IPC request must be a JSON object.",
    };
  }

  const id = isNonEmptyBoundedString(raw.id, MAX_ID_LENGTH, ID_RE)
    ? raw.id
    : null;
  if (!id) {
    return {
      ok: false,
      id: null,
      code: "INVALID_INPUT",
      message: "Missing or invalid request id.",
    };
  }

  if (raw.v !== IPC_PROTOCOL_VERSION) {
    return {
      ok: false,
      id,
      code: "INVALID_INPUT",
      message: `Unsupported IPC protocol version (expected ${IPC_PROTOCOL_VERSION}).`,
    };
  }

  if (typeof raw.op !== "string" || raw.op.length === 0 || raw.op.length > 64) {
    return {
      ok: false,
      id,
      code: "INVALID_INPUT",
      message: "Missing or invalid IPC operation.",
    };
  }

  if (DEFERRED_METADATA_OPS.has(raw.op)) {
    return {
      ok: false,
      id,
      code: "PERMISSION_DENIED",
      message:
        "Browsing metadata operations are disabled in M5-02 connection-only mode (deferred to M5-03).",
    };
  }

  if (!ALLOWED_IPC_OPS.has(raw.op)) {
    return {
      ok: false,
      id,
      code: "INVALID_INPUT",
      message: `Unsupported IPC operation: ${raw.op}`,
    };
  }

  if (raw.op === "pair.request") {
    const allowedKeys = new Set([
      "v",
      "id",
      "op",
      "clientLabel",
      "clientVersion",
      "requestedCapabilities",
      "instanceId",
    ]);
    for (const k of Object.keys(raw)) {
      if (!allowedKeys.has(k)) {
        return {
          ok: false,
          id,
          code: "INVALID_INPUT",
          message: `Unexpected field in pair.request: ${k}`,
        };
      }
    }
    const clientLabel = sanitizeClaimedLabel(raw.clientLabel);
    if (!clientLabel) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: "pair.request requires a non-empty claimed clientLabel.",
      };
    }
    const clientVersion =
      raw.clientVersion === undefined
        ? "unknown"
        : isNonEmptyBoundedString(raw.clientVersion, MAX_VERSION_LENGTH)
          ? sanitizeClaimedLabel(raw.clientVersion)
          : null;
    if (!clientVersion) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: "Invalid clientVersion.",
      };
    }
    if (
      !Array.isArray(raw.requestedCapabilities) ||
      raw.requestedCapabilities.length === 0 ||
      raw.requestedCapabilities.length > 4 ||
      !raw.requestedCapabilities.every(
        c => typeof c === "string" && c.length > 0 && c.length <= 32
      )
    ) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: "pair.request requires bounded requestedCapabilities array.",
      };
    }
    if (
      raw.instanceId !== undefined &&
      !isNonEmptyBoundedString(raw.instanceId, MAX_ID_LENGTH, ID_RE)
    ) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: "Invalid instanceId format.",
      };
    }
    return {
      ok: true,
      request: Object.freeze({
        v: IPC_PROTOCOL_VERSION,
        id,
        op: "pair.request",
        clientLabel,
        clientVersion,
        requestedCapabilities: Object.freeze([...raw.requestedCapabilities]),
        instanceId: raw.instanceId ?? null,
      }),
    };
  }

  // Authenticated operations: connection.status, connection.ping, connection.disconnect
  const allowedKeys = new Set(["v", "id", "op", "auth"]);
  for (const k of Object.keys(raw)) {
    if (!allowedKeys.has(k)) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: `Unexpected field in ${raw.op}: ${k}`,
      };
    }
  }
  const auth = raw.auth;
  if (!auth || typeof auth !== "object" || Array.isArray(auth)) {
    return {
      ok: false,
      id,
      code: "NOT_PAIRED",
      message: "Missing authentication block.",
    };
  }
  const allowedAuthKeys = new Set([
    "agentId",
    "credential",
    "instanceId",
    "nonce",
    "timestamp",
  ]);
  for (const k of Object.keys(auth)) {
    if (!allowedAuthKeys.has(k)) {
      return {
        ok: false,
        id,
        code: "INVALID_INPUT",
        message: `Unexpected auth field: ${k}`,
      };
    }
  }
  if (
    !isNonEmptyBoundedString(auth.agentId, MAX_ID_LENGTH, ID_RE) ||
    !isNonEmptyBoundedString(auth.credential, MAX_CREDENTIAL_LENGTH, HEX_TOKEN_RE) ||
    !isNonEmptyBoundedString(auth.instanceId, MAX_ID_LENGTH, ID_RE) ||
    !isNonEmptyBoundedString(auth.nonce, MAX_NONCE_LENGTH, ID_RE)
  ) {
    return {
      ok: false,
      id,
      code: "PERMISSION_DENIED",
      message: "Invalid or incomplete authentication credentials.",
    };
  }
  const timestamp =
    auth.timestamp === undefined
      ? null
      : typeof auth.timestamp === "number" && Number.isFinite(auth.timestamp)
        ? auth.timestamp
        : NaN;
  if (Number.isNaN(timestamp)) {
    return {
      ok: false,
      id,
      code: "INVALID_INPUT",
      message: "Invalid auth timestamp.",
    };
  }

  return {
    ok: true,
    request: Object.freeze({
      v: IPC_PROTOCOL_VERSION,
      id,
      op: raw.op,
      auth: Object.freeze({
        agentId: auth.agentId,
        credential: auth.credential,
        instanceId: auth.instanceId,
        nonce: auth.nonce,
        timestamp,
      }),
    }),
  };
}
