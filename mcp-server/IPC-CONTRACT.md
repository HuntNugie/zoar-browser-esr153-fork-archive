# Zoar Browser Local IPC Contract (v1 — M5-02)

> **Scope:** M5-02 Authenticated Local IPC & Pairing (**connection-only**).
> Browsing metadata (`workspace_list`, `folder_list`, `tab_list`, `tab_get`), page content, and mutation operations are **explicitly denied** in IPC v1 until M5-03+.

## 1. Selected Transport (Linux PoC)

- **Transport:** Unix Domain Socket (`nsIServerSocket.initWithFilename` on Firefox ESR 153.9.0; `node:net.createConnection({ path })` on Node.js sidecar).
- **Filesystem Protection:** Socket created with mode `0o600` inside a private `0o700` non-symlink runtime directory (path guaranteed `<= 96` bytes to stay below Linux's 108-byte `sun_path` limit).
- **Zero Network Exposure:** No TCP/UDP port, no HTTP server, no LAN exposure, no remote debugging / Marionette.
- **Discovery Descriptor:** Non-secret `<isolated-profile>/zoar-mcp/endpoint.json` (`0o600`, atomic write, deleted synchronously on disable/shutdown):
  ```json
  {
    "protocolVersion": 1,
    "transport": "unix",
    "socketPath": "/tmp/zm-<hash>/ipc.sock",
    "instanceId": "zoar-inst-<random>",
    "profileHash": "<sha256-prefix>"
  }
  ```
  **Never contains credentials or secrets.**

## 2. Wire Framing (Pre-Allocation Bounded)

Every message on the Unix socket uses a 4-byte unsigned big-endian length prefix followed by UTF-8 JSON:

```text
+-----------------------------------+--------------------------------------+
| uint32 BE payloadLength (4 bytes) | UTF-8 JSON payload (1..65,536 bytes) |
+-----------------------------------+--------------------------------------+
```

- `MAX_IPC_FRAME_BYTES = 65,536` (64 KiB).
- Both browser (`IpcFraming.sys.mjs`) and sidecar (`src/client/framing.ts`) validate `1 <= payloadLength <= 65,536` **before** allocating payload memory or invoking `JSON.parse`.

## 3. Operations (Strict Allowlist)

### `pair.request`
Request:
```json
{
  "v": 1,
  "id": "req-...",
  "op": "pair.request",
  "clientLabel": "Claimed Client Name",
  "clientVersion": "0.1.0-m5-01",
  "requestedCapabilities": ["connection"],
  "instanceId": "zoar-inst-..."
}
```
- Triggers native trusted-chrome dialog (**Connect an agent.**) on a non-private Zoar window.
- Single-use, 60 s TTL, rate-limited (10/min), max 2 pending requests, rejected in Private Browsing.
- Approval returns ephemeral 256-bit CSPRNG `credential` strictly over the local Unix socket (held in memory only by the sidecar; never persisted or logged).
- Cancel / Escape / window close / timeout fails closed with `USER_DENIED` or `APPROVAL_EXPIRED`.

### `connection.status` · `connection.ping` · `connection.disconnect`
Request:
```json
{
  "v": 1,
  "id": "req-...",
  "op": "connection.status",
  "auth": {
    "agentId": "agent-...",
    "credential": "<64-hex-chars>",
    "instanceId": "zoar-inst-...",
    "nonce": "<unique-32-hex-chars>",
    "timestamp": 1797340000000
  }
}
```
Browser parent process validates: schema, `v === 1`, bridge enabled, `instanceId`, `agentId`, constant-time SHA-256 credential match, expiration, `revocationEpoch`, capability `"connection"`, clock skew (`±60 s`), and per-grant replay protection (`nonce` and `id` uniqueness), and revalidates before sending the response.

### Deferred Operations
`workspace_list`, `folder_list`, `tab_list`, `tab_get` return `{ "v": 1, "id": "...", "ok": false, "error": { "code": "PERMISSION_DENIED", "message": "..." } }`.

## 4. Threat Model Note
Unix domain sockets (`0o700`/`0o600`) block cross-user and network/web-origin attacks, but cannot defend against a malicious process already running with the **same OS user privileges**.
