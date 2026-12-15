# Zoar Browser Local IPC Contract (v1 — M5-02)

> **Scope:** M5-02 Authenticated Local IPC & Pairing (**connection-only**).
> Browsing metadata (`workspace_list`, `folder_list`, `tab_list`, `tab_get`), page content, and mutation operations are **explicitly denied** in IPC v1 until M5-03+.

## 1. Selected Transport (Linux PoC)

- **Transport:** Unix Domain Socket (`nsIServerSocket.initWithFilename` on Firefox ESR 153.9.0; `node:net.createConnection({ path })` on Node.js sidecar).
- **Filesystem Protection (`SEC-B3`):** Socket created with mode `0o600` inside an exclusively created (`IOUtils.createUniqueDirectory`) private `0o700` non-symlink `zm-*` runtime directory under verified `$XDG_RUNTIME_DIR` or sticky `/tmp` (path guaranteed `<= 96` bytes below Linux's 108-byte `sun_path` limit). Both producer (`PosixPathSafety.sys.mjs`) and consumer (`src/client/endpoint.ts`) verify owner UID, restrictive mode (`mode & 0o077 === 0`), non-symlink status across leaf and relevant ancestors, and strict path confinement without auto-chmodding foreign files.
- **Profile Isolation Gate (`SEC-B1`):** Parent process (`ProfileEligibility.sys.mjs`) refuses to enable IPC unless latched `zoar.enabled === true`, non-private context, non-default profile, `zoar.mcp.isolatedTestProfile === true` (default `false`), and a valid `0o600` non-symlink `<profile>/zoar-mcp-isolated.json` bound to that exact canonical profile path exist.
- **Startup Stale Cleanup (`SEC-B4`):** On startup, dead `SIGKILL` crash artifacts inside managed paths are safely removed after verifying ownership, confinement, and socket liveness via `nsISocketTransportService` (never unlinking a live instance's socket or arbitrary/symlink targets), while always remaining default-off.
- **Zero Network Exposure:** No TCP/UDP port, no HTTP server, no LAN exposure, no remote debugging / Marionette.
- **Discovery Descriptor:** Non-secret `<isolated-profile>/zoar-mcp/endpoint.json` (`0o600`, written via exclusive temp file + atomic move, deleted synchronously on disable/shutdown):
  ```json
  {
    "protocolVersion": 1,
    "transport": "unix",
    "socketPath": "/tmp/zm-<hash>/ipc.sock",
    "instanceId": "zoar-inst-<random>",
    "profileHash": "<sha256-prefix>",
    "pid": 12345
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
- **User-Initiated Bounded Pairing Window (`SEC-B2` / `SEC-B5`):** Pairing window defaults to **CLOSED** even when IPC is enabled. Unsolicited `pair.request` calls fail closed silently with `PERMISSION_DENIED` and zero modal popups.
- Only when the user explicitly clicks **Pair an agent** in `about:zoar-settings#general` inside a trusted non-private window does a 60-second single-use pairing window open, bound to that exact originating window and monotonic `generation`.
- Strict `MAX_PENDING_PAIRINGS = 1`: a second concurrent `pair.request` receives `BUSY` without replacing or disturbing the active confirmation dialog.
- Rate-limited (`10/min`), rejected in Private Browsing; if the originating window closes or a Private Browsing window takes foreground, the pairing window closes immediately with zero fallback to background windows.
- Approval returns ephemeral 256-bit CSPRNG `credential` strictly over the local Unix socket (held in memory only by the sidecar; never persisted or logged) and immediately closes the pairing window.
- Cancel / Escape / window close / private foreground / timeout / disable fails closed and settles the pending request exactly once.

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
