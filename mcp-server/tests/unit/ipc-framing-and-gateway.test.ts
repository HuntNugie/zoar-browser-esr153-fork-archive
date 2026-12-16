import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { ZoarMcpError } from "../../src/errors/codes.js";
import {
  loadIpcEndpointDescriptor,
  validateManagedSocketPath,
} from "../../src/client/endpoint.js";
import {
  IpcFrameDecoder,
  MAX_IPC_FRAME_BYTES,
  encodeIpcFrame,
} from "../../src/client/framing.js";
import { IpcZoarGateway } from "../../src/gateway/ipc-gateway.js";

test("IpcFrameDecoder reassembles 1-byte chunks and rejects oversized headers before payload allocation", () => {
  const decoder = new IpcFrameDecoder(MAX_IPC_FRAME_BYTES);
  const frame1 = encodeIpcFrame({ v: 1, id: "r1", ok: true });
  const frame2 = encodeIpcFrame({ v: 1, id: "r2", ok: false });
  const combined = Buffer.concat([frame1, frame2]);

  const out: unknown[] = [];
  for (let i = 0; i < combined.length; i++) {
    out.push(...decoder.push(combined.subarray(i, i + 1)));
  }
  assert.equal(out.length, 2);
  assert.deepEqual(out[0], { v: 1, id: "r1", ok: true });
  assert.deepEqual(out[1], { v: 1, id: "r2", ok: false });
  assert.equal(decoder.hasPartialFrame, false);

  // Oversized 4-byte header (70,000 bytes) rejected BEFORE any payload bytes arrive
  const oversizedHeader = Buffer.alloc(4);
  oversizedHeader.writeUInt32BE(MAX_IPC_FRAME_BYTES + 4096, 0);
  assert.throws(
    () => decoder.push(oversizedHeader),
    (err: unknown) => err instanceof ZoarMcpError && err.code === "INVALID_INPUT"
  );

  // Zero-length header rejected immediately
  const zeroHeader = Buffer.alloc(4);
  zeroHeader.writeUInt32BE(0, 0);
  assert.throws(
    () => decoder.push(zeroHeader),
    (err: unknown) => err instanceof ZoarMcpError && err.code === "INVALID_INPUT"
  );

  // Malformed JSON frame rejected safely
  const badBody = Buffer.from("{bad json", "utf8");
  const badFrame = Buffer.alloc(4 + badBody.length);
  badFrame.writeUInt32BE(badBody.length, 0);
  badBody.copy(badFrame, 4);
  assert.throws(
    () => decoder.push(badFrame),
    (err: unknown) => err instanceof ZoarMcpError && err.code === "INVALID_INPUT"
  );
});

test("SEC-B3 loadIpcEndpointDescriptor & validateManagedSocketPath enforce confinement, ownership, mode, and non-symlink safety", async () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "zoar-ep-test-"));
  const epDir = path.join(tmpBase, "zoar-mcp");
  fs.mkdirSync(epDir, { mode: 0o700 });
  fs.chmodSync(epDir, 0o700);
  const epFile = path.join(epDir, "endpoint.json");

  const sockDir = path.join("/tmp", "zm-a1b2c3-01234567");
  fs.rmSync(sockDir, { recursive: true, force: true });
  fs.mkdirSync(sockDir, { mode: 0o700 });
  fs.chmodSync(sockDir, 0o700);
  const sockPath = path.join(sockDir, "ipc.sock");

  const srv = net.createServer();
  await new Promise<void>(resolve => srv.listen(sockPath, resolve));
  fs.chmodSync(sockPath, 0o600);

  try {
    // 1. Arbitrary filename or directory rejected
    assert.throws(
      () => loadIpcEndpointDescriptor(path.join(tmpBase, "missing.json")),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );

    // 2. Missing endpoint.json inside managed zoar-mcp dir -> BRIDGE_DISABLED
    assert.throws(
      () => loadIpcEndpointDescriptor(epFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "BRIDGE_DISABLED"
    );

    // 3. Overly permissive parent zoar-mcp dir (0o755) -> PERMISSION_DENIED
    fs.writeFileSync(
      epFile,
      JSON.stringify({
        protocolVersion: 1,
        transport: "unix",
        socketPath: sockPath,
        instanceId: "inst-1",
        profileHash: "hash-1",
        pid: process.pid,
      }),
      { mode: 0o600 }
    );
    fs.chmodSync(epFile, 0o600);
    fs.chmodSync(epDir, 0o755);
    assert.throws(
      () => loadIpcEndpointDescriptor(epFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    fs.chmodSync(epDir, 0o700);

    // 4. Overly permissive endpoint.json (0o644) -> PERMISSION_DENIED
    fs.chmodSync(epFile, 0o644);
    assert.throws(
      () => loadIpcEndpointDescriptor(epFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    fs.chmodSync(epFile, 0o600);

    // 5. Symlink endpoint.json -> PERMISSION_DENIED
    const realTarget = path.join(tmpBase, "real.json");
    fs.renameSync(epFile, realTarget);
    fs.symlinkSync(realTarget, epFile);
    assert.throws(
      () => loadIpcEndpointDescriptor(epFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    fs.unlinkSync(epFile);
    fs.renameSync(realTarget, epFile);

    // 6. Extra unexpected credential field rejected by strict schema
    fs.writeFileSync(
      epFile,
      JSON.stringify({
        protocolVersion: 1,
        transport: "unix",
        socketPath: sockPath,
        instanceId: "inst-1",
        profileHash: "hash-1",
        credential: "should-never-be-here",
      }),
      { mode: 0o600 }
    );
    fs.chmodSync(epFile, 0o600);
    assert.throws(
      () => loadIpcEndpointDescriptor(epFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "INVALID_INPUT"
    );

    // 7. Unconfined socket path rejected
    for (const badSock of [
      "/var/tmp/ipc.sock",
      "/tmp/not-managed/ipc.sock",
      "/tmp/zm-a1b2c3-01234567/../evil/ipc.sock",
      "/tmp/zm-a1b2c3-01234567/other.sock",
    ]) {
      assert.throws(
        () => validateManagedSocketPath(badSock),
        (err: unknown) =>
          err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
      );
    }

    // 8. Overly permissive socket file (0o644) rejected
    fs.chmodSync(sockPath, 0o644);
    assert.throws(
      () => validateManagedSocketPath(sockPath),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    fs.chmodSync(sockPath, 0o600);

    // 9. Overly permissive socket directory (0o755) rejected
    fs.chmodSync(sockDir, 0o755);
    assert.throws(
      () => validateManagedSocketPath(sockPath),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    fs.chmodSync(sockDir, 0o700);

    // 10. Valid confined 0o700/0o600 descriptor + socket passes cleanly
    fs.writeFileSync(
      epFile,
      JSON.stringify({
        protocolVersion: 1,
        transport: "unix",
        socketPath: sockPath,
        instanceId: "inst-1",
        profileHash: "hash-1",
        pid: process.pid,
      }),
      { mode: 0o600 }
    );
    fs.chmodSync(epFile, 0o600);
    const loaded = loadIpcEndpointDescriptor(epFile);
    assert.equal(loaded.socketPath, sockPath);
    assert.equal(loaded.instanceId, "inst-1");
  } finally {
    await new Promise<void>(resolve => srv.close(() => resolve()));
    fs.rmSync(sockDir, { recursive: true, force: true });
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("IpcZoarGateway fails closed when unpaired and forwards authorized M5-03 metadata ops without mock fallback", async () => {
  const gw = new IpcZoarGateway({
    socketPath: "/tmp/zm-dead00-00000000/ipc.sock",
    autoPairOnce: false,
  });
  const ctx = {
    requestId: "ipc-unit-1",
    signal: new AbortController().signal,
  };

  for (const call of [
    () => gw.getStatus(ctx),
    () => gw.listWorkspaces({}, ctx),
    () => gw.listFolders({ workspaceId: "ws-focus-product" }, ctx),
    () => gw.listTabs({}, ctx),
    () => gw.getTab({ tabId: "tab-001-pinned-active" }, ctx),
  ]) {
    await assert.rejects(
      call,
      (err: unknown) =>
        err instanceof ZoarMcpError &&
        (err.code === "NOT_PAIRED" ||
          err.code === "BRIDGE_DISABLED" ||
          err.code === "PERMISSION_DENIED")
    );
  }
  await gw.close();

  // Verify live Unix-socket IPC roundtrip: connection-only PERMISSION_DENIED preserves
  // connection credential, and granted M5-03 metadata responses validate strictly (synthetic: false).
  const sockDir = `/tmp/zm-a1b2c3-${(process.pid & 0xffffffff).toString(16).padStart(8, "0")}-99`;
  fs.rmSync(sockDir, { recursive: true, force: true });
  fs.mkdirSync(sockDir, { mode: 0o700 });
  fs.chmodSync(sockDir, 0o700);
  const sockPath = path.join(sockDir, "ipc.sock");
  let metadataGranted = false;
  const srv = net.createServer(sock => {
    const dec = new IpcFrameDecoder(MAX_IPC_FRAME_BYTES);
    sock.on("data", chunk => {
      for (const raw of dec.push(chunk)) {
        const msg = raw as Record<string, unknown>;
        const id = String(msg.id);
        const op = String(msg.op);
        if (op === "pair.request") {
          sock.write(
            encodeIpcFrame({
              v: 1,
              id,
              ok: true,
              result: {
                paired: true,
                agentId: "agent-unit",
                claimedLabel: "Unit Agent",
                instanceId: "inst-unit",
                credential: "a".repeat(64),
                capabilities: ["connection"],
                issuedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
                revocationEpoch: 1,
              },
            })
          );
        } else if (op === "connection.status") {
          sock.write(
            encodeIpcFrame({
              v: 1,
              id,
              ok: true,
              result: {
                ok: true,
                mode: "ipc",
                browserConnected: true,
                authenticated: true,
                realProfileAccessed: false,
                metadataToolsEnabled: metadataGranted,
                accessLevel: metadataGranted
                  ? "read-only-metadata"
                  : "connection-only",
                agentId: "agent-unit",
                claimedLabel: "Unit Agent",
                instanceId: "inst-unit",
                capabilities: ["connection"],
                authorizedCapabilities: metadataGranted
                  ? ["metadata.workspaces.read"]
                  : [],
                supportedCapabilities: metadataGranted
                  ? ["zoar_status", "workspace_list"]
                  : ["zoar_status"],
                metadataGrantExpiresAt: metadataGranted
                  ? Date.now() + 60_000
                  : null,
                expiresAt: Date.now() + 60_000,
                revocationEpoch: 1,
                notice: "Unit IPC status",
              },
            })
          );
        } else if (op === "permission.request") {
          metadataGranted = true;
          sock.write(
            encodeIpcFrame({
              v: 1,
              id,
              ok: true,
              result: {
                granted: true,
                grantId: "mgrant-1",
                agentId: "agent-unit",
                capabilities: ["metadata.workspaces.read"],
                workspaceCount: 1,
                tabCount: 1,
                issuedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
                revocationEpoch: 1,
              },
            })
          );
        } else if (op === "metadata.workspace_list") {
          if (!metadataGranted) {
            sock.write(
              encodeIpcFrame({
                v: 1,
                id,
                ok: false,
                error: {
                  code: "PERMISSION_DENIED",
                  message: "No metadata permission.",
                },
              })
            );
          } else {
            sock.write(
              encodeIpcFrame({
                v: 1,
                id,
                ok: true,
                result: {
                  mode: "ipc",
                  browserConnected: true,
                  workspaces: [
                    {
                      workspaceId: "ws-real-1",
                      name: "Real Workspace",
                      color: "#BFA7F7",
                      order: 0,
                      folderCount: 0,
                      tabCount: 1,
                      isDefault: true,
                      synthetic: false,
                    },
                  ],
                  total: 1,
                  nextCursor: null,
                },
              })
            );
          }
        }
      }
    });
  });

  await new Promise<void>(resolve => srv.listen(sockPath, () => resolve()));
  fs.chmodSync(sockPath, 0o600);

  const liveGw = new IpcZoarGateway({ socketPath: sockPath, instanceId: "inst-unit" });
  try {
    await liveGw.pair(ctx.signal);
    // Connection-only denial MUST NOT wipe the connection credential
    await assert.rejects(
      () => liveGw.listWorkspaces({}, ctx),
      (err: unknown) => err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );
    const statusBefore = await liveGw.getStatus(ctx);
    assert.equal(statusBefore.authenticated, true);
    assert.equal(statusBefore.metadataToolsEnabled, false);

    // Grant metadata permission -> workspace_list now succeeds with synthetic: false
    const granted = await liveGw.requestMetadataPermission({
      requestedCapabilities: ["metadata.workspaces.read"],
      signal: ctx.signal,
    });
    assert.equal(granted.granted, true);
    const ws = await liveGw.listWorkspaces({}, ctx);
    assert.equal(ws.mode, "ipc");
    assert.equal(ws.browserConnected, true);
    assert.equal(ws.workspaces[0]?.synthetic, false);
    const statusAfter = await liveGw.getStatus(ctx);
    assert.equal(statusAfter.metadataToolsEnabled, true);
    assert.equal(statusAfter.accessLevel, "read-only-metadata");
  } finally {
    await liveGw.close();
    await new Promise<void>(resolve => srv.close(() => resolve()));
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});
