import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { ZoarMcpError } from "../../src/errors/codes.js";
import { loadIpcEndpointDescriptor } from "../../src/client/endpoint.js";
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

test("loadIpcEndpointDescriptor rejects missing, symlink, overly-permissive, and malformed descriptors", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zoar-ep-test-"));
  try {
    // Missing file -> BRIDGE_DISABLED
    assert.throws(
      () => loadIpcEndpointDescriptor(path.join(tmpDir, "missing.json")),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "BRIDGE_DISABLED"
    );

    // Overly permissive file (0o644) -> PERMISSION_DENIED
    const wideFile = path.join(tmpDir, "wide.json");
    fs.writeFileSync(wideFile, JSON.stringify({ protocolVersion: 1 }), {
      mode: 0o644,
    });
    fs.chmodSync(wideFile, 0o644);
    assert.throws(
      () => loadIpcEndpointDescriptor(wideFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );

    // Symlink descriptor -> PERMISSION_DENIED
    const linkFile = path.join(tmpDir, "link.json");
    fs.symlinkSync(wideFile, linkFile);
    assert.throws(
      () => loadIpcEndpointDescriptor(linkFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
    );

    // Extra unexpected credential field rejected by strict schema
    const secretFile = path.join(tmpDir, "secret.json");
    fs.writeFileSync(
      secretFile,
      JSON.stringify({
        protocolVersion: 1,
        transport: "unix",
        socketPath: path.join(tmpDir, "none.sock"),
        instanceId: "inst-1",
        profileHash: "hash-1",
        credential: "should-never-be-here",
      }),
      { mode: 0o600 }
    );
    fs.chmodSync(secretFile, 0o600);
    assert.throws(
      () => loadIpcEndpointDescriptor(secretFile),
      (err: unknown) =>
        err instanceof ZoarMcpError && err.code === "INVALID_INPUT"
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("IpcZoarGateway denies all browsing metadata tools and fails closed when unpaired (no mock fallback)", async () => {
  const gw = new IpcZoarGateway({
    socketPath: "/tmp/nonexistent-zoar-m5-02.sock",
    autoPairOnce: false,
  });
  const ctx = {
    requestId: "ipc-unit-1",
    signal: new AbortController().signal,
  };

  await assert.rejects(
    () => gw.getStatus(ctx),
    (err: unknown) => err instanceof ZoarMcpError && err.code === "NOT_PAIRED"
  );
  await assert.rejects(
    () => gw.listWorkspaces({}, ctx),
    (err: unknown) =>
      err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
  );
  await assert.rejects(
    () => gw.listFolders({ workspaceId: "ws-focus-product" }, ctx),
    (err: unknown) =>
      err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
  );
  await assert.rejects(
    () => gw.listTabs({}, ctx),
    (err: unknown) =>
      err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
  );
  await assert.rejects(
    () => gw.getTab({ tabId: "tab-001-pinned-active" }, ctx),
    (err: unknown) =>
      err instanceof ZoarMcpError && err.code === "PERMISSION_DENIED"
  );

  await gw.close();
});
