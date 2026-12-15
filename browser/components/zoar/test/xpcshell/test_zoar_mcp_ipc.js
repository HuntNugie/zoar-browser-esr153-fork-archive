/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

"use strict";

const {
  IPC_PROTOCOL_VERSION,
  IpcFrameDecoder,
  IpcFrameError,
  MAX_IPC_FRAME_BYTES,
  encodeIpcFrame,
  validateIpcRequest,
} = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/IpcFraming.sys.mjs"
);
const {
  CredentialService,
  constantTimeEqual,
  sha256Bytes,
} = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/CredentialService.sys.mjs"
);
const { PairingService } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/PairingService.sys.mjs"
);
const { ConnectionRegistry } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/ConnectionRegistry.sys.mjs"
);
const { ZoarMcpGatewayController } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/ZoarMcpGateway.sys.mjs"
);

add_task(async function test_ipc_framing_bounds_and_validation() {
  const dec = new IpcFrameDecoder(MAX_IPC_FRAME_BYTES);
  const f1 = encodeIpcFrame({ v: IPC_PROTOCOL_VERSION, id: "req-1", op: "connection.ping" });
  const f2 = encodeIpcFrame({ v: IPC_PROTOCOL_VERSION, id: "req-2", op: "connection.status" });
  const combined = new Uint8Array(f1.length + f2.length);
  combined.set(f1, 0);
  combined.set(f2, f1.length);

  // 1-byte partial chunk reassembly
  const decoded = [];
  for (let i = 0; i < combined.length; i++) {
    decoded.push(...dec.push(combined.subarray(i, i + 1)));
  }
  Assert.equal(decoded.length, 2, "Two frames decoded across 1-byte chunks");
  Assert.equal(decoded[0].id, "req-1");
  Assert.equal(decoded[1].id, "req-2");

  // Pre-allocation oversized frame header rejected immediately on 4-byte header
  const bigHeader = new Uint8Array(4);
  new DataView(bigHeader.buffer).setUint32(0, MAX_IPC_FRAME_BYTES + 1, false);
  Assert.throws(
    () => dec.push(bigHeader),
    err => err instanceof IpcFrameError && err.code === "INVALID_INPUT",
    "Oversized header rejected before payload allocation"
  );

  // Zero-length frame rejected
  const zeroHeader = new Uint8Array(4);
  Assert.throws(
    () => dec.push(zeroHeader),
    err => err instanceof IpcFrameError && err.code === "INVALID_INPUT",
    "Zero-length frame rejected"
  );

  // Deferred browsing metadata ops explicitly denied
  for (const op of ["workspace_list", "folder_list", "tab_list", "tab_get"]) {
    const res = validateIpcRequest({ v: 1, id: "m1", op });
    Assert.equal(res.ok, false);
    Assert.equal(res.code, "PERMISSION_DENIED");
  }

  // Unknown op, wrong version, missing auth, unexpected keys rejected
  Assert.equal(validateIpcRequest({ v: 99, id: "r1", op: "connection.ping" }).ok, false);
  Assert.equal(validateIpcRequest({ v: 1, id: "r1", op: "exec.shell" }).ok, false);
  Assert.equal(validateIpcRequest({ v: 1, id: "r1", op: "connection.status" }).code, "NOT_PAIRED");
  Assert.equal(
    validateIpcRequest({
      v: 1,
      id: "r1",
      op: "pair.request",
      clientLabel: "Test",
      requestedCapabilities: ["connection"],
      extraForbidden: true,
    }).ok,
    false
  );
});

add_task(async function test_credential_lifecycle_expiry_replay_and_revocation() {
  let fakeNow = 1_700_000_000_000;
  const creds = new CredentialService({
    instanceId: "inst-alpha",
    profileHash: "prof-hash-1",
    ttlMs: 10_000,
    now: () => fakeNow,
  });

  Assert.ok(constantTimeEqual(sha256Bytes("abc"), sha256Bytes("abc")));
  Assert.ok(!constantTimeEqual(sha256Bytes("abc"), sha256Bytes("abd")));

  // Non-connection capability rejected
  Assert.throws(
    () => creds.issueGrant({ claimedLabel: "Bad", capabilities: ["tab_read"] }),
    /connection-only/
  );

  const issued = creds.issueGrant({ claimedLabel: "Test Agent" });
  Assert.equal(issued.credential.length, 64, "256-bit hex credential issued");
  Assert.equal(issued.grant.instanceId, "inst-alpha");

  // Valid authentication passes once
  const ok1 = creds.authenticate({
    agentId: issued.grant.agentId,
    credential: issued.credential,
    instanceId: "inst-alpha",
    nonce: "nonce-1",
    requestId: "req-1",
    timestamp: fakeNow,
  });
  Assert.equal(ok1.ok, true);

  // Replay nonce rejected
  const replayNonce = creds.authenticate({
    agentId: issued.grant.agentId,
    credential: issued.credential,
    instanceId: "inst-alpha",
    nonce: "nonce-1",
    requestId: "req-2",
    timestamp: fakeNow,
  });
  Assert.equal(replayNonce.ok, false);
  Assert.equal(replayNonce.code, "PERMISSION_DENIED");

  // Replay requestId rejected
  const replayReq = creds.authenticate({
    agentId: issued.grant.agentId,
    credential: issued.credential,
    instanceId: "inst-alpha",
    nonce: "nonce-2",
    requestId: "req-1",
    timestamp: fakeNow,
  });
  Assert.equal(replayReq.ok, false);

  // Wrong credential, wrong instanceId, wrong agentId rejected
  Assert.equal(
    creds.authenticate({
      agentId: issued.grant.agentId,
      credential: "0".repeat(64),
      instanceId: "inst-alpha",
      nonce: "nonce-3",
      requestId: "req-3",
    }).ok,
    false
  );
  Assert.equal(
    creds.authenticate({
      agentId: issued.grant.agentId,
      credential: issued.credential,
      instanceId: "inst-wrong",
      nonce: "nonce-4",
      requestId: "req-4",
    }).ok,
    false
  );
  Assert.equal(
    creds.authenticate({
      agentId: "agent-unknown",
      credential: issued.credential,
      instanceId: "inst-alpha",
      nonce: "nonce-5",
      requestId: "req-5",
    }).ok,
    false
  );

  // Expiry enforced
  fakeNow += 10_001;
  const expired = creds.authenticate({
    agentId: issued.grant.agentId,
    credential: issued.credential,
    instanceId: "inst-alpha",
    nonce: "nonce-6",
    requestId: "req-6",
  });
  Assert.equal(expired.ok, false);
  Assert.equal(expired.code, "APPROVAL_EXPIRED");

  // Revocation bumps epoch and invalidates all active grants
  const issued2 = creds.issueGrant({ claimedLabel: "Second Agent" });
  const epochBefore = creds.revocationEpoch;
  creds.revokeAll();
  Assert.equal(creds.revocationEpoch, epochBefore + 1);
  Assert.equal(creds.isGrantCurrentlyValid(issued2.grant.agentId, epochBefore), false);
  Assert.equal(
    creds.authenticate({
      agentId: issued2.grant.agentId,
      credential: issued2.credential,
      instanceId: "inst-alpha",
      nonce: "nonce-7",
      requestId: "req-7",
    }).ok,
    false
  );
});

add_task(async function test_pairing_state_machine_security() {
  const creds = new CredentialService({
    instanceId: "inst-pair",
    profileHash: "prof-pair",
  });
  const pairing = new PairingService({
    credentialService: creds,
    ttlMs: 5000,
    maxPending: 2,
    maxAttemptsPerWindow: 4,
  });

  // Private context always rejected
  const priv = pairing.createPairingRequest({
    clientLabel: "Private Probe",
    connectionId: "c1",
    isPrivateContext: true,
  });
  Assert.equal(priv.ok, false);
  Assert.equal(priv.code, "PERMISSION_DENIED");

  // Disallowed capability rejected
  const badCap = pairing.createPairingRequest({
    clientLabel: "Scope Escalation",
    requestedCapabilities: ["tab_list"],
    connectionId: "c1",
  });
  Assert.equal(badCap.ok, false);
  Assert.equal(badCap.code, "PERMISSION_DENIED");

  // Single-use approve + replay rejection
  const req1 = pairing.createPairingRequest({
    clientLabel: "Valid Client",
    connectionId: "c1",
  });
  Assert.equal(req1.ok, true);
  const app1 = pairing.approve(req1.pairing.pairingId);
  Assert.equal(app1.ok, true);
  const outcome1 = await req1.decisionPromise;
  Assert.equal(outcome1.ok, true);
  Assert.equal(outcome1.credential.length, 64);

  // Re-approving consumed pairingId rejected
  const replayApp = pairing.approve(req1.pairing.pairingId);
  Assert.equal(replayApp.ok, false);
  Assert.equal(replayApp.code, "TARGET_STALE");

  // Denial fail closed
  const req2 = pairing.createPairingRequest({
    clientLabel: "Denied Client",
    connectionId: "c2",
  });
  Assert.equal(req2.ok, true);
  pairing.deny(req2.pairing.pairingId);
  const outcome2 = await req2.decisionPromise;
  Assert.equal(outcome2.ok, false);
  Assert.equal(outcome2.code, "USER_DENIED");

  // Max pending cap enforced
  const pA = pairing.createPairingRequest({ clientLabel: "A", connectionId: "c3" });
  const pB = pairing.createPairingRequest({ clientLabel: "B", connectionId: "c4" });
  Assert.equal(pA.ok && pB.ok, true);
  const pC = pairing.createPairingRequest({ clientLabel: "C", connectionId: "c5" });
  Assert.equal(pC.ok, false);
  Assert.equal(pC.code, "BUSY");
  pairing.cancelAll();
});

add_task(async function test_connection_registry_bounds_and_gateway_transport_cleanup() {
  const reg = new ConnectionRegistry({
    maxConnections: 2,
    maxPendingPerConnection: 2,
    maxTotalPending: 3,
    idleTimeoutMs: 0,
  });
  let closedA = false;
  Assert.equal(reg.register("cA", () => (closedA = true)), true);
  Assert.equal(reg.register("cB", () => {}), true);
  Assert.equal(reg.register("cC", () => {}), false, "Max connections enforced");

  const r1 = reg.beginRequest("cA");
  const r2 = reg.beginRequest("cA");
  Assert.ok(r1 && r2);
  Assert.equal(reg.beginRequest("cA"), null, "Per-connection pending cap enforced");
  reg.bindAgent("cA", "agent-1");
  reg.closeForAgent("agent-1", "revoked");
  Assert.equal(closedA, true);
  Assert.equal(r1.signal.aborted, true, "In-flight controller aborted cooperatively");
  Assert.equal(reg.totalPending, 0);
  reg.closeAll();

  // Real UnixSocketTransport bind + non-secret endpoint.json + clean delete on disable
  const tempProfile = do_get_profile().path;
  const gw = new ZoarMcpGatewayController({ profileDir: tempProfile });
  Assert.equal(gw.enabled, false, "Gateway is default-off");
  const en = await gw.enable();
  Assert.equal(en.ok, true, "UnixSocketTransport enabled cleanly");
  Assert.equal(en.descriptor.transport, "unix");
  Assert.ok(await IOUtils.exists(en.descriptor.socketPath), "Unix socket file created");
  Assert.ok(await IOUtils.exists(en.descriptor.endpointPath), "endpoint.json created");

  const epJson = await IOUtils.readJSON(en.descriptor.endpointPath);
  Assert.equal(epJson.protocolVersion, 1);
  Assert.equal(epJson.transport, "unix");
  Assert.equal("credential" in epJson, false, "No credential persisted in endpoint.json");

  gw.disable("test_cleanup");
  Assert.equal(gw.enabled, false);
  Assert.equal(await IOUtils.exists(en.descriptor.socketPath), false, "Socket deleted on disable");
  Assert.equal(await IOUtils.exists(en.descriptor.endpointPath), false, "endpoint.json deleted on disable");
});
