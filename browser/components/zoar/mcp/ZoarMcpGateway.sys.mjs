/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Parent-process Zoar MCP Gateway singleton (M5-02 — Authenticated Local IPC & Pairing).
 *
 * Security & product invariants:
 * - Default-off at every startup: zero IPC listener, zero background sidecar,
 *   zero pairing sessions, zero active credentials until explicitly enabled by
 *   the user in trusted chrome.
 * - Connection-only scope: only `pair.request`, `connection.status`,
 *   `connection.ping`, and `connection.disconnect` are permitted. All browsing
 *   metadata operations are explicitly rejected with PERMISSION_DENIED until M5-03.
 * - Never persists credentials or silent reconnect state across restarts.
 * - Private browsing windows are never accepted as a pairing context.
 * - Revalidates authorization immediately before releasing any response.
 */

import { setTimeout, clearTimeout } from "resource://gre/modules/Timer.sys.mjs";
import {
  IPC_PROTOCOL_VERSION,
  validateIpcRequest,
} from "moz-src:///browser/components/zoar/mcp/IpcFraming.sys.mjs";
import {
  CredentialService,
  randomHex,
  sha256Hex,
} from "moz-src:///browser/components/zoar/mcp/CredentialService.sys.mjs";
import { PairingService } from "moz-src:///browser/components/zoar/mcp/PairingService.sys.mjs";
import { ConnectionRegistry } from "moz-src:///browser/components/zoar/mcp/ConnectionRegistry.sys.mjs";
import { UnixSocketTransport } from "moz-src:///browser/components/zoar/mcp/LocalTransport.sys.mjs";

const lazy = {};
ChromeUtils.defineESModuleGetters(lazy, {
  PrivateBrowsingUtils: "resource://gre/modules/PrivateBrowsingUtils.sys.mjs",
  showPairingDialog:
    "moz-src:///browser/components/zoar/ui/mcp/PairingDialog.sys.mjs",
});

const REQUEST_PROCESSING_TIMEOUT_MS = 5_000;
const SHUTDOWN_TOPICS = ["profile-before-change", "xpcom-shutdown"];

function findTrustedNonPrivateWindow() {
  try {
    const top = Services.wm.getMostRecentBrowserWindow();
    if (
      top &&
      !top.closed &&
      !lazy.PrivateBrowsingUtils.isWindowPrivate(top)
    ) {
      return top;
    }
    for (const win of Services.wm.getEnumerator("navigator:browser")) {
      if (
        win &&
        !win.closed &&
        !lazy.PrivateBrowsingUtils.isWindowPrivate(win)
      ) {
        return win;
      }
    }
  } catch {
    // Headless xpcshell has no browser windows.
  }
  return null;
}

function safeProfileDir() {
  try {
    return PathUtils.profileDir || "";
  } catch {
    return "";
  }
}

export class ZoarMcpGatewayController {
  #instanceId;
  #profileHash;
  #profileDir;
  #credentialService;
  #pairingService;
  #connectionRegistry;
  #transport = null;
  #enabled = false;
  #shuttingDown = false;
  #observersRegistered = false;
  #listeners = new Set();
  #activeDialogs = new Map();
  #pairingPrompter;
  #transportFactory;

  constructor({
    profileDir = null,
    credentialTtlMs = undefined,
    pairingTtlMs = undefined,
    pairingPrompter = null,
    transportFactory = null,
  } = {}) {
    this.#profileDir = profileDir ?? safeProfileDir();
    this.#instanceId = `zoar-inst-${randomHex(8)}`;
    this.#profileHash = sha256Hex(
      `${this.#profileDir || "ephemeral"}:${this.#instanceId}`
    ).slice(0, 24);

    this.#credentialService = new CredentialService({
      instanceId: this.#instanceId,
      profileHash: this.#profileHash,
      ttlMs: credentialTtlMs,
    });
    this.#pairingService = new PairingService({
      credentialService: this.#credentialService,
      ttlMs: pairingTtlMs,
      onStateChange: () => this.#emitChange(),
    });
    this.#connectionRegistry = new ConnectionRegistry();
    this.#pairingPrompter = pairingPrompter;
    this.#transportFactory = transportFactory;
  }

  get enabled() {
    return this.#enabled;
  }

  get instanceId() {
    return this.#instanceId;
  }

  get profileHash() {
    return this.#profileHash;
  }

  get credentialService() {
    return this.#credentialService;
  }

  get pairingService() {
    return this.#pairingService;
  }

  get connectionRegistry() {
    return this.#connectionRegistry;
  }

  /**
   * Returns safe, secret-free UI state for trusted chrome controls.
   */
  getUiState() {
    const grants = this.#credentialService.listActiveGrants();
    const pending = this.#pairingService.listPending();
    const desc = this.#transport?.getDescriptor() ?? null;
    return Object.freeze({
      enabled: this.#enabled,
      mode: "connection-only",
      transport: desc?.transport ?? null,
      socketPath: desc?.socketPath ?? null,
      endpointPath: desc?.endpointPath ?? null,
      instanceId: this.#instanceId,
      revocationEpoch: this.#credentialService.revocationEpoch,
      activeConnectionCount: this.#connectionRegistry.activeCount,
      connectedAgents: Object.freeze(
        grants.map(g =>
          Object.freeze({
            agentId: g.agentId,
            claimedLabel: g.claimedLabel,
            capabilities: g.capabilities,
            issuedAt: g.issuedAt,
            expiresAt: g.expiresAt,
          })
        )
      ),
      pendingPairings: Object.freeze(
        pending.map(p =>
          Object.freeze({
            pairingId: p.pairingId,
            claimedLabel: p.claimedLabel,
            expiresAt: p.expiresAt,
          })
        )
      ),
    });
  }

  subscribe(listener) {
    if (typeof listener !== "function") {
      return () => {};
    }
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  #emitChange() {
    const state = this.getUiState();
    for (const listener of [...this.#listeners]) {
      try {
        listener(state);
      } catch {
        // Keep other observers healthy.
      }
    }
  }

  #registerShutdownObservers() {
    if (this.#observersRegistered) {
      return;
    }
    this.#observersRegistered = true;
    for (const topic of SHUTDOWN_TOPICS) {
      Services.obs.addObserver(this, topic);
    }
  }

  #unregisterShutdownObservers() {
    if (!this.#observersRegistered) {
      return;
    }
    this.#observersRegistered = false;
    for (const topic of SHUTDOWN_TOPICS) {
      try {
        Services.obs.removeObserver(this, topic);
      } catch {
        // Ignore already removed.
      }
    }
  }

  observe(_subject, topic) {
    if (SHUTDOWN_TOPICS.includes(topic)) {
      this.#shuttingDown = true;
      this.disable("browser_shutdown");
    }
  }

  /**
   * Explicitly enables the local IPC listener in this isolated session.
   * Must ONLY be called from trusted native browser chrome (never web/agent).
   */
  async enable() {
    if (this.#shuttingDown) {
      return {
        ok: false,
        code: "BRIDGE_DISABLED",
        message: "Browser is shutting down.",
      };
    }
    if (this.#enabled && this.#transport?.running) {
      return {
        ok: true,
        descriptor: this.#transport.getDescriptor(),
      };
    }

    const factory =
      this.#transportFactory ??
      (opts => new UnixSocketTransport(opts));

    if (!this.#profileDir) {
      this.#profileDir = safeProfileDir();
    }
    this.#transport = factory({
      instanceId: this.#instanceId,
      profileHash: this.#profileHash,
      profileDir: this.#profileDir,
      onAccept: conn =>
        this.#connectionRegistry.register(conn.connectionId, () =>
          conn.close()
        ),
      onMessage: (conn, rawMsg) => {
        void this.#handleMessage(conn, rawMsg);
      },
      onDisconnect: connId => {
        this.#pairingService.cancelForConnection(connId);
        this.#connectionRegistry.closeConnection(connId, "client_disconnect");
        this.#emitChange();
      },
    });

    try {
      const descriptor = await this.#transport.start();
      this.#enabled = true;
      this.#registerShutdownObservers();
      this.#emitChange();
      return { ok: true, descriptor };
    } catch (err) {
      this.#transport?.stop();
      this.#transport = null;
      this.#enabled = false;
      return {
        ok: false,
        code: "INTERNAL_ERROR",
        message: `Failed to start local IPC transport: ${err?.message || err}`,
      };
    }
  }

  /**
   * Immediately stops the local IPC listener, cancels pending pairings/requests,
   * revokes all active ephemeral grants, closes all sockets, and deletes runtime
   * socket & endpoint files.
   */
  disable(reason = "bridge_disabled") {
    const wasEnabled = this.#enabled || this.#transport !== null;
    this.#enabled = false;
    this.#closeAllDialogs();
    this.#pairingService.cancelAll(
      "BRIDGE_DISABLED",
      "Local MCP bridge was disabled."
    );
    this.#credentialService.revokeAll();
    this.#connectionRegistry.closeAll(reason);
    if (this.#transport) {
      this.#transport.stop();
      this.#transport = null;
    }
    this.#unregisterShutdownObservers();
    if (wasEnabled) {
      this.#emitChange();
    }
    return { ok: true };
  }

  disconnectAgent(agentId) {
    const revoked = this.#credentialService.revokeAgent(agentId);
    this.#connectionRegistry.closeForAgent(agentId, "user_disconnect");
    this.#emitChange();
    return { ok: revoked, agentId };
  }

  revokeAll() {
    this.#closeAllDialogs();
    this.#pairingService.cancelAll(
      "USER_DENIED",
      "All agent connections were revoked by the user."
    );
    const revokedIds = this.#credentialService.revokeAll();
    this.#connectionRegistry.closeAll("user_revoked");
    this.#emitChange();
    return { ok: true, revokedCount: revokedIds.length };
  }

  approvePairing(pairingId, opts) {
    this.#closeDialog(pairingId);
    return this.#pairingService.approve(pairingId, opts);
  }

  denyPairing(pairingId, code = "USER_DENIED", message = undefined) {
    this.#closeDialog(pairingId);
    return this.#pairingService.deny(pairingId, code, message);
  }

  #closeDialog(pairingId) {
    const closer = this.#activeDialogs.get(pairingId);
    if (closer) {
      this.#activeDialogs.delete(pairingId);
      try {
        closer();
      } catch {
        // Ignore closed window.
      }
    }
  }

  #closeAllDialogs() {
    for (const pairingId of [...this.#activeDialogs.keys()]) {
      this.#closeDialog(pairingId);
    }
  }

  #sendError(conn, id, code, message) {
    conn.send({
      v: IPC_PROTOCOL_VERSION,
      id: id ?? null,
      ok: false,
      error: { code, message },
    });
  }

  async #handleMessage(conn, rawMsg) {
    if (!this.#enabled) {
      this.#sendError(
        conn,
        rawMsg?.id ?? null,
        "BRIDGE_DISABLED",
        "Local MCP bridge is disabled."
      );
      return;
    }

    const validated = validateIpcRequest(rawMsg);
    if (!validated.ok) {
      this.#sendError(conn, validated.id, validated.code, validated.message);
      return;
    }

    const req = validated.request;
    const reqController = this.#connectionRegistry.beginRequest(
      conn.connectionId
    );
    if (!reqController) {
      this.#sendError(
        conn,
        req.id,
        "BUSY",
        "Too many concurrent pending IPC requests."
      );
      return;
    }

    try {
      if (req.op === "pair.request") {
        await this.#handlePairingRequest(conn, req, reqController.signal);
        return;
      }

      // All non-pairing operations require valid, non-expired, non-revoked, non-replayed auth.
      const authResult = this.#credentialService.authenticate({
        agentId: req.auth.agentId,
        credential: req.auth.credential,
        instanceId: req.auth.instanceId,
        nonce: req.auth.nonce,
        requestId: req.id,
        timestamp: req.auth.timestamp,
        requiredCapability: "connection",
      });

      if (!authResult.ok) {
        this.#sendError(conn, req.id, authResult.code, authResult.message);
        return;
      }

      const grant = authResult.grant;
      this.#connectionRegistry.bindAgent(conn.connectionId, grant.agentId);

      // Run bounded handler with cooperative cancellation & timeout.
      const result = await this.#runBoundedAuthenticatedOp(
        req,
        grant,
        reqController.signal
      );

      // Revalidate authorization immediately before releasing any response (Section 11).
      if (
        !this.#enabled ||
        reqController.signal.aborted ||
        (req.op !== "connection.disconnect" &&
          !this.#credentialService.isGrantCurrentlyValid(
            grant.agentId,
            grant.revocationEpoch
          ))
      ) {
        this.#sendError(
          conn,
          req.id,
          "PERMISSION_DENIED",
          "Authorization revoked or expired before response release."
        );
        return;
      }

      conn.send({
        v: IPC_PROTOCOL_VERSION,
        id: req.id,
        ok: true,
        result,
      });

      if (req.op === "connection.disconnect") {
        this.#connectionRegistry.closeForAgent(
          grant.agentId,
          "client_disconnect_request"
        );
      }
    } catch (err) {
      const code =
        err?.code && typeof err.code === "string"
          ? err.code
          : reqController.signal.aborted
            ? "CANCELLED"
            : "INTERNAL_ERROR";
      const message =
        err?.code && typeof err.message === "string"
          ? err.message
          : "IPC request could not be completed.";
      this.#sendError(conn, req.id, code, message);
    } finally {
      this.#connectionRegistry.endRequest(conn.connectionId, reqController);
    }
  }

  async #handlePairingRequest(conn, req, signal) {
    // Reject if the only active window is private (no non-private context).
    const browserWin = this.#pairingPrompter
      ? null
      : findTrustedNonPrivateWindow();
    const isPrivateOnly =
      !this.#pairingPrompter &&
      !browserWin &&
      Services.wm.getMostRecentBrowserWindow() !== null;

    const created = this.#pairingService.createPairingRequest({
      clientLabel: req.clientLabel,
      clientVersion: req.clientVersion,
      requestedCapabilities: req.requestedCapabilities,
      requestedInstanceId: req.instanceId,
      connectionId: conn.connectionId,
      isPrivateContext: isPrivateOnly,
    });

    if (!created.ok) {
      this.#sendError(conn, req.id, created.code, created.message);
      return;
    }

    const { pairing, decisionPromise } = created;

    const onAbort = () => {
      this.denyPairing(
        pairing.pairingId,
        "CANCELLED",
        "Pairing request cancelled."
      );
    };
    signal.addEventListener("abort", onAbort, { once: true });

    try {
      if (this.#pairingPrompter) {
        // Deterministic hook for automated unit/integration testing.
        Promise.resolve(this.#pairingPrompter(pairing, this)).catch(() => {
          this.denyPairing(
            pairing.pairingId,
            "USER_DENIED",
            "Pairing confirmation failed closed."
          );
        });
      } else if (browserWin) {
        const closeHandle = lazy.showPairingDialog(browserWin, pairing, {
          onApprove: () => this.approvePairing(pairing.pairingId),
          onCancel: () =>
            this.denyPairing(
              pairing.pairingId,
              "USER_DENIED",
              "User cancelled agent pairing."
            ),
        });
        this.#activeDialogs.set(pairing.pairingId, closeHandle);
      } else {
        this.denyPairing(
          pairing.pairingId,
          "PERMISSION_DENIED",
          "No trusted non-private Zoar window is available to confirm pairing."
        );
      }

      const outcome = await decisionPromise;
      this.#closeDialog(pairing.pairingId);

      if (!outcome.ok || !this.#enabled || signal.aborted) {
        this.#sendError(
          conn,
          req.id,
          outcome.code || "USER_DENIED",
          outcome.message || "Agent pairing denied."
        );
        return;
      }

      this.#connectionRegistry.bindAgent(
        conn.connectionId,
        outcome.grant.agentId
      );
      conn.send({
        v: IPC_PROTOCOL_VERSION,
        id: req.id,
        ok: true,
        result: {
          paired: true,
          agentId: outcome.grant.agentId,
          claimedLabel: outcome.grant.claimedLabel,
          instanceId: outcome.grant.instanceId,
          credential: outcome.credential,
          capabilities: outcome.grant.capabilities,
          issuedAt: outcome.grant.issuedAt,
          expiresAt: outcome.grant.expiresAt,
          revocationEpoch: outcome.grant.revocationEpoch,
        },
      });
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
  }

  async #runBoundedAuthenticatedOp(req, grant, signal) {
    let timerId = null;
    const timeoutPromise = new Promise((_resolve, reject) => {
      timerId = setTimeout(() => {
        const err = new Error("Authenticated IPC request timed out.");
        err.code = "TIMEOUT";
        reject(err);
      }, REQUEST_PROCESSING_TIMEOUT_MS);
    });

    const workPromise = (async () => {
      if (signal.aborted) {
        const err = new Error("Request cancelled.");
        err.code = "CANCELLED";
        throw err;
      }

      if (req.op === "connection.status") {
        return {
          ok: true,
          mode: "ipc",
          browserConnected: true,
          authenticated: true,
          realProfileAccessed: false,
          metadataToolsEnabled: false,
          accessLevel: "connection-only",
          agentId: grant.agentId,
          claimedLabel: grant.claimedLabel,
          instanceId: grant.instanceId,
          capabilities: grant.capabilities,
          expiresAt: grant.expiresAt,
          revocationEpoch: grant.revocationEpoch,
          notice:
            "Authenticated connection-only IPC active (M5-02). Browsing metadata and page content are not accessible.",
        };
      }

      if (req.op === "connection.ping") {
        return {
          ok: true,
          pong: true,
          serverTime: Date.now(),
          instanceId: grant.instanceId,
          accessLevel: "connection-only",
        };
      }

      if (req.op === "connection.disconnect") {
        this.#credentialService.revokeAgent(grant.agentId);
        this.#emitChange();
        return {
          ok: true,
          disconnected: true,
          agentId: grant.agentId,
        };
      }

      const err = new Error(`Unsupported operation: ${req.op}`);
      err.code = "INVALID_INPUT";
      throw err;
    })();

    try {
      return await Promise.race([workPromise, timeoutPromise]);
    } finally {
      if (timerId !== null) {
        clearTimeout(timerId);
      }
    }
  }
}

export const ZoarMcpGateway = new ZoarMcpGatewayController();
