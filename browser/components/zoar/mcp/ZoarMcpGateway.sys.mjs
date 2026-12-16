/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Parent-process Zoar MCP Gateway singleton (M5-02 + SEC-B1..B5 Hardening).
 *
 * Security & product invariants:
 * - Default-off at every startup: zero IPC listener, zero background sidecar,
 *   zero pairing sessions, zero active credentials until explicitly enabled by
 *   the user in trusted chrome on a verified isolated test profile.
 * - SEC-B1: Fail-closed profile eligibility enforced in parent process (latched
 *   Zoar master switch active, non-private context, explicitly provisioned
 *   isolated test profile with bound 0o600 marker, non-default profile).
 * - SEC-B2 / SEC-B5: User-initiated bounded 60s pairing window (default CLOSED),
 *   strict MAX_PENDING_PAIRINGS = 1, bound strictly to the originating non-private
 *   browser window and pairing generation (zero unsolicited dialogs, zero 2nd-dialog
 *   DOM overwrite, zero fallback to background windows when a private window is active).
 * - SEC-B3 / SEC-B4: Safe POSIX ownership/mode/confinement/symlink checks and
 *   liveness-verified startup cleanup of dead SIGKILL crash artifacts.
 * - Connection-only scope: M5-03 browsing metadata remains strictly PERMISSION_DENIED.
 */

import { setTimeout, clearTimeout } from "resource://gre/modules/Timer.sys.mjs";
import { ZoarFeatureFlags } from "moz-src:///browser/components/zoar/ZoarFeatureFlags.sys.mjs";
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
import {
  UnixSocketTransport,
  cleanupStaleRuntimeFiles,
} from "moz-src:///browser/components/zoar/mcp/LocalTransport.sys.mjs";
import { evaluateMcpProfileEligibility } from "moz-src:///browser/components/zoar/mcp/ProfileEligibility.sys.mjs";
import {
  ALL_METADATA_CAPABILITIES,
  METADATA_IPC_OPS,
} from "moz-src:///browser/components/zoar/mcp/CapabilityPolicy.sys.mjs";
import {
  ZoarPermissionGateway,
  getWindowOuterId,
} from "moz-src:///browser/components/zoar/mcp/ZoarPermissionGateway.sys.mjs";

const lazy = {};
ChromeUtils.defineESModuleGetters(lazy, {
  PrivateBrowsingUtils: "resource://gre/modules/PrivateBrowsingUtils.sys.mjs",
  showPairingDialog:
    "moz-src:///browser/components/zoar/ui/mcp/PairingDialog.sys.mjs",
  showPermissionDialog:
    "moz-src:///browser/components/zoar/ui/mcp/PermissionDialog.sys.mjs",
});

const REQUEST_PROCESSING_TIMEOUT_MS = 5_000;
const SHUTDOWN_TOPICS = ["profile-before-change", "xpcom-shutdown"];

function isForegroundWindowPrivate() {
  try {
    const top = Services.wm.getMostRecentBrowserWindow();
    return Boolean(
      top && !top.closed && lazy.PrivateBrowsingUtils.isWindowPrivate(top)
    );
  } catch {
    return false;
  }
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
  #featureFlags;
  #prefs;
  #eligibilityEvaluator;
  #credentialService;
  #pairingService;
  #connectionRegistry;
  #permissionGateway;
  #transport = null;
  #enabled = false;
  #shuttingDown = false;
  #observersRegistered = false;
  #startupCleaned = false;
  #listeners = new Set();
  #activeDialogs = new Map();
  #activePermissionDialogs = new Map();
  #pairingPrompter;
  #permissionPrompter;
  #transportFactory;

  // SEC-B2 / SEC-B5: Originating non-private window binding for active pairing window.
  #pairingOriginWindowRef = null;
  #pairingOriginCleanup = null;

  constructor({
    profileDir = null,
    featureFlags = ZoarFeatureFlags,
    prefs = Services.prefs,
    eligibilityEvaluator = evaluateMcpProfileEligibility,
    credentialTtlMs = undefined,
    pairingTtlMs = undefined,
    pairingWindowTtlMs = undefined,
    metadataGrantTtlMs = undefined,
    metadataMinTtlMs = undefined,
    metadataPromptTtlMs = undefined,
    snapshotResolver = undefined,
    pairingPrompter = null,
    permissionPrompter = null,
    transportFactory = null,
  } = {}) {
    this.#profileDir = profileDir ?? safeProfileDir();
    this.#featureFlags = featureFlags;
    this.#prefs = prefs;
    this.#eligibilityEvaluator = eligibilityEvaluator;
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
      windowTtlMs: pairingWindowTtlMs,
      onStateChange: () => {
        if (!this.#pairingService.getWindowState().open) {
          this.#detachPairingWindowWatchers();
        }
        this.#emitChange();
      },
    });
    this.#connectionRegistry = new ConnectionRegistry();
    this.#permissionGateway = new ZoarPermissionGateway({
      instanceId: this.#instanceId,
      profileHash: this.#profileHash,
      profileDir: this.#profileDir,
      defaultTtlMs: metadataGrantTtlMs,
      minTtlMs: metadataMinTtlMs,
      promptTtlMs: metadataPromptTtlMs,
      onStateChange: () => this.#emitChange(),
      snapshotResolver,
    });
    this.#pairingPrompter = pairingPrompter;
    this.#permissionPrompter = permissionPrompter;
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

  get permissionGateway() {
    return this.#permissionGateway;
  }

  #resolveProfileDir() {
    if (!this.#profileDir) {
      this.#profileDir = safeProfileDir();
    }
    return this.#profileDir;
  }

  /**
   * SEC-B1: Evaluates fail-closed profile & master-switch eligibility in parent process.
   */
  checkEligibility(window = null) {
    return this.#eligibilityEvaluator({
      profileDir: this.#resolveProfileDir(),
      featureFlags: this.#featureFlags,
      prefs: this.#prefs,
      window,
    });
  }

  /**
   * SEC-B4: Runs liveness-verified crash artifact cleanup once on browser startup.
   * Always keeps bridge default-off and never recovers credentials.
   */
  async cleanupStaleOnStartup() {
    if (this.#startupCleaned || this.#enabled || this.#shuttingDown) {
      return { checked: false, skippedReason: "already_cleaned_or_active" };
    }
    this.#startupCleaned = true;
    const dir = this.#resolveProfileDir();
    return await cleanupStaleRuntimeFiles(dir);
  }

  /**
   * Returns safe, secret-free UI state for trusted chrome controls.
   */
  getUiState(window = null) {
    const eligibility = this.checkEligibility(window);
    const grants = this.#credentialService.listActiveGrants();
    const pending = this.#pairingService.listPending();
    const pairingWindow = this.#pairingService.getWindowState();
    const desc = this.#transport?.getDescriptor() ?? null;
    return Object.freeze({
      enabled: this.#enabled,
      eligibility,
      mode: "connection-only",
      transport: desc?.transport ?? null,
      socketPath: desc?.socketPath ?? null,
      endpointPath: desc?.endpointPath ?? null,
      instanceId: this.#instanceId,
      revocationEpoch: this.#credentialService.revocationEpoch,
      activeConnectionCount: this.#connectionRegistry.activeCount,
      pairingWindow,
      connectedAgents: Object.freeze(
        grants.map(g =>
          Object.freeze({
            agentId: g.agentId,
            claimedLabel: g.claimedLabel,
            capabilities: g.capabilities,
            issuedAt: g.issuedAt,
            expiresAt: g.expiresAt,
            metadataGrant: this.#permissionGateway.grantService.getSummaryForAgent(
              g.agentId
            ),
          })
        )
      ),
      pendingPermissions: Object.freeze(
        this.#permissionGateway.grantService.listPending().map(p =>
          Object.freeze({
            requestId: p.requestId,
            agentId: p.agentId,
            claimedLabel: p.claimedLabel,
            requestedCapabilities: p.requestedCapabilities,
            expiresAt: p.expiresAt,
          })
        )
      ),
      pendingPairings: Object.freeze(
        pending.map(p =>
          Object.freeze({
            pairingId: p.pairingId,
            generation: p.generation,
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
    const snapshot = this.getUiState();
    for (const fn of [...this.#listeners]) {
      try {
        fn(snapshot);
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  #registerShutdownObservers() {
    if (this.#observersRegistered) {
      return;
    }
    for (const topic of SHUTDOWN_TOPICS) {
      try {
        Services.obs.addObserver(this, topic);
      } catch {
        // Ignore if unavailable.
      }
    }
    this.#observersRegistered = true;
  }

  #unregisterShutdownObservers() {
    if (!this.#observersRegistered) {
      return;
    }
    for (const topic of SHUTDOWN_TOPICS) {
      try {
        Services.obs.removeObserver(this, topic);
      } catch {
        // Ignore if already removed.
      }
    }
    this.#observersRegistered = false;
  }

  observe(_subject, topic) {
    if (SHUTDOWN_TOPICS.includes(topic)) {
      this.#shuttingDown = true;
      this.disable("browser_shutdown");
    }
  }

  #detachPairingWindowWatchers() {
    if (this.#pairingOriginCleanup) {
      const cleanup = this.#pairingOriginCleanup;
      this.#pairingOriginCleanup = null;
      try {
        cleanup();
      } catch {
        // Ignore cleanup errors.
      }
    }
    this.#pairingOriginWindowRef = null;
  }

  /**
   * SEC-B2 / SEC-B5: Explicitly opens a bounded 60-second pairing window
   * initiated by the user inside a trusted non-private browser window.
   */
  openPairingWindow(originWindow = null, { durationMs = undefined } = {}) {
    if (this.#shuttingDown || !this.#enabled) {
      return {
        ok: false,
        code: "BRIDGE_DISABLED",
        message: "Enable local MCP IPC before starting agent pairing.",
      };
    }

    const eligibility = this.checkEligibility(originWindow);
    if (!eligibility.eligible) {
      return {
        ok: false,
        code: eligibility.code,
        reason: eligibility.reason,
        message: eligibility.message,
      };
    }

    // Production chrome path requires an explicit live non-private originating window.
    if (!this.#pairingPrompter) {
      if (
        !originWindow ||
        originWindow.closed ||
        lazy.PrivateBrowsingUtils.isWindowPrivate(originWindow) ||
        isForegroundWindowPrivate()
      ) {
        return {
          ok: false,
          code: "PERMISSION_DENIED",
          message:
            "Agent pairing must be started from an active non-private Zoar window.",
        };
      }
    }

    this.closePairingWindow("CANCELLED", "Starting a fresh pairing window.");

    let contextId = "test-prompter";
    if (originWindow && !originWindow.closed) {
      contextId = `win-${randomHex(6)}`;
      this.#pairingOriginWindowRef = new WeakRef(originWindow);

      const onWindowGone = () => {
        this.closePairingWindow(
          "CANCELLED",
          "Originating browser window was closed."
        );
      };
      const checkPrivateTakeover = () => {
        if (originWindow.closed || isForegroundWindowPrivate()) {
          this.closePairingWindow(
            "PERMISSION_DENIED",
            "Pairing window closed because a Private Browsing window became active."
          );
        }
      };
      const windowObserver = {
        observe: (subject, topic) => {
          if (topic === "domwindowopened") {
            const openedWin = subject;
            try {
              openedWin.addEventListener(
                "load",
                () => checkPrivateTakeover(),
                { once: true }
              );
            } catch {
              // Ignore non-DOM subjects.
            }
            checkPrivateTakeover();
          } else if (topic === "browser-delayed-startup-finished") {
            checkPrivateTakeover();
          }
        },
      };

      originWindow.addEventListener("unload", onWindowGone, { once: true });
      originWindow.addEventListener("deactivate", checkPrivateTakeover);
      try {
        Services.obs.addObserver(windowObserver, "domwindowopened");
        Services.obs.addObserver(
          windowObserver,
          "browser-delayed-startup-finished"
        );
      } catch {
        // Ignore if obs unavailable in xpcshell.
      }

      this.#pairingOriginCleanup = () => {
        try {
          originWindow.removeEventListener("unload", onWindowGone);
          originWindow.removeEventListener("deactivate", checkPrivateTakeover);
        } catch {
          // Window may already be gone.
        }
        try {
          Services.obs.removeObserver(windowObserver, "domwindowopened");
          Services.obs.removeObserver(
            windowObserver,
            "browser-delayed-startup-finished"
          );
        } catch {
          // Ignore.
        }
      };
    }

    const opened = this.#pairingService.openPairingWindow({
      durationMs,
      contextId,
    });
    this.#emitChange();
    return opened;
  }

  closePairingWindow(
    code = "USER_DENIED",
    message = "Pairing window was closed."
  ) {
    this.#closeAllDialogs();
    this.#detachPairingWindowWatchers();
    this.#pairingService.closePairingWindow(code, message);
    this.#emitChange();
  }

  /**
   * Explicitly enables the local IPC listener in a verified isolated test profile.
   * Must ONLY be called from trusted native browser chrome (never web/agent).
   * Starts with pairing window strictly CLOSED (SEC-B2).
   */
  async enable({ window = null } = {}) {
    if (this.#shuttingDown) {
      return {
        ok: false,
        code: "BRIDGE_DISABLED",
        message: "Browser is shutting down.",
      };
    }

    // SEC-B1: Enforce fail-closed profile & master-switch eligibility BEFORE creating listener.
    const eligibility = this.checkEligibility(window);
    if (!eligibility.eligible) {
      return {
        ok: false,
        code: eligibility.code,
        reason: eligibility.reason,
        message: eligibility.message,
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

    const profileDir = this.#resolveProfileDir();
    this.#transport = factory({
      instanceId: this.#instanceId,
      profileHash: this.#profileHash,
      profileDir,
      onAccept: conn =>
        this.#connectionRegistry.register(conn.connectionId, () =>
          conn.close()
        ),
      onMessage: (conn, rawMsg) => {
        void this.#handleMessage(conn, rawMsg);
      },
      onDisconnect: connId => {
        this.#pairingService.cancelForConnection(connId);
        this.#permissionGateway.grantService.cancelPendingForConnection(connId);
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
   * Immediately stops the local IPC listener, closes pairing window, cancels pending
   * requests, revokes all active ephemeral grants, closes all sockets, and deletes
   * managed runtime socket & endpoint files.
   */
  disable(reason = "bridge_disabled") {
    const wasEnabled = this.#enabled || this.#transport !== null;
    this.#enabled = false;
    this.#closeAllDialogs();
    this.#closeAllPermissionDialogs();
    this.#detachPairingWindowWatchers();
    this.#pairingService.cancelAll(
      "BRIDGE_DISABLED",
      "Local MCP bridge was disabled."
    );
    this.#permissionGateway.revokeAll();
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
    this.#permissionGateway.revokeAgent(agentId);
    const revoked = this.#credentialService.revokeAgent(agentId);
    this.#connectionRegistry.closeForAgent(agentId, "user_disconnect");
    this.#emitChange();
    return { ok: revoked, agentId };
  }

  revokeMetadataAccess(agentId) {
    const revoked = this.#permissionGateway.revokeAgent(agentId);
    this.#emitChange();
    return { ok: revoked, agentId };
  }

  onWindowClosed(win) {
    const windowId = getWindowOuterId(win);
    if (windowId) {
      this.#permissionGateway.revokeWindow(windowId);
    }
  }

  revokeAll() {
    this.#closeAllDialogs();
    this.#closeAllPermissionDialogs();
    this.#detachPairingWindowWatchers();
    this.#pairingService.cancelAll(
      "USER_DENIED",
      "All agent connections were revoked by the user."
    );
    this.#permissionGateway.revokeAll();
    const revokedIds = this.#credentialService.revokeAll();
    this.#connectionRegistry.closeAll("user_revoked");
    this.#emitChange();
    return { ok: true, revokedCount: revokedIds.length };
  }

  /**
   * Opens the native "Allow browser context" dialog directly from trusted chrome
   * (e.g. about:zoar-settings#general) for an already-connected agent.
   */
  openMetadataPermissionDialogForAgent(win, agentId) {
    if (!this.#enabled || this.#shuttingDown || !win || win.closed) {
      return {
        ok: false,
        code: "PERMISSION_DENIED",
        message: "Active non-private Zoar window required.",
      };
    }
    const eligibility = this.checkEligibility(win);
    if (!eligibility.eligible) {
      return {
        ok: false,
        code: eligibility.code,
        message: eligibility.message,
      };
    }
    const agent = this.#credentialService
      .listActiveGrants()
      .find(g => g.agentId === agentId);
    if (!agent) {
      return {
        ok: false,
        code: "NOT_PAIRED",
        message: "Agent is no longer connected.",
      };
    }
    const windowId = getWindowOuterId(win);
    const context = this.#permissionGateway.getSelectableContextForWindow(
      windowId,
      new Set(eligibility.allowedTestOrigins || [])
    );
    if (!context || !context.workspaces.length) {
      return {
        ok: false,
        code: "PERMISSION_DENIED",
        message: "No ready workspace context in this window.",
      };
    }
    const dialogId = `ui-perm-${agentId}`;
    const closeHandle = lazy.showPermissionDialog(
      win,
      {
        requestId: dialogId,
        agentId: agent.agentId,
        claimedLabel: agent.claimedLabel,
        requestedCapabilities: [...ALL_METADATA_CAPABILITIES],
      },
      context,
      {
        onAllow: selection => {
          this.#activePermissionDialogs.delete(dialogId);
          this.#permissionGateway.grantFromUserSelection({
            agentId: agent.agentId,
            claimedLabel: agent.claimedLabel,
            windowId,
            capabilities: selection.capabilities,
            selectedWorkspaceIds: selection.selectedWorkspaceIds,
            selectedTabIds: selection.selectedTabIds,
            allowedLocalOrigins: eligibility.allowedTestOrigins || [],
            ttlMs: selection.ttlMs,
          });
          this.#emitChange();
        },
        onDeny: () => {
          this.#activePermissionDialogs.delete(dialogId);
          this.#emitChange();
        },
      }
    );
    this.#activePermissionDialogs.set(dialogId, closeHandle);
    return { ok: true };
  }

  approveMetadataPermission(requestId, selection) {
    this.#closePermissionDialog(requestId);
    const eligibility = this.checkEligibility();
    if (!eligibility.eligible) {
      return this.#permissionGateway.grantService.denyPending(
        requestId,
        eligibility.code,
        eligibility.message
      );
    }
    return this.#permissionGateway.approvePendingRequest(requestId, {
      ...selection,
      allowedLocalOrigins:
        selection.allowedLocalOrigins ?? eligibility.allowedTestOrigins ?? [],
    });
  }

  denyMetadataPermission(
    requestId,
    code = "USER_DENIED",
    message = "User denied browser metadata access."
  ) {
    this.#closePermissionDialog(requestId);
    return this.#permissionGateway.grantService.denyPending(
      requestId,
      code,
      message
    );
  }

  #closePermissionDialog(requestId) {
    const closeFn = this.#activePermissionDialogs.get(requestId);
    if (closeFn) {
      this.#activePermissionDialogs.delete(requestId);
      try {
        closeFn();
      } catch {
        // Ignore.
      }
    }
  }

  #closeAllPermissionDialogs() {
    for (const reqId of [...this.#activePermissionDialogs.keys()]) {
      this.#closePermissionDialog(reqId);
    }
  }

  approvePairing(pairingId, opts) {
    this.#closeDialog(pairingId);
    const res = this.#pairingService.approve(pairingId, opts);
    if (!this.#pairingService.getWindowState().open) {
      this.#detachPairingWindowWatchers();
    }
    return res;
  }

  denyPairing(pairingId, code = "USER_DENIED", message = undefined) {
    this.#closeDialog(pairingId);
    const res = this.#pairingService.deny(pairingId, code, message);
    if (!this.#pairingService.getWindowState().open) {
      this.#detachPairingWindowWatchers();
    }
    return res;
  }

  #closeDialog(pairingId) {
    const closeFn = this.#activeDialogs.get(pairingId);
    if (closeFn) {
      this.#activeDialogs.delete(pairingId);
      try {
        closeFn();
      } catch {
        // Ignore already-closed dialog errors.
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
    const reqId = typeof rawMsg?.id === "string" ? rawMsg.id : null;
    if (!this.#enabled || this.#shuttingDown) {
      this.#sendError(conn, reqId, "BRIDGE_DISABLED", "Local MCP bridge is disabled.");
      return;
    }

    // SEC-B1: Re-check profile & master-switch eligibility on every incoming message.
    const eligibility = this.checkEligibility();
    if (!eligibility.eligible) {
      this.disable(eligibility.reason);
      this.#sendError(conn, reqId, eligibility.code, eligibility.message);
      return;
    }

    this.#connectionRegistry.touch(conn.connectionId);

    const validated = validateIpcRequest(rawMsg);
    if (!validated.ok) {
      this.#sendError(conn, reqId, validated.code, validated.message);
      return;
    }
    const req = validated.request;

    const reqController = this.#connectionRegistry.beginRequest(conn.connectionId);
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
        await this.#handlePairingRequest(
          conn,
          req,
          reqController.signal,
          eligibility
        );
        return;
      }

      // Authenticated operations: validate credential, instance, expiry, revocation, capability, replay.
      const authResult = this.#credentialService.authenticate({
        agentId: req.auth.agentId,
        credential: req.auth.credential,
        instanceId: req.auth.instanceId,
        nonce: req.auth.nonce,
        timestamp: req.auth.timestamp,
        requestId: req.id,
        requiredCapability: "connection",
      });
      if (!authResult.ok) {
        this.#sendError(conn, req.id, authResult.code, authResult.message);
        return;
      }

      const grant = authResult.grant;
      this.#connectionRegistry.bindAgent(conn.connectionId, grant.agentId);

      if (req.op === "permission.request") {
        await this.#handlePermissionRequest(
          conn,
          req,
          grant,
          reqController.signal,
          eligibility
        );
        return;
      }

      const responsePayload = await this.#runBoundedAuthenticatedOp(
        req,
        grant,
        reqController.signal
      );

      // Revalidate eligibility, bridge state, abort signal, and grant immediately before releasing response.
      const postElig = this.checkEligibility();
      if (!postElig.eligible) {
        this.disable(postElig.reason);
        this.#sendError(conn, req.id, postElig.code, postElig.message);
        return;
      }
      if (!this.#enabled || this.#shuttingDown || reqController.signal.aborted) {
        this.#sendError(
          conn,
          req.id,
          "CANCELLED",
          "Request authorization ended before response could be delivered."
        );
        return;
      }
      if (
        req.op !== "connection.disconnect" &&
        !this.#credentialService.isGrantCurrentlyValid(
          grant.agentId,
          grant.revocationEpoch
        )
      ) {
        this.#sendError(
          conn,
          req.id,
          "PERMISSION_DENIED",
          "Agent credential is no longer valid."
        );
        return;
      }

      conn.send({
        v: IPC_PROTOCOL_VERSION,
        id: req.id,
        ok: true,
        result: responsePayload,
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

  async #handlePairingRequest(conn, req, signal, eligibility) {
    // SEC-B2 & SEC-B5: Strict originating non-private window binding; NEVER fall back
    // to a background normal window and NEVER open dialogs when a private window is active.
    let originWin = null;
    let isPrivateContext = false;
    if (!this.#pairingPrompter) {
      if (isForegroundWindowPrivate()) {
        this.closePairingWindow(
          "PERMISSION_DENIED",
          "Pairing denied while a Private Browsing window is active."
        );
        isPrivateContext = true;
      } else {
        const candidate = this.#pairingOriginWindowRef?.deref() ?? null;
        if (
          candidate &&
          !candidate.closed &&
          !lazy.PrivateBrowsingUtils.isWindowPrivate(candidate)
        ) {
          originWin = candidate;
        }
      }
    }

    const created = this.#pairingService.createPairingRequest({
      clientLabel: req.clientLabel,
      clientVersion: req.clientVersion,
      requestedCapabilities: req.requestedCapabilities,
      requestedInstanceId: req.instanceId,
      connectionId: conn.connectionId,
      isPrivateContext,
    });

    if (!created.ok) {
      this.#sendError(conn, req.id, created.code, created.message);
      return;
    }

    const { pairing, decisionPromise } = created;
    const dialogPairing = Object.freeze({
      ...pairing,
      environmentLabel: eligibility.message,
    });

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
        Promise.resolve(this.#pairingPrompter(dialogPairing, this)).catch(() => {
          this.denyPairing(
            pairing.pairingId,
            "USER_DENIED",
            "Pairing confirmation failed closed."
          );
        });
      } else if (originWin && !originWin.closed && !isForegroundWindowPrivate()) {
        const closeHandle = lazy.showPairingDialog(originWin, dialogPairing, {
          onApprove: () =>
            this.approvePairing(pairing.pairingId, {
              expectedGeneration: pairing.generation,
            }),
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
          "Originating non-private Zoar window is no longer available to confirm pairing."
        );
      }

      const outcome = await decisionPromise;
      this.#closeDialog(pairing.pairingId);

      // Re-verify eligibility, bridge enabled state, and connection alive before delivering credential.
      const postElig = this.checkEligibility();
      if (
        !outcome.ok ||
        !postElig.eligible ||
        !this.#enabled ||
        signal.aborted ||
        conn.closed
      ) {
        if (outcome.ok && outcome.grant?.agentId) {
          this.#credentialService.revokeAgent(outcome.grant.agentId);
        }
        this.#sendError(
          conn,
          req.id,
          !postElig.eligible ? postElig.code : outcome.code || "USER_DENIED",
          !postElig.eligible
            ? postElig.message
            : outcome.message || "Agent pairing denied."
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

  async #handlePermissionRequest(conn, req, authGrant, signal, eligibility) {
    // Reject immediately if Private Browsing window is active (SEC-B5).
    let targetWin = null;
    let windowId = null;
    if (!this.#permissionPrompter) {
      if (isForegroundWindowPrivate()) {
        this.#sendError(
          conn,
          req.id,
          "PERMISSION_DENIED",
          "Metadata permission prompts are disabled while a Private Browsing window is active."
        );
        return;
      }
      const top = Services.wm.getMostRecentBrowserWindow();
      if (
        !top ||
        top.closed ||
        lazy.PrivateBrowsingUtils.isWindowPrivate(top)
      ) {
        this.#sendError(
          conn,
          req.id,
          "PERMISSION_DENIED",
          "An active non-private Zoar window is required to approve metadata access."
        );
        return;
      }
      targetWin = top;
      windowId = getWindowOuterId(top);
    } else {
      windowId = "test-window";
    }

    const context = this.#permissionGateway.getSelectableContextForWindow(
      windowId,
      new Set(eligibility.allowedTestOrigins || [])
    );
    if (!context || !context.workspaces.length) {
      this.#sendError(
        conn,
        req.id,
        "PERMISSION_DENIED",
        "No ready normal Zoar browser workspace context is available."
      );
      return;
    }

    const created = this.#permissionGateway.grantService.createPendingRequest({
      agentId: authGrant.agentId,
      claimedLabel: authGrant.claimedLabel,
      windowId,
      requestedCapabilities: req.params.requestedCapabilities,
      requestedDurationMs: req.params.requestedDurationMs,
      connectionId: conn.connectionId,
    });
    if (!created.ok) {
      this.#sendError(conn, req.id, created.code, created.message);
      return;
    }

    const { request: permReq, decisionPromise } = created;
    const onAbort = () => {
      this.denyMetadataPermission(
        permReq.requestId,
        "CANCELLED",
        "Permission request cancelled."
      );
    };
    signal.addEventListener("abort", onAbort, { once: true });

    try {
      if (this.#permissionPrompter) {
        Promise.resolve(
          this.#permissionPrompter(permReq, context, this)
        ).catch(() => {
          this.denyMetadataPermission(
            permReq.requestId,
            "USER_DENIED",
            "Metadata permission confirmation failed closed."
          );
        });
      } else if (targetWin && !targetWin.closed && !isForegroundWindowPrivate()) {
        const closeHandle = lazy.showPermissionDialog(
          targetWin,
          permReq,
          context,
          {
            onAllow: selection =>
              this.approveMetadataPermission(permReq.requestId, {
                windowId,
                capabilities: selection.capabilities,
                selectedWorkspaceIds: selection.selectedWorkspaceIds,
                selectedTabIds: selection.selectedTabIds,
                allowedLocalOrigins: eligibility.allowedTestOrigins || [],
                ttlMs: selection.ttlMs,
              }),
            onDeny: () =>
              this.denyMetadataPermission(
                permReq.requestId,
                "USER_DENIED",
                "User denied browser metadata access."
              ),
          }
        );
        this.#activePermissionDialogs.set(permReq.requestId, closeHandle);
      } else {
        this.denyMetadataPermission(
          permReq.requestId,
          "PERMISSION_DENIED",
          "Normal Zoar window is unavailable for metadata confirmation."
        );
      }

      const outcome = await decisionPromise;
      this.#closePermissionDialog(permReq.requestId);

      const postElig = this.checkEligibility();
      if (
        !outcome.ok ||
        !postElig.eligible ||
        !this.#enabled ||
        signal.aborted ||
        conn.closed ||
        !this.#credentialService.isGrantCurrentlyValid(
          authGrant.agentId,
          authGrant.revocationEpoch
        )
      ) {
        if (outcome.ok && outcome.grant?.agentId) {
          this.#permissionGateway.revokeAgent(outcome.grant.agentId);
        }
        this.#sendError(
          conn,
          req.id,
          !postElig.eligible ? postElig.code : outcome.code || "USER_DENIED",
          !postElig.eligible
            ? postElig.message
            : outcome.message || "Metadata permission denied."
        );
        return;
      }

      const granted = outcome.grant;
      conn.send({
        v: IPC_PROTOCOL_VERSION,
        id: req.id,
        ok: true,
        result: {
          granted: true,
          grantId: granted.grantId,
          agentId: granted.agentId,
          capabilities: granted.capabilities,
          workspaceCount: granted.workspaceIds.size,
          tabCount: granted.authorizedTabs.size,
          issuedAt: granted.issuedAt,
          expiresAt: granted.expiresAt,
          revocationEpoch: granted.revocationEpoch,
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
        const metaStatus = this.#permissionGateway.getStatusSummaryForAgent(
          grant.agentId
        );
        return {
          ok: true,
          mode: "ipc",
          browserConnected: true,
          authenticated: true,
          realProfileAccessed: false,
          metadataToolsEnabled: metaStatus.metadataToolsEnabled,
          accessLevel: metaStatus.accessLevel,
          agentId: grant.agentId,
          claimedLabel: grant.claimedLabel,
          instanceId: grant.instanceId,
          capabilities: grant.capabilities,
          authorizedCapabilities: metaStatus.authorizedCapabilities,
          supportedCapabilities: metaStatus.supportedCapabilities,
          metadataGrantExpiresAt: metaStatus.metadataGrantExpiresAt,
          expiresAt: grant.expiresAt,
          revocationEpoch: grant.revocationEpoch,
          notice: metaStatus.metadataToolsEnabled
            ? "Authenticated IPC active with short-lived scoped read-only metadata permission (M5-03). Page content and mutations remain disabled."
            : "Authenticated connection-only IPC active. Explicit user metadata permission is required before reading workspace, folder, or tab metadata.",
        };
      }

      if (req.op === "connection.ping") {
        const metaStatus = this.#permissionGateway.getStatusSummaryForAgent(
          grant.agentId
        );
        return {
          ok: true,
          pong: true,
          serverTime: Date.now(),
          instanceId: grant.instanceId,
          accessLevel: metaStatus.accessLevel,
        };
      }

      if (req.op === "connection.disconnect") {
        this.#permissionGateway.revokeAgent(grant.agentId);
        this.#credentialService.revokeAgent(grant.agentId);
        this.#emitChange();
        return {
          ok: true,
          disconnected: true,
          agentId: grant.agentId,
        };
      }

      if (METADATA_IPC_OPS.has(req.op)) {
        const res = this.#permissionGateway.executeMetadataOp({
          op: req.op,
          params: req.params || {},
          agentId: grant.agentId,
          browserInstanceId: grant.instanceId,
          profileHash: grant.profileHash,
          signal,
          preReleaseCheck: () =>
            this.#enabled &&
            !this.#shuttingDown &&
            this.checkEligibility().eligible &&
            this.#credentialService.isGrantCurrentlyValid(
              grant.agentId,
              grant.revocationEpoch
            ),
        });
        if (!res.ok) {
          const err = new Error(res.message || "Metadata access denied.");
          err.code = res.code || "PERMISSION_DENIED";
          throw err;
        }
        return res.result;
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
