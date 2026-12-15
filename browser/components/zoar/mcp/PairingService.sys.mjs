/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Explicit user-controlled pairing state machine for Zoar MCP M5-02.
 *
 * Security invariants:
 * - Single-use pairing sessions bound to instanceId + profileHash + connectionId.
 * - Strict expiration TTL, pending-session cap, and sliding-window rate limit.
 * - Private browsing context is always rejected.
 * - Client-supplied label is explicitly treated as a claimed label, never identity.
 * - Fail closed on cancel, window close, timeout, revoke, or disable.
 * - Settled pairing IDs cannot be replayed or re-approved.
 */

import { setTimeout, clearTimeout } from "resource://gre/modules/Timer.sys.mjs";
import { randomHex } from "moz-src:///browser/components/zoar/mcp/CredentialService.sys.mjs";

export const DEFAULT_PAIRING_TTL_MS = 60_000;
export const MAX_PENDING_PAIRINGS = 2;
export const MAX_PAIRING_ATTEMPTS_PER_WINDOW = 10;
export const PAIRING_RATE_WINDOW_MS = 60_000;
const MAX_SETTLED_REPLAY_IDS = 256;

export class PairingService {
  #credentialService;
  #ttlMs;
  #maxPending;
  #maxAttemptsPerWindow;
  #rateWindowMs;
  #now;
  #scheduleTimer;
  #cancelTimer;
  #pending = new Map();
  #settledIds = new Set();
  #settledQueue = [];
  #attemptTimestamps = [];
  #onStateChange;

  constructor({
    credentialService,
    ttlMs = DEFAULT_PAIRING_TTL_MS,
    maxPending = MAX_PENDING_PAIRINGS,
    maxAttemptsPerWindow = MAX_PAIRING_ATTEMPTS_PER_WINDOW,
    rateWindowMs = PAIRING_RATE_WINDOW_MS,
    now = () => Date.now(),
    scheduleTimer = (fn, ms) => setTimeout(fn, ms),
    cancelTimer = id => clearTimeout(id),
    onStateChange = () => {},
  }) {
    this.#credentialService = credentialService;
    this.#ttlMs = ttlMs;
    this.#maxPending = maxPending;
    this.#maxAttemptsPerWindow = maxAttemptsPerWindow;
    this.#rateWindowMs = rateWindowMs;
    this.#now = now;
    this.#scheduleTimer = scheduleTimer;
    this.#cancelTimer = cancelTimer;
    this.#onStateChange = onStateChange;
  }

  #recordSettled(pairingId) {
    if (!this.#settledIds.has(pairingId)) {
      this.#settledIds.add(pairingId);
      this.#settledQueue.push(pairingId);
      if (this.#settledQueue.length > MAX_SETTLED_REPLAY_IDS) {
        const oldest = this.#settledQueue.shift();
        this.#settledIds.delete(oldest);
      }
    }
  }

  #pruneAttempts(now) {
    const cutoff = now - this.#rateWindowMs;
    while (
      this.#attemptTimestamps.length &&
      this.#attemptTimestamps[0] < cutoff
    ) {
      this.#attemptTimestamps.shift();
    }
  }

  /**
   * Begins a bounded single-use pairing request awaiting explicit user decision.
   * Returns { ok: true, pairing, decisionPromise } or { ok: false, code, message }.
   */
  createPairingRequest({
    clientLabel,
    clientVersion = "unknown",
    requestedCapabilities = ["connection"],
    requestedInstanceId = null,
    connectionId,
    isPrivateContext = false,
  }) {
    if (isPrivateContext) {
      return {
        ok: false,
        code: "PERMISSION_DENIED",
        message: "Private browsing windows cannot be used as a pairing context.",
      };
    }

    if (
      requestedInstanceId !== null &&
      requestedInstanceId !== this.#credentialService.instanceId
    ) {
      return {
        ok: false,
        code: "PERMISSION_DENIED",
        message: "Pairing request targets a different browser instance.",
      };
    }

    if (
      !Array.isArray(requestedCapabilities) ||
      requestedCapabilities.length !== 1 ||
      requestedCapabilities[0] !== "connection"
    ) {
      return {
        ok: false,
        code: "PERMISSION_DENIED",
        message:
          "Only 'connection' capability is permitted during M5-02 pairing.",
      };
    }

    const now = this.#now();
    this.#pruneAttempts(now);
    if (this.#attemptTimestamps.length >= this.#maxAttemptsPerWindow) {
      return {
        ok: false,
        code: "BUSY",
        message: "Too many pairing attempts; try again later.",
      };
    }
    this.#attemptTimestamps.push(now);

    if (this.#pending.size >= this.#maxPending) {
      return {
        ok: false,
        code: "BUSY",
        message: "Too many pending pairing confirmations.",
      };
    }

    const pairingId = `pair-${randomHex(12)}`;
    const expiresAt = now + this.#ttlMs;

    let resolveDecision;
    const decisionPromise = new Promise(resolve => {
      resolveDecision = resolve;
    });

    const timerId = this.#scheduleTimer(() => {
      this.deny(pairingId, "APPROVAL_EXPIRED", "Pairing confirmation timed out.");
    }, this.#ttlMs);

    const session = {
      pairingId,
      claimedLabel: clientLabel,
      clientVersion,
      requestedCapabilities: Object.freeze(["connection"]),
      instanceId: this.#credentialService.instanceId,
      profileHash: this.#credentialService.profileHash,
      connectionId,
      createdAt: now,
      expiresAt,
      status: "pending",
      timerId,
      resolveDecision,
    };

    this.#pending.set(pairingId, session);
    this.#onStateChange();

    return {
      ok: true,
      pairing: this.#publicSummary(session),
      decisionPromise,
    };
  }

  #publicSummary(session) {
    return Object.freeze({
      pairingId: session.pairingId,
      claimedLabel: session.claimedLabel,
      clientVersion: session.clientVersion,
      requestedCapabilities: session.requestedCapabilities,
      instanceId: session.instanceId,
      createdAt: session.createdAt,
      expiresAt: session.expiresAt,
      status: session.status,
    });
  }

  /**
   * Explicitly approves a pending single-use pairing request from trusted chrome.
   */
  approve(pairingId, { ttlMs = null } = {}) {
    if (this.#settledIds.has(pairingId)) {
      return {
        ok: false,
        code: "TARGET_STALE",
        message: "Pairing request has already been consumed.",
      };
    }
    const session = this.#pending.get(pairingId);
    if (!session || session.status !== "pending") {
      return {
        ok: false,
        code: "TARGET_STALE",
        message: "Pairing request is no longer active.",
      };
    }

    this.#cancelTimer(session.timerId);
    this.#pending.delete(pairingId);
    this.#recordSettled(pairingId);

    if (this.#now() >= session.expiresAt) {
      session.status = "expired";
      const outcome = {
        ok: false,
        code: "APPROVAL_EXPIRED",
        message: "Pairing confirmation expired before approval.",
      };
      session.resolveDecision(outcome);
      this.#onStateChange();
      return outcome;
    }

    session.status = "approved";
    const issued = this.#credentialService.issueGrant({
      claimedLabel: session.claimedLabel,
      capabilities: ["connection"],
      ttlMs,
    });

    const outcome = {
      ok: true,
      pairingId,
      grant: issued.grant,
      credential: issued.credential,
    };
    session.resolveDecision(outcome);
    this.#onStateChange();
    return {
      ok: true,
      pairingId,
      grant: issued.grant,
    };
  }

  deny(
    pairingId,
    code = "USER_DENIED",
    message = "User declined the agent pairing request."
  ) {
    if (this.#settledIds.has(pairingId)) {
      return {
        ok: false,
        code: "TARGET_STALE",
        message: "Pairing request has already been settled.",
      };
    }
    const session = this.#pending.get(pairingId);
    if (!session || session.status !== "pending") {
      return {
        ok: false,
        code: "TARGET_STALE",
        message: "Pairing request is no longer active.",
      };
    }

    this.#cancelTimer(session.timerId);
    this.#pending.delete(pairingId);
    this.#recordSettled(pairingId);
    session.status = code === "APPROVAL_EXPIRED" ? "expired" : "denied";

    const outcome = { ok: false, code, message };
    session.resolveDecision(outcome);
    this.#onStateChange();
    return { ok: true, pairingId, status: session.status };
  }

  cancelForConnection(connectionId) {
    for (const session of [...this.#pending.values()]) {
      if (session.connectionId === connectionId) {
        this.deny(
          session.pairingId,
          "CANCELLED",
          "Client disconnected before pairing completed."
        );
      }
    }
  }

  cancelAll(code = "CANCELLED", message = "Pairing cancelled.") {
    for (const session of [...this.#pending.values()]) {
      this.deny(session.pairingId, code, message);
    }
  }

  listPending() {
    return [...this.#pending.values()].map(s => this.#publicSummary(s));
  }

  isSettled(pairingId) {
    return this.#settledIds.has(pairingId);
  }
}
