/**
 * Authenticated local IPC ZoarGateway implementation for M5-02.
 *
 * Implements the exact ZoarGateway interface from M5-01 with strict M5-02
 * connection-only boundaries:
 * - `getStatus` reflects real authenticated browser IPC status ONLY when
 *   explicit pairing succeeded and the browser validates the credential.
 * - NEVER silently falls back to mock fixture data on failure.
 * - All metadata tools (`workspace_list`, `folder_list`, `tab_list`, `tab_get`)
 *   are explicitly rejected with PERMISSION_DENIED until M5-03.
 */

import { ZoarMcpError } from "../errors/codes.js";
import {
  loadIpcEndpointDescriptor,
  validateManagedSocketPath,
} from "../client/endpoint.js";
import { ZoarIpcClient } from "../client/ipc-client.js";
import type {
  FolderListInput,
  FolderListOutput,
  TabGetInput,
  TabGetOutput,
  TabListInput,
  TabListOutput,
  WorkspaceListInput,
  WorkspaceListOutput,
  ZoarStatusOutput,
} from "../schemas/contracts.js";
import type { GatewayRequestContext, ZoarGateway } from "./interface.js";
import { PINNED_SDK_VERSION, SIDECAR_VERSION } from "./mock-gateway.js";

export interface IpcGatewayOptions {
  readonly endpointPath?: string;
  readonly socketPath?: string;
  readonly instanceId?: string | null;
  readonly clientLabel?: string;
  readonly clientVersion?: string;
  /**
   * When true, the first `getStatus` call triggers a single explicit
   * `pair.request` (which requires user Connect approval in browser chrome).
   * After a denial/revocation, the gateway does NOT silently retry pairing.
   */
  readonly autoPairOnce?: boolean;
}

const METADATA_DENIED_MESSAGE =
  "Browsing metadata tools are disabled in M5-02 connection-only IPC mode (deferred to M5-03).";

export class IpcZoarGateway implements ZoarGateway {
  readonly #options: IpcGatewayOptions;
  readonly #clientLabel: string;
  readonly #clientVersion: string;
  readonly #autoPairOnce: boolean;
  #client: ZoarIpcClient | null = null;
  #attemptedAutoPair = false;
  #closed = false;

  constructor(options: IpcGatewayOptions) {
    if (!options.endpointPath && !options.socketPath) {
      throw new ZoarMcpError(
        "INVALID_INPUT",
        "IpcZoarGateway requires either endpointPath or socketPath."
      );
    }
    this.#options = options;
    this.#clientLabel = options.clientLabel || "Zoar MCP Local Client";
    this.#clientVersion = options.clientVersion || SIDECAR_VERSION;
    this.#autoPairOnce = options.autoPairOnce ?? false;
  }

  #resolveClient(): ZoarIpcClient {
    if (this.#closed) {
      throw new ZoarMcpError("BRIDGE_DISABLED", "IPC gateway is closed.");
    }
    if (this.#client) {
      return this.#client;
    }
    if (this.#options.endpointPath) {
      const desc = loadIpcEndpointDescriptor(this.#options.endpointPath);
      this.#client = new ZoarIpcClient({
        socketPath: desc.socketPath,
        expectedInstanceId: desc.instanceId,
      });
      return this.#client;
    }
    const verifiedSocket = validateManagedSocketPath(this.#options.socketPath!);
    this.#client = new ZoarIpcClient({
      socketPath: verifiedSocket,
      expectedInstanceId: this.#options.instanceId ?? null,
    });
    return this.#client;
  }

  async pair(signal: AbortSignal = new AbortController().signal) {
    const client = this.#resolveClient();
    return await client.pair({
      clientLabel: this.#clientLabel,
      clientVersion: this.#clientVersion,
      signal,
    });
  }

  async getStatus(ctx: GatewayRequestContext): Promise<ZoarStatusOutput> {
    const client = this.#resolveClient();

    if (!client.isPaired) {
      if (this.#autoPairOnce && !this.#attemptedAutoPair) {
        this.#attemptedAutoPair = true;
        await client.pair({
          clientLabel: this.#clientLabel,
          clientVersion: this.#clientVersion,
          signal: ctx.signal,
        });
      } else {
        throw new ZoarMcpError(
          "NOT_PAIRED",
          "Not paired with Zoar Browser. Explicit user pairing approval is required."
        );
      }
    }

    const remote = await client.getConnectionStatus(ctx.signal);
    return {
      ok: true,
      mode: "ipc",
      browserConnected: true,
      authenticated: true,
      realProfileAccessed: false,
      metadataToolsEnabled: false,
      accessLevel: "connection-only",
      transport: "stdio+unix-ipc",
      sidecarVersion: SIDECAR_VERSION,
      sdkVersion: PINNED_SDK_VERSION,
      readOnly: true,
      agentId: remote.agentId,
      claimedLabel: remote.claimedLabel,
      instanceId: remote.instanceId,
      expiresAt: remote.expiresAt,
      revocationEpoch: remote.revocationEpoch,
      supportedCapabilities: ["zoar_status"],
      notice: remote.notice,
    };
  }

  async listWorkspaces(
    _input: WorkspaceListInput,
    _ctx: GatewayRequestContext
  ): Promise<WorkspaceListOutput> {
    throw new ZoarMcpError("PERMISSION_DENIED", METADATA_DENIED_MESSAGE);
  }

  async listFolders(
    _input: FolderListInput,
    _ctx: GatewayRequestContext
  ): Promise<FolderListOutput> {
    throw new ZoarMcpError("PERMISSION_DENIED", METADATA_DENIED_MESSAGE);
  }

  async listTabs(
    _input: TabListInput,
    _ctx: GatewayRequestContext
  ): Promise<TabListOutput> {
    throw new ZoarMcpError("PERMISSION_DENIED", METADATA_DENIED_MESSAGE);
  }

  async getTab(
    _input: TabGetInput,
    _ctx: GatewayRequestContext
  ): Promise<TabGetOutput> {
    throw new ZoarMcpError("PERMISSION_DENIED", METADATA_DENIED_MESSAGE);
  }

  async close(): Promise<void> {
    this.#closed = true;
    if (this.#client) {
      await this.#client.close();
      this.#client = null;
    }
  }
}
