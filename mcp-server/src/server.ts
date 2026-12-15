/**
 * Zoar MCP Server factory wiring McpServer + ZoarGateway + P0 read-only tools.
 */

import { McpServer } from "@modelcontextprotocol/server";
import type { ZoarGateway } from "./gateway/interface.js";
import { MockZoarGateway, SIDECAR_VERSION } from "./gateway/mock-gateway.js";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  registerZoarTools,
} from "./tools/register.js";

export interface ZoarMcpServerOptions {
  readonly gateway?: ZoarGateway;
  readonly mode?: "mock" | "ipc";
  readonly requestTimeoutMs?: number;
}

export interface ZoarMcpServerInstance {
  readonly server: McpServer;
  readonly gateway: ZoarGateway;
  close(): Promise<void>;
}

export function createZoarMcpServer(
  options: ZoarMcpServerOptions = {}
): ZoarMcpServerInstance {
  const mode = options.mode ?? "mock";
  const gateway = options.gateway ?? new MockZoarGateway();
  const server = new McpServer(
    {
      name:
        mode === "ipc" ? "zoar-browser-mcp-ipc" : "zoar-browser-mcp-mock",
      version: SIDECAR_VERSION,
    },
    {
      capabilities: {
        tools: {},
      },
      instructions:
        mode === "ipc"
          ? "Zoar Browser M5-02 authenticated local IPC sidecar (connection-only scope; browsing metadata tools are denied until M5-03)."
          : "Zoar Browser M5-01 mock MCP sidecar (read-only synthetic fixtures). No real browser profile or IPC connection is attached.",
    }
  );

  registerZoarTools(server, gateway, {
    requestTimeoutMs: options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
  });

  let closed = false;
  return {
    server,
    gateway,
    async close(): Promise<void> {
      if (closed) {
        return;
      }
      closed = true;
      try {
        await server.close();
      } finally {
        await gateway.close();
      }
    },
  };
}
