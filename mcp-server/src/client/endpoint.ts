/**
 * Safe read-only loader for Zoar's non-secret IPC endpoint descriptor
 * (<isolated-profile>/zoar-mcp/endpoint.json).
 *
 * Security invariants:
 * - Strictly read-only; never reads Firefox profile databases or prefs.
 * - Rejects symlinks, oversized descriptors, non-unix transports, and any
 *   unexpected credential fields.
 */

import fs from "node:fs";
import { z } from "zod";
import { ZoarMcpError } from "../errors/codes.js";
import { IPC_PROTOCOL_VERSION } from "./framing.js";

const MAX_DESCRIPTOR_BYTES = 4096;

const EndpointDescriptorSchema = z.strictObject({
  protocolVersion: z.literal(IPC_PROTOCOL_VERSION),
  transport: z.literal("unix"),
  socketPath: z.string().min(1).max(107),
  instanceId: z.string().min(1).max(128),
  profileHash: z.string().min(1).max(128),
});

export type IpcEndpointDescriptor = z.infer<typeof EndpointDescriptorSchema>;

export function loadIpcEndpointDescriptor(
  endpointFilePath: string
): IpcEndpointDescriptor {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(endpointFilePath);
  } catch {
    throw new ZoarMcpError(
      "BRIDGE_DISABLED",
      "Local MCP IPC endpoint descriptor not found (bridge disabled)."
    );
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new ZoarMcpError(
      "PERMISSION_DENIED",
      "Refusing to read non-regular or symlink IPC endpoint descriptor."
    );
  }

  if (stat.size <= 0 || stat.size > MAX_DESCRIPTOR_BYTES) {
    throw new ZoarMcpError(
      "INVALID_INPUT",
      "IPC endpoint descriptor size is invalid."
    );
  }

  // Verify socket permissions if POSIX mode bits are available.
  if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
    throw new ZoarMcpError(
      "PERMISSION_DENIED",
      "IPC endpoint descriptor permissions are overly permissive."
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(fs.readFileSync(endpointFilePath, "utf8"));
  } catch {
    throw new ZoarMcpError(
      "INVALID_INPUT",
      "IPC endpoint descriptor contains malformed JSON."
    );
  }

  const parsed = EndpointDescriptorSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new ZoarMcpError(
      "INVALID_INPUT",
      "IPC endpoint descriptor failed schema validation."
    );
  }

  // Verify target socket exists and is actually a Unix socket (not a symlink).
  let sockStat: fs.Stats;
  try {
    sockStat = fs.lstatSync(parsed.data.socketPath);
  } catch {
    throw new ZoarMcpError(
      "BRIDGE_DISABLED",
      "Local MCP IPC socket is not active."
    );
  }
  if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
    throw new ZoarMcpError(
      "PERMISSION_DENIED",
      "Target IPC path is not a valid local Unix domain socket."
    );
  }

  return parsed.data;
}
