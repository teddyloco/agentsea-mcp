/**
 * Machine-readable `/llms.txt` discovery document for AgentSea MCP Gateway.
 */

import {
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
  SUPPORTED_MCP_PROTOCOLS,
  type AuthMode,
} from "../contracts.js";

export interface LlmsTxtMeta {
  name?: string;
  version?: string;
  publicBaseUrl?: string;
  authMode?: AuthMode;
  supportedProtocols?: readonly string[];
}

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

export function renderLlmsTxt(meta: LlmsTxtMeta = {}): string {
  const name = meta.name ?? "AgentSea MCP Gateway";
  const version = meta.version ?? "1.0.0";
  const baseUrl = trimTrailingSlash(
    meta.publicBaseUrl ?? "https://mcp.agentsea.space"
  );
  const authMode = meta.authMode ?? "personal";
  const protocols = meta.supportedProtocols ?? SUPPORTED_MCP_PROTOCOLS;

  return [
    `# ${name}`,
    "",
    `> Dual-Mode Open-Core MCP Tool & Skill Capability Gateway by AgentSea (Apache-2.0).`,
    `> Cổng năng lực MCP & Skill mã nguồn mở hai chế độ của AgentSea.`,
    "",
    "## Service Metadata",
    `- Brand: AgentSea`,
    `- Version: ${version}`,
    `- Base URL: ${baseUrl}`,
    `- Auth Mode: ${authMode}`,
    `- Supported MCP Protocol Versions: ${protocols.join(", ")}`,
    `- Body Limits: /mcp <= ${MCP_MAX_BODY_BYTES} bytes (4 MiB), /api/v1/* <= ${REST_MAX_BODY_BYTES} bytes (64 KiB)`,
    "",
    "## Public & Protocol Endpoints",
    `- GET ${baseUrl}/ : HTML landing page (Accept: text/html) or JSON service discovery (default)`,
    `- GET ${baseUrl}/healthz : Liveness and local dependency health probe (200 ok / 503 degraded)`,
    `- GET ${baseUrl}/api/v1/capabilities : Public gateway version, auth mode, transports, and feature flags`,
    `- GET ${baseUrl}/llms.txt : Machine-readable integration instructions`,
    `- GET ${baseUrl}/console : Static AgentSea web administration console (zero external CDN)`,
    `- POST ${baseUrl}/mcp : MCP Streamable HTTP JSON-RPC 2.0 endpoint`,
    `- GET ${baseUrl}/mcp : Optional SSE keepalive stream when Accept: text/event-stream (otherwise 405)`,
    `- DELETE ${baseUrl}/mcp : Terminate principal-bound MCP session (Mcp-Session-Id -> 204)`,
    "",
    "## Streamable HTTP Headers",
    `- Authorization: Bearer <token> (required when AUTH_MODE=personal or AUTH_MODE=required)`,
    `- MCP-Protocol-Version: one of ${protocols.join(", ")} (unsupported values return HTTP 400)`,
    `- Mcp-Session-Id: session identifier issued by initialize and bound to (tenantId, subject)`,
    `- Mcp-Method (optional routing check): if sent, MUST equal JSON-RPC body.method (else HTTP 400, code -32020)`,
    `- Mcp-Name (optional routing check): if sent, MUST equal JSON-RPC body.params.name (else HTTP 400, code -32020)`,
    "",
    "## Supported MCP Methods",
    "- initialize",
    "- notifications/initialized (returns 202 Accepted with empty body)",
    "- ping",
    "- tools/list",
    "- tools/call (tool execution errors return HTTP 200 JSON-RPC result with isError: true)",
    "- skills/list",
    "- skills/get",
    "- resources/list",
    "- resources/read",
    "- prompts/list",
    "",
    "## Architecture & Security Invariants",
    "- Dual-Mode Open-Core: Mode A Personal Free Self-Host (SHA-256 PAT or loopback-only disabled) and Mode B Hosted Multi-User (OAuth 2.1 JWKS, strict tenant isolation, Free/Pro/Team quotas, Paid Skill Kit 900s leases).",
    "- Skills over MCP with SHA-256 manifest digest verification.",
    "- MCP-over-MCP Federation with SHA-256 tool fingerprinting and automatic Tool Quarantine on schema changes.",
    "- Separation of Duties (mcp:manage + mcp:invoke tokens blocked from writes), single-use approvals, AES-256-GCM credential vault, and egress SSRF protection.",
    "",
  ].join("\n");
}
