/**
 * Streamable HTTP MCP upstream client for @agentsea/mcp-gateway.
 * Enforces injected SSRF-safe fetch, Vault secret resolution (never forwarding caller tokens),
 * bounded timeout, bounded response size, and bounded pagination.
 * Spec traceability: FR-mcp-gateway-004, BR-mcp-gateway-004, E-mcp-gateway-004, E-mcp-gateway-006.
 */

import {
  GatewayError,
  MCP_MAX_BODY_BYTES,
  type Json,
  type JsonObject,
  type JsonRpcResponse,
  type McpToolCallResult,
  type TenantId,
  type UpstreamConnection,
} from "../contracts.js";

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;
export const DEFAULT_UPSTREAM_PROTOCOL_VERSION = "2025-11-25";
const MAX_LIST_PAGES = 50;
const MAX_LIST_TOOLS = 2_000;
const HEADER_CONTROL_CHARS_RE = /[\r\n\0]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export type SafeFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface UpstreamCredential {
  type?: "bearer" | "header" | "api_key";
  token?: string;
  headerName?: string;
  headerValue?: string;
}

export type SecretResolver = (
  tenantId: TenantId,
  secretId: string
) => Promise<string | UpstreamCredential | null>;

export interface UpstreamClientPorts {
  /** SSRF-protected fetch implementation (injected from W02 or test double). */
  safeFetch: SafeFetch;
  /** Vault secret resolver scoped by (tenantId, secretId). Never receives caller tokens. */
  getSecret?: SecretResolver;
  /** Per-request timeout in milliseconds (default 10_000ms). */
  timeoutMs?: number;
  /** Outbound MCP-Protocol-Version header (default "2025-11-25"). */
  protocolVersion?: string;
  /** Outbound User-Agent header (default "@agentsea/mcp-gateway"). */
  userAgent?: string;
}

export interface UpstreamToolDescriptor {
  name: string;
  description: string;
  inputSchema: JsonObject;
  outputSchema: JsonObject | null;
  annotations: JsonObject | null;
}

export interface UpstreamCallOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface UpstreamClient {
  listTools(
    connection: UpstreamConnection,
    opts?: UpstreamCallOptions
  ): Promise<UpstreamToolDescriptor[]>;
  callTool(
    connection: UpstreamConnection,
    toolName: string,
    args: JsonObject,
    opts?: UpstreamCallOptions
  ): Promise<McpToolCallResult>;
}

function isPlainJsonObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseResolvedCredential(
  raw: string | UpstreamCredential
): { headerName: string; headerValue: string } {
  let cred: UpstreamCredential;

  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      throw new GatewayError("SERVICE_UNAVAILABLE", "Resolved upstream credential is empty");
    }
    if (trimmed.startsWith("{")) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (isPlainJsonObject(parsed)) {
          cred = {
            type: typeof parsed.type === "string" ? (parsed.type as UpstreamCredential["type"]) : undefined,
            token: typeof parsed.token === "string" ? parsed.token : undefined,
            headerName: typeof parsed.headerName === "string" ? parsed.headerName : undefined,
            headerValue: typeof parsed.headerValue === "string" ? parsed.headerValue : undefined,
          };
        } else {
          cred = { type: "bearer", token: trimmed };
        }
      } catch {
        cred = { type: "bearer", token: trimmed };
      }
    } else {
      cred = { type: "bearer", token: trimmed };
    }
  } else {
    cred = raw;
  }

  let headerName: string;
  let headerValue: string;

  if (cred.headerName && cred.headerValue) {
    headerName = cred.headerName.trim();
    headerValue = cred.headerValue.trim();
  } else if (cred.token && cred.token.trim().length > 0) {
    headerName = cred.headerName ? cred.headerName.trim() : "Authorization";
    const token = cred.token.trim();
    headerValue =
      headerName.toLowerCase() === "authorization" && !/^bearer\s+/i.test(token)
        ? `Bearer ${token}`
        : token;
  } else {
    throw new GatewayError("SERVICE_UNAVAILABLE", "Upstream credential has no usable token or header");
  }

  if (
    !HEADER_NAME_RE.test(headerName) ||
    HEADER_CONTROL_CHARS_RE.test(headerName) ||
    HEADER_CONTROL_CHARS_RE.test(headerValue)
  ) {
    throw new GatewayError("SERVICE_UNAVAILABLE", "Upstream credential contains invalid header characters");
  }

  return { headerName, headerValue };
}

function parseSseJsonRpc(bodyText: string, expectedId: string): JsonRpcResponse {
  const events = bodyText.split(/\r?\n\r?\n/);
  let fallbackResponse: JsonRpcResponse | null = null;

  for (const rawEvent of events) {
    const dataLines: string[] = [];
    for (const line of rawEvent.split(/\r?\n/)) {
      if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length === 0) {
      continue;
    }
    const payload = dataLines.join("\n").trim();
    if (payload.length === 0 || payload === "[DONE]") {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(payload);
    } catch {
      continue;
    }
    if (isPlainJsonObject(parsed) && parsed.jsonrpc === "2.0") {
      const candidate = parsed as unknown as JsonRpcResponse;
      if (String(candidate.id) === expectedId) {
        return candidate;
      }
      if (candidate.result !== undefined || candidate.error !== undefined) {
        fallbackResponse = candidate;
      }
    }
  }

  if (fallbackResponse) {
    return fallbackResponse;
  }
  throw new GatewayError(
    "SERVICE_UNAVAILABLE",
    "Upstream SSE stream did not contain a valid JSON-RPC 2.0 response"
  );
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const contentLengthRaw = response.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const declaredBytes = Number(contentLengthRaw);
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
      throw new GatewayError(
        "PAYLOAD_TOO_LARGE",
        `Upstream MCP response exceeds ${maxBytes} byte limit`
      );
    }
  }

  if (response.body) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel();
            throw new GatewayError(
              "PAYLOAD_TOO_LARGE",
              `Upstream MCP response exceeds ${maxBytes} byte limit`
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }

    const merged = Buffer.concat(chunks, totalBytes);
    return merged.toString("utf8");
  }

  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new GatewayError(
      "PAYLOAD_TOO_LARGE",
      `Upstream MCP response exceeds ${maxBytes} byte limit`
    );
  }
  return text;
}

function redactSecretsFromText(text: string, secrets: readonly string[]): string {
  let sanitized = text;
  for (const secret of secrets) {
    if (secret.length > 0 && sanitized.includes(secret)) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }
  return sanitized;
}

function parseUpstreamToolDescriptor(raw: unknown, index: number): UpstreamToolDescriptor {
  if (!isPlainJsonObject(raw)) {
    throw new GatewayError(
      "SERVICE_UNAVAILABLE",
      `Upstream tools/list returned non-object tool entry at index ${index}`
    );
  }
  if (typeof raw.name !== "string" || raw.name.trim().length === 0) {
    throw new GatewayError(
      "SERVICE_UNAVAILABLE",
      `Upstream tools/list tool at index ${index} is missing a valid name`
    );
  }
  if (!isPlainJsonObject(raw.inputSchema)) {
    throw new GatewayError(
      "SERVICE_UNAVAILABLE",
      `Upstream tool '${raw.name}' is missing a valid JSON object inputSchema`
    );
  }

  let outputSchema: JsonObject | null = null;
  if (raw.outputSchema !== undefined && raw.outputSchema !== null) {
    if (!isPlainJsonObject(raw.outputSchema)) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        `Upstream tool '${raw.name}' has invalid non-object outputSchema`
      );
    }
    outputSchema = raw.outputSchema;
  }

  let annotations: JsonObject | null = null;
  if (raw.annotations !== undefined && raw.annotations !== null) {
    if (!isPlainJsonObject(raw.annotations)) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        `Upstream tool '${raw.name}' has invalid non-object annotations`
      );
    }
    annotations = raw.annotations;
  }

  const description = typeof raw.description === "string" ? raw.description : "";

  return {
    name: raw.name,
    description,
    inputSchema: raw.inputSchema,
    outputSchema,
    annotations,
  };
}

function normalizeToolCallResult(raw: unknown): McpToolCallResult {
  if (!isPlainJsonObject(raw)) {
    throw new GatewayError(
      "SERVICE_UNAVAILABLE",
      "Upstream tools/call returned non-object result"
    );
  }

  const content: Array<{ type: "text"; text: string }> = [];
  if (Array.isArray(raw.content)) {
    for (const item of raw.content) {
      if (isPlainJsonObject(item) && item.type === "text" && typeof item.text === "string") {
        content.push({ type: "text", text: item.text });
      } else {
        content.push({ type: "text", text: JSON.stringify(item) });
      }
    }
  } else if (raw.structuredContent !== undefined) {
    content.push({ type: "text", text: JSON.stringify(raw.structuredContent) });
  }

  const result: McpToolCallResult = { content };
  if (raw.structuredContent !== undefined) {
    result.structuredContent = raw.structuredContent as Json;
  }
  if (typeof raw.isError === "boolean") {
    result.isError = raw.isError;
  }
  return result;
}

export function createUpstreamClient(ports: UpstreamClientPorts): UpstreamClient {
  const defaultTimeoutMs = ports.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  if (!Number.isFinite(defaultTimeoutMs) || defaultTimeoutMs <= 0) {
    throw new GatewayError("BAD_REQUEST", "Upstream client timeoutMs must be a positive number");
  }
  const protocolVersion = ports.protocolVersion ?? DEFAULT_UPSTREAM_PROTOCOL_VERSION;
  const userAgent = ports.userAgent ?? "@agentsea/mcp-gateway";
  let nextRpcSeq = 0;

  async function rpc(
    connection: UpstreamConnection,
    method: "tools/list" | "tools/call",
    params: JsonObject,
    opts?: UpstreamCallOptions
  ): Promise<Json> {
    const effectiveTimeoutMs = opts?.timeoutMs ?? defaultTimeoutMs;
    if (!Number.isFinite(effectiveTimeoutMs) || effectiveTimeoutMs <= 0) {
      throw new GatewayError("BAD_REQUEST", "Upstream request timeoutMs must be a positive number");
    }

    if (opts?.signal?.aborted) {
      throw new GatewayError("SERVICE_UNAVAILABLE", "Upstream MCP request was aborted before dispatch", {
        details: { connectionId: connection.id, method },
      });
    }

    // Build clean outbound headers: NEVER forward caller tokens, cookies, or session headers.
    const headers = new Headers();
    headers.set("Content-Type", "application/json");
    headers.set("Accept", "application/json, text/event-stream");
    headers.set("MCP-Protocol-Version", protocolVersion);
    headers.set("User-Agent", userAgent);

    const sensitiveValues: string[] = [];

    if (connection.secretId !== null) {
      if (!ports.getSecret) {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          "Upstream connection requires a vault secret, but no secret resolver is configured",
          { details: { connectionId: connection.id } }
        );
      }
      const resolved = await ports.getSecret(connection.tenantId, connection.secretId);
      if (resolved === null || resolved === undefined) {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          "Failed to resolve upstream connection credential from vault",
          { details: { connectionId: connection.id } }
        );
      }
      const { headerName, headerValue } = parseResolvedCredential(resolved);
      headers.set(headerName, headerValue);
      sensitiveValues.push(headerValue);
      if (typeof resolved === "string" && resolved.trim().length > 0) {
        sensitiveValues.push(resolved.trim());
      } else if (typeof resolved === "object") {
        if (resolved.token) sensitiveValues.push(resolved.token);
        if (resolved.headerValue) sensitiveValues.push(resolved.headerValue);
      }
    }

    nextRpcSeq += 1;
    const rpcId = `ags-${nextRpcSeq}`;
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: rpcId,
      method,
      params,
    });

    const controller = new AbortController();
    let timedOut = false;

    const onCallerAbort = (): void => {
      controller.abort(opts?.signal?.reason);
    };
    if (opts?.signal) {
      opts.signal.addEventListener("abort", onCallerAbort, { once: true });
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new Error(`Upstream timeout after ${effectiveTimeoutMs}ms`));
    }, effectiveTimeoutMs);

    let response: Response;
    try {
      response = await ports.safeFetch(connection.url, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      });
    } catch (err) {
      if (err instanceof GatewayError) {
        throw err;
      }
      if (timedOut) {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          `Upstream MCP server timed out after ${effectiveTimeoutMs}ms`,
          {
            details: {
              connectionId: connection.id,
              method,
              timeoutMs: effectiveTimeoutMs,
              reason: "upstream_timeout",
            },
          }
        );
      }
      if (opts?.signal?.aborted) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Upstream MCP request was aborted", {
          details: { connectionId: connection.id, method, reason: "aborted" },
        });
      }
      throw new GatewayError("SERVICE_UNAVAILABLE", "Upstream MCP server request failed", {
        details: { connectionId: connection.id, method, reason: "network_error" },
      });
    } finally {
      clearTimeout(timer);
      if (opts?.signal) {
        opts.signal.removeEventListener("abort", onCallerAbort);
      }
    }

    if (!response.ok) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        `Upstream MCP server responded with HTTP ${response.status}`,
        {
          details: {
            connectionId: connection.id,
            method,
            httpStatus: response.status,
          },
        }
      );
    }

    const responseText = await readBoundedText(response, MCP_MAX_BODY_BYTES);
    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();

    let rpcResponse: JsonRpcResponse;
    if (contentType.includes("text/event-stream")) {
      rpcResponse = parseSseJsonRpc(responseText, rpcId);
    } else {
      let parsed: unknown;
      try {
        parsed = JSON.parse(responseText);
      } catch {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          "Upstream MCP server returned malformed JSON response",
          { details: { connectionId: connection.id, method } }
        );
      }
      if (!isPlainJsonObject(parsed) || parsed.jsonrpc !== "2.0") {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          "Upstream MCP server returned invalid JSON-RPC 2.0 envelope",
          { details: { connectionId: connection.id, method } }
        );
      }
      rpcResponse = parsed as unknown as JsonRpcResponse;
    }

    if (rpcResponse.error) {
      const safeMessage = redactSecretsFromText(
        String(rpcResponse.error.message ?? "Upstream error"),
        sensitiveValues
      );
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        `Upstream MCP error (${rpcResponse.error.code}): ${safeMessage}`,
        {
          details: {
            connectionId: connection.id,
            method,
            upstreamCode: rpcResponse.error.code,
          },
        }
      );
    }

    if (rpcResponse.id !== null && rpcResponse.id !== undefined && String(rpcResponse.id) !== rpcId) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        "Upstream MCP JSON-RPC response id mismatch",
        { details: { connectionId: connection.id, method } }
      );
    }

    if (rpcResponse.result === undefined) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        "Upstream MCP JSON-RPC response missing result field",
        { details: { connectionId: connection.id, method } }
      );
    }

    return rpcResponse.result;
  }

  async function listTools(
    connection: UpstreamConnection,
    opts?: UpstreamCallOptions
  ): Promise<UpstreamToolDescriptor[]> {
    const collected: UpstreamToolDescriptor[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;

    for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
      const params: JsonObject = cursor !== undefined ? { cursor } : {};
      const result = await rpc(connection, "tools/list", params, opts);

      if (!isPlainJsonObject(result) || !Array.isArray(result.tools)) {
        throw new GatewayError(
          "SERVICE_UNAVAILABLE",
          "Upstream tools/list response is missing a tools array",
          { details: { connectionId: connection.id } }
        );
      }

      for (let i = 0; i < result.tools.length; i += 1) {
        if (collected.length >= MAX_LIST_TOOLS) {
          throw new GatewayError(
            "PAYLOAD_TOO_LARGE",
            `Upstream server exceeded maximum catalog size of ${MAX_LIST_TOOLS} tools`,
            { details: { connectionId: connection.id } }
          );
        }
        collected.push(parseUpstreamToolDescriptor(result.tools[i], i));
      }

      const nextCursor = result.nextCursor;
      if (typeof nextCursor === "string" && nextCursor.length > 0) {
        if (seenCursors.has(nextCursor)) {
          throw new GatewayError(
            "SERVICE_UNAVAILABLE",
            "Upstream tools/list pagination returned a repeated cursor",
            { details: { connectionId: connection.id } }
          );
        }
        seenCursors.add(nextCursor);
        cursor = nextCursor;
      } else {
        return collected;
      }
    }

    throw new GatewayError(
      "PAYLOAD_TOO_LARGE",
      `Upstream tools/list pagination exceeded ${MAX_LIST_PAGES} pages`,
      { details: { connectionId: connection.id } }
    );
  }

  async function callTool(
    connection: UpstreamConnection,
    toolName: string,
    args: JsonObject,
    opts?: UpstreamCallOptions
  ): Promise<McpToolCallResult> {
    const result = await rpc(
      connection,
      "tools/call",
      {
        name: toolName,
        arguments: args,
      },
      opts
    );
    return normalizeToolCallResult(result);
  }

  return {
    listTools,
    callTool,
  };
}
