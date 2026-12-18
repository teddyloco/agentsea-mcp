/**
 * Streamable HTTP MCP transport handler (`/mcp`) for @agentsea/mcp-gateway.
 * Supports JSON-RPC 2.0, MCP-Protocol-Version negotiation, routing header
 * consistency (Mcp-Method / Mcp-Name -> 400 -32020), principal-bound sessions,
 * bounded 4 MiB body reads (413 E-mcp-gateway-006), Host/Origin hardening,
 * GET SSE keepalive / 405, and DELETE session termination (204).
 */

import {
  GatewayError,
  MCP_MAX_BODY_BYTES,
  SUPPORTED_MCP_PROTOCOLS,
  createUuidV7,
  defaultClock,
  type Clock,
  type ErrorEnvelope,
  type Handler,
  type IdGenerator,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type Principal,
} from "../contracts.js";
import {
  applySecurityHeaders,
  createHardening,
  type Hardening,
} from "./hardening.js";
import {
  JSONRPC_ERROR_CODES,
  isJsonObject,
  jsonRpcError,
  jsonRpcSuccess,
  parseJsonRpcRequest,
  validateRoutingHeaders,
  type JsonRpcId,
} from "./jsonrpc.js";
import {
  createMcpSessionStore,
  type McpSession,
  type McpSessionStore,
} from "./session.js";

const MCP_CSP = "default-src 'none'; frame-ancestors 'none'";

export interface McpCallContext {
  readonly principal: Principal;
  readonly traceId: string;
  readonly protocolVersion: string;
  readonly session?: McpSession;
  readonly signal: AbortSignal;
  readonly request: Request;
}

export interface McpToolsListResult {
  tools: readonly McpToolDefinition[];
  nextCursor?: string;
}

export interface McpMethodPorts {
  initialize?: (
    params: JsonObject | undefined,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  onInitialized?: (ctx: McpCallContext) => Promise<void> | void;
  ping?: (ctx: McpCallContext) => Promise<JsonObject> | JsonObject;
  toolsList?: (
    params: JsonObject | undefined,
    ctx: McpCallContext
  ) => Promise<McpToolsListResult> | McpToolsListResult;
  toolsCall?: (
    params: { name: string; arguments?: JsonObject },
    ctx: McpCallContext
  ) => Promise<McpToolCallResult> | McpToolCallResult;
  skillsList?: (
    params: JsonObject | undefined,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  skillsGet?: (
    params: JsonObject,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  resourcesList?: (
    params: JsonObject | undefined,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  resourcesRead?: (
    params: JsonObject,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  promptsList?: (
    params: JsonObject | undefined,
    ctx: McpCallContext
  ) => Promise<JsonObject> | JsonObject;
  openSseStream?: (ctx: McpCallContext) => ReadableStream<Uint8Array>;
}

export interface McpHandlerOptions {
  ports: McpMethodPorts;
  resolvePrincipal?: (
    request: Request
  ) => Promise<Principal | null> | Principal | null;
  defaultPrincipal?: Principal;
  sessions?: McpSessionStore;
  sessionTtlMs?: number;
  stateless?: boolean;
  requireSession?: boolean;
  hardening?: Hardening;
  allowedHosts?: readonly string[];
  allowedOrigins?: readonly string[];
  maxBodyBytes?: number;
  supportedProtocols?: readonly string[];
  serverInfo?: { name: string; version: string };
  instructions?: string;
  clock?: Clock;
  id?: IdGenerator;
  sseEnabled?: boolean;
}

function acceptsEventStream(acceptHeader: string | null): boolean {
  if (!acceptHeader) {
    return false;
  }
  const ranges = acceptHeader.split(",");
  for (const rawRange of ranges) {
    const parts = rawRange.trim().split(";");
    const mediaType = parts[0]?.trim().toLowerCase();
    if (mediaType !== "text/event-stream") {
      continue;
    }
    let quality = 1;
    for (const param of parts.slice(1)) {
      const [key, value] = param.trim().split("=");
      if (key?.trim().toLowerCase() === "q" && value !== undefined) {
        const parsed = Number(value.trim());
        if (Number.isFinite(parsed)) {
          quality = parsed;
        }
      }
    }
    if (quality > 0) {
      return true;
    }
  }
  return false;
}

function isJsonContentType(contentType: string | null): boolean {
  if (contentType === null || contentType.trim() === "") {
    return true;
  }
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json" || mediaType.endsWith("+json");
}

function buildHeaders(
  traceId: string,
  corsHeaders: Record<string, string>,
  extra?: Record<string, string>
): Headers {
  const headers = new Headers({
    "X-Trace-Id": traceId,
    ...corsHeaders,
    ...extra,
  });
  applySecurityHeaders(headers, { contentSecurityPolicy: MCP_CSP });
  return headers;
}

function jsonResponse(
  body: unknown,
  status: number,
  traceId: string,
  corsHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>
): Response {
  const headers = buildHeaders(traceId, corsHeaders, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

function gatewayErrorResponse(
  err: GatewayError,
  traceId: string,
  corsHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>
): Response {
  const extra: Record<string, string> = { ...extraHeaders };
  if (err.httpStatus === 401) {
    extra["WWW-Authenticate"] = 'Bearer realm="agentsea-mcp-gateway"';
  }
  if (err.retryAfterSeconds !== undefined) {
    extra["Retry-After"] = String(Math.max(1, Math.ceil(err.retryAfterSeconds)));
  }
  return jsonResponse(
    err.toEnvelope(traceId),
    err.httpStatus,
    traceId,
    corsHeaders,
    extra
  );
}

function envelopeErrorResponse(
  status: number,
  code: string,
  message: string,
  traceId: string,
  corsHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>
): Response {
  const envelope: ErrorEnvelope = {
    error: {
      code,
      message,
      traceId,
    },
  };
  return jsonResponse(envelope, status, traceId, corsHeaders, extraHeaders);
}

function defaultKeepaliveSseStream(): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(": keepalive\n\n"));
      controller.close();
    },
  });
}

function buildDefaultCapabilities(ports: McpMethodPorts): JsonObject {
  const capabilities: JsonObject = {};
  if (ports.toolsList || ports.toolsCall) {
    capabilities.tools = { listChanged: false };
  }
  if (ports.resourcesList || ports.resourcesRead) {
    capabilities.resources = { listChanged: false };
  }
  if (ports.promptsList) {
    capabilities.prompts = { listChanged: false };
  }
  if (ports.skillsList || ports.skillsGet) {
    capabilities.experimental = {
      skills: { listChanged: false },
    };
  }
  return capabilities;
}

export function createMcpHandler(options: McpHandlerOptions): Handler {
  const clock = options.clock ?? defaultClock;
  const generateId = options.id ?? (() => createUuidV7(clock.now()));
  const hardening =
    options.hardening ??
    createHardening({
      allowedHosts: options.allowedHosts,
      allowedOrigins: options.allowedOrigins,
    });
  const sessions =
    options.sessions ??
    createMcpSessionStore({
      clock,
      ttlMs: options.sessionTtlMs,
    });
  const supportedProtocols = options.supportedProtocols ?? SUPPORTED_MCP_PROTOCOLS;
  if (supportedProtocols.length === 0) {
    throw new Error("supportedProtocols must contain at least one MCP protocol version");
  }
  const maxBodyBytes = options.maxBodyBytes ?? MCP_MAX_BODY_BYTES;
  const stateless = options.stateless ?? false;
  const requireSession = options.requireSession ?? false;
  const sseEnabled = options.sseEnabled ?? true;
  const serverInfo = options.serverInfo ?? {
    name: "agentsea-mcp-gateway",
    version: "1.0.0",
  };
  const allowHeaderValue = sseEnabled
    ? "POST, GET, DELETE, OPTIONS"
    : "POST, DELETE, OPTIONS";

  function isSupportedProtocol(version: string): boolean {
    return supportedProtocols.includes(version);
  }

  async function authenticate(
    request: Request,
    traceId: string,
    corsHeaders: Record<string, string>
  ): Promise<{ ok: true; principal: Principal } | { ok: false; response: Response }> {
    if (options.resolvePrincipal) {
      try {
        const principal = await options.resolvePrincipal(request);
        if (!principal) {
          return {
            ok: false,
            response: gatewayErrorResponse(
              new GatewayError(
                "INVALID_TOKEN",
                "Authentication required for MCP endpoint"
              ),
              traceId,
              corsHeaders
            ),
          };
        }
        return { ok: true, principal };
      } catch (err) {
        if (err instanceof GatewayError) {
          return {
            ok: false,
            response: gatewayErrorResponse(err, traceId, corsHeaders),
          };
        }
        return {
          ok: false,
          response: gatewayErrorResponse(
            new GatewayError("INVALID_TOKEN", "Invalid authentication credentials"),
            traceId,
            corsHeaders
          ),
        };
      }
    }

    if (options.defaultPrincipal) {
      return { ok: true, principal: options.defaultPrincipal };
    }

    return {
      ok: false,
      response: gatewayErrorResponse(
        new GatewayError(
          "INVALID_TOKEN",
          "Authentication required for MCP endpoint"
        ),
        traceId,
        corsHeaders
      ),
    };
  }

  async function handlePost(
    request: Request,
    principal: Principal,
    traceId: string,
    corsHeaders: Record<string, string>
  ): Promise<Response> {
    if (!isJsonContentType(request.headers.get("content-type"))) {
      return envelopeErrorResponse(
        415,
        "unsupported_media_type",
        "Content-Type must be application/json",
        traceId,
        corsHeaders
      );
    }

    let rawBody: string;
    try {
      rawBody = await hardening.readBoundedText(request, maxBodyBytes);
    } catch (err) {
      if (err instanceof GatewayError) {
        return gatewayErrorResponse(err, traceId, corsHeaders);
      }
      return envelopeErrorResponse(
        400,
        "bad_request",
        "Failed to read request body",
        traceId,
        corsHeaders
      );
    }

    const parsed = parseJsonRpcRequest(rawBody);
    if (!parsed.ok) {
      return jsonResponse(
        jsonRpcError(
          parsed.id,
          parsed.error.code,
          parsed.error.message,
          parsed.error.data
        ),
        parsed.httpStatus,
        traceId,
        corsHeaders
      );
    }

    const rpc = parsed.request;
    const responseId: JsonRpcId = rpc.id ?? null;

    // Negotiate and validate MCP-Protocol-Version header.
    const headerProtocol = request.headers.get("mcp-protocol-version");
    if (headerProtocol !== null) {
      const trimmedProtocol = headerProtocol.trim();
      if (!isSupportedProtocol(trimmedProtocol)) {
        return jsonResponse(
          jsonRpcError(
            responseId,
            JSONRPC_ERROR_CODES.INVALID_REQUEST,
            `Unsupported MCP-Protocol-Version '${trimmedProtocol}'`,
            {
              header: "MCP-Protocol-Version",
              received: trimmedProtocol,
              supported: [...supportedProtocols],
            }
          ),
          400,
          traceId,
          corsHeaders
        );
      }
    }

    // Enforce Mcp-Method and Mcp-Name routing header consistency (-> 400 -32020).
    const routingCheck = validateRoutingHeaders(request, rpc);
    if (!routingCheck.ok && routingCheck.error) {
      return jsonResponse(
        jsonRpcError(
          responseId,
          routingCheck.error.code,
          routingCheck.error.message,
          routingCheck.error.data
        ),
        400,
        traceId,
        corsHeaders
      );
    }

    const sessionIdHeader = request.headers.get("mcp-session-id");
    let activeSession: McpSession | undefined;

    if (rpc.method === "initialize") {
      if (parsed.isNotification) {
        return jsonResponse(
          jsonRpcError(
            null,
            JSONRPC_ERROR_CODES.INVALID_REQUEST,
            "initialize must include a JSON-RPC request id"
          ),
          400,
          traceId,
          corsHeaders
        );
      }

      if (sessionIdHeader !== null) {
        const verified = sessions.verify(sessionIdHeader, principal);
        if (!verified.ok) {
          return jsonResponse(
            jsonRpcError(
              responseId,
              JSONRPC_ERROR_CODES.SESSION_ERROR,
              verified.message
            ),
            verified.httpStatus,
            traceId,
            corsHeaders
          );
        }
        activeSession = verified.session;
      }

      const requestedParamVersion =
        rpc.params && typeof rpc.params.protocolVersion === "string"
          ? rpc.params.protocolVersion.trim()
          : null;

      let negotiatedVersion = headerProtocol?.trim() ?? supportedProtocols[0];
      if (requestedParamVersion !== null) {
        if (isSupportedProtocol(requestedParamVersion)) {
          negotiatedVersion = requestedParamVersion;
        } else {
          negotiatedVersion = headerProtocol?.trim() ?? supportedProtocols[0];
        }
      }

      const clientInfo =
        rpc.params && isJsonObject(rpc.params.clientInfo)
          ? rpc.params.clientInfo
          : undefined;

      if (!stateless && !activeSession) {
        activeSession = sessions.create({
          tenantId: principal.tenantId,
          subject: principal.subject,
          protocolVersion: negotiatedVersion,
          clientInfo,
        });
      }

      const ctx: McpCallContext = {
        principal,
        traceId,
        protocolVersion: negotiatedVersion,
        session: activeSession,
        signal: request.signal,
        request,
      };

      const defaultResult: JsonObject = {
        protocolVersion: negotiatedVersion,
        capabilities: buildDefaultCapabilities(options.ports),
        serverInfo: {
          name: serverInfo.name,
          version: serverInfo.version,
        },
        ...(options.instructions ? { instructions: options.instructions } : {}),
      };

      let result: JsonObject = defaultResult;
      if (options.ports.initialize) {
        const custom = await options.ports.initialize(rpc.params, ctx);
        result = {
          ...defaultResult,
          ...custom,
          protocolVersion:
            typeof custom.protocolVersion === "string" &&
            isSupportedProtocol(custom.protocolVersion)
              ? custom.protocolVersion
              : negotiatedVersion,
        };
      }

      const extraHeaders: Record<string, string> = {
        "MCP-Protocol-Version": String(result.protocolVersion),
      };
      if (activeSession) {
        extraHeaders["Mcp-Session-Id"] = activeSession.id;
      }

      return jsonResponse(
        jsonRpcSuccess(responseId, result),
        200,
        traceId,
        corsHeaders,
        extraHeaders
      );
    }

    // Non-initialize methods: verify session binding if provided or required.
    if (sessionIdHeader !== null) {
      const verified = sessions.verify(sessionIdHeader, principal);
      if (!verified.ok) {
        return jsonResponse(
          jsonRpcError(
            responseId,
            JSONRPC_ERROR_CODES.SESSION_ERROR,
            verified.message
          ),
          verified.httpStatus,
          traceId,
          corsHeaders
        );
      }
      activeSession = verified.session;
    } else if (requireSession) {
      return jsonResponse(
        jsonRpcError(
          responseId,
          JSONRPC_ERROR_CODES.INVALID_REQUEST,
          "Mcp-Session-Id header is required for this session"
        ),
        400,
        traceId,
        corsHeaders
      );
    }

    const negotiatedVersion =
      headerProtocol?.trim() ??
      activeSession?.protocolVersion ??
      supportedProtocols[0];

    const responseHeaders: Record<string, string> = {
      "MCP-Protocol-Version": negotiatedVersion,
      ...(activeSession ? { "Mcp-Session-Id": activeSession.id } : {}),
    };

    const ctx: McpCallContext = {
      principal,
      traceId,
      protocolVersion: negotiatedVersion,
      session: activeSession,
      signal: request.signal,
      request,
    };

    // Notifications (including notifications/initialized -> 202 Accepted empty body).
    if (rpc.method === "notifications/initialized") {
      if (activeSession) {
        sessions.markInitialized(activeSession.id, principal);
      }
      if (options.ports.onInitialized) {
        await options.ports.onInitialized(ctx);
      }
      const headers = buildHeaders(traceId, corsHeaders, responseHeaders);
      return new Response(null, { status: 202, headers });
    }

    if (parsed.isNotification) {
      if (rpc.method.startsWith("notifications/")) {
        const headers = buildHeaders(traceId, corsHeaders, responseHeaders);
        return new Response(null, { status: 202, headers });
      }
      return jsonResponse(
        jsonRpcError(
          null,
          JSONRPC_ERROR_CODES.INVALID_REQUEST,
          `Method '${rpc.method}' requires a JSON-RPC request id`
        ),
        400,
        traceId,
        corsHeaders,
        responseHeaders
      );
    }

    // Dispatch request methods.
    try {
      switch (rpc.method) {
        case "ping": {
          const result = options.ports.ping ? await options.ports.ping(ctx) : {};
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "tools/list": {
          if (!options.ports.toolsList) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'tools/list' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const list = await options.ports.toolsList(rpc.params, ctx);
          const result: JsonObject = {
            tools: list.tools.map((tool) => ({
              name: tool.name,
              description: tool.description,
              inputSchema: tool.inputSchema,
              ...(tool.annotations ? { annotations: tool.annotations } : {}),
            })),
            ...(list.nextCursor !== undefined ? { nextCursor: list.nextCursor } : {}),
          };
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "tools/call": {
          if (!options.ports.toolsCall) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'tools/call' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }

          if (
            !rpc.params ||
            typeof rpc.params.name !== "string" ||
            rpc.params.name.trim().length === 0
          ) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.INVALID_PARAMS,
                "Invalid params: tools/call requires a non-empty string 'name'"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }

          const rawArgs = rpc.params.arguments;
          let toolArgs: JsonObject | undefined;
          if (rawArgs !== undefined) {
            if (!isJsonObject(rawArgs)) {
              return jsonResponse(
                jsonRpcError(
                  responseId,
                  JSONRPC_ERROR_CODES.INVALID_PARAMS,
                  "Invalid params: tools/call 'arguments' must be a JSON object"
                ),
                200,
                traceId,
                corsHeaders,
                responseHeaders
              );
            }
            toolArgs = rawArgs;
          }

          try {
            const callResult = await options.ports.toolsCall(
              { name: rpc.params.name, arguments: toolArgs },
              ctx
            );
            const payload: JsonObject = {
              content: callResult.content.map((item) => ({
                type: item.type,
                text: item.text,
              })),
              ...(callResult.structuredContent !== undefined
                ? { structuredContent: callResult.structuredContent }
                : {}),
              ...(callResult.isError !== undefined
                ? { isError: callResult.isError }
                : {}),
            };
            return jsonResponse(
              jsonRpcSuccess(responseId, payload),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          } catch (err) {
            if (
              err instanceof GatewayError &&
              (err.httpStatus === 401 || err.httpStatus === 429)
            ) {
              return gatewayErrorResponse(err, traceId, corsHeaders, responseHeaders);
            }

            const message =
              err instanceof Error ? err.message : "Tool execution failed";
            const errorResult: JsonObject = {
              content: [{ type: "text", text: message }],
              ...(err instanceof GatewayError
                ? {
                    structuredContent: {
                      code: err.code,
                      ...(err.specId ? { specId: err.specId } : {}),
                      message: err.message,
                      traceId,
                    },
                  }
                : {}),
              isError: true,
            };
            return jsonResponse(
              jsonRpcSuccess(responseId, errorResult),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
        }

        case "skills/list": {
          if (!options.ports.skillsList) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'skills/list' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const result = await options.ports.skillsList(rpc.params, ctx);
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "skills/get": {
          if (!options.ports.skillsGet) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'skills/get' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          if (
            !rpc.params ||
            (typeof rpc.params.slug !== "string" &&
              typeof rpc.params.id !== "string" &&
              typeof rpc.params.name !== "string")
          ) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.INVALID_PARAMS,
                "Invalid params: skills/get requires 'slug', 'id', or 'name'"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const result = await options.ports.skillsGet(rpc.params, ctx);
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "resources/list": {
          if (!options.ports.resourcesList) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'resources/list' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const result = await options.ports.resourcesList(rpc.params, ctx);
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "resources/read": {
          if (!options.ports.resourcesRead) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'resources/read' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          if (
            !rpc.params ||
            typeof rpc.params.uri !== "string" ||
            rpc.params.uri.trim().length === 0
          ) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.INVALID_PARAMS,
                "Invalid params: resources/read requires a non-empty string 'uri'"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const result = await options.ports.resourcesRead(rpc.params, ctx);
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        case "prompts/list": {
          if (!options.ports.promptsList) {
            return jsonResponse(
              jsonRpcError(
                responseId,
                JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
                "Method 'prompts/list' is not enabled"
              ),
              200,
              traceId,
              corsHeaders,
              responseHeaders
            );
          }
          const result = await options.ports.promptsList(rpc.params, ctx);
          return jsonResponse(
            jsonRpcSuccess(responseId, result),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }

        default: {
          return jsonResponse(
            jsonRpcError(
              responseId,
              JSONRPC_ERROR_CODES.METHOD_NOT_FOUND,
              `Method '${rpc.method}' not found`
            ),
            200,
            traceId,
            corsHeaders,
            responseHeaders
          );
        }
      }
    } catch (err) {
      if (err instanceof GatewayError) {
        if (err.httpStatus === 401 || err.httpStatus === 403 || err.httpStatus === 429) {
          return gatewayErrorResponse(err, traceId, corsHeaders, responseHeaders);
        }
        const rpcCode =
          err.httpStatus === 400
            ? JSONRPC_ERROR_CODES.INVALID_PARAMS
            : JSONRPC_ERROR_CODES.INTERNAL_ERROR;
        return jsonResponse(
          jsonRpcError(responseId, rpcCode, err.message, {
            code: err.code,
            ...(err.specId ? { specId: err.specId } : {}),
            traceId,
          }),
          200,
          traceId,
          corsHeaders,
          responseHeaders
        );
      }

      return jsonResponse(
        jsonRpcError(
          responseId,
          JSONRPC_ERROR_CODES.INTERNAL_ERROR,
          "Internal server error",
          { traceId }
        ),
        500,
        traceId,
        corsHeaders,
        responseHeaders
      );
    }
  }

  async function handleGet(
    request: Request,
    principal: Principal,
    traceId: string,
    corsHeaders: Record<string, string>
  ): Promise<Response> {
    if (!sseEnabled || !acceptsEventStream(request.headers.get("accept"))) {
      return envelopeErrorResponse(
        405,
        "method_not_allowed",
        "GET /mcp requires Accept: text/event-stream",
        traceId,
        corsHeaders,
        { Allow: allowHeaderValue }
      );
    }

    const headerProtocol = request.headers.get("mcp-protocol-version");
    if (headerProtocol !== null && !isSupportedProtocol(headerProtocol.trim())) {
      return envelopeErrorResponse(
        400,
        "unsupported_protocol_version",
        `Unsupported MCP-Protocol-Version '${headerProtocol.trim()}'`,
        traceId,
        corsHeaders
      );
    }

    const sessionIdHeader = request.headers.get("mcp-session-id");
    let activeSession: McpSession | undefined;
    if (sessionIdHeader !== null) {
      const verified = sessions.verify(sessionIdHeader, principal);
      if (!verified.ok) {
        return envelopeErrorResponse(
          verified.httpStatus,
          "invalid_session",
          verified.message,
          traceId,
          corsHeaders
        );
      }
      activeSession = verified.session;
    }

    const negotiatedVersion =
      headerProtocol?.trim() ??
      activeSession?.protocolVersion ??
      supportedProtocols[0];

    const ctx: McpCallContext = {
      principal,
      traceId,
      protocolVersion: negotiatedVersion,
      session: activeSession,
      signal: request.signal,
      request,
    };

    const stream = options.ports.openSseStream
      ? options.ports.openSseStream(ctx)
      : defaultKeepaliveSseStream();

    const headers = buildHeaders(traceId, corsHeaders, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "X-Accel-Buffering": "no",
      "MCP-Protocol-Version": negotiatedVersion,
      ...(activeSession ? { "Mcp-Session-Id": activeSession.id } : {}),
    });
    return new Response(stream, { status: 200, headers });
  }

  async function handleDelete(
    request: Request,
    principal: Principal,
    traceId: string,
    corsHeaders: Record<string, string>
  ): Promise<Response> {
    const sessionIdHeader = request.headers.get("mcp-session-id");
    if (sessionIdHeader === null || sessionIdHeader.trim().length === 0) {
      return envelopeErrorResponse(
        400,
        "bad_request",
        "DELETE /mcp requires a Mcp-Session-Id header",
        traceId,
        corsHeaders
      );
    }

    const terminated = sessions.terminate(sessionIdHeader, principal);
    if (!terminated.ok) {
      return envelopeErrorResponse(
        terminated.httpStatus,
        "invalid_session",
        terminated.message,
        traceId,
        corsHeaders
      );
    }

    const headers = buildHeaders(traceId, corsHeaders);
    return new Response(null, { status: 204, headers });
  }

  return async function mcpHandler(request: Request): Promise<Response> {
    const traceId = generateId();

    if (options.allowedHosts !== undefined) {
      const hostCheck = hardening.checkHost(request, options.allowedHosts);
      if (!hostCheck.allowed && hostCheck.response) {
        return hostCheck.response;
      }
    }

    const originCheck = hardening.checkOrigin(
      request,
      options.allowedOrigins ?? [],
      {
        blockHostileOriginOnSafeMethods: true,
        allowedMethods: sseEnabled
          ? ["POST", "GET", "DELETE", "OPTIONS"]
          : ["POST", "DELETE", "OPTIONS"],
      }
    );
    if (!originCheck.allowed && originCheck.response) {
      return originCheck.response;
    }
    if (originCheck.isPreflight && originCheck.response) {
      return originCheck.response;
    }

    const corsHeaders = originCheck.corsHeaders;
    const method = request.method.toUpperCase();

    if (method !== "POST" && method !== "GET" && method !== "DELETE") {
      return envelopeErrorResponse(
        405,
        "method_not_allowed",
        `Method '${method}' is not allowed on /mcp`,
        traceId,
        corsHeaders,
        { Allow: allowHeaderValue }
      );
    }

    const auth = await authenticate(request, traceId, corsHeaders);
    if (!auth.ok) {
      return auth.response;
    }

    if (method === "POST") {
      return handlePost(request, auth.principal, traceId, corsHeaders);
    }
    if (method === "GET") {
      return handleGet(request, auth.principal, traceId, corsHeaders);
    }
    return handleDelete(request, auth.principal, traceId, corsHeaders);
  };
}
