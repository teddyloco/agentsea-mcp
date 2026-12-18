/**
 * JSON-RPC 2.0 envelope parsing, validation, and MCP routing header checks.
 */

import type {
  Json,
  JsonObject,
  JsonRpcError,
  JsonRpcRequest,
  JsonRpcResponse,
} from "../contracts.js";

export const JSONRPC_ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  SESSION_ERROR: -32001,
  ROUTING_HEADER_MISMATCH: -32020,
} as const;

export type JsonRpcId = string | number | null;

export interface ParsedJsonRpcSuccess {
  ok: true;
  request: JsonRpcRequest;
  isNotification: boolean;
}

export interface ParsedJsonRpcFailure {
  ok: false;
  id: JsonRpcId;
  httpStatus: number;
  error: JsonRpcError;
}

export type ParseJsonRpcResult = ParsedJsonRpcSuccess | ParsedJsonRpcFailure;

export interface RoutingHeaderCheckResult {
  ok: boolean;
  error?: JsonRpcError;
}

export function isJsonObject(value: unknown): value is JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isValidJsonRpcId(value: unknown): value is JsonRpcId {
  if (value === null || typeof value === "string") {
    return true;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return true;
  }
  return false;
}

export function jsonRpcSuccess(id: JsonRpcId, result: Json): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

export function jsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: Json
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

export function parseJsonRpcRequest(input: string | unknown): ParseJsonRpcResult {
  let raw: unknown;
  if (typeof input === "string") {
    if (input.trim().length === 0) {
      return {
        ok: false,
        id: null,
        httpStatus: 400,
        error: {
          code: JSONRPC_ERROR_CODES.PARSE_ERROR,
          message: "Parse error: empty JSON-RPC payload",
        },
      };
    }
    try {
      raw = JSON.parse(input) as unknown;
    } catch (err) {
      const detail = err instanceof Error ? err.message : "Malformed JSON";
      return {
        ok: false,
        id: null,
        httpStatus: 400,
        error: {
          code: JSONRPC_ERROR_CODES.PARSE_ERROR,
          message: `Parse error: ${detail}`,
        },
      };
    }
  } else {
    raw = input;
  }

  if (Array.isArray(raw)) {
    return {
      ok: false,
      id: null,
      httpStatus: 400,
      error: {
        code: JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Invalid Request: JSON-RPC batch arrays are not supported",
      },
    };
  }

  if (!isJsonObject(raw)) {
    return {
      ok: false,
      id: null,
      httpStatus: 400,
      error: {
        code: JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Invalid Request: body must be a JSON object",
      },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(raw, "id") && raw.id !== undefined;
  let id: JsonRpcId | undefined;

  if (hasId) {
    if (!isValidJsonRpcId(raw.id)) {
      return {
        ok: false,
        id: null,
        httpStatus: 400,
        error: {
          code: JSONRPC_ERROR_CODES.INVALID_REQUEST,
          message: "Invalid Request: 'id' must be a string, finite number, or null",
        },
      };
    }
    id = raw.id;
  }

  const errorId: JsonRpcId = id ?? null;

  if (raw.jsonrpc !== "2.0") {
    return {
      ok: false,
      id: errorId,
      httpStatus: 400,
      error: {
        code: JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Invalid Request: 'jsonrpc' must be strictly '2.0'",
      },
    };
  }

  if (typeof raw.method !== "string" || raw.method.trim().length === 0) {
    return {
      ok: false,
      id: errorId,
      httpStatus: 400,
      error: {
        code: JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Invalid Request: 'method' must be a non-empty string",
      },
    };
  }

  let params: JsonObject | undefined;
  if (Object.prototype.hasOwnProperty.call(raw, "params") && raw.params !== undefined) {
    if (!isJsonObject(raw.params)) {
      return {
        ok: false,
        id: errorId,
        httpStatus: 400,
        error: {
          code: JSONRPC_ERROR_CODES.INVALID_PARAMS,
          message: "Invalid params: MCP JSON-RPC params must be a JSON object",
        },
      };
    }
    params = raw.params;
  }

  const request: JsonRpcRequest = {
    jsonrpc: "2.0",
    ...(hasId ? { id } : {}),
    method: raw.method,
    ...(params !== undefined ? { params } : {}),
  };

  return {
    ok: true,
    request,
    isNotification: !hasId,
  };
}

/**
 * Verify optional MCP routing headers (`Mcp-Method` and `Mcp-Name`) match the
 * JSON-RPC payload. Any mismatch MUST be rejected with HTTP 400 and code -32020.
 */
export function validateRoutingHeaders(
  request: Request,
  rpc: JsonRpcRequest
): RoutingHeaderCheckResult {
  const headerMethod = request.headers.get("mcp-method");
  if (headerMethod !== null && headerMethod.trim() !== rpc.method) {
    return {
      ok: false,
      error: {
        code: JSONRPC_ERROR_CODES.ROUTING_HEADER_MISMATCH,
        message: "Mcp-Method header does not match JSON-RPC request method",
        data: {
          header: "Mcp-Method",
          expected: rpc.method,
          actual: headerMethod,
        },
      },
    };
  }

  const headerName = request.headers.get("mcp-name");
  if (headerName !== null) {
    const paramName =
      rpc.params && typeof rpc.params.name === "string" ? rpc.params.name : null;
    if (paramName === null || headerName.trim() !== paramName) {
      return {
        ok: false,
        error: {
          code: JSONRPC_ERROR_CODES.ROUTING_HEADER_MISMATCH,
          message: "Mcp-Name header does not match JSON-RPC params.name",
          data: {
            header: "Mcp-Name",
            expected: paramName,
            actual: headerName,
          },
        },
      };
    }
  }

  return { ok: true };
}
