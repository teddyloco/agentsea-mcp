/**
 * Skills over MCP: protocol method handlers (skills/list, skills/get, resources/list, resources/read)
 * and 6 MCP tools (3 canonical: skills_list, skills_get, skills_lease;
 * 3 compatibility tools: skills_search, skills_list_available, skills_read).
 * All handlers share 100% of the same scope, tenant isolation, SHA-256 digest, and Paid Kit lease checks.
 * Spec: FR-mcp-gateway-003, BR-mcp-gateway-003, E-mcp-gateway-003.
 */

import {
  GatewayError,
  SCOPES,
  type Json,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type Principal,
  type SkillLeaseRecord,
} from "../contracts.js";
import {
  SKILL_URI_SCHEME,
  assertSkillScope,
  type SkillDetailResult,
  type SkillLeaseSummary,
  type SkillListResult,
  type SkillRegistry,
  type SkillResourceContent,
  type SkillResourceDescriptor,
  type SkillSearchHit,
  type SkillSearchResult,
  type SkillSummary,
} from "./registry.js";

export const SKILLS_MCP_TOOL_NAMES = [
  "skills_list",
  "skills_get",
  "skills_lease",
  "skills_search",
  "skills_list_available",
  "skills_read",
] as const;

export type SkillsMcpToolName = (typeof SKILLS_MCP_TOOL_NAMES)[number];

export const SKILLS_MCP_METHODS = [
  "skills/list",
  "skills/get",
  "resources/list",
  "resources/read",
] as const;

export type SkillsMcpMethod = (typeof SKILLS_MCP_METHODS)[number];

export interface SkillsMcpTools {
  readonly definitions: readonly McpToolDefinition[];
  listToolDefinitions(principal: Principal): McpToolDefinition[];
  canHandleTool(name: string): name is SkillsMcpToolName;
  canHandleMethod(method: string): method is SkillsMcpMethod;
  canHandleResourceUri(uri: string): boolean;
  callTool(principal: Principal, name: string, args?: JsonObject): Promise<McpToolCallResult>;
  handleMethod(principal: Principal, method: string, params?: JsonObject): Promise<JsonObject>;
  // Canonical tool handlers
  skills_list(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  skills_get(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  skills_lease(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  // 3 Compatibility tool handlers
  skills_search(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  skills_list_available(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  skills_read(principal: Principal, args?: JsonObject): Promise<McpToolCallResult>;
  // Canonical MCP JSON-RPC method handlers
  handleSkillsList(principal: Principal, params?: JsonObject): Promise<JsonObject>;
  handleSkillsGet(principal: Principal, params?: JsonObject): Promise<JsonObject>;
  handleResourcesList(principal: Principal, params?: JsonObject): Promise<JsonObject>;
  handleResourcesRead(principal: Principal, params?: JsonObject): Promise<JsonObject>;
}

const TOOL_DEFINITIONS: readonly McpToolDefinition[] = Object.freeze<readonly McpToolDefinition[]>([
  {
    name: "skills_list",
    description: "List enabled AgentSea skills visible to the authenticated tenant.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        cursor: { type: "string", description: "Opaque pagination cursor." },
        limit: { type: "integer", minimum: 1, maximum: 200, description: "Maximum results per page." },
        includeKit: { type: "boolean", description: "Include Paid Skill Kit entries in metadata listing." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
  {
    name: "skills_get",
    description: "Get a skill by id or slug with mandatory SHA-256 digest and Paid Kit lease verification.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        id: { type: "string", minLength: 1, description: "Skill ID." },
        slug: { type: "string", minLength: 1, description: "Skill slug." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
  {
    name: "skills_lease",
    description: "Acquire or validate a tenant- and subject-bound Paid Skill Kit lease (900s TTL).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        id: { type: "string", minLength: 1, description: "Skill ID." },
        slug: { type: "string", minLength: 1, description: "Skill slug." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
  {
    name: "skills_search",
    description: "Search available AgentSea and personal skills by keyword.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["query"],
      properties: {
        query: { type: "string", minLength: 1, description: "Search keywords." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Maximum number of hits." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
  {
    name: "skills_list_available",
    description: "List skills currently available to read (excludes disabled skills and disabled Paid Kits).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        cursor: { type: "string", description: "Opaque pagination cursor." },
        limit: { type: "integer", minimum: 1, maximum: 200, description: "Maximum results per page." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
  {
    name: "skills_read",
    description:
      "Read verified Markdown content of a skill by slug, id, or skill://agentsea/<slug>/SKILL.md URI.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        slug: { type: "string", minLength: 1, description: "Skill slug." },
        id: { type: "string", minLength: 1, description: "Skill ID." },
        uri: {
          type: "string",
          minLength: 1,
          description: "Resource URI in format skill://agentsea/<slug>/SKILL.md.",
        },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true },
  },
]);

function normalizeObjectArgs(args: JsonObject | undefined, label: string): Record<string, Json> {
  if (args === undefined) {
    return {};
  }
  if (args === null || typeof args !== "object" || Array.isArray(args)) {
    throw new GatewayError("BAD_REQUEST", `Arguments for '${label}' must be a JSON object`, {
      details: { tool: label },
    });
  }
  return args;
}

function assertAllowedKeys(
  args: Record<string, Json>,
  allowed: readonly string[],
  label: string
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(args)) {
    if (!allowedSet.has(key)) {
      throw new GatewayError("BAD_REQUEST", `Unknown argument '${key}' for '${label}'`, {
        details: { tool: label, pointer: `/${key}` },
      });
    }
  }
}

function optionalString(
  args: Record<string, Json>,
  key: string,
  label: string
): string | undefined {
  const val = args[key];
  if (val === undefined) {
    return undefined;
  }
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", `Argument '${key}' for '${label}' must be a non-empty string`, {
      details: { tool: label, pointer: `/${key}` },
    });
  }
  return val;
}

function optionalInteger(
  args: Record<string, Json>,
  key: string,
  label: string
): number | undefined {
  const val = args[key];
  if (val === undefined) {
    return undefined;
  }
  if (typeof val !== "number" || !Number.isInteger(val)) {
    throw new GatewayError("BAD_REQUEST", `Argument '${key}' for '${label}' must be an integer`, {
      details: { tool: label, pointer: `/${key}` },
    });
  }
  return val;
}

function optionalBoolean(
  args: Record<string, Json>,
  key: string,
  label: string
): boolean | undefined {
  const val = args[key];
  if (val === undefined) {
    return undefined;
  }
  if (typeof val !== "boolean") {
    throw new GatewayError("BAD_REQUEST", `Argument '${key}' for '${label}' must be a boolean`, {
      details: { tool: label, pointer: `/${key}` },
    });
  }
  return val;
}

function requireSlugOrId(args: Record<string, Json>, label: string): string {
  const slug = optionalString(args, "slug", label);
  const id = optionalString(args, "id", label);
  const target = slug ?? id;
  if (!target) {
    throw new GatewayError("BAD_REQUEST", `Argument 'slug' or 'id' is required for '${label}'`, {
      details: { tool: label, pointer: "/slug" },
    });
  }
  return target;
}

function serializeLease(lease: SkillLeaseRecord | null): Json {
  if (!lease) {
    return null;
  }
  return {
    id: lease.id,
    tenantId: lease.tenantId,
    skillId: lease.skillId,
    subject: lease.subject,
    expiresAt: lease.expiresAt,
    createdAt: lease.createdAt,
  };
}

function serializeSummary(summary: SkillSummary): JsonObject {
  return {
    id: summary.id,
    slug: summary.slug,
    name: summary.name,
    description: summary.description,
    version: summary.version,
    sha256: summary.sha256,
    uri: summary.uri,
    manifest: summary.manifest,
    enabled: summary.enabled,
    builtin: summary.builtin,
    kit: summary.kit,
    kitId: summary.kitId,
    createdAt: summary.createdAt,
    updatedAt: summary.updatedAt,
  };
}

function serializeSearchHit(hit: SkillSearchHit): JsonObject {
  return {
    ...serializeSummary(hit),
    score: hit.score,
  };
}

function serializeListResult(result: SkillListResult): JsonObject {
  const out: JsonObject = {
    skills: result.skills.map(serializeSummary),
  };
  if (result.nextCursor !== undefined) {
    out["nextCursor"] = result.nextCursor;
  }
  return out;
}

function serializeSearchResult(result: SkillSearchResult): JsonObject {
  return {
    query: result.query,
    total: result.total,
    skills: result.skills.map(serializeSearchHit),
  };
}

function serializeDetailResult(detail: SkillDetailResult): JsonObject {
  return {
    uri: detail.uri,
    skill: {
      id: detail.skill.id,
      tenantId: detail.skill.tenantId,
      slug: detail.skill.slug,
      name: detail.skill.name,
      description: detail.skill.description,
      version: detail.skill.version,
      content: detail.skill.content,
      sha256: detail.skill.sha256,
      manifest: detail.skill.manifest,
      enabled: detail.skill.enabled,
      builtin: detail.skill.builtin,
      kit: detail.skill.kit,
      kitId: detail.skill.kitId ?? null,
      createdAt: detail.skill.createdAt,
      updatedAt: detail.skill.updatedAt,
    },
    lease: serializeLease(detail.lease),
  };
}

function serializeLeaseSummary(summary: SkillLeaseSummary): JsonObject {
  return {
    skillId: summary.skillId,
    slug: summary.slug,
    kit: summary.kit,
    kitId: summary.kitId,
    leased: summary.leased,
    reused: summary.reused,
    lease: serializeLease(summary.lease),
  };
}

function serializeResourceDescriptor(desc: SkillResourceDescriptor): JsonObject {
  return {
    uri: desc.uri,
    name: desc.name,
    description: desc.description,
    mimeType: desc.mimeType,
    annotations: desc.annotations,
  };
}

function serializeResourceContent(res: SkillResourceContent): JsonObject {
  return {
    contents: [
      {
        uri: res.uri,
        mimeType: res.mimeType,
        text: res.text,
        _meta: {
          sha256: res.sha256,
          version: res.version,
          skillId: res.skillId,
          slug: res.slug,
          leaseExpiresAt: res.leaseExpiresAt,
        },
      },
    ],
  };
}

function jsonToolResult(structured: JsonObject): McpToolCallResult {
  return {
    content: [{ type: "text", text: JSON.stringify(structured) }],
    structuredContent: structured,
  };
}

export function createSkillsMcpTools(registry: SkillRegistry): SkillsMcpTools {
  const toolNameSet = new Set<string>(SKILLS_MCP_TOOL_NAMES);
  const methodNameSet = new Set<string>(SKILLS_MCP_METHODS);

  async function handleSkillsList(
    principal: Principal,
    params?: JsonObject
  ): Promise<JsonObject> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(params, "skills/list");
    assertAllowedKeys(args, ["cursor", "limit", "includeKit"], "skills/list");
    const result = registry.listSkills(principal, {
      cursor: optionalString(args, "cursor", "skills/list"),
      limit: optionalInteger(args, "limit", "skills/list"),
      includeKit: optionalBoolean(args, "includeKit", "skills/list"),
    });
    return serializeListResult(result);
  }

  async function handleSkillsGet(
    principal: Principal,
    params?: JsonObject
  ): Promise<JsonObject> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(params, "skills/get");
    assertAllowedKeys(args, ["id", "slug"], "skills/get");
    const target = requireSlugOrId(args, "skills/get");
    const detail = await registry.getSkill(principal, target);
    return serializeDetailResult(detail);
  }

  async function handleResourcesList(
    principal: Principal,
    params?: JsonObject
  ): Promise<JsonObject> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(params, "resources/list");
    assertAllowedKeys(args, ["cursor"], "resources/list");
    const resources = registry.listSkillResources(principal);
    return {
      resources: resources.map(serializeResourceDescriptor),
    };
  }

  async function handleResourcesRead(
    principal: Principal,
    params?: JsonObject
  ): Promise<JsonObject> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(params, "resources/read");
    assertAllowedKeys(args, ["uri"], "resources/read");
    const uri = optionalString(args, "uri", "resources/read");
    if (!uri) {
      throw new GatewayError("BAD_REQUEST", "Argument 'uri' is required for 'resources/read'", {
        details: { method: "resources/read", pointer: "/uri" },
      });
    }
    const content = await registry.readSkillResource(principal, uri);
    return serializeResourceContent(content);
  }

  async function skills_list(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_list");
    assertAllowedKeys(args, ["cursor", "limit", "includeKit"], "skills_list");
    const result = registry.listSkills(principal, {
      cursor: optionalString(args, "cursor", "skills_list"),
      limit: optionalInteger(args, "limit", "skills_list"),
      includeKit: optionalBoolean(args, "includeKit", "skills_list"),
    });
    return jsonToolResult(serializeListResult(result));
  }

  async function skills_get(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_get");
    assertAllowedKeys(args, ["id", "slug"], "skills_get");
    const target = requireSlugOrId(args, "skills_get");
    const detail = await registry.getSkill(principal, target);
    return jsonToolResult(serializeDetailResult(detail));
  }

  async function skills_lease(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_lease");
    assertAllowedKeys(args, ["id", "slug"], "skills_lease");
    const target = requireSlugOrId(args, "skills_lease");
    const leaseSummary = await registry.acquireSkillLease(principal, target);
    return jsonToolResult(serializeLeaseSummary(leaseSummary));
  }

  async function skills_search(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_search");
    assertAllowedKeys(args, ["query", "limit"], "skills_search");
    const query = optionalString(args, "query", "skills_search");
    if (!query) {
      throw new GatewayError("BAD_REQUEST", "Argument 'query' is required for 'skills_search'", {
        details: { tool: "skills_search", pointer: "/query" },
      });
    }
    const result = registry.searchSkills(principal, {
      query,
      limit: optionalInteger(args, "limit", "skills_search"),
    });
    return jsonToolResult(serializeSearchResult(result));
  }

  async function skills_list_available(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_list_available");
    assertAllowedKeys(args, ["cursor", "limit"], "skills_list_available");
    const result = registry.listAvailableSkills(principal, {
      cursor: optionalString(args, "cursor", "skills_list_available"),
      limit: optionalInteger(args, "limit", "skills_list_available"),
    });
    return jsonToolResult(serializeListResult(result));
  }

  async function skills_read(
    principal: Principal,
    rawArgs?: JsonObject
  ): Promise<McpToolCallResult> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const args = normalizeObjectArgs(rawArgs, "skills_read");
    assertAllowedKeys(args, ["slug", "id", "uri"], "skills_read");
    const uri = optionalString(args, "uri", "skills_read");
    const slug = optionalString(args, "slug", "skills_read");
    const id = optionalString(args, "id", "skills_read");

    if (uri) {
      const resource = await registry.readSkillResource(principal, uri);
      const structured: JsonObject = {
        uri: resource.uri,
        mimeType: resource.mimeType,
        skillId: resource.skillId,
        slug: resource.slug,
        version: resource.version,
        sha256: resource.sha256,
        content: resource.text,
        leaseExpiresAt: resource.leaseExpiresAt,
      };
      return {
        content: [{ type: "text", text: resource.text }],
        structuredContent: structured,
      };
    }

    const target = slug ?? id;
    if (!target) {
      throw new GatewayError(
        "BAD_REQUEST",
        "One of 'uri', 'slug', or 'id' is required for 'skills_read'",
        { details: { tool: "skills_read", pointer: "/slug" } }
      );
    }

    const detail = await registry.getSkill(principal, target);
    const structured: JsonObject = {
      uri: detail.uri,
      mimeType: "text/markdown",
      skillId: detail.skill.id,
      slug: detail.skill.slug,
      name: detail.skill.name,
      version: detail.skill.version,
      sha256: detail.skill.sha256,
      content: detail.skill.content,
      manifest: detail.skill.manifest,
      leaseExpiresAt: detail.lease ? detail.lease.expiresAt : null,
    };
    return {
      content: [{ type: "text", text: detail.skill.content }],
      structuredContent: structured,
    };
  }

  return {
    definitions: TOOL_DEFINITIONS,

    listToolDefinitions(principal: Principal): McpToolDefinition[] {
      if (!principal.scopes.includes(SCOPES.SKILLS_READ)) {
        return [];
      }
      return [...TOOL_DEFINITIONS];
    },

    canHandleTool(name: string): name is SkillsMcpToolName {
      return toolNameSet.has(name);
    },

    canHandleMethod(method: string): method is SkillsMcpMethod {
      return methodNameSet.has(method);
    },

    canHandleResourceUri(uri: string): boolean {
      return typeof uri === "string" && uri.startsWith(SKILL_URI_SCHEME);
    },

    async callTool(
      principal: Principal,
      name: string,
      args?: JsonObject
    ): Promise<McpToolCallResult> {
      switch (name) {
        case "skills_list":
          return skills_list(principal, args);
        case "skills_get":
          return skills_get(principal, args);
        case "skills_lease":
          return skills_lease(principal, args);
        case "skills_search":
          return skills_search(principal, args);
        case "skills_list_available":
          return skills_list_available(principal, args);
        case "skills_read":
          return skills_read(principal, args);
        default:
          throw new GatewayError("NOT_FOUND", `Unknown skills MCP tool '${name}'`, {
            details: { tool: name },
          });
      }
    },

    async handleMethod(
      principal: Principal,
      method: string,
      params?: JsonObject
    ): Promise<JsonObject> {
      switch (method) {
        case "skills/list":
          return handleSkillsList(principal, params);
        case "skills/get":
          return handleSkillsGet(principal, params);
        case "resources/list":
          return handleResourcesList(principal, params);
        case "resources/read":
          return handleResourcesRead(principal, params);
        default:
          throw new GatewayError("NOT_FOUND", `Unsupported skills MCP method '${method}'`, {
            details: { method },
          });
      }
    },

    skills_list,
    skills_get,
    skills_lease,
    skills_search,
    skills_list_available,
    skills_read,
    handleSkillsList,
    handleSkillsGet,
    handleResourcesList,
    handleResourcesRead,
  };
}
