/**
 * Exposure Profiles (`on_demand` | `hybrid` | `direct`) & MCP-over-MCP meta-tool definitions
 * for @agentsea/mcp-gateway.
 *
 * Security invariant: NO profile EVER exposes quarantined, blocked, drifted, or disabled-connection
 * tools, and NO profile EVER bypasses quarantine or governance checks.
 * Spec traceability: FR-mcp-gateway-004, BR-mcp-gateway-005.
 */

import type {
  CatalogTool,
  ExposureProfile,
  JsonObject,
  McpToolDefinition,
  UpstreamConnection,
} from "../contracts.js";
import { verifyToolIntegrity } from "./quarantine.js";

export const EXPOSURE_PROFILES = ["on_demand", "hybrid", "direct"] as const;

export const FEDERATION_META_TOOL_NAMES = [
  "mcp_list_servers",
  "mcp_search_tools",
  "mcp_list_tools",
  "mcp_get_tool",
  "mcp_diagnose",
  "mcp_call_tool",
] as const;

export type FederationMetaToolName = (typeof FEDERATION_META_TOOL_NAMES)[number];

const META_TOOL_NAME_SET: ReadonlySet<string> = new Set(FEDERATION_META_TOOL_NAMES);

export interface ExposedToolEntry {
  exposedName: string;
  tool: CatalogTool;
  connection: UpstreamConnection;
  definition: McpToolDefinition;
}

export interface BuildToolListInput {
  connections: readonly UpstreamConnection[];
  tools: readonly CatalogTool[];
  /** Optional override applied across all connections (e.g., session-level exposure profile). */
  profileOverride?: ExposureProfile;
  /** Optional custom meta-tool definitions; defaults to the 6 canonical MCP-over-MCP meta-tools. */
  metaTools?: readonly McpToolDefinition[];
}

export interface ExposureProfilesService {
  /** Validates whether a value is one of the 3 supported exposure profiles. */
  isValidProfile(value: unknown): value is ExposureProfile;
  /** Returns the 6 canonical MCP-over-MCP meta-tool definitions. */
  getMetaToolDefinitions(): McpToolDefinition[];
  /**
   * Filters catalog tools strictly to those eligible for direct exposure under `profile`.
   * Always excludes quarantined, blocked, drifted, or disabled-connection tools.
   */
  filterDirectTools(
    profile: ExposureProfile,
    tools: readonly CatalogTool[],
    enabledConnectionIds?: ReadonlySet<string>
  ): CatalogTool[];
  /**
   * Resolves directly exposed federated tools along with collision-safe MCP names.
   */
  listExposedEntries(input: BuildToolListInput): ExposedToolEntry[];
  /**
   * Builds the full `tools/list` output: always includes the 6 meta-tools plus any directly
   * exposed approved tools allowed by each enabled connection's exposure profile.
   */
  buildToolList(input: BuildToolListInput): McpToolDefinition[];
  /** Checks whether a specific tool is eligible for direct exposure under a connection & profile. */
  isToolDirectlyExposed(
    tool: CatalogTool,
    connection: UpstreamConnection,
    profileOverride?: ExposureProfile
  ): boolean;
}

export function isExposureProfile(value: unknown): value is ExposureProfile {
  return value === "on_demand" || value === "hybrid" || value === "direct";
}

/**
 * Returns fresh copies of the 6 canonical MCP-over-MCP meta-tool definitions.
 */
export function getFederationMetaToolDefinitions(): McpToolDefinition[] {
  return [
    {
      name: "mcp_list_servers",
      description:
        "List configured upstream MCP servers for the current tenant without exposing credentials.",
      inputSchema: {
        type: "object",
        properties: {
          includeDisabled: {
            type: "boolean",
            description: "Include disabled upstream connections (default false).",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    {
      name: "mcp_search_tools",
      description:
        "Search approved federated MCP tools across enabled upstream servers by keywords.",
      inputSchema: {
        type: "object",
        properties: {
          query: {
            type: "string",
            minLength: 1,
            description: "Search keywords matched against tool name, description, and server name.",
          },
          connectionId: {
            type: "string",
            description: "Optional upstream connection ID filter.",
          },
          readOnlyOnly: {
            type: "boolean",
            description: "Restrict results to approved read-only tools.",
          },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 100,
            description: "Maximum results to return (default 20).",
          },
        },
        required: ["query"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    {
      name: "mcp_list_tools",
      description:
        "List federated MCP tools for the current tenant (defaults to approved callable tools).",
      inputSchema: {
        type: "object",
        properties: {
          connectionId: {
            type: "string",
            description: "Optional upstream connection ID filter.",
          },
          includeNonApproved: {
            type: "boolean",
            description:
              "Include quarantined or blocked tools when caller holds mcp:manage scope (default false).",
          },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 200,
            description: "Maximum number of tools to return (default 50).",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    {
      name: "mcp_get_tool",
      description:
        "Retrieve schema, annotations, canonical SHA-256 digest, and approval status of a federated MCP tool.",
      inputSchema: {
        type: "object",
        properties: {
          toolId: {
            type: "string",
            minLength: 1,
            description: "Catalog tool ID.",
          },
        },
        required: ["toolId"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    {
      name: "mcp_diagnose",
      description:
        "Diagnose upstream MCP server sync status, quarantine counts, schema drift, and optional live connectivity.",
      inputSchema: {
        type: "object",
        properties: {
          connectionId: {
            type: "string",
            description: "Optional upstream connection ID to diagnose.",
          },
          probe: {
            type: "boolean",
            description:
              "When true, probe live upstream connectivity via tools/list without modifying the catalog.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    {
      name: "mcp_call_tool",
      description:
        "Invoke an approved federated MCP tool on its upstream server after quarantine and governance checks.",
      inputSchema: {
        type: "object",
        properties: {
          toolId: {
            type: "string",
            minLength: 1,
            description: "Catalog tool ID to execute.",
          },
          arguments: {
            type: "object",
            description: "Arguments object forwarded to the upstream MCP tool.",
          },
          approvalId: {
            type: "string",
            description: "Optional single-use approval ID for non-read-only tool invocations.",
          },
        },
        required: ["toolId"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
    },
  ];
}

function sanitizeIdentifierSegment(segment: string): string {
  const cleaned = segment
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned.length > 0 ? cleaned : "server";
}

/**
 * Generates a collision-safe qualified name for a directly exposed federated tool.
 * Prevents upstream tools from shadowing canonical gateway meta-tools.
 */
export function qualifyFederatedToolName(
  connectionName: string,
  toolName: string,
  usedNames?: ReadonlySet<string>
): string {
  const prefix = sanitizeIdentifierSegment(connectionName);
  const safeTool = toolName.trim().replace(/[^a-zA-Z0-9_.-]+/g, "_");
  let candidate = `${prefix}__${safeTool}`;

  if (META_TOOL_NAME_SET.has(candidate)) {
    candidate = `ext__${candidate}`;
  }

  if (!usedNames || !usedNames.has(candidate)) {
    return candidate;
  }

  let suffix = 2;
  while (usedNames.has(`${candidate}_${suffix}`)) {
    suffix += 1;
  }
  return `${candidate}_${suffix}`;
}

/**
 * Strict fail-closed check for whether a tool has intact approval & non-drifted digest.
 */
function isApprovedAndIntact(tool: CatalogTool): boolean {
  if (tool.status !== "approved") {
    return false;
  }
  const integrity = verifyToolIntegrity(tool);
  return integrity.storedMatchesComputed && integrity.approvedMatchesComputed;
}

/**
 * Strict fail-closed check for whether an approved tool qualifies as read-only under `hybrid`.
 */
function isStrictlyReadOnly(tool: CatalogTool): boolean {
  if (!tool.readOnlyHint) {
    return false;
  }
  if (tool.annotations && typeof tool.annotations === "object" && !Array.isArray(tool.annotations)) {
    if (tool.annotations.destructiveHint === true) {
      return false;
    }
    if (tool.annotations.readOnlyHint === false) {
      return false;
    }
  }
  return true;
}

function matchesProfile(profile: ExposureProfile, tool: CatalogTool): boolean {
  if (!isApprovedAndIntact(tool)) {
    return false;
  }
  switch (profile) {
    case "on_demand":
      return false;
    case "hybrid":
      return isStrictlyReadOnly(tool);
    case "direct":
      return true;
  }
}

export function createExposureProfiles(): ExposureProfilesService {
  function filterDirectTools(
    profile: ExposureProfile,
    tools: readonly CatalogTool[],
    enabledConnectionIds?: ReadonlySet<string>
  ): CatalogTool[] {
    const eligible: CatalogTool[] = [];
    for (const tool of tools) {
      if (enabledConnectionIds && !enabledConnectionIds.has(tool.connectionId)) {
        continue;
      }
      if (matchesProfile(profile, tool)) {
        eligible.push(tool);
      }
    }
    return eligible;
  }

  function isToolDirectlyExposed(
    tool: CatalogTool,
    connection: UpstreamConnection,
    profileOverride?: ExposureProfile
  ): boolean {
    if (!connection.enabled || tool.connectionId !== connection.id) {
      return false;
    }
    if (tool.tenantId !== connection.tenantId) {
      return false;
    }
    const effectiveProfile = profileOverride ?? connection.exposureProfile;
    return matchesProfile(effectiveProfile, tool);
  }

  function listExposedEntries(input: BuildToolListInput): ExposedToolEntry[] {
    const metaTools = input.metaTools ?? getFederationMetaToolDefinitions();
    const usedNames = new Set<string>(metaTools.map((m) => m.name));

    const enabledById = new Map<string, UpstreamConnection>();
    for (const conn of input.connections) {
      if (conn.enabled) {
        enabledById.set(conn.id, conn);
      }
    }

    const sortedTools = [...input.tools].sort((a, b) => {
      const nameCmp = a.name.localeCompare(b.name);
      return nameCmp !== 0 ? nameCmp : a.id.localeCompare(b.id);
    });

    const entries: ExposedToolEntry[] = [];
    for (const tool of sortedTools) {
      const connection = enabledById.get(tool.connectionId);
      if (!connection) {
        continue;
      }
      if (!isToolDirectlyExposed(tool, connection, input.profileOverride)) {
        continue;
      }

      const exposedName = qualifyFederatedToolName(connection.name, tool.name, usedNames);
      usedNames.add(exposedName);

      const annotations: JsonObject = {
        ...(tool.annotations ?? {}),
        readOnlyHint: isStrictlyReadOnly(tool),
      };

      entries.push({
        exposedName,
        tool,
        connection,
        definition: {
          name: exposedName,
          description: tool.description || `Federated tool '${tool.name}' from '${connection.name}'`,
          inputSchema: tool.inputSchema,
          annotations,
        },
      });
    }

    return entries;
  }

  function buildToolList(input: BuildToolListInput): McpToolDefinition[] {
    const metaTools = input.metaTools ?? getFederationMetaToolDefinitions();
    const entries = listExposedEntries({ ...input, metaTools });
    return [...metaTools, ...entries.map((entry) => entry.definition)];
  }

  return {
    isValidProfile: isExposureProfile,
    getMetaToolDefinitions: getFederationMetaToolDefinitions,
    filterDirectTools,
    listExposedEntries,
    buildToolList,
    isToolDirectlyExposed,
  };
}
