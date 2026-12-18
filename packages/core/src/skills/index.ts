/**
 * Skills over MCP domain module barrel (W04).
 * Exports built-in AgentSea skills, personal library (3-version retention & atomic rollback),
 * Paid Skill Kit lease manager (900s TTL), scope-enforcing registry, and MCP protocol/tool adapters.
 */

export {
  BUILTIN_AGENTSEA_SKILLS,
  builtinSkillId,
  createBuiltins,
  seedBuiltins,
  type BuiltinSkillSpec,
  type BuiltinsCatalog,
  type BuiltinsPorts,
} from "./builtins.js";

export {
  MAX_VERSIONS,
  SKILL_SLUG_PATTERN,
  createSkillLibrary,
  verifySkillDigest,
  verifySkillVersionDigest,
  type CreateSkillInput,
  type DeleteSkillOptions,
  type GetSkillOptions,
  type ListSkillsOptions,
  type SkillLibrary,
  type UpdateSkillInput,
} from "./library.js";

export {
  createKitLease,
  type KitLeaseDeps,
  type KitLeaseManager,
  type KitLeasePorts,
  type LeaseCheckResult,
} from "./lease.js";

export {
  SKILL_URI_FILENAME,
  SKILL_URI_SCHEME,
  assertSkillScope,
  buildSkillResourceUri,
  createSkillRegistry,
  parseSkillResourceUri,
  tryParseSkillResourceUri,
  type SkillDetailResult,
  type SkillLeaseSummary,
  type SkillListQuery,
  type SkillListResult,
  type SkillRegistry,
  type SkillRegistryDeps,
  type SkillRegistryPorts,
  type SkillResourceContent,
  type SkillResourceDescriptor,
  type SkillSearchHit,
  type SkillSearchResult,
  type SkillSearchInput,
  type SkillSummary,
} from "./registry.js";

export {
  SKILLS_MCP_METHODS,
  SKILLS_MCP_TOOL_NAMES,
  createSkillsMcpTools,
  type SkillsMcpMethod,
  type SkillsMcpToolName,
  type SkillsMcpTools,
} from "./mcp.js";
