/**
 * Public module barrel for MCP-over-MCP Federation, SHA-256 Fingerprinting,
 * Tool Quarantine & Exposure Profiles (W05).
 */

export {
  canonicalizeToolInput,
  computeToolDigest,
  createFingerprint,
  digestsEqual,
  extractReadOnlyHint,
  isValidSha256Hex,
  normalizeToolFingerprintInput,
  type CanonicalToolFingerprintPayload,
  type FingerprintService,
} from "./fingerprint.js";

export {
  createQuarantine,
  mapCatalogToolRow,
  mapUpstreamConnectionRow,
  verifyToolIntegrity,
  type CallableToolResult,
  type CatalogToolRow,
  type QuarantinePorts,
  type QuarantineService,
  type QuarantineTransitionEvent,
  type UpstreamConnectionRow,
} from "./quarantine.js";

export {
  createExposureProfiles,
  EXPOSURE_PROFILES,
  FEDERATION_META_TOOL_NAMES,
  getFederationMetaToolDefinitions,
  isExposureProfile,
  qualifyFederatedToolName,
  type BuildToolListInput,
  type ExposedToolEntry,
  type ExposureProfilesService,
  type FederationMetaToolName,
} from "./profiles.js";

export {
  createUpstreamClient,
  DEFAULT_UPSTREAM_PROTOCOL_VERSION,
  DEFAULT_UPSTREAM_TIMEOUT_MS,
  type SafeFetch,
  type SecretResolver,
  type UpstreamCallOptions,
  type UpstreamClient,
  type UpstreamClientPorts,
  type UpstreamCredential,
  type UpstreamToolDescriptor,
} from "./client.js";

export {
  createFederation,
  createFederationMcpTools,
  sanitizeConnection,
  type BeforeDispatchHook,
  type BeforeDispatchInput,
  type ConnectionDiagnostic,
  type ConnectionProbeResult,
  type CreateConnectionInput,
  type CreateFederationMcpToolsOptions,
  type FederationAuditEvent,
  type FederationMcpToolRegistry,
  type FederationPorts,
  type FederationService,
  type InvokeToolHooks,
  type SanitizedConnection,
  type ToolSearchMatch,
  type UpdateConnectionInput,
} from "./catalog.js";
