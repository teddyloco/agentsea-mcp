/**
 * Security primitives barrel for @agentsea/mcp-gateway (W02).
 * Exports AES-256-GCM keyring vault, SSRF egress guard, and bounded ReDoS JSON Schema validator.
 */

export {
  createVault,
  createVaultRepository,
  VaultAuthenticationError,
  type VaultOptions,
  type Vault,
  type VaultSecretMeta,
  type VaultRotationReport,
  type VaultRepositoryDeps,
  type VaultRepository,
} from "./vault.js";

export {
  createSsrfGuard,
  isBlockedIp,
  assertSafeUrl,
  type DnsResolver,
  type FetchFn,
  type SsrfGuardOptions,
  type SafeFetchInit,
  type SsrfGuard,
} from "./ssrf.js";

export {
  createSchemaValidator,
  analyzeRegexSafety,
  checkRegexSafety,
  DEFAULT_MAX_SCHEMA_DEPTH,
  DEFAULT_MAX_INPUT_DEPTH,
  DEFAULT_MAX_INPUT_NODES,
  DEFAULT_MAX_PATTERN_LENGTH,
  DEFAULT_MAX_QUANTIFIER_BOUND,
  DEFAULT_MAX_REGEX_GROUP_DEPTH,
  DEFAULT_MAX_ISSUES,
  type RegexSafetyOptions,
  type RegexSafetyResult,
  type SchemaValidatorOptions,
  type CompiledSchemaValidator,
  type SchemaValidator,
} from "./schema.js";
