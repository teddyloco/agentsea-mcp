/**
 * Root barrel for @agentsea/mcp-gateway.
 * Wired by W-MERGE coordinator across all 10 parallel modules (W01..W10).
 */

export * from "./contracts.js";
export * from "./store/sqlite.js";
export * from "./store/schema.js";
export * from "./config/index.js";
export {
  AGENT_SCOPES,
  ALL_SCOPES,
  ALLOWED_JWT_ALGORITHMS,
  ANONYMOUS_SUBJECT,
  ANONYMOUS_TENANT_ID,
  CONSOLE_ADMIN_SCOPES,
  CONSOLE_CSRF_HEADER_NAME,
  CONSOLE_SESSION_COOKIE_NAME,
  DEFAULT_CONSOLE_SESSION_TTL_SECONDS,
  PERSONAL_TENANT_ID,
  SERVICE_PRINCIPAL_MAX_SCOPES,
  SERVICE_PRINCIPAL_PREFIX,
  assertLoopbackRequest,
  assertNoQueryStringToken,
  buildClearConsoleSessionCookie,
  buildOAuthProtectedResourceMetadata,
  capServicePrincipalScopes,
  createAnonymousPrincipal,
  createAuth,
  createDbServicePrincipalStore,
  createMemoryServicePrincipalStore,
  extractConsoleSessionCookie,
  hasScope,
  hasSeparationOfDutiesConflict,
  hashPersonalToken,
  isLoopbackIp,
  issueServicePrincipalKey,
  openConsoleSession,
  parseCookieHeader,
  parseServicePrincipalToken,
  requireScope,
  sealConsoleSession,
  toConsolePrincipal,
  verifyConsoleCsrfToken,
  verifyOAuthJwt,
  verifyPersonalToken,
  verifyServicePrincipalToken,
  type AuthDeps,
  type AuthEngine,
  type AuthenticateConsoleCookieOptions,
  type AuthenticatedConsoleSession,
  type ConsoleSessionPayload,
  type IssuedServicePrincipal,
  type MutableServicePrincipalStore,
  type OAuthProtectedResourceMetadata,
  type OpenConsoleSessionOptions,
  type SealConsoleSessionOptions,
  type SealedConsoleSession,
  type ServicePrincipalRecord,
  type ServicePrincipalStore,
  type VerifyOAuthJwtOptions,
} from "./auth/index.js";
export * from "./security/index.js";
export * from "./protocol/index.js";
export * from "./landing/index.js";
export * from "./skills/index.js";
export * from "./federation/index.js";
export * from "./governance/index.js";
export * from "./discovery/index.js";
export * from "./shield/index.js";
export * from "./jobs/index.js";
export * from "./events/outbox.js";
export {
  DEFAULT_WEBHOOK_TIMEOUT_MS,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  WEBHOOK_VERIFY_EVENT_TYPE,
  createWebhookSender,
  maskWebhookUrl,
  signStandardWebhook,
  verifyStandardWebhook,
  type SafeFetch as WebhookSafeFetch,
  type StandardWebhookHeaders,
  type VerifyStandardWebhookInput,
  type WebhookChallengeResult,
  type WebhookSendInput,
  type WebhookSendResult,
  type WebhookSender,
  type WebhookSenderPorts,
  type WebhookVerificationFailureReason,
  type WebhookVerificationResult,
  type WebhookVerifyEndpointInput,
} from "./events/webhook.js";
export * from "./artifacts/index.js";
export * from "./observability/index.js";
export {
  DEFAULT_ARTIFACT_TRANSFER_MAX_BYTES,
  createRestHandler,
  createRestHandlers,
  createRestRouter,
  defaultEnforceWriteGuard,
  enforceBodyLimit,
  errorToResponse,
  getRequestContext,
  jsonSuccess,
  noContentResponse,
  parseJsonObjectBody,
  parsePaginationQuery,
  readBoundedBody as readRestBoundedBody,
  requireAnyScope,
  requireScope as requireRestScope,
  type ApprovalsPort,
  type ArtifactDownload,
  type ArtifactsPort,
  type CapabilitiesInfo,
  type ConnectionsPort,
  type DiagnosticsPort,
  type JobsPort,
  type JsonSuccessOptions,
  type PageResult,
  type PaginationInput,
  type PoliciesPort,
  type RestContext,
  type RestDeps,
  type RestEnv,
  type RestHandlers,
  type RestPorts,
  type RestVariables,
  type ShieldPort,
  type SkillsPort,
  type ToolsPort,
  type WebhooksPort,
} from "./rest/index.js";
export * from "./compose.js";
