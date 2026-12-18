/**
 * REST `/api/v1/*` Hono router & envelope helpers barrel export.
 */

export {
  defaultEnforceWriteGuard,
  errorToResponse,
  jsonSuccess,
  noContentResponse,
  type JsonSuccessOptions,
} from "./errors.js";

export {
  DEFAULT_ARTIFACT_TRANSFER_MAX_BYTES,
  createRestHandlers,
  enforceBodyLimit,
  getRequestContext,
  parseJsonObjectBody,
  parsePaginationQuery,
  readBoundedBody,
  requireAnyScope,
  requireScope,
  type ApprovalsPort,
  type ArtifactDownload,
  type ArtifactsPort,
  type CapabilitiesInfo,
  type ConnectionsPort,
  type DiagnosticsPort,
  type JobsPort,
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
} from "./handlers.js";

export { createRestHandler, createRestRouter } from "./router.js";
