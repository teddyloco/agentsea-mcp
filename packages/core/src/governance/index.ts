/**
 * Governance barrel for @agentsea/mcp-gateway (W06):
 * Policy engine, single-use approvals, Separation of Duties write guard, and tiered SQLite rate limiter.
 */

export {
  createPolicyEngine,
  matchGlob,
  type CreatePolicyRuleInput,
  type ListPolicyRulesOptions,
  type PolicyEngine,
  type PolicyEngineOptions,
  type PolicyEvaluateInput,
  type PolicyMatch,
  type UpdatePolicyRuleInput,
} from "./policy.js";

export {
  computeApprovalRequestHash,
  createApprovalStore,
  DEFAULT_APPROVAL_TTL_MS,
  type ApprovalRequestHashInput,
  type ApprovalStore,
  type ApprovalStoreOptions,
  type ConsumeApprovalInput,
  type CreatePendingApprovalInput,
  type DecideApprovalOptions,
  type ListApprovalsOptions,
} from "./approval.js";

export {
  assertScopes,
  assertSeparationOfDuties,
  createWriteGuard,
  hasDualManageAndInvokeScopes,
  type WriteGuard,
  type WriteGuardCheckInput,
  type WriteGuardOptions,
} from "./sod.js";

export {
  createRateLimiter,
  formatUtcDayBucket,
  formatUtcMinuteBucket,
  secondsUntilNextUtcDay,
  secondsUntilNextUtcMinute,
  type RateLimiter,
  type RateLimiterOptions,
  type SafetyCeilings,
  type TenantQuotaSnapshot,
} from "./limiter.js";
