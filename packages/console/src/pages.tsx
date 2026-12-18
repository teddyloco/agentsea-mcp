/**
 * AgentSea MCP Console page components and UI state views.
 * Zero inline style attributes (strict CSP compliant), 100% --ags-* classes.
 */

import { useState } from "preact/hooks";
import type { JSX } from "preact";
import type {
  ApprovalItem,
  AuditItem,
  CapabilitiesData,
  CatalogToolItem,
  ConnectionItem,
  CreateConnectionInput,
  HealthResponse,
  OverviewData,
  ShieldQuotaData,
  SkillItem,
} from "./api.js";
import type { I18nKey, Locale } from "./i18n.js";
import { mapErrorCodeToMessage, t } from "./i18n.js";

export type UiState = "loading" | "empty" | "error" | "data";
export type ConsoleRoute =
  | "overview"
  | "connections"
  | "skills"
  | "approvals"
  | "audit"
  | "settings";

export interface ConsoleErrorInfo {
  code: string;
  specId?: string;
  traceId?: string;
  message: string;
}

export interface ConsoleDataSnapshot {
  health: HealthResponse | null;
  capabilities: CapabilitiesData | null;
  overview: OverviewData | null;
  shieldQuota: ShieldQuotaData | null;
  connections: readonly ConnectionItem[];
  tools: readonly CatalogToolItem[];
  skills: readonly SkillItem[];
  approvals: readonly ApprovalItem[];
  audit: readonly AuditItem[];
}

export interface ConsoleActions {
  onRefresh: () => void;
  onCreateConnection: (input: CreateConnectionInput) => Promise<void>;
  onSyncConnection: (connectionId: string) => Promise<void>;
  onApproveTool: (connectionId: string, toolName: string, fingerprint: string) => Promise<void>;
  onDecideApproval: (approvalId: string, decision: "approve" | "deny") => Promise<void>;
  onNavigate: (route: ConsoleRoute) => void;
  onSignInSession: (token: string) => Promise<void>;
  onSignOutSession: () => Promise<void>;
  auditCsvUrl: string;
  busy: boolean;
}

export const STRICT_CSP_SUMMARY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

function shortDigest(digest: string): string {
  return digest.length > 16 ? `${digest.slice(0, 12)}...` : digest;
}

function formatTimestamp(ms: number | null | undefined, locale: Locale): string {
  if (!ms || !Number.isFinite(ms)) {
    return "—";
  }
  try {
    return new Intl.DateTimeFormat(locale === "vi" ? "vi-VN" : "en-US", {
      dateStyle: "short",
      timeStyle: "medium",
    }).format(new Date(ms));
  } catch (err) {
    return err instanceof Error ? new Date(ms).toISOString() : "—";
  }
}

function statusPillClass(status: string): string {
  switch (status) {
    case "approved":
    case "ok":
    case "allowed":
    case "succeeded":
      return "ags-pill ags-pill-success";
    case "quarantined":
    case "pending":
    case "degraded":
      return "ags-pill ags-pill-warn";
    case "blocked":
    case "denied":
    case "error":
    case "failed":
      return "ags-pill ags-pill-danger";
    default:
      return "ags-pill";
  }
}

function localizedStatus(locale: Locale, status: string): string {
  const keyMap: Record<string, I18nKey> = {
    quarantined: "statusQuarantined",
    approved: "statusApproved",
    blocked: "statusBlocked",
    pending: "statusPending",
    denied: "statusDenied",
    consumed: "statusConsumed",
  };
  const key = keyMap[status];
  return key ? t(locale, key) : status;
}

export function StateBanner(props: {
  locale: Locale;
  uiState: UiState;
  error: ConsoleErrorInfo | null;
  onRetry: () => void;
  onAddFirst: () => void;
}): JSX.Element | null {
  const { locale, uiState, error, onRetry, onAddFirst } = props;

  if (uiState === "loading") {
    return (
      <section class="ags-card" aria-busy="true" aria-live="polite">
        <div class="ags-card-header">
          <h2 class="ags-card-title">{t(locale, "stateLoadingTitle")}</h2>
        </div>
        <p class="ags-card-subtitle">{t(locale, "stateLoadingDesc")}</p>
        <div class="ags-skeleton-stack">
          <div class="ags-skeleton-line ags-skeleton-line-lg" />
          <div class="ags-skeleton-line" />
          <div class="ags-skeleton-line ags-skeleton-line-sm" />
        </div>
      </section>
    );
  }

  if (uiState === "error" && error) {
    const localizedMessage = mapErrorCodeToMessage(locale, error.specId);
    return (
      <section class="ags-banner ags-banner-danger" role="alert">
        <div>
          <h2 class="ags-banner-title">
            {t(locale, "stateErrorTitle")}
            {error.specId ? ` · ${error.specId}` : ` · ${error.code}`}
          </h2>
          <p class="ags-banner-text">{localizedMessage}</p>
          {error.traceId ? (
            <p class="ags-banner-text ags-mono">traceId: {error.traceId}</p>
          ) : null}
        </div>
        <button type="button" class="ags-btn" onClick={onRetry}>
          {t(locale, "stateErrorRetry")}
        </button>
      </section>
    );
  }

  if (uiState === "empty") {
    return (
      <section class="ags-empty" aria-live="polite">
        <h2 class="ags-card-title">{t(locale, "stateEmptyTitle")}</h2>
        <p class="ags-card-subtitle">{t(locale, "stateEmptyDesc")}</p>
        <span class="ags-label">{t(locale, "stateEmptyHintLabel")}</span>
        <code class="ags-code">POST https://mcp.agentsea.space/mcp (MCP Streamable HTTP)</code>
        <div class="ags-actions-row">
          <button type="button" class="ags-btn ags-btn-primary" onClick={onAddFirst}>
            {t(locale, "stateEmptyAction")}
          </button>
        </div>
      </section>
    );
  }

  return null;
}

export function AddConnectionForm(props: {
  locale: Locale;
  busy: boolean;
  onSubmit: (input: CreateConnectionInput) => Promise<void>;
}): JSX.Element {
  const { locale, busy, onSubmit } = props;
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [credential, setCredential] = useState("");
  const [exposureProfile, setExposureProfile] = useState<"on_demand" | "hybrid" | "direct">(
    "on_demand"
  );

  async function handleSubmit(event: JSX.TargetedEvent<HTMLFormElement, Event>): Promise<void> {
    event.preventDefault();
    if (!url.trim()) {
      return;
    }
    const trimmedName = name.trim() || "upstream-mcp";
    await onSubmit({
      name: trimmedName,
      url: url.trim(),
      credential: credential.trim() ? credential.trim() : undefined,
      exposureProfile,
    });
    setName("");
    setUrl("");
    setCredential("");
  }

  return (
    <section class="ags-card">
      <div class="ags-card-header">
        <div>
          <h2 class="ags-card-title">{t(locale, "addConnectionTitle")}</h2>
          <p class="ags-card-subtitle">{t(locale, "addConnectionSubtitle")}</p>
        </div>
      </div>
      <form class="ags-form-grid" onSubmit={handleSubmit}>
        <label class="ags-field">
          <span class="ags-label">{t(locale, "fieldConnName")}</span>
          <input
            class="ags-input"
            type="text"
            value={name}
            placeholder="docs-upstream"
            onInput={(e) => setName(e.currentTarget.value)}
            required
          />
        </label>
        <label class="ags-field">
          <span class="ags-label">{t(locale, "fieldConnProfile")}</span>
          <select
            class="ags-select"
            value={exposureProfile}
            onChange={(e) =>
              setExposureProfile(e.currentTarget.value as "on_demand" | "hybrid" | "direct")
            }
          >
            <option value="on_demand">{t(locale, "profileOnDemand")}</option>
            <option value="hybrid">{t(locale, "profileHybrid")}</option>
            <option value="direct">{t(locale, "profileDirect")}</option>
          </select>
        </label>
        <label class="ags-field ags-field-full">
          <span class="ags-label">{t(locale, "fieldConnUrl")}</span>
          <input
            data-testid="ags-conn-url-input"
            class="ags-input ags-input-mono"
            type="url"
            value={url}
            placeholder="https://upstream.example.com/mcp"
            onInput={(e) => setUrl(e.currentTarget.value)}
            required
          />
        </label>
        <label class="ags-field ags-field-full">
          <span class="ags-label">{t(locale, "fieldConnSecret")}</span>
          <input
            class="ags-input ags-input-mono"
            type="password"
            autocomplete="off"
            value={credential}
            onInput={(e) => setCredential(e.currentTarget.value)}
          />
        </label>
        <div class="ags-field-full ags-actions-row">
          <button
            data-testid="ags-conn-submit"
            type="submit"
            class="ags-btn ags-btn-primary"
            disabled={busy}
          >
            {t(locale, "fieldConnSubmit")}
          </button>
        </div>
      </form>
    </section>
  );
}

export function ConnectionsSection(props: {
  locale: Locale;
  connections: readonly ConnectionItem[];
  quarantinedTools: readonly CatalogToolItem[];
  busy: boolean;
  onSyncConnection: (connectionId: string) => Promise<void>;
  onRefresh: () => void;
}): JSX.Element {
  const { locale, connections, quarantinedTools, busy, onSyncConnection, onRefresh } = props;

  return (
    <section class="ags-card">
      <div class="ags-card-header">
        <h2 class="ags-card-title">{t(locale, "overviewConnectionsTitle")}</h2>
        <button
          data-testid="refresh-catalog-btn"
          type="button"
          class="ags-btn ags-btn-sm"
          disabled={busy}
          onClick={onRefresh}
        >
          {busy ? t(locale, "refreshingLabel") : t(locale, "refreshCatalogBtn")}
        </button>
      </div>

      <div
        data-testid="quarantine-alert-banner"
        class={quarantinedTools.length > 0 ? "ags-banner ags-banner-warn" : "ags-banner ags-banner-success"}
        role="status"
      >
        <div>
          <h3 class="ags-banner-title">
            {t(locale, "quarantineBannerTitle")} ({quarantinedTools.length})
          </h3>
          <p class="ags-banner-text">
            {quarantinedTools.length > 0
              ? t(locale, "quarantineBannerAlert")
              : t(locale, "quarantineBannerClean")}
          </p>
        </div>
      </div>

      <ul data-testid="upstream-connections-list" class="ags-list">
        {connections.length === 0 ? (
          <li class="ags-list-row">
            <span class="ags-card-subtitle">{t(locale, "connEmptyList")}</span>
          </li>
        ) : (
          connections.map((conn) => (
            <li key={conn.id} class="ags-list-row">
              <div>
                <strong>{conn.name}</strong>
                <div class="ags-mono ags-card-subtitle">{conn.url}</div>
              </div>
              <div class="ags-actions-row">
                <span class={conn.enabled ? "ags-pill ags-pill-success" : "ags-pill"}>
                  {conn.enabled ? t(locale, "connEnabled") : t(locale, "connDisabled")}
                </span>
                <span class="ags-pill">{conn.exposureProfile}</span>
                <button
                  type="button"
                  class="ags-btn ags-btn-sm"
                  disabled={busy}
                  onClick={() => void onSyncConnection(conn.id)}
                >
                  {t(locale, "connSyncBtn")}
                </button>
              </div>
            </li>
          ))
        )}
      </ul>
    </section>
  );
}

export function SkillsSection(props: {
  locale: Locale;
  skills: readonly SkillItem[];
}): JSX.Element {
  const { locale, skills } = props;

  return (
    <section class="ags-card">
      <div class="ags-card-header">
        <h2 class="ags-card-title">{t(locale, "overviewSkillsTitle")}</h2>
        <span class="ags-pill">{skills.length}</span>
      </div>
      <div
        tabIndex={0}
        role="region"
        aria-label={t(locale, "skillsCaption")}
        class="ags-table-wrapper"
      >
        <table data-testid="skills-table" class="ags-table">
          <caption>{t(locale, "skillsCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t(locale, "colSkillName")}</th>
              <th scope="col">{t(locale, "colSkillVersion")}</th>
              <th scope="col">{t(locale, "colSkillKind")}</th>
              <th scope="col">{t(locale, "colSkillDigest")}</th>
              <th scope="col">{t(locale, "colSkillStatus")}</th>
            </tr>
          </thead>
          <tbody>
            {skills.length === 0 ? (
              <tr>
                <td colSpan={5}>{t(locale, "skillsEmpty")}</td>
              </tr>
            ) : (
              skills.map((skill) => (
                <tr key={skill.id}>
                  <th scope="row">
                    <div>{skill.name}</div>
                    <div class="ags-mono ags-card-subtitle">{skill.slug}</div>
                  </th>
                  <td data-label={t(locale, "colSkillVersion")} class="ags-mono">
                    v{skill.version}
                  </td>
                  <td data-label={t(locale, "colSkillKind")}>
                    {skill.kit
                      ? t(locale, "kindKit")
                      : skill.builtin
                        ? t(locale, "kindBuiltin")
                        : t(locale, "kindCustom")}
                  </td>
                  <td data-label={t(locale, "colSkillDigest")} class="ags-mono">
                    {shortDigest(skill.sha256)}
                  </td>
                  <td data-label={t(locale, "colSkillStatus")}>
                    <span class={skill.enabled ? "ags-pill ags-pill-success" : "ags-pill"}>
                      {skill.enabled ? t(locale, "connEnabled") : t(locale, "connDisabled")}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function ApprovalsSection(props: {
  locale: Locale;
  approvals: readonly ApprovalItem[];
  quarantinedTools: readonly CatalogToolItem[];
  busy: boolean;
  onApproveTool: (connectionId: string, toolName: string, fingerprint: string) => Promise<void>;
  onDecideApproval: (approvalId: string, decision: "approve" | "deny") => Promise<void>;
}): JSX.Element {
  const { locale, approvals, quarantinedTools, busy, onApproveTool, onDecideApproval } = props;
  const totalCount = approvals.length + quarantinedTools.length;

  return (
    <section data-testid="approvals-queue" class="ags-card">
      <div class="ags-card-header">
        <h2 class="ags-card-title">{t(locale, "approvalsTitle")}</h2>
        <span class={totalCount > 0 ? "ags-pill ags-pill-warn" : "ags-pill ags-pill-success"}>
          {totalCount}
        </span>
      </div>
      <div
        tabIndex={0}
        role="region"
        aria-label={t(locale, "approvalsCaption")}
        class="ags-table-wrapper"
      >
        <table data-testid="ags-approvals-table" class="ags-table">
          <caption>{t(locale, "approvalsCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t(locale, "colTool")}</th>
              <th scope="col">{t(locale, "colSubject")}</th>
              <th scope="col">{t(locale, "colFingerprint")}</th>
              <th scope="col">{t(locale, "colStatus")}</th>
              <th scope="col">{t(locale, "colAction")}</th>
            </tr>
          </thead>
          <tbody>
            {totalCount === 0 ? (
              <tr>
                <td colSpan={4}>{t(locale, "approvalsEmpty")}</td>
                <td>
                  <button
                    data-testid="ags-approve-btn"
                    type="button"
                    class="ags-btn ags-btn-sm"
                    disabled
                  >
                    {t(locale, "btnApproveFingerprint")}
                  </button>
                </td>
              </tr>
            ) : (
              <>
                {quarantinedTools.map((tool) => (
                  <tr key={`tool-${tool.id}`}>
                    <th scope="row">{tool.name}</th>
                    <td data-label={t(locale, "colSubject")} class="ags-mono">
                      {tool.connectionId}
                    </td>
                    <td data-label={t(locale, "colFingerprint")} class="ags-mono">
                      {shortDigest(tool.digest)}
                    </td>
                    <td data-label={t(locale, "colStatus")}>
                      <span class={statusPillClass(tool.status)}>
                        {localizedStatus(locale, tool.status)}
                      </span>
                    </td>
                    <td data-label={t(locale, "colAction")}>
                      <button
                        data-testid="ags-approve-btn"
                        type="button"
                        class="ags-btn ags-btn-primary ags-btn-sm"
                        disabled={busy}
                        onClick={() => void onApproveTool(tool.connectionId, tool.name, tool.digest)}
                      >
                        {t(locale, "btnApproveFingerprint")}
                      </button>
                    </td>
                  </tr>
                ))}
                {approvals.map((item) => (
                  <tr key={`apr-${item.id}`}>
                    <th scope="row">{item.toolName ?? item.toolId}</th>
                    <td data-label={t(locale, "colSubject")}>{item.subject}</td>
                    <td data-label={t(locale, "colFingerprint")} class="ags-mono">
                      {shortDigest(item.toolDigest)}
                    </td>
                    <td data-label={t(locale, "colStatus")}>
                      <span class={statusPillClass(item.status)}>
                        {localizedStatus(locale, item.status)}
                      </span>
                    </td>
                    <td data-label={t(locale, "colAction")}>
                      <div class="ags-actions-row">
                        <button
                          data-testid="ags-approve-btn"
                          type="button"
                          class="ags-btn ags-btn-primary ags-btn-sm"
                          disabled={busy || item.status !== "pending"}
                          onClick={() => void onDecideApproval(item.id, "approve")}
                        >
                          {t(locale, "btnApprove")}
                        </button>
                        <button
                          type="button"
                          class="ags-btn ags-btn-danger ags-btn-sm"
                          disabled={busy || item.status !== "pending"}
                          onClick={() => void onDecideApproval(item.id, "deny")}
                        >
                          {t(locale, "btnDeny")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function AuditSection(props: {
  locale: Locale;
  audit: readonly AuditItem[];
  auditCsvUrl: string;
}): JSX.Element {
  const { locale, audit, auditCsvUrl } = props;

  return (
    <section class="ags-card">
      <div class="ags-card-header">
        <h2 class="ags-card-title">{t(locale, "auditTitle")}</h2>
        <a class="ags-btn ags-btn-sm" href={auditCsvUrl} download="agentsea-mcp-audit.csv">
          {t(locale, "auditExportCsv")}
        </a>
      </div>
      <div
        tabIndex={0}
        role="region"
        aria-label={t(locale, "auditCaption")}
        class="ags-table-wrapper"
      >
        <table data-testid="audit-log-table" class="ags-table">
          <caption>{t(locale, "auditCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t(locale, "colAuditTime")}</th>
              <th scope="col">{t(locale, "colAuditAction")}</th>
              <th scope="col">{t(locale, "colAuditResource")}</th>
              <th scope="col">{t(locale, "colAuditOutcome")}</th>
              <th scope="col">{t(locale, "colAuditTrace")}</th>
            </tr>
          </thead>
          <tbody>
            {audit.length === 0 ? (
              <tr>
                <td colSpan={5}>{t(locale, "auditEmpty")}</td>
              </tr>
            ) : (
              audit.map((evt) => (
                <tr key={evt.id}>
                  <th scope="row" class="ags-mono">
                    {formatTimestamp(evt.at, locale)}
                  </th>
                  <td data-label={t(locale, "colAuditAction")}>{evt.action}</td>
                  <td data-label={t(locale, "colAuditResource")} class="ags-mono">
                    {evt.resource}
                  </td>
                  <td data-label={t(locale, "colAuditOutcome")}>
                    <span class={statusPillClass(evt.outcome)}>{evt.outcome}</span>
                  </td>
                  <td data-label={t(locale, "colAuditTrace")} class="ags-mono">
                    {shortDigest(evt.traceId)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function ShieldQuotaCard(props: {
  locale: Locale;
  quota: ShieldQuotaData | null;
}): JSX.Element {
  const { locale, quota } = props;
  const available = quota?.available === true;

  return (
    <article data-testid="shield-quota-card" class="ags-card">
      <div class="ags-card-header">
        <h3 class="ags-card-title">{t(locale, "shieldQuotaTitle")}</h3>
        <span class={available ? "ags-pill ags-pill-success" : "ags-pill"}>
          {available ? t(locale, "shieldAvailable") : t(locale, "shieldUnavailable")}
        </span>
      </div>
      <div class="ags-kpi-value">
        {quota && quota.remaining !== null && quota.limit !== null
          ? `${quota.remaining} / ${quota.limit}`
          : "—"}
      </div>
      <div class="ags-kpi-meta">
        {t(locale, "shieldHealthyAccounts")}: {quota?.healthyAccounts ?? "—"} ·{" "}
        {t(locale, "shieldReservedAccounts")}: {quota?.reservedAccounts ?? "—"}
      </div>
      <p class="ags-card-subtitle">{t(locale, "shieldReadOnlyNote")}</p>
    </article>
  );
}

export function OverviewPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
  actions: ConsoleActions;
}): JSX.Element {
  const { locale, snapshot, actions } = props;
  const quarantinedTools = snapshot.tools.filter((tool) => tool.status === "quarantined");
  const healthStatus = snapshot.health?.status ?? "ok";

  return (
    <>
      <section data-testid="ags-overview-cards" class="ags-overview-grid">
        <article class="ags-card">
          <div class="ags-card-header">
            <h3 class="ags-card-title">{t(locale, "overviewHealthTitle")}</h3>
            <span class={statusPillClass(healthStatus)}>{healthStatus.toUpperCase()}</span>
          </div>
          <div class="ags-kpi-value">{snapshot.capabilities?.version ?? "1.0.0"}</div>
          <div class="ags-kpi-meta">
            {t(locale, "overviewSkillsTitle")}: {snapshot.skills.length} ·{" "}
            {t(locale, "overviewAuditTitle")}: {snapshot.audit.length}
          </div>
        </article>

        <article class="ags-card">
          <div class="ags-card-header">
            <h3 class="ags-card-title">{t(locale, "overviewConnectionsTitle")}</h3>
            <span class="ags-pill ags-pill-accent">{snapshot.connections.length}</span>
          </div>
          <div class="ags-kpi-value">{snapshot.connections.length}</div>
          <div class="ags-kpi-meta">
            {t(locale, "overviewApprovalsTitle")}: {snapshot.approvals.length} · Quarantine:{" "}
            {quarantinedTools.length}
          </div>
        </article>

        <ShieldQuotaCard locale={locale} quota={snapshot.shieldQuota} />
      </section>

      <div class="ags-section-grid">
        <ConnectionsSection
          locale={locale}
          connections={snapshot.connections}
          quarantinedTools={quarantinedTools}
          busy={actions.busy}
          onSyncConnection={actions.onSyncConnection}
          onRefresh={actions.onRefresh}
        />
        <AddConnectionForm
          locale={locale}
          busy={actions.busy}
          onSubmit={actions.onCreateConnection}
        />
      </div>

      <ApprovalsSection
        locale={locale}
        approvals={snapshot.approvals}
        quarantinedTools={quarantinedTools}
        busy={actions.busy}
        onApproveTool={actions.onApproveTool}
        onDecideApproval={actions.onDecideApproval}
      />

      <div class="ags-section-grid">
        <SkillsSection locale={locale} skills={snapshot.skills} />
        <AuditSection locale={locale} audit={snapshot.audit} auditCsvUrl={actions.auditCsvUrl} />
      </div>
    </>
  );
}

export function ConnectionsPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
  actions: ConsoleActions;
}): JSX.Element {
  const { locale, snapshot, actions } = props;
  const quarantinedTools = snapshot.tools.filter((tool) => tool.status === "quarantined");

  return (
    <div class="ags-section-grid">
      <ConnectionsSection
        locale={locale}
        connections={snapshot.connections}
        quarantinedTools={quarantinedTools}
        busy={actions.busy}
        onSyncConnection={actions.onSyncConnection}
        onRefresh={actions.onRefresh}
      />
      <AddConnectionForm
        locale={locale}
        busy={actions.busy}
        onSubmit={actions.onCreateConnection}
      />
    </div>
  );
}

export function SkillsPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
}): JSX.Element {
  return <SkillsSection locale={props.locale} skills={props.snapshot.skills} />;
}

export function ApprovalsPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
  actions: ConsoleActions;
}): JSX.Element {
  const quarantinedTools = props.snapshot.tools.filter((tool) => tool.status === "quarantined");
  return (
    <ApprovalsSection
      locale={props.locale}
      approvals={props.snapshot.approvals}
      quarantinedTools={quarantinedTools}
      busy={props.actions.busy}
      onApproveTool={props.actions.onApproveTool}
      onDecideApproval={props.actions.onDecideApproval}
    />
  );
}

export function AuditPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
  actions: ConsoleActions;
}): JSX.Element {
  return (
    <AuditSection
      locale={props.locale}
      audit={props.snapshot.audit}
      auditCsvUrl={props.actions.auditCsvUrl}
    />
  );
}

export function SettingsPage(props: {
  locale: Locale;
  snapshot: ConsoleDataSnapshot;
  actions: ConsoleActions;
}): JSX.Element {
  const { locale, snapshot, actions } = props;
  const [tokenInput, setTokenInput] = useState("");

  async function handleSignIn(event: JSX.TargetedEvent<HTMLFormElement, Event>): Promise<void> {
    event.preventDefault();
    if (!tokenInput.trim()) {
      return;
    }
    const token = tokenInput.trim();
    setTokenInput("");
    await actions.onSignInSession(token);
  }

  return (
    <div class="ags-section-grid">
      <section class="ags-card">
        <h2 class="ags-card-title">{t(locale, "settingsSessionTitle")}</h2>
        <p class="ags-card-subtitle">{t(locale, "settingsSessionDesc")}</p>
        <form class="ags-form-grid" onSubmit={handleSignIn}>
          <label class="ags-field ags-field-full">
            <span class="ags-label">{t(locale, "settingsTokenLabel")}</span>
            <input
              class="ags-input ags-input-mono"
              type="password"
              autocomplete="off"
              value={tokenInput}
              onInput={(e) => setTokenInput(e.currentTarget.value)}
            />
          </label>
          <div class="ags-field-full ags-actions-row">
            <button type="submit" class="ags-btn ags-btn-primary" disabled={actions.busy}>
              {t(locale, "settingsSignInBtn")}
            </button>
            <button
              type="button"
              class="ags-btn"
              disabled={actions.busy}
              onClick={() => void actions.onSignOutSession()}
            >
              {t(locale, "settingsSignOutBtn")}
            </button>
          </div>
        </form>
      </section>

      <section class="ags-card">
        <h2 class="ags-card-title">{t(locale, "settingsCspTitle")}</h2>
        <p class="ags-card-subtitle">{t(locale, "settingsCspDesc")}</p>
        <code class="ags-code">{STRICT_CSP_SUMMARY}</code>
        <div class="ags-card-subtitle">
          {t(locale, "settingsAuthSummary")}:{" "}
          <span class="ags-mono">
            {snapshot.capabilities?.auth.mode ?? "personal"} /{" "}
            {snapshot.capabilities?.plan.tier ?? "free"}
          </span>
        </div>
      </section>
    </div>
  );
}
