/**
 * AgentSea MCP Console root Preact application and mount factory.
 * - Custom inline AgentSea "AS" wave SVG mark (currentColor, zero inline styles).
 * - Theme toggle: system | light | dark synced to <meta name="color-scheme"> and data-ags-theme.
 * - Locale toggle: vi (default) | en synced to <html lang>.
 * - 4 explicit UI states: loading, empty, error, data.
 */

import { render } from "preact";
import type { JSX } from "preact";
import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import { ApiError, createApiClient, type ApiClient, type CreateConnectionInput } from "./api.js";
import { assertSupportedLocale, DEFAULT_LOCALE, t, type I18nKey, type Locale } from "./i18n.js";
import {
  ApprovalsPage,
  AuditPage,
  ConnectionsPage,
  OverviewPage,
  SettingsPage,
  SkillsPage,
  StateBanner,
  type ConsoleActions,
  type ConsoleDataSnapshot,
  type ConsoleErrorInfo,
  type ConsoleRoute,
  type UiState,
} from "./pages.js";

export type ThemeMode = "system" | "light" | "dark";

export interface AppProps {
  api?: ApiClient;
  initialLocale?: Locale;
  initialTheme?: ThemeMode;
  initialRoute?: ConsoleRoute;
}

export interface ConsoleMountOptions extends AppProps {
  target: HTMLElement;
}

export interface ConsoleInstance {
  unmount(): void;
  api: ApiClient;
}

const EMPTY_SNAPSHOT: ConsoleDataSnapshot = {
  health: null,
  capabilities: null,
  overview: null,
  shieldQuota: null,
  connections: [],
  tools: [],
  skills: [],
  approvals: [],
  audit: [],
};

const VALID_ROUTES: ReadonlySet<ConsoleRoute> = new Set([
  "overview",
  "connections",
  "skills",
  "approvals",
  "audit",
  "settings",
]);

function readRouteFromHash(): ConsoleRoute {
  if (typeof window === "undefined") {
    return "overview";
  }
  const raw = window.location.hash.replace(/^#\/?/, "") as ConsoleRoute;
  return VALID_ROUTES.has(raw) ? raw : "overview";
}

function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (theme === "system") {
    root.removeAttribute("data-ags-theme");
    if (meta) {
      meta.setAttribute("content", "light dark");
    }
  } else {
    root.setAttribute("data-ags-theme", theme);
    if (meta) {
      meta.setAttribute("content", theme);
    }
  }
}

function applyLocaleToDocument(locale: Locale): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
}

function nextThemeMode(current: ThemeMode): ThemeMode {
  if (current === "system") {
    return "light";
  }
  if (current === "light") {
    return "dark";
  }
  return "system";
}

function authModeText(locale: Locale, mode?: string): string {
  switch (mode) {
    case "required":
      return t(locale, "authRequired");
    case "optional":
      return t(locale, "authOptional");
    case "disabled":
      return t(locale, "authDisabled");
    default:
      return t(locale, "authPersonal");
  }
}

function planTierText(locale: Locale, tier?: string): string {
  switch (tier) {
    case "pro":
      return t(locale, "planPro");
    case "team":
      return t(locale, "planTeam");
    default:
      return t(locale, "planFree");
  }
}

function themeLabelKey(theme: ThemeMode): I18nKey {
  if (theme === "light") {
    return "themeLight";
  }
  if (theme === "dark") {
    return "themeDark";
  }
  return "themeSystem";
}

/**
 * Custom original AgentSea "AS" wave monogram SVG mark (zero external assets).
 */
export function AgentSeaLogo(): JSX.Element {
  return (
    <svg
      width="24"
      height="24"
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <path
        d="M3 22.5C6.5 19.5 10.5 19.5 14 22.5C17.5 25.5 21.5 25.5 25 22.5C26.7 21 28 20.5 29 20.5"
        stroke="currentColor"
        stroke-width="2.4"
        stroke-linecap="round"
      />
      <path
        d="M6.5 16.5L10.5 7.5L14.5 16.5M8 13.5H13"
        stroke="currentColor"
        stroke-width="2.2"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <path
        d="M24.2 9.4C23.5 8.1 22.2 7.5 20.6 7.5C18.8 7.5 17.6 8.5 17.6 9.8C17.6 11.2 18.8 11.8 20.8 12.2C22.9 12.6 24.4 13.3 24.4 14.9C24.4 16.4 23 17.4 20.9 17.4C19.1 17.4 17.7 16.6 17.1 15.3"
        stroke="currentColor"
        stroke-width="2.2"
        stroke-linecap="round"
      />
    </svg>
  );
}

function toConsoleError(err: unknown): ConsoleErrorInfo {
  if (err instanceof ApiError) {
    return {
      code: err.code,
      specId: err.specId,
      traceId: err.traceId,
      message: err.message,
    };
  }
  if (err instanceof Error) {
    return {
      code: "network_error",
      message: err.message,
    };
  }
  return {
    code: "unknown_error",
    message: String(err),
  };
}

export function App(props: AppProps): JSX.Element {
  const api = useMemo(() => props.api ?? createApiClient(), [props.api]);
  const [locale, setLocale] = useState<Locale>(() =>
    assertSupportedLocale(props.initialLocale ?? DEFAULT_LOCALE)
  );
  const [theme, setTheme] = useState<ThemeMode>(props.initialTheme ?? "system");
  const [route, setRoute] = useState<ConsoleRoute>(() => props.initialRoute ?? readRouteFromHash());
  const [uiState, setUiState] = useState<UiState>("loading");
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<ConsoleErrorInfo | null>(null);
  const [snapshot, setSnapshot] = useState<ConsoleDataSnapshot>(EMPTY_SNAPSHOT);

  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme]);

  useEffect(() => {
    applyLocaleToDocument(locale);
  }, [locale]);

  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    const onHashChange = (): void => {
      setRoute(readRouteFromHash());
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadConsoleData = useCallback(async (): Promise<void> => {
    setBusy(true);
    setError(null);
    setUiState((prev) => (prev === "data" ? "data" : "loading"));

    try {
      const [health, capabilities] = await Promise.all([
        api.getHealth(),
        api.getCapabilities(),
      ]);

      const settled = await Promise.allSettled([
        api.getOverview(),
        api.getShieldQuota(),
        api.listConnections(),
        api.listTools(),
        api.listSkills(),
        api.listApprovals(),
        api.listAudit(),
      ]);

      const overview = settled[0].status === "fulfilled" ? settled[0].value : null;
      const shieldQuota = settled[1].status === "fulfilled" ? settled[1].value : null;
      const connections = settled[2].status === "fulfilled" ? settled[2].value : [];
      const tools = settled[3].status === "fulfilled" ? settled[3].value : [];
      const skills = settled[4].status === "fulfilled" ? settled[4].value : [];
      const approvals = settled[5].status === "fulfilled" ? settled[5].value : [];
      const audit = settled[6].status === "fulfilled" ? settled[6].value : [];

      const authFailure = settled.find(
        (res) =>
          res.status === "rejected" &&
          res.reason instanceof ApiError &&
          (res.reason.status === 401 || res.reason.status === 403)
      );

      setSnapshot({
        health,
        capabilities,
        overview,
        shieldQuota,
        connections,
        tools,
        skills,
        approvals,
        audit,
      });

      if (authFailure && authFailure.status === "rejected") {
        setError(toConsoleError(authFailure.reason));
        setUiState("error");
      } else if (
        connections.length === 0 &&
        skills.length === 0 &&
        approvals.length === 0 &&
        audit.length === 0
      ) {
        setUiState("empty");
      } else {
        setUiState("data");
      }
    } catch (err) {
      setError(toConsoleError(err));
      setUiState("error");
    } finally {
      setBusy(false);
    }
  }, [api]);

  useEffect(() => {
    void loadConsoleData();
  }, [loadConsoleData]);

  const navigate = useCallback((nextRoute: ConsoleRoute): void => {
    setRoute(nextRoute);
    if (typeof window !== "undefined") {
      window.location.hash = nextRoute;
    }
  }, []);

  const runMutation = useCallback(
    async (fn: () => Promise<unknown>): Promise<void> => {
      setBusy(true);
      setError(null);
      try {
        await fn();
        await loadConsoleData();
      } catch (err) {
        setError(toConsoleError(err));
        setUiState("error");
      } finally {
        setBusy(false);
      }
    },
    [loadConsoleData]
  );

  const actions: ConsoleActions = useMemo(
    () => ({
      onRefresh: () => void loadConsoleData(),
      onCreateConnection: (input: CreateConnectionInput) =>
        runMutation(() => api.createConnection(input)),
      onSyncConnection: (connectionId: string) =>
        runMutation(() => api.syncConnection(connectionId)),
      onApproveTool: (connectionId: string, toolName: string, fingerprint: string) =>
        runMutation(() => api.approveTool(connectionId, { toolName, fingerprint })),
      onDecideApproval: (approvalId: string, decision: "approve" | "deny") =>
        runMutation(() => api.decideApproval(approvalId, { decision })),
      onNavigate: navigate,
      onSignInSession: (token: string) => runMutation(() => api.createConsoleSession(token)),
      onSignOutSession: () => runMutation(() => api.logoutConsoleSession()),
      auditCsvUrl: api.getAuditCsvUrl(),
      busy,
    }),
    [api, busy, loadConsoleData, navigate, runMutation]
  );

  const quarantinedCount = snapshot.tools.filter((tool) => tool.status === "quarantined").length;
  const pendingApprovalCount = snapshot.approvals.filter((a) => a.status === "pending").length;
  const gatewayOnline = snapshot.health?.status === "ok";
  const statusBadgeClass =
    uiState === "loading"
      ? "ags-pill"
      : gatewayOnline
        ? "ags-pill ags-pill-success"
        : "ags-pill ags-pill-danger";
  const statusLabel =
    uiState === "loading"
      ? t(locale, "statusChecking")
      : gatewayOnline
        ? t(locale, "statusOnline")
        : t(locale, "statusOffline");

  const navItems: ReadonlyArray<{ id: ConsoleRoute; labelKey: I18nKey; count?: number }> = [
    { id: "overview", labelKey: "navOverview" },
    { id: "connections", labelKey: "navConnections", count: snapshot.connections.length },
    { id: "skills", labelKey: "navSkills", count: snapshot.skills.length },
    { id: "approvals", labelKey: "navApprovals", count: quarantinedCount + pendingApprovalCount },
    { id: "audit", labelKey: "navAudit", count: snapshot.audit.length },
    { id: "settings", labelKey: "navSettings" },
  ];

  return (
    <div class="ags-shell">
      <header class="ags-topbar">
        <div data-testid="ags-brand-mark" class="ags-brand">
          <span class="ags-brand-mark" aria-label="AS">
            <AgentSeaLogo />
          </span>
          <div>
            <span>{t(locale, "appTitle")}</span>
            <span class="ags-brand-subtitle">{t(locale, "appSubtitle")}</span>
          </div>
        </div>

        <div class="ags-topbar-meta">
          <span data-testid="gateway-status-badge" class={statusBadgeClass}>
            {statusLabel}
          </span>
          <span data-testid="auth-mode-pill" class="ags-pill ags-pill-accent">
            {t(locale, "authModeLabel")}: {authModeText(locale, snapshot.capabilities?.auth.mode)}
          </span>
          <span data-testid="ags-plan-badge" class="ags-pill">
            {t(locale, "planLabel")}: {planTierText(locale, snapshot.capabilities?.plan.tier)}
          </span>
        </div>

        <div class="ags-topbar-actions">
          <button
            data-testid="ags-theme-toggle"
            type="button"
            class="ags-btn ags-btn-sm"
            onClick={() => setTheme((prev) => nextThemeMode(prev))}
          >
            {t(locale, "themeLabel")}: {t(locale, themeLabelKey(theme))}
          </button>
          <button
            data-testid="ags-locale-toggle"
            type="button"
            class="ags-btn ags-btn-sm"
            aria-label={t(locale, "localeSwitchLabel")}
            onClick={() => setLocale((prev) => (prev === "vi" ? "en" : "vi"))}
          >
            {locale === "vi" ? "VI → EN" : "EN → VI"}
          </button>
        </div>
      </header>

      <div class="ags-workspace">
        <nav
          data-testid="ags-nav-sidebar"
          class="ags-sidebar"
          aria-label={t(locale, "navLabel")}
        >
          <ul class="ags-nav-list">
            {navItems.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  class={
                    route === item.id ? "ags-nav-item ags-nav-item-active" : "ags-nav-item"
                  }
                  aria-current={route === item.id ? "page" : undefined}
                  onClick={() => navigate(item.id)}
                >
                  <span>{t(locale, item.labelKey)}</span>
                  {item.count !== undefined ? (
                    <span class="ags-nav-count">{item.count}</span>
                  ) : null}
                </button>
              </li>
            ))}
          </ul>
        </nav>

        <main class="ags-main">
          <StateBanner
            locale={locale}
            uiState={uiState}
            error={error}
            onRetry={actions.onRefresh}
            onAddFirst={() => navigate("connections")}
          />

          {route === "overview" ? (
            <OverviewPage locale={locale} snapshot={snapshot} actions={actions} />
          ) : null}
          {route === "connections" ? (
            <ConnectionsPage locale={locale} snapshot={snapshot} actions={actions} />
          ) : null}
          {route === "skills" ? <SkillsPage locale={locale} snapshot={snapshot} /> : null}
          {route === "approvals" ? (
            <ApprovalsPage locale={locale} snapshot={snapshot} actions={actions} />
          ) : null}
          {route === "audit" ? (
            <AuditPage locale={locale} snapshot={snapshot} actions={actions} />
          ) : null}
          {route === "settings" ? (
            <SettingsPage locale={locale} snapshot={snapshot} actions={actions} />
          ) : null}
        </main>
      </div>

      <footer class="ags-footer">
        <span>{t(locale, "footerNote")}</span>
        <span class="ags-mono">https://mcp.agentsea.space</span>
      </footer>
    </div>
  );
}

export function createConsole(options: ConsoleMountOptions): ConsoleInstance {
  const api = options.api ?? createApiClient();
  render(
    <App
      api={api}
      initialLocale={options.initialLocale}
      initialTheme={options.initialTheme}
      initialRoute={options.initialRoute}
    />,
    options.target
  );
  return {
    api,
    unmount(): void {
      render(null, options.target);
    },
  };
}
