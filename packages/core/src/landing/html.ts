/**
 * Static HTML5 public landing page renderer for AgentSea MCP Gateway
 * (`https://mcp.agentsea.space`) with dynamic SHA-256 style CSP hash,
 * zero inline scripts, zero inline style attributes, and zero external CDNs.
 */

import { SUPPORTED_MCP_PROTOCOLS, type AuthMode } from "../contracts.js";
import { AGENTSEA_LOGO_SVG } from "./logo.js";
import { LANDING_CSS, buildLandingCsp } from "./styles.js";

export interface LandingPageMeta {
  name?: string;
  version?: string;
  publicBaseUrl?: string;
  authMode?: AuthMode;
  supportedProtocols?: readonly string[];
}

export interface LandingHtmlResult {
  html: string;
  csp: string;
  styleHash: string;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

function displayHost(publicBaseUrl: string): string {
  try {
    return new URL(publicBaseUrl).host;
  } catch {
    return "mcp.agentsea.space";
  }
}

export function renderLandingHtml(
  meta: LandingPageMeta = {}
): LandingHtmlResult {
  const name = meta.name ?? "AgentSea MCP Gateway";
  const version = meta.version ?? "1.0.0";
  const baseUrl = trimTrailingSlash(
    meta.publicBaseUrl ?? "https://mcp.agentsea.space"
  );
  const host = displayHost(baseUrl);
  const authMode = meta.authMode ?? "personal";
  const protocols = meta.supportedProtocols ?? SUPPORTED_MCP_PROTOCOLS;
  const primaryProtocol = protocols[0] ?? SUPPORTED_MCP_PROTOCOLS[0];

  const { hash: styleHash, headerValue: csp } = buildLandingCsp(LANDING_CSS);

  const safeName = escapeHtml(name);
  const safeVersion = escapeHtml(version);
  const safeHost = escapeHtml(host);
  const safeAuthMode = escapeHtml(authMode);
  const safeProtocols = escapeHtml(protocols.join(" · "));
  const safeMcpUrl = escapeHtml(`${baseUrl}/mcp`);
  const safePrimaryProtocol = escapeHtml(primaryProtocol);

  const html = `<!doctype html>
<html lang="vi" data-ags-brand="agentsea">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="AgentSea MCP Gateway (${safeHost}) — Dual-Mode Open-Core MCP Tool &amp; Skill Capability Gateway (Apache-2.0).">
  <title>${safeName} — ${safeHost}</title>
  <style>${LANDING_CSS}</style>
</head>
<body>
  <a class="ags-skip-link" href="#main-content">Chuyển đến nội dung chính / Skip to main content</a>

  <header class="ags-header">
    <div class="ags-shell ags-header-inner">
      <a class="ags-brand" href="/" aria-label="AgentSea MCP Gateway">
        ${AGENTSEA_LOGO_SVG}
        <span>
          <span class="ags-brand-title">${safeName}</span>
          <span class="ags-brand-domain">${safeHost}</span>
        </span>
      </a>
      <nav class="ags-nav" aria-label="Điều hướng chính / Primary navigation">
        <a class="ags-nav-link ags-nav-link-primary" href="/console">Web Console</a>
        <a class="ags-nav-link" href="/llms.txt">/llms.txt</a>
        <a class="ags-nav-link" href="/api/v1/capabilities">Capabilities</a>
        <a class="ags-nav-link" href="/healthz">Health</a>
      </nav>
    </div>
  </header>

  <main id="main-content" class="ags-main">
    <div class="ags-shell">
      <section class="ags-hero" aria-labelledby="hero-title">
        <div class="ags-badges">
          <span class="ags-badge">Apache-2.0</span>
          <span class="ags-badge">v${safeVersion}</span>
          <span class="ags-badge">AUTH_MODE=${safeAuthMode}</span>
          <span class="ags-badge">MCP ${safeProtocols}</span>
        </div>
        <h1 id="hero-title">Cổng năng lực MCP &amp; Skill hai chế độ · Dual-Mode MCP Capability Gateway</h1>
        <p class="ags-lead">
          Triển khai tự chủ miễn phí trong 60 giây hoặc vận hành đa người dùng an toàn tại
          <code class="ags-code-inline">${safeHost}</code> — hợp nhất Streamable HTTP MCP,
          Skills over MCP kiểm chứng SHA-256 và kiểm dịch công cụ tự động.
        </p>
        <p class="ags-lead">
          Deploy Personal Free Self-Host in 60 seconds or run Hosted Multi-User with OAuth 2.1 JWKS,
          strict tenant isolation, SHA-256 Tool Quarantine, and single-use approvals.
        </p>
        <div class="ags-actions">
          <a class="ags-nav-link ags-nav-link-primary" href="/console">Mở /console · Open Console</a>
          <a class="ags-nav-link" href="/llms.txt">Đọc /llms.txt · Agent Guide</a>
          <a class="ags-nav-link" href="/api/v1/capabilities">JSON Capabilities</a>
        </div>
      </section>

      <section class="ags-grid" aria-label="Tính năng cốt lõi / Core capabilities">
        <article class="ags-card">
          <h2>Dual-Mode Open-Core</h2>
          <p>
            <strong>Mode A — Personal Free:</strong> <code class="ags-code-inline">AUTH_MODE=personal</code>
            (PAT băm SHA-256) hoặc <code class="ags-code-inline">disabled</code> chỉ loopback, không cần OAuth ngoài.
            <strong>Mode B — Hosted Multi-User:</strong> OAuth 2.1 JWKS, hạn mức Free/Pro/Team và Paid Skill Kit lease 900 giây.
          </p>
        </article>

        <article class="ags-card">
          <h2>Skills over MCP</h2>
          <p>
            Cung cấp <code class="ags-code-inline">skills/list</code>, <code class="ags-code-inline">skills/get</code>
            và <code class="ags-code-inline">resources/read</code> có kiểm chứng digest SHA-256, lịch sử phiên bản
            rollback an toàn và giới hạn quyền theo scope.
          </p>
        </article>

        <article class="ags-card">
          <h2>Tool Quarantine &amp; Federation</h2>
          <p>
            Liên kết máy chủ MCP upstream với kho bí mật AES-256-GCM và tường lửa SSRF. Mọi thay đổi schema/mô tả
            làm lệch vân tay SHA-256 sẽ tự động cách ly (chống rug-pull) cho đến khi được duyệt.
          </p>
        </article>

        <article class="ags-card">
          <h2>Hardened Streamable HTTP</h2>
          <p>
            Bảo vệ chống DNS-rebinding (<code class="ags-code-inline">Host</code>), CORS nghiêm ngặt
            (<code class="ags-code-inline">Origin</code>), xác thực nhất quán tiêu đề
            <code class="ags-code-inline">Mcp-Method</code>/<code class="ags-code-inline">Mcp-Name</code>,
            phiên gắn chặt principal và trần thân 4 MiB.
          </p>
        </article>
      </section>

      <section class="ags-endpoints" aria-labelledby="endpoints-title">
        <h2 id="endpoints-title">Điểm cuối công khai &amp; giao thức · Public &amp; Protocol Endpoints</h2>
        <ul class="ags-endpoint-list">
          <li class="ags-endpoint-item">
            <code class="ags-code-inline">POST / GET / DELETE /mcp</code>
            <span>Streamable HTTP JSON-RPC 2.0 · MCP endpoint</span>
          </li>
          <li class="ags-endpoint-item">
            <code class="ags-code-inline">GET /console</code>
            <span>Static AgentSea Web Console · zero CDN</span>
          </li>
          <li class="ags-endpoint-item">
            <code class="ags-code-inline">GET /llms.txt</code>
            <span>Machine-readable agent integration guide</span>
          </li>
          <li class="ags-endpoint-item">
            <code class="ags-code-inline">GET /api/v1/capabilities</code>
            <span>Public version, auth mode, transports &amp; feature flags</span>
          </li>
          <li class="ags-endpoint-item">
            <code class="ags-code-inline">GET /healthz</code>
            <span>Liveness &amp; local dependency health check</span>
          </li>
        </ul>

        <pre class="ags-code-block"><code>curl -X POST ${safeMcpUrl} \\
  -H "Content-Type: application/json" \\
  -H "MCP-Protocol-Version: ${safePrimaryProtocol}" \\
  -H "Authorization: Bearer &lt;TOKEN&gt;" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"${safePrimaryProtocol}","capabilities":{},"clientInfo":{"name":"agentsea-client","version":"1.0.0"}}}'</code></pre>
      </section>
    </div>
  </main>

  <footer class="ags-footer">
    <div class="ags-shell ags-footer-inner">
      <span>AgentSea · ${safeName} v${safeVersion} · Apache-2.0</span>
      <span>Zero external CDN · Strict SHA-256 CSP · ${safeHost}</span>
    </div>
  </footer>
</body>
</html>`;

  return {
    html,
    csp,
    styleHash,
  };
}
