/**
 * AgentSea public landing page stylesheet and dynamic SHA-256 CSP helper.
 * Strictly uses `--ags-*` custom properties, supports light/dark schemes,
 * responsive layout, accessibility focus rings, and zero external CDNs/fonts.
 */

import { createHash } from "node:crypto";

export const LANDING_CSS = `:root {
  color-scheme: light dark;
  --ags-font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --ags-font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;

  --ags-bg-light: #f4f8fc;
  --ags-bg-dark: #0b1220;
  --ags-surface-light: #ffffff;
  --ags-surface-dark: #111a2e;
  --ags-surface-alt-light: #eaf1f8;
  --ags-surface-alt-dark: #17233d;
  --ags-text-light: #0f172a;
  --ags-text-dark: #e6edf7;
  --ags-muted-light: #475569;
  --ags-muted-dark: #9fb0c9;
  --ags-border-light: #cbd5e1;
  --ags-border-dark: #22304d;
  --ags-accent-light: #0f766e;
  --ags-accent-dark: #14b8a6;
  --ags-accent-soft-light: #ccfbf1;
  --ags-accent-soft-dark: #133b3b;
  --ags-accent-text-light: #ffffff;
  --ags-accent-text-dark: #041b1b;
  --ags-wave-light: #0284c7;
  --ags-wave-dark: #38bdf8;
  --ags-code-bg-light: #0f172a;
  --ags-code-bg-dark: #070d18;
  --ags-code-text-light: #e2e8f0;
  --ags-code-text-dark: #dbeafe;

  --ags-bg: var(--ags-bg-light);
  --ags-surface: var(--ags-surface-light);
  --ags-surface-alt: var(--ags-surface-alt-light);
  --ags-text: var(--ags-text-light);
  --ags-muted: var(--ags-muted-light);
  --ags-border: var(--ags-border-light);
  --ags-accent: var(--ags-accent-light);
  --ags-accent-soft: var(--ags-accent-soft-light);
  --ags-accent-text: var(--ags-accent-text-light);
  --ags-wave: var(--ags-wave-light);
  --ags-code-bg: var(--ags-code-bg-light);
  --ags-code-text: var(--ags-code-text-light);

  --ags-radius-sm: 8px;
  --ags-radius-md: 12px;
  --ags-radius-lg: 18px;
  --ags-space-xs: 0.5rem;
  --ags-space-sm: 0.875rem;
  --ags-space-md: 1.25rem;
  --ags-space-lg: 2rem;
  --ags-space-xl: 3rem;
  --ags-max-width: 1080px;
}

@media (prefers-color-scheme: dark) {
  :root {
    --ags-bg: var(--ags-bg-dark);
    --ags-surface: var(--ags-surface-dark);
    --ags-surface-alt: var(--ags-surface-alt-dark);
    --ags-text: var(--ags-text-dark);
    --ags-muted: var(--ags-muted-dark);
    --ags-border: var(--ags-border-dark);
    --ags-accent: var(--ags-accent-dark);
    --ags-accent-soft: var(--ags-accent-soft-dark);
    --ags-accent-text: var(--ags-accent-text-dark);
    --ags-wave: var(--ags-wave-dark);
    --ags-code-bg: var(--ags-code-bg-dark);
    --ags-code-text: var(--ags-code-text-dark);
  }
}

@supports (color: light-dark(white, black)) {
  :root {
    --ags-bg: light-dark(var(--ags-bg-light), var(--ags-bg-dark));
    --ags-surface: light-dark(var(--ags-surface-light), var(--ags-surface-dark));
    --ags-surface-alt: light-dark(var(--ags-surface-alt-light), var(--ags-surface-alt-dark));
    --ags-text: light-dark(var(--ags-text-light), var(--ags-text-dark));
    --ags-muted: light-dark(var(--ags-muted-light), var(--ags-muted-dark));
    --ags-border: light-dark(var(--ags-border-light), var(--ags-border-dark));
    --ags-accent: light-dark(var(--ags-accent-light), var(--ags-accent-dark));
    --ags-accent-soft: light-dark(var(--ags-accent-soft-light), var(--ags-accent-soft-dark));
    --ags-accent-text: light-dark(var(--ags-accent-text-light), var(--ags-accent-text-dark));
    --ags-wave: light-dark(var(--ags-wave-light), var(--ags-wave-dark));
    --ags-code-bg: light-dark(var(--ags-code-bg-light), var(--ags-code-bg-dark));
    --ags-code-text: light-dark(var(--ags-code-text-light), var(--ags-code-text-dark));
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

html {
  accent-color: var(--ags-accent);
}

body {
  margin: 0;
  font-family: var(--ags-font-sans);
  background-color: var(--ags-bg);
  color: var(--ags-text);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}

.ags-skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  background: var(--ags-accent);
  color: var(--ags-accent-text);
  padding: var(--ags-space-xs) var(--ags-space-sm);
  border-radius: var(--ags-radius-sm);
  text-decoration: none;
  font-weight: 600;
}

.ags-skip-link:focus-visible {
  left: var(--ags-space-sm);
  top: var(--ags-space-sm);
  z-index: 100;
}

a {
  color: var(--ags-accent);
}

a:focus-visible,
button:focus-visible {
  outline: 2px solid var(--ags-accent);
  outline-offset: 2px;
}

.ags-shell {
  max-width: var(--ags-max-width);
  margin: 0 auto;
  padding: 0 var(--ags-space-md);
}

.ags-header {
  border-bottom: 1px solid var(--ags-border);
  background: var(--ags-surface);
}

.ags-header-inner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--ags-space-sm);
  padding: var(--ags-space-sm) 0;
}

.ags-brand {
  display: inline-flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--ags-text);
  text-decoration: none;
}

.ags-brand-title {
  font-weight: 700;
  font-size: 1.05rem;
  letter-spacing: -0.01em;
}

.ags-brand-domain {
  display: block;
  font-size: 0.8rem;
  color: var(--ags-muted);
  font-family: var(--ags-font-mono);
}

.ags-logo {
  display: block;
  flex-shrink: 0;
}

.ags-logo-frame {
  fill: var(--ags-surface-alt);
  stroke: var(--ags-accent);
}

.ags-logo-mark {
  stroke: var(--ags-text);
}

.ags-logo-wave {
  stroke: var(--ags-wave);
}

.ags-logo-node {
  fill: var(--ags-accent);
}

.ags-nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--ags-space-sm);
}

.ags-nav-link {
  text-decoration: none;
  font-weight: 600;
  font-size: 0.92rem;
  padding: 0.4rem 0.75rem;
  border-radius: var(--ags-radius-sm);
  border: 1px solid var(--ags-border);
  color: var(--ags-text);
  background: var(--ags-surface);
}

.ags-nav-link:hover {
  border-color: var(--ags-accent);
}

.ags-nav-link-primary {
  background: var(--ags-accent);
  border-color: var(--ags-accent);
  color: var(--ags-accent-text);
}

.ags-main {
  padding: var(--ags-space-xl) 0;
}

.ags-hero {
  background: var(--ags-surface);
  border: 1px solid var(--ags-border);
  border-radius: var(--ags-radius-lg);
  padding: var(--ags-space-lg);
  margin-bottom: var(--ags-space-lg);
}

.ags-badges {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ags-space-xs);
  margin-bottom: var(--ags-space-sm);
}

.ags-badge {
  display: inline-flex;
  align-items: center;
  padding: 0.25rem 0.65rem;
  border-radius: 999px;
  background: var(--ags-accent-soft);
  color: var(--ags-accent);
  font-size: 0.8rem;
  font-weight: 600;
  font-family: var(--ags-font-mono);
}

.ags-hero h1 {
  margin: 0 0 var(--ags-space-xs);
  font-size: clamp(1.65rem, 3vw, 2.35rem);
  line-height: 1.2;
  letter-spacing: -0.02em;
}

.ags-lead {
  margin: 0 0 var(--ags-space-sm);
  color: var(--ags-muted);
  max-width: 72ch;
}

.ags-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ags-space-sm);
  margin-top: var(--ags-space-md);
}

.ags-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: var(--ags-space-md);
  margin-bottom: var(--ags-space-lg);
}

.ags-card {
  background: var(--ags-surface);
  border: 1px solid var(--ags-border);
  border-radius: var(--ags-radius-md);
  padding: var(--ags-space-md);
}

.ags-card h2 {
  margin: 0 0 var(--ags-space-xs);
  font-size: 1.05rem;
}

.ags-card p {
  margin: 0;
  color: var(--ags-muted);
  font-size: 0.94rem;
}

.ags-endpoints {
  background: var(--ags-surface);
  border: 1px solid var(--ags-border);
  border-radius: var(--ags-radius-md);
  padding: var(--ags-space-md);
  margin-bottom: var(--ags-space-lg);
}

.ags-endpoints h2 {
  margin: 0 0 var(--ags-space-sm);
  font-size: 1.15rem;
}

.ags-endpoint-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: grid;
  gap: var(--ags-space-xs);
}

.ags-endpoint-item {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: var(--ags-space-xs);
  padding: 0.65rem 0.75rem;
  border-radius: var(--ags-radius-sm);
  background: var(--ags-surface-alt);
}

.ags-code-inline {
  font-family: var(--ags-font-mono);
  font-size: 0.88rem;
  color: var(--ags-text);
}

.ags-code-block {
  margin: var(--ags-space-sm) 0 0;
  padding: var(--ags-space-md);
  border-radius: var(--ags-radius-sm);
  background: var(--ags-code-bg);
  color: var(--ags-code-text);
  font-family: var(--ags-font-mono);
  font-size: 0.84rem;
  overflow-x: auto;
  color-scheme: dark;
}

.ags-footer {
  border-top: 1px solid var(--ags-border);
  padding: var(--ags-space-md) 0 var(--ags-space-lg);
  color: var(--ags-muted);
  font-size: 0.88rem;
}

.ags-footer-inner {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: var(--ags-space-sm);
}

@media (max-width: 767px) {
  .ags-hero {
    padding: var(--ags-space-md);
  }
  .ags-main {
    padding: var(--ags-space-lg) 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  * {
    scroll-behavior: auto;
  }
}`;

export function computeStyleCspHash(css: string = LANDING_CSS): string {
  const digest = createHash("sha256").update(css, "utf8").digest("base64");
  return `sha256-${digest}`;
}

export interface LandingCsp {
  hash: string;
  headerValue: string;
}

export function buildLandingCsp(css: string = LANDING_CSS): LandingCsp {
  const hash = computeStyleCspHash(css);
  return {
    hash,
    headerValue: `default-src 'none'; style-src '${hash}'; img-src 'self' data:; frame-ancestors 'none'`,
  };
}
