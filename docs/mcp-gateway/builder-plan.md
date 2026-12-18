# Builder plan — mcp-gateway

Kit version: v0.5.0 | BA audit: PASS

## Phase 1 — Architecture & Plan Lock

Agents: planner, ags-advisor, advisor
Skills: ags-plan, ags-advise, ags-fable-thinking, ags-vibe, ags-context-engineering

- [ ] Lock scope from docs/mcp-gateway/srs/spec.md: 8 BR, 8 error codes
- [ ] Confirm 1 screen(s), 7 endpoint(s), 1 user story file(s) before coding

## Phase 2 — Frontend UX/UI

Agents: ui-ux-designer
Skills: ags-frontend-design, ags-ui-ux-pro-max, ags-ui-styling, ags-frontend-development, ags-page-builder, ags-react-best-practices, ags-tanstack, ags-preview

- [ ] Build screen main (docs/mcp-gateway/ascii-screen/main.md) with Loading/Empty/Error/Populated states; data-testid: ags-approvals-table, ags-approve-btn, ags-brand-mark, ags-conn-submit, ags-conn-url-input, ags-nav-sidebar, ags-overview-cards, ags-plan-badge, ags-theme-toggle

## Phase 3 — Backend API & DB

Agents: fullstack-developer
Skills: ags-backend-development, ags-databases, ags-better-auth, ags-mcp-builder, ags-devops, ags-deploy, ags-security

- [ ] Implement endpoint: `ags-conn-url-input` / `ags-conn-submit` `POST /api/v1/connections` `body.name`, `body.url`, `body.credential` `connections.name`, `connections.url`, `connections.sealed_credential` `BR-mcp-gateway-002`, `BR-mcp-gateway-004`, `E-mcp-gateway-002`, `E-mcp-gateway-004`, `E-mcp-gateway-006`, `E-mcp-gateway-007`
- [ ] Implement endpoint: `ags-approve-btn` (Tool Quarantine) `POST /api/v1/connections/{id}/tools/approve` `body.toolName`, `body.fingerprint` `catalog_tools.status`, `catalog_tools.fingerprint`, `audit_events.action` `BR-mcp-gateway-005`, `E-mcp-gateway-005`
- [ ] Implement endpoint: `ags-approve-btn` (Approval Decision) `POST /api/v1/approvals/{id}/decide` `body.decision`, `body.reason` `approvals.status`, `approvals.decided_at`, `audit_events.action` `BR-mcp-gateway-006`, `E-mcp-gateway-001`, `E-mcp-gateway-002`
- [ ] Implement endpoint: Skills Library Install `POST /api/v1/skills/library` `body.slug`, `body.version`, `body.manifestDigest` `skill_library.slug`, `skill_library.version`, `skill_library.digest` `BR-mcp-gateway-003`, `E-mcp-gateway-003`
- [ ] Implement endpoint: `ags-plan-badge` `GET /api/v1/capabilities` `data.auth.mode`, `data.plan.tier` `tenant_plans.tier` `BR-mcp-gateway-001`, `BR-mcp-gateway-007`
- [ ] Implement endpoint: `ags-overview-cards` `GET /api/v1/observability/overview` `data.totals`, `data.incidents` `audit_events.outcome`, `connections.status` `BR-mcp-gateway-008`, `E-mcp-gateway-001`
- [ ] Implement endpoint: `ags-approvals-table` `GET /api/v1/approvals` `data.items[].id`, `data.items[].fingerprint` `approvals.id`, `approvals.tool_fingerprint`, `approvals.status` `BR-mcp-gateway-006`, `E-mcp-gateway-001`
- [ ] Enforce business rules: BR-mcp-gateway-001, BR-mcp-gateway-002, BR-mcp-gateway-003, BR-mcp-gateway-004, BR-mcp-gateway-005, BR-mcp-gateway-006, BR-mcp-gateway-007, BR-mcp-gateway-008
- [ ] Return error codes: E-mcp-gateway-001, E-mcp-gateway-002, E-mcp-gateway-003, E-mcp-gateway-004, E-mcp-gateway-005, E-mcp-gateway-006, E-mcp-gateway-007, E-mcp-gateway-008

## Phase 4 — BDD Verification & Review

Agents: tester, code-reviewer, code-simplifier
Skills: ags-test, ags-verify, ags-web-testing, ags-agent-browser, ags-code-review, ags-review-pr, ags-skill-creator, ags-ship

- [ ] Automate docs/mcp-gateway/userstories/us-001.md: 8 Given/When/Then scenario(s) via E2E
- [ ] Run 7-layer deterministic gate (`ai-sdlc verify --target . --deep --review-brief`, plus `ai-sdlc mutate --strict` for critical logic) before independent review
- [ ] Review diff against srs/spec.md, api-map.md and the prototype before merge

## Phase 5 — Đóng gói & Dọn dẹp Tất định

Agents: devops, git-manager, code-reviewer
Skills: ags-dod, ags-verify, ags-ship

- [ ] Release session leases via `ai-sdlc lease release` and rotate stale handoffs via `ai-sdlc hygiene --rotate-handoffs`
- [ ] Run deterministic closeout gate (`ai-sdlc closeout --target . --json`, exit 0 = DONE, exit 2 = PARKED with open PR)

## Generated from

- docs/mcp-gateway/LAYERS.md
- docs/mcp-gateway/PLAN-10-WORKERS.md
- docs/mcp-gateway/TECH-SPEC.md
- docs/mcp-gateway/api/api-map.md
- docs/mcp-gateway/armor/armor-audit.json
- docs/mcp-gateway/armor/armor-audit.md
- docs/mcp-gateway/ascii-screen/_index.md
- docs/mcp-gateway/ascii-screen/main.md
- docs/mcp-gateway/diagrams/data-model.md
- docs/mcp-gateway/html-design/prototype.html
- docs/mcp-gateway/srs/spec.md
- docs/mcp-gateway/srs/user-flow.md
- docs/mcp-gateway/userstories/us-001.md
