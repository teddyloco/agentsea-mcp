---
type: api-map
feature: "mcp-gateway"
status: in-review
version: 1.0.0
owner: "@ags-ba"
updated: 2026-12-18
links:
  - "docs/mcp-gateway/srs/spec.md"
  - "docs/mcp-gateway/ascii-screen/main.md"
changelog:
  - "2026-12-18 | /api-map | Khóa ánh xạ 3 tầng UI <-> API <-> SQLite cho AgentSea MCP Gateway"
---

# Ma Trận Ánh Xạ 3 Tầng (`UI <-> API <-> DB`) — AgentSea MCP Gateway

## 1. Bảng Ánh xạ Chiều Gửi lên & Ghi dữ liệu

| Phần tử UI (`data-testid`) | Endpoint & Method | JSON Payload | Cột CSDL (`table.column`) | Quy tắc & Mã lỗi |
|---|---|---|---|---|
| `ags-conn-url-input` / `ags-conn-submit` | `POST /api/v1/connections` | `body.name`, `body.url`, `body.credential` | `connections.name`, `connections.url`, `connections.sealed_credential` | `BR-mcp-gateway-002`, `BR-mcp-gateway-004`, `E-mcp-gateway-002`, `E-mcp-gateway-004`, `E-mcp-gateway-006`, `E-mcp-gateway-007` |
| `ags-approve-btn` (Tool Quarantine) | `POST /api/v1/connections/{id}/tools/approve` | `body.toolName`, `body.fingerprint` | `catalog_tools.status`, `catalog_tools.fingerprint`, `audit_events.action` | `BR-mcp-gateway-005`, `E-mcp-gateway-005` |
| `ags-approve-btn` (Approval Decision) | `POST /api/v1/approvals/{id}/decide` | `body.decision`, `body.reason` | `approvals.status`, `approvals.decided_at`, `audit_events.action` | `BR-mcp-gateway-006`, `E-mcp-gateway-001`, `E-mcp-gateway-002` |
| Skills Library Install | `POST /api/v1/skills/library` | `body.slug`, `body.version`, `body.manifestDigest` | `skill_library.slug`, `skill_library.version`, `skill_library.digest` | `BR-mcp-gateway-003`, `E-mcp-gateway-003` |
| MCP Streamable HTTP Call | `POST /mcp` | `body.method`, `body.params` | `rate_limits.count`, `audit_events.outcome`, `local_traces.spans_json` | `BR-mcp-gateway-001`, `BR-mcp-gateway-007`, `E-mcp-gateway-001`, `E-mcp-gateway-006`, `E-mcp-gateway-007`, `E-mcp-gateway-008` |

## 2. Bảng Ánh xạ Chiều Trả về (DB -> API Response -> UI)

| Phần tử UI (`data-testid`) | Endpoint & Method | JSON Response Path | Cột CSDL (`table.column`) | Quy tắc & Mã lỗi |
|---|---|---|---|---|
| `ags-plan-badge` | `GET /api/v1/capabilities` | `data.auth.mode`, `data.plan.tier` | `tenant_plans.tier` | `BR-mcp-gateway-001`, `BR-mcp-gateway-007` |
| `ags-overview-cards` | `GET /api/v1/observability/overview` | `data.totals`, `data.incidents` | `audit_events.outcome`, `connections.status` | `BR-mcp-gateway-008`, `E-mcp-gateway-001` |
| `ags-overview-cards` (Shield) | `GET /api/v1/shield/quota` | `data.pools[]`, `data.readyCount` | `none (read-only proxy to AGS_SHIELD_URL)` | `FR-mcp-gateway-006` |
| `ags-approvals-table` | `GET /api/v1/approvals` | `data.items[].id`, `data.items[].fingerprint` | `approvals.id`, `approvals.tool_fingerprint`, `approvals.status` | `BR-mcp-gateway-006`, `E-mcp-gateway-001` |
