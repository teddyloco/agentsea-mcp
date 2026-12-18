---
type: data-model
feature: "mcp-gateway"
status: in-review
version: 1.0.0
owner: "@ags-ba"
updated: 2026-12-18
links:
  - "docs/mcp-gateway/srs/spec.md"
  - "docs/mcp-gateway/TECH-SPEC.md"
  - "docs/mcp-gateway/api/api-map.md"
changelog:
  - "2026-12-18 | /data-model | Hoàn thiện mô hình dữ liệu SQLite WAL đa tenant + checklist DB-1..DB-5, SC-1..SC-6 và DA-1..DA-5"
---

# Hồ Sơ Mô Hình Dữ Liệu & Từ Điển Cột — AgentSea MCP Gateway (`mcp-gateway`)

## 1. Sơ đồ Liên kết Thực thể Tổng thể (erDiagram)

```mermaid
erDiagram
  tenants ||--o{ vault_secrets : owns
  tenants ||--o{ skills : owns
  skills ||--o{ skill_versions : keeps
  skills ||--o{ skill_leases : grants
  tenants ||--o{ upstream_connections : owns
  vault_secrets ||--o{ upstream_connections : secures
  upstream_connections ||--o{ catalog_tools : exposes
  tenants ||--o{ policy_rules : defines
  tenants ||--o{ approvals : tracks
  tenants ||--o{ jobs : schedules
  tenants ||--o{ webhook_subscriptions : registers
  vault_secrets ||--o{ webhook_subscriptions : signs
  tenants ||--o{ webhook_outbox : queues
  tenants ||--o{ artifacts : stores
  tenants ||--o{ audit_events : logs
  tenants ||--o{ trace_spans : traces
  tenants ||--o{ quota_usage : meters
  tenants ||--o{ attention_items : alerts
  tenants ||--o{ idempotency_keys : deduplicates
```

## 2. Danh mục Bảng Dữ liệu & Quan hệ Khóa ngoại

| Mã ID | Bảng SQLite (`STRICT`) | Khóa chính | Khóa ngoại | Mục đích |
|---|---|---|---|---|
| `ERD-mcp-gateway-001` | `tenants` | `id` | — | Quản lý tenant (`personal` ở Mode A hoặc OAuth tenant ở Mode B) và gói `free`/`pro`/`team`. |
| `ERD-mcp-gateway-002` | `vault_secrets` | `(tenant_id, id)` | `tenant_id -> tenants(id)` | Lưu bí mật AES-256-GCM kèm `key_id` xoay vòng, ràng buộc AAD theo `(tenant_id, id)`. |
| `ERD-mcp-gateway-003` | `skills`, `skill_versions`, `skill_leases` | `(tenant_id, id)` | `tenant_id`, `skill_id` | Kho skill nội bộ + cá nhân (rollback 3 phiên bản) và lease Paid Skill Kit TTL 900s. |
| `ERD-mcp-gateway-004` | `upstream_connections`, `catalog_tools` | `(tenant_id, id)` | `tenant_id`, `secret_id`, `connection_id` | Kết nối MCP upstream và danh mục tool kèm vân tay SHA-256 + trạng thái `quarantined`/`approved`/`blocked`. |
| `ERD-mcp-gateway-005` | `policy_rules`, `approvals`, `quota_usage` | `(tenant_id, id)` / `(tenant_id, day)` | `tenant_id -> tenants(id)` | Chính sách allow/deny/approval, phê duyệt dùng một lần chống replay + SoD (`requester <> approver`), đồng hồ hạn mức gói. |
| `ERD-mcp-gateway-006` | `jobs`, `webhook_subscriptions`, `webhook_outbox`, `idempotency_keys` | `(tenant_id, id)` / `(tenant_id, subject, key)` | `tenant_id`, `secret_id` | Durable jobs có lease + fencing token, outbox webhook ký HMAC-SHA256, khóa chống gọi trùng. |
| `ERD-mcp-gateway-007` | `artifacts`, `audit_events`, `trace_spans`, `attention_items` | `(tenant_id, id)` | `tenant_id -> tenants(id)` | Metadata tệp Artifact (byte lưu ngoài đĩa), nhật ký kiểm toán 90 ngày, trace waterfall 7 ngày, hộp thư cảnh báo. |

## 3. Chiến lược Đánh chỉ mục & Toàn vẹn

- `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `PRAGMA synchronous = FULL` áp dụng trên mọi kết nối SQLite.
- Toàn bộ bảng dùng `STRICT` table của SQLite ≥ 3.37 và ràng buộc `CHECK(json_valid(...))` cho mọi cột JSON.
- Chỉ mục chính:
  - `idx_jobs_ready ON jobs(status, available_at, lease_until)`
  - `idx_outbox_ready ON webhook_outbox(status, available_at)`
  - `idx_audit_lookup ON audit_events(tenant_id, at)`
  - `idx_trace_lookup ON trace_spans(tenant_id, trace_id)`
  - `idx_approval_lookup ON approvals(tenant_id, status, expires_at)`
  - `idx_attention_lookup ON attention_items(tenant_id, status, updated_at)`
  - `idx_skill_versions_lookup ON skill_versions(tenant_id, skill_id, version_num DESC)`

## 4. Quy tắc Lưu trữ Lịch sử, Xóa mềm & Bảo mật

- **Append-only (không bao giờ xóa bằng API):** `audit_events` (lưu 30/90/180 ngày theo gói, chỉ dọn bằng tác vụ retention định kỳ).
- **Xóa mềm / giữ trạng thái vòng đời:** `approvals` (`consumed`/`denied`), `jobs` (`cancelled`/`failed`/`succeeded`), `catalog_tools` (`blocked`/`quarantined`), `skill_versions` (giữ tối đa 3 bản mới nhất).
- **Xóa cứng theo yêu cầu chủ sở hữu:** `vault_secrets`, `upstream_connections`, `webhook_subscriptions`, `artifacts` (xóa đồng thời tệp byte trên FS), `skills` cá nhân.
- **Bảo mật:** Mọi truy vấn đọc/ghi bắt buộc lọc theo `tenant_id` lấy từ `Principal` đã xác thực; trả `404` khi truy cập chéo tenant (`E-mcp-gateway-001` / `E-mcp-gateway-003`).

## 5. Checklist nền database (`DB-1..DB-5`)

- [x] **DB-1** Mọi bảng nghiệp vụ (`vault_secrets`, `skills`, `skill_versions`, `skill_leases`, `upstream_connections`, `catalog_tools`, `policy_rules`, `approvals`, `jobs`, `webhook_subscriptions`, `webhook_outbox`, `artifacts`, `audit_events`, `trace_spans`, `quota_usage`, `attention_items`, `idempotency_keys`) đều có cột `tenant_id` làm thành phần đầu tiên của khóa chính phức hợp `(tenant_id, id)`. Bảng ngoại lệ duy nhất: `tenants` (bảng gốc định danh tenant bằng cột `id`).
- [x] **DB-2** Mọi bảng lưu mốc thời gian UTC Unix millisecond (`created_at`, `updated_at` kiểu `INTEGER NOT NULL` chuẩn SQLite WAL thay thế `TIMESTAMPTZ` do dùng `node:sqlite` nhúng không phụ thuộc Postgres) và lưu chủ thể tạo (`created_by` / `subject`) cho các thực thể có tác nhân khởi tạo.
- [x] **DB-3** Đã phân định rõ chiến lược xóa cho từng nhóm bảng tại mục 4: append-only (`audit_events`, `trace_spans`), vòng đời không xóa cứng (`approvals`, `jobs`, `catalog_tools`), rollback 3 bản (`skill_versions`), và xóa cứng có dọn rác tài nguyên kèm theo (`vault_secrets`, `upstream_connections`, `webhook_subscriptions`, `artifacts`).
- [x] **DB-4** Migration đánh số tăng dần (`PRAGMA user_version`), chỉ thêm cột/bảng tương thích ngược (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ADD COLUMN`) và kiểm thử chạy lặp idempotent trong `w01-schema.test.ts`.
- [x] **DB-5** Dữ liệu nhạy cảm (credential upstream & webhook secret) được niêm phong AES-256-GCM xoay khóa kèm AAD ràng buộc `(tenant_id, secret_id)`; mọi thao tác ghi/chạy quan trọng dùng `idempotency_keys`; cô lập đa worker bằng worktree + DB `:memory:` / file SQLite tách biệt cho từng worker và từng suite test (không đụng sổ cái tiền tệ trực tiếp).

## 6. Checklist quy mô (`SC-1..SC-6`)

- [x] **SC-1** Cache: JWKS OAuth 2.1 và chỉ mục BM25 in-memory được gán khóa theo `(tenant_id, catalog_revision)` với TTL 300s (JWKS có cooldown chống stampede khi gặp `kid` lạ), tự động vô hiệu khi đồng bộ upstream/cập nhật skill hoặc đổi policy revision; cache âm cho `kid` không tồn tại TTL 60s.
- [x] **SC-2** Việc nền: Đồng bộ danh mục upstream (`mcp_refresh_catalog`), chạy skill bất đồng bộ và gửi webhook đi qua `jobs` và `webhook_outbox` trong SQLite với cơ chế lease 120s + fencing token, backoff thử lại có trần, đánh dấu `failed` và đẩy mục cảnh báo vào `attention_items` (dead-letter).
- [x] **SC-3** Idempotency: Mọi `POST` thực thi và tạo job chấp nhận `Idempotency-Key` lưu tại `idempotency_keys(tenant_id, subject, key)` kèm `request_hash`; tái sử dụng cùng khóa khác thân trả `409`; timeout gọi upstream đánh dấu trạng thái không rõ, không tự retry mù các thao tác có tác dụng phụ.
- [x] **SC-4** Giới hạn tốc độ: `quota_usage` và bộ giới hạn SQLite áp trần theo `(tenant_id, plan)` cho `free`/`pro`/`team` (lượt gọi/ngày reset 00:00 UTC, số kết nối, job đồng thời), trả `429` (`E-mcp-gateway-007`) kèm header `Retry-After` và nhả tải sớm ở tầng HTTP body limit (`4 MiB` MCP / `64 KiB` REST, `E-mcp-gateway-006`).
- [x] **SC-5** Nhất quán dữ liệu: Dùng `BEGIN IMMEDIATE` + câu `UPDATE ... WHERE status='approved' AND consumed_at IS NULL AND expires_at > ?` cho tiêu thụ phê duyệt dùng một lần, khóa lạc quan `revision` cho cấu hình quyết định, và fencing token `lease_token` cho job; tuyệt đối không giữ giao dịch SQLite mở xuyên qua lời gọi mạng HTTP/upstream.
- [x] **SC-6** Sao lưu và khôi phục: Ở Mode B mục tiêu RPO ≤ 15 phút và RTO ≤ 30 phút bằng SQLite Online Backup API (`VACUUM INTO` snapshot định kỳ sang volume dự phòng kèm kiểm thử khôi phục định kỳ và kiểm `PRAGMA integrity_check`); ở Mode A dữ liệu gọn trong một tệp `./data/gateway.db` kèm thư mục artifacts dễ sao lưu trực tiếp.

## 7. Checklist 7 tầng dữ liệu & AI-Agent (`DA-1..DA-5`)

- [x] **DA-1 (Tách OLTP/OLAP & Branching):** Động cơ OLTP là `node:sqlite` WAL cô lập per-deployment; mỗi worker W01..W10 chạy test trên SQLite `:memory:` hoặc tệp tạm riêng biệt không tranh chấp; chưa có kho OLAP >1TB ở v1.0 (không áp dụng DuckDB OLAP ở v1.0, chỉ xuất CSV/JSON qua `diagnostics/v1`).
- [x] **DA-2 (Ingest & Shadow Data Ops):** Không áp dụng pipeline crawl web/dlt — dữ liệu nạp vào thuần từ API quản trị và giao thức MCP Streamable HTTP chính thức.
- [x] **DA-3 (Semantic Layer & BI-as-Code):** Không áp dụng Power BI/TMDL — chỉ số usage 31 ngày được tổng hợp tất định trong SQLite (`diagnostics/v1`) phân biệt rõ `null` (chưa có dữ liệu) với `0`.
- [x] **DA-4 (Chống ảo giác & Vòng duyệt hành động):** AI Agent đọc trạng thái qua các công cụ chỉ-đọc có schema cố định (`shield_quota_status`, `audit_list`, `metrics_get`); mọi lệnh gọi công cụ có tác dụng phụ hoặc sửa đổi cấu hình bắt buộc qua chính sách `approval_required` và Separation of Duties (`BR-mcp-gateway-002`, `BR-mcp-gateway-006`).
- [x] **DA-5 (Dual-Access & Read-Only MCP):** Không dán mật khẩu/khóa vault vào prompt/log; bí mật chỉ giải mã tức thời trong bộ nhớ tại thời điểm ký/gửi egress đã qua bộ lọc SSRF (`BR-mcp-gateway-004`).

## 8. Câu hỏi mở (`OQ-*`)
- Đã đóng toàn bộ câu hỏi mở cho tầng dữ liệu; không còn `OQ-*` đang mở.
