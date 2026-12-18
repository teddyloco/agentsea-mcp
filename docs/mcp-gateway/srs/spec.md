---
type: srs
feature: "mcp-gateway"
status: in-review
version: 1.0.0
owner: "@ags-ba"
updated: 2026-12-18
links:
  - "docs/mcp-gateway/srs/user-flow.md"
  - "docs/mcp-gateway/api/api-map.md"
  - "docs/mcp-gateway/userstories/us-001.md"
changelog:
  - "2026-12-18 | /srs | Hoàn thiện SRS Dual-Mode Open-Core cho AgentSea MCP Gateway (mcp.agentsea.space)"
---

# Đặc Tả Yêu Cầu Phần Mềm (SRS) — AgentSea MCP Gateway (`mcp.agentsea.space`)

## 1. Tổng quan & Phạm vi Dual-Mode Open-Core

- **Mode A (Personal / Solo Self-Host, Miễn phí Apache-2.0):** Triển khai trong 60 giây bằng Docker/Node với `AUTH_MODE=personal` (dùng `PERSONAL_ACCESS_TOKEN` băm SHA-256) hoặc `AUTH_MODE=disabled` (chỉ hợp lệ trên loopback `127.0.0.1`), không cần dựng máy chủ OAuth ngoài.
- **Mode B (Hosted Multi-User & Thương mại tại `https://mcp.agentsea.space`):** Xác thực OAuth 2.1 JWKS (`AUTH_MODE=required`), cô lập dữ liệu theo `owner_subject`, áp hạn mức theo gói (`free` / `pro` / `team`) và cấp quyền động Paid Skill Kits (`KIT_SKILLS_ENABLED`, làm mới lease mỗi 900 giây).
- **Cố ý chưa làm trong v1.0:** Không chạy tiến trình `stdio` cục bộ trên máy chủ trung tâm; không chuyển tiếp token người gọi sang upstream; không chứa thương hiệu bên thứ ba.
- **Tuyệt đối không được xảy ra:** Rò rỉ credential mã hóa, truy cập chéo tenant, token agent tự duyệt lệnh ghi, bỏ qua kiểm dịch tool bị sửa đổi (rug-pull), gọi mạng nội bộ qua SSRF.

## 2. Yêu cầu Chức năng (`FR-mcp-gateway-001..008`)

| Mã ID | Tham chiếu Nguồn | Nội dung Đặc tả | Điều kiện / Ràng buộc | Ưu tiên |
|---|---|---|---|---|
| `FR-mcp-gateway-001` | `UR-mcp-gateway-001` | Điểm cuối Streamable HTTP `POST /mcp` hỗ trợ JSON-RPC 2.0, xác thực tiêu đề `Mcp-Method`/`Mcp-Name`, giới hạn thân `4 MiB`, và phục vụ discovery công khai `/`, `/healthz`, `/llms.txt`, `/api/v1/capabilities`. | Thiếu hoặc sai token trả `E-mcp-gateway-001`; thân vượt 4 MiB trả `E-mcp-gateway-006`. | `P0` |
| `FR-mcp-gateway-002` | `UR-mcp-gateway-001` | Xác thực Dual-Mode (`personal`, `required` OAuth 2.1 JWKS, `optional`, `disabled` chỉ loopback) kèm Service Principals và tách biệt nhiệm vụ. | Token giữ cả `mcp:manage` và `mcp:invoke` bị chặn ghi với `E-mcp-gateway-002`. | `P0` |
| `FR-mcp-gateway-003` | `UR-mcp-gateway-001` | Skills over MCP (`skills/list`, `skills/get`, `resources/read` kiểm chứng SHA-256) kèm 3 công cụ tương thích, thư viện cá nhân rollback 3 bản và kiểm quyền Paid Kit lease mỗi 900 giây. | Thiếu quyền `skills:read` hoặc lease hết hạn trả `E-mcp-gateway-003`. | `P0` |
| `FR-mcp-gateway-004` | `UR-mcp-gateway-001` | MCP over MCP Federation: quản lý kết nối upstream, niêm phong bí mật AES-256-GCM xoay khóa, fetch chống SSRF, vân tay SHA-256 tự động cách ly tool thay đổi, 6 meta-tool và 3 hồ sơ lộ diện (`on_demand`/`hybrid`/`direct`). | Địa chỉ nội bộ bị chặn `E-mcp-gateway-004`; lệch vân tay trả `E-mcp-gateway-005`. | `P0` |
| `FR-mcp-gateway-005` | `UR-mcp-gateway-001` | Bộ chính sách, phê duyệt dùng một lần (`approval_required`), kiểm định JSON Schema chống ReDoS và giới hạn tần suất SQLite theo gói (`free`/`pro`/`team`). | Quá hạn mức trả `E-mcp-gateway-007`; sai schema/ReDoS trả `E-mcp-gateway-008`. | `P0` |
| `FR-mcp-gateway-006` | `UR-mcp-gateway-001` | Khám phá hợp nhất BM25, lớp quyết định xác định (`capabilities_search`, `decisions_route`, `decisions_test`, `decisions_get_config`) và cầu đọc hạn mức `shield_quota_status` nối `ags-gateway-shield`. | Chỉ xếp hạng công cụ người gọi đủ quyền và chưa bị cách ly. | `P1` |
| `FR-mcp-gateway-007` | `UR-mcp-gateway-001` | Durable Jobs (lease 120s, idempotencyKey), MCP Events Webhooks ký Standard Webhooks HMAC-SHA256 và FS Artifact Gateway dùng `Artifact-Intent` kèm kiểm nội dung. | Tệp thực thi hoặc markup chủ động bị từ chối/cách ly. | `P1` |
| `FR-mcp-gateway-008` | `UR-mcp-gateway-001` | Hybrid Observability (`diagnostics/v1`: Audit 90 ngày, Trace Waterfall 7 ngày, Usage 31 ngày, Attention Inbox, xuất CSV chống công thức) và Web Console Preact tại `/console` đóng gói tĩnh không CDN. | Phiên Console dùng cookie `HttpOnly`+`SameSite=Strict` + CSRF bộ nhớ trang; cấm token chứa `mcp:invoke`. | `P0` |

## 3. Quy tắc Nghiệp vụ & Chính sách (`BR-mcp-gateway-001..008`, `@policy`)

| Mã ID | Tham chiếu Nguồn | Quy tắc Nghiệp vụ & `@policy` | Kiểm chứng | Ưu tiên |
|---|---|---|---|---|
| `BR-mcp-gateway-001` | `FR-mcp-gateway-002` | `@policy auth.dual_mode`: Ở chế độ `disabled` bắt buộc host là `127.0.0.1` hoặc `::1`; ở chế độ `personal` xác minh bằng so sánh constant-time SHA-256 của `PERSONAL_ACCESS_TOKEN`; ở chế độ `required` xác minh chữ ký JWKS, khớp tuyệt đối `iss` và `aud`. | `w01-auth.test.ts` | `P0` |
| `BR-mcp-gateway-002` | `FR-mcp-gateway-002` | `@policy auth.separation_of_duties`: Mọi thao tác ghi (`POST`/`PATCH`/`DELETE`) trên `/api/v1/*` phải từ chối bằng HTTP `403` (`E-mcp-gateway-002`) nếu token đồng thời giữ `mcp:manage` và `mcp:invoke`. | `w06-governance.test.ts` | `P0` |
| `BR-mcp-gateway-003` | `FR-mcp-gateway-003` | `@policy skills.digest_and_lease`: Mọi lượt đọc skill bắt buộc khớp SHA-256 manifest; Paid Kit lease có TTL `900s` và thu hồi ngay khi hết quyền (`E-mcp-gateway-003`). | `w04-skills.test.ts` | `P0` |
| `BR-mcp-gateway-004` | `FR-mcp-gateway-004` | `@policy security.ssrf_and_vault`: Toàn bộ credential upstream lưu dưới dạng AES-256-GCM kèm `keyId`; mọi egress fetch bắt buộc HTTPS (trừ cờ dev loopback) và chặn tuyệt đối RFC1918, loopback, link-local, `169.254.169.254`, self-host (`E-mcp-gateway-004`). | `w02-security.test.ts` | `P0` |
| `BR-mcp-gateway-005` | `FR-mcp-gateway-004` | `@policy federation.quarantine`: Bất kỳ thay đổi tên/mô tả/schema/chú thích nào từ upstream làm đổi vân tay SHA-256 tự động chuyển tool sang `quarantined` và yêu cầu phê duyệt khớp chính xác `fingerprint` mới (`E-mcp-gateway-005`). | `w05-federation.test.ts` | `P0` |
| `BR-mcp-gateway-006` | `FR-mcp-gateway-005` | `@policy governance.single_use_approval`: Mọi tool không chỉ-đọc trả `approval_required`; mỗi mã phê duyệt chỉ dùng 1 lần duy nhất cho đúng cặp `(tool_fingerprint, args_digest)` và tiêu thụ ngay lúc khởi chạy. | `w06-governance.test.ts` | `P0` |
| `BR-mcp-gateway-007` | `FR-mcp-gateway-005` | `@policy quotas.tiered_limits`: Hạn mức mặc định theo gói — `free` (10 kết nối, 1.000 lượt gọi/ngày, 30 ngày audit), `pro` (50 kết nối, 10.000 lượt gọi/ngày, 90 ngày audit), `team` (200 kết nối, 50.000 lượt gọi/ngày, 180 ngày audit); vượt ngưỡng trả `429` (`E-mcp-gateway-007`). | `w06-governance.test.ts` | `P0` |
| `BR-mcp-gateway-008` | `FR-mcp-gateway-008` | `@policy console.strict_csp`: Mọi tài sản `/console` đóng gói tĩnh nội bộ (0 CDN ngoài, token `--ags-*`, logo `AS`), header `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, session cookie `HttpOnly; SameSite=Strict`. | `w10-console.test.ts` | `P0` |

## 4. Ma trận Mã Lỗi (`E-mcp-gateway-001..008`)

| Mã ID | HTTP / JSON-RPC | Điều kiện Kích hoạt | Thông báo Tiếng Việt (UI) | Hành động Khôi phục |
|---|---|---|---|---|
| `E-mcp-gateway-001` | `401 invalid_token` | Thiếu token, token sai chữ ký hoặc hết hạn | Phiên đăng nhập không hợp lệ hoặc đã hết hạn. | Đăng nhập lại qua OAuth hoặc cập nhật Personal Access Token. |
| `E-mcp-gateway-002` | `403 separation_of_duties` | Token quản trị đồng thời mang quyền `mcp:invoke` thực hiện ghi | Token tác tử không được phép thay đổi cấu hình hoặc phê duyệt. | Dùng token quản trị chỉ có `mcp:manage` trên Console. |
| `E-mcp-gateway-003` | `403 insufficient_scope` | Thiếu scope yêu cầu hoặc Paid Kit lease hết hạn/bị thu hồi | Tài khoản chưa đủ quyền truy cập skill hoặc tính năng này. | Cấp lại scope tương ứng hoặc gia hạn gói Skill Kit. |
| `E-mcp-gateway-004` | `400 ssrf_blocked` | URL upstream/webhook trỏ vào mạng nội bộ, loopback hoặc metadata | Địa chỉ kết nối thuộc mạng nội bộ không được phép truy cập. | Nhập URL HTTPS công khai hợp lệ của máy chủ MCP. |
| `E-mcp-gateway-005` | `409 fingerprint_mismatch` | Tool đã thay đổi schema sau thời điểm xem xét hoặc đang cách ly | Định nghĩa công cụ đã thay đổi và đang được cách ly bảo vệ. | Tải lại bản so sánh schema mới và xác nhận vân tay mới. |
| `E-mcp-gateway-006` | `413 payload_too_large` | Thân yêu cầu MCP vượt `4 MiB` hoặc REST vượt `64 KiB` | Kích thước dữ liệu gửi lên vượt giới hạn cho phép của cổng. | Giảm kích thước payload hoặc dùng cổng Artifact Gateway. |
| `E-mcp-gateway-007` | `429 rate_limited` | Vượt trần lượt gọi phút/ngày hoặc số kết nối theo gói | Đã chạm giới hạn tần suất của gói hiện tại. | Chờ hết `Retry-After` giây hoặc nâng cấp hạn mức gói. |
| `E-mcp-gateway-008` | `400 schema_unsupported` | Đối số sai JSON Schema hoặc mẫu regex có rủi ro ReDoS | Tham số đầu vào sai định dạng hoặc biểu thức vượt ngưỡng an toàn. | Sửa tham số theo trường JSON Pointer trả về hoặc đơn giản hóa schema. |

## 5. Yêu cầu Phi chức năng (`NFR-mcp-gateway-001..003`)

| Mã ID | Nhóm | Ngưỡng đo được | Cách đo |
|---|---|---|---|
| `NFR-mcp-gateway-001` | Hiệu năng | Độ trễ p95 nội bộ cho `/healthz`, `/api/v1/capabilities`, `mcp_search_tools` <= `50ms` trên SQLite cục bộ | Benchmark Vitest + smoke test |
| `NFR-mcp-gateway-002` | Bảo mật | 0 secret trong log/audit/response; giết 3/3 security mutants (tenant isolation, approval replay, quarantine bypass) | `pnpm test:security-mutants` + `ai-sdlc armor-audit` |
| `NFR-mcp-gateway-003` | Khả năng chạy độc lập | Cài mới & khởi chạy Mode A cá nhân trong <= `60s` bằng 1 lệnh `docker compose up` hoặc `pnpm start` | Smoke test Docker/Node |

## 6. Câu hỏi Mở (`OQ-*`)
- Đã đóng toàn bộ câu hỏi mở: tên miền đích `https://mcp.agentsea.space`, mô hình Dual-Mode Open-Core Apache-2.0, phối hợp song song `ags-gateway-shield`. Không còn `OQ-*` đang mở.
