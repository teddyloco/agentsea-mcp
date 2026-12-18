# Màn Hình Chính — AgentSea MCP Console (`/console`)

## Phần 1: Sơ đồ ASCII & Trạng thái Hiển thị

- **4 trạng thái UI bắt buộc:**
  - `Loading`: Khung skeleton cho thẻ trạng thái Gateway, danh sách kết nối và bảng phê duyệt.
  - `Empty`: Gợi ý dán `claude mcp add --transport http agentsea https://mcp.agentsea.space/mcp` và nút thêm kết nối đầu tiên.
  - `Error`: Thanh cảnh báo tiếng Việt gắn mã lỗi (`E-mcp-gateway-001`..`E-mcp-gateway-008`) kèm nút thử lại.
  - `Populated`: Hiển thị đầy đủ trạng thái sống, số kết nối, danh sách tool bị cách ly, hàng đợi phê duyệt, kho skill và hạn mức `ags-gateway-shield`.
- **3 mốc Responsive:** `Desktop >=1280px` (sidebar trái 240px + lưới 2 cột), `Tablet 768-1279px` (sidebar rút gọn + lưới 1 cột), `Mobile <768px` (menu ngăn kéo + thẻ xếp dọc).

```text
+-----------------------------------------------------------------------------+
| [1] AS AgentSea MCP Console   [2] Mode: Personal/Hosted   [3] VI/EN | Theme |
+-------------------+---------------------------------------------------------+
| [4] Nav           | [5] Overview Cards: Health | Connections | Shield Quota |
| - Overview        |---------------------------------------------------------+
| - Connections     | [6] Add Connection Form (URL + Credential)  [7] Submit  |
| - Skills & Kits   |---------------------------------------------------------+
| - Approvals       | [8] Quarantined Tools & Pending Approvals Table         |
| - Audit & Traces  |     [9] Approve Fingerprint / Decide Action             |
+-------------------+---------------------------------------------------------+
```

## Phần 2: Bảng Đặc tả 4 Cột (Element Specification)

| # | Thành phần | Kiểu | Quy tắc Hiển thị, Ràng buộc & Xử lý Sự kiện |
|---|---|---|---|
| 1 | Biểu trưng AgentSea `data-testid="ags-brand-mark"` | Badge | Hiển thị chữ `AS` + `AgentSea MCP Console` dùng token `--ags-*` (`BR-mcp-gateway-008`). |
| 2 | Nhãn chế độ & gói `data-testid="ags-plan-badge"` | Pill | Đọc từ `GET /api/v1/capabilities` hiển thị `Personal` hoặc `Hosted (Free/Pro/Team)` (`BR-mcp-gateway-001`, `BR-mcp-gateway-007`). |
| 3 | Nút đổi ngôn ngữ & giao diện `data-testid="ags-theme-toggle"` | Button | Chuyển `light`/`dark`/`system` và `VI`/`EN` không tải tài nguyên ngoài (`BR-mcp-gateway-008`). |
| 4 | Thanh điều hướng `data-testid="ags-nav-sidebar"` | Nav | Deep-link giữa Overview, Connections, Skills, Approvals, Audit (`FR-mcp-gateway-008`). |
| 5 | Khối tổng quan & Shield Quota `data-testid="ags-overview-cards"` | CardGrid | Gọi `GET /api/v1/observability/overview` và `GET /api/v1/shield/quota`; xử lý `Loading`/`Empty`/`Error` (`FR-mcp-gateway-006`). |
| 6 | Ô nhập URL & bí mật kết nối `data-testid="ags-conn-url-input"` | Form | Bắt buộc HTTPS công khai; bí mật gửi một lần rồi niêm phong AES-256-GCM, không hiển thị lại (`BR-mcp-gateway-004`). |
| 7 | Nút lưu kết nối `data-testid="ags-conn-submit"` | Button | Gửi `POST /api/v1/connections` kèm CSRF token; lỗi trả `E-mcp-gateway-002`, `E-mcp-gateway-004`, `E-mcp-gateway-006`, `E-mcp-gateway-007`. |
| 8 | Bảng công cụ cách ly & phê duyệt `data-testid="ags-approvals-table"` | Table | Liệt kê tool `quarantined` và phiếu `approval_required` từ `GET /api/v1/approvals` (`BR-mcp-gateway-005`, `BR-mcp-gateway-006`). |
| 9 | Nút duyệt vân tay / phê duyệt `data-testid="ags-approve-btn"` | Button | Gửi `POST /api/v1/approvals/{id}/decide` hoặc `POST /api/v1/connections/{id}/tools/approve` kèm `fingerprint`; lỗi trả `E-mcp-gateway-001`, `E-mcp-gateway-003`, `E-mcp-gateway-005`, `E-mcp-gateway-008`. |
