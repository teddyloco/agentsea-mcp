---
type: user-flow
feature: "mcp-gateway"
status: in-review
version: 1.0.0
owner: "@ags-ba"
updated: 2026-12-18
links:
  - "docs/mcp-gateway/srs/spec.md"
  - "docs/mcp-gateway/ascii-screen/main.md"
changelog:
  - "2026-12-18 | /user-flow | Hoàn thiện luồng điều hướng Console & MCP Gateway"
---

# Sơ Đồ Luồng Di Chuyển — AgentSea MCP Gateway (`mcp.agentsea.space`)

## 1. Tổng quan Điểm vào & Điểm kết thúc

| Mã ID | Tham chiếu | Mô tả | Điều kiện | Ưu tiên |
|---|---|---|---|---|
| `UFL-mcp-gateway-001` | `FR-mcp-gateway-001` | Luồng truy cập Landing/Console -> Xác thực Dual-Mode -> Quản trị kết nối/Skills/Phê duyệt/Observability -> Hoàn tất an toàn. | Kiểm tra đủ `BR-mcp-gateway-001`..`BR-mcp-gateway-008` và phủ mọi mã lỗi `E-mcp-gateway-001`..`E-mcp-gateway-008`. | `P0` |

## 2. Sơ đồ Luồng Màn hình (Pele Flowchart)

```pele
flowchart TD
  Entry([Entry: Truy cap mcp.agentsea.space]) --> S1[Man hinh Dang nhap Console]
  S1 -->|BR-mcp-gateway-001 xac thuc hop le| S2[Tong quan Gateway va Shield Quota]
  S1 -->|E-mcp-gateway-001| Err1[Loi phien dang nhap]
  Err1 --> S1
  S2 -->|BR-mcp-gateway-004 them ket noi MCP| S3[Quan ly Ket noi va Cach ly Tool]
  S2 -->|BR-mcp-gateway-003 xem kho skill| S4[Thu vien Skill va Paid Kits]
  S2 -->|BR-mcp-gateway-006 duyet lenh ghi| S5[Hang doi Phe duyet va Audit]
  S3 -->|E-mcp-gateway-004| Err2[Chan dia chi SSRF noi bo]
  S3 -->|E-mcp-gateway-005| Err3[Canh bao tool bi cach ly]
  S3 -->|E-mcp-gateway-002| Err4[Chan tach biet nhiem vu]
  S4 -->|E-mcp-gateway-003| Err5[Thieu quyen hoac het lease kit]
  S5 -->|E-mcp-gateway-006| Err6[Payload vuot gioi han]
  S5 -->|E-mcp-gateway-007| Err7[Vuot han muc goi]
  S5 -->|E-mcp-gateway-008| Err8[Loi schema hoac ReDoS]
  Err2 --> S3
  Err3 --> S3
  Err4 --> S2
  Err5 --> S4
  Err6 --> S5
  Err7 --> S5
  Err8 --> S5
  S3 -->|BR-mcp-gateway-005 duyet van tay| Done([Exit: Da cap nhat va ghi Audit])
  S4 -->|BR-mcp-gateway-003 cai dat xong| Done
  S5 -->|BR-mcp-gateway-007 hoan tat duyet| Done
```
