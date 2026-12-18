/**
 * Internationalization dictionary for AgentSea MCP Console.
 * Default locale: Vietnamese ("vi") with full diacritics, zero CJK characters.
 * Secondary locale: English ("en").
 */

export const SUPPORTED_LOCALES = ["vi", "en"] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "vi";

export interface I18nDictionary {
  readonly appTitle: string;
  readonly appSubtitle: string;
  readonly footerNote: string;
  readonly navLabel: string;
  readonly navOverview: string;
  readonly navConnections: string;
  readonly navSkills: string;
  readonly navApprovals: string;
  readonly navAudit: string;
  readonly navSettings: string;
  readonly statusOnline: string;
  readonly statusDegraded: string;
  readonly statusOffline: string;
  readonly statusChecking: string;
  readonly authModeLabel: string;
  readonly authPersonal: string;
  readonly authRequired: string;
  readonly authOptional: string;
  readonly authDisabled: string;
  readonly planLabel: string;
  readonly planFree: string;
  readonly planPro: string;
  readonly planTeam: string;
  readonly themeLabel: string;
  readonly themeSystem: string;
  readonly themeLight: string;
  readonly themeDark: string;
  readonly localeSwitchLabel: string;
  readonly stateLoadingTitle: string;
  readonly stateLoadingDesc: string;
  readonly stateEmptyTitle: string;
  readonly stateEmptyDesc: string;
  readonly stateEmptyHintLabel: string;
  readonly stateEmptyAction: string;
  readonly stateErrorTitle: string;
  readonly stateErrorRetry: string;
  readonly overviewHealthTitle: string;
  readonly overviewConnectionsTitle: string;
  readonly overviewSkillsTitle: string;
  readonly overviewApprovalsTitle: string;
  readonly overviewAuditTitle: string;
  readonly shieldQuotaTitle: string;
  readonly shieldAvailable: string;
  readonly shieldUnavailable: string;
  readonly shieldRemaining: string;
  readonly shieldHealthyAccounts: string;
  readonly shieldReservedAccounts: string;
  readonly shieldReadOnlyNote: string;
  readonly refreshCatalogBtn: string;
  readonly refreshingLabel: string;
  readonly quarantineBannerTitle: string;
  readonly quarantineBannerClean: string;
  readonly quarantineBannerAlert: string;
  readonly addConnectionTitle: string;
  readonly addConnectionSubtitle: string;
  readonly fieldConnName: string;
  readonly fieldConnUrl: string;
  readonly fieldConnSecret: string;
  readonly fieldConnProfile: string;
  readonly fieldConnSubmit: string;
  readonly connEmptyList: string;
  readonly connSyncBtn: string;
  readonly connEnabled: string;
  readonly connDisabled: string;
  readonly profileOnDemand: string;
  readonly profileHybrid: string;
  readonly profileDirect: string;
  readonly skillsCaption: string;
  readonly skillsEmpty: string;
  readonly colSkillName: string;
  readonly colSkillVersion: string;
  readonly colSkillKind: string;
  readonly colSkillDigest: string;
  readonly colSkillStatus: string;
  readonly kindBuiltin: string;
  readonly kindKit: string;
  readonly kindCustom: string;
  readonly approvalsTitle: string;
  readonly approvalsCaption: string;
  readonly approvalsEmpty: string;
  readonly colTool: string;
  readonly colSubject: string;
  readonly colFingerprint: string;
  readonly colStatus: string;
  readonly colAction: string;
  readonly btnApprove: string;
  readonly btnDeny: string;
  readonly btnApproveFingerprint: string;
  readonly statusQuarantined: string;
  readonly statusApproved: string;
  readonly statusBlocked: string;
  readonly statusPending: string;
  readonly statusDenied: string;
  readonly statusConsumed: string;
  readonly auditTitle: string;
  readonly auditCaption: string;
  readonly auditEmpty: string;
  readonly auditExportCsv: string;
  readonly colAuditTime: string;
  readonly colAuditAction: string;
  readonly colAuditResource: string;
  readonly colAuditOutcome: string;
  readonly colAuditTrace: string;
  readonly settingsTitle: string;
  readonly settingsSessionTitle: string;
  readonly settingsSessionDesc: string;
  readonly settingsTokenLabel: string;
  readonly settingsSignInBtn: string;
  readonly settingsSignOutBtn: string;
  readonly settingsCspTitle: string;
  readonly settingsCspDesc: string;
  readonly settingsAuthSummary: string;
  readonly err001: string;
  readonly err002: string;
  readonly err003: string;
  readonly err004: string;
  readonly err005: string;
  readonly err006: string;
  readonly err007: string;
  readonly err008: string;
  readonly errGeneric: string;
}

export type I18nKey = keyof I18nDictionary;

export const DICTIONARIES: Readonly<Record<Locale, I18nDictionary>> = Object.freeze({
  vi: Object.freeze({
    appTitle: "AgentSea MCP Console",
    appSubtitle: "Cổng Điều Phối MCP & Kỹ Năng — mcp.agentsea.space",
    footerNote: "AgentSea MCP Gateway · Apache-2.0 · Đóng gói tĩnh CSP nghiêm ngặt (0 CDN ngoài)",
    navLabel: "Điều hướng chính",
    navOverview: "Tổng quan",
    navConnections: "Kết nối & Cách ly",
    navSkills: "Kỹ năng & Bộ Kit",
    navApprovals: "Phê duyệt",
    navAudit: "Kiểm toán & Chẩn đoán",
    navSettings: "Cài đặt & Xác thực",
    statusOnline: "Đang hoạt động",
    statusDegraded: "Cảnh báo suy giảm",
    statusOffline: "Mất kết nối",
    statusChecking: "Đang kiểm tra",
    authModeLabel: "Chế độ xác thực",
    authPersonal: "Cá nhân (Personal)",
    authRequired: "Đa người dùng (OAuth 2.1)",
    authOptional: "Tùy chọn (Optional)",
    authDisabled: "Cục bộ Loopback (Disabled)",
    planLabel: "Gói dịch vụ",
    planFree: "Miễn phí",
    planPro: "Chuyên nghiệp",
    planTeam: "Đội nhóm",
    themeLabel: "Giao diện",
    themeSystem: "Hệ thống",
    themeLight: "Sáng",
    themeDark: "Tối",
    localeSwitchLabel: "Đổi ngôn ngữ",
    stateLoadingTitle: "Đang tải trạng thái cổng MCP...",
    stateLoadingDesc: "Đang đồng bộ khả năng cổng, kết nối đích, hàng đợi phê duyệt và hạn mức Shield.",
    stateEmptyTitle: "Chưa có kết nối upstream hoặc kỹ năng nào",
    stateEmptyDesc: "Thêm máy chủ MCP đầu tiên hoặc kết nối tác tử tới điểm cuối Streamable HTTP của cổng.",
    stateEmptyHintLabel: "Điểm cuối MCP Streamable HTTP:",
    stateEmptyAction: "Thêm kết nối đầu tiên",
    stateErrorTitle: "Không thể hoàn tất yêu cầu",
    stateErrorRetry: "Thử lại",
    overviewHealthTitle: "Sức khỏe Cổng MCP",
    overviewConnectionsTitle: "Kết nối Upstream",
    overviewSkillsTitle: "Danh mục Kỹ năng",
    overviewApprovalsTitle: "Chờ Phê duyệt",
    overviewAuditTitle: "Nhật ký Kiểm toán",
    shieldQuotaTitle: "Hạn mức AgentSea Shield",
    shieldAvailable: "Đã kết nối",
    shieldUnavailable: "Chưa kết nối / Chỉ đọc",
    shieldRemaining: "Hạn mức còn lại",
    shieldHealthyAccounts: "Tài khoản khỏe",
    shieldReservedAccounts: "Suất dự phòng AI Agent",
    shieldReadOnlyNote: "Cầu đọc chỉ-xem sang ags-gateway-shield; hạn mức Gateway luôn tự thi hành độc lập.",
    refreshCatalogBtn: "Làm mới danh mục",
    refreshingLabel: "Đang làm mới...",
    quarantineBannerTitle: "Cổng kiểm dịch vân tay công cụ (Quarantine)",
    quarantineBannerClean: "Tất cả công cụ đang kích hoạt đều khớp vân tay SHA-256 đã duyệt.",
    quarantineBannerAlert: "Phát hiện công cụ bị cách ly hoặc thay đổi schema. Bắt buộc kiểm tra vân tay mới trước khi gọi.",
    addConnectionTitle: "Thêm kết nối MCP Upstream",
    addConnectionSubtitle: "Bắt buộc URL HTTPS công khai; bí mật được niêm phong AES-256-GCM một lần và không hiển thị lại.",
    fieldConnName: "Tên kết nối",
    fieldConnUrl: "URL máy chủ MCP (HTTPS)",
    fieldConnSecret: "Khóa xác thực (tùy chọn, niêm phong một lần)",
    fieldConnProfile: "Hồ sơ lộ diện",
    fieldConnSubmit: "Lưu kết nối",
    connEmptyList: "Chưa khai báo kết nối upstream nào.",
    connSyncBtn: "Đồng bộ",
    connEnabled: "Đang bật",
    connDisabled: "Đang tắt",
    profileOnDemand: "Theo yêu cầu (on_demand)",
    profileHybrid: "Kết hợp (hybrid)",
    profileDirect: "Trực tiếp (direct)",
    skillsCaption: "Danh sách kỹ năng và bộ công cụ được cấp phép theo tenant",
    skillsEmpty: "Chưa có kỹ năng nào trong danh mục hiện tại.",
    colSkillName: "Tên kỹ năng",
    colSkillVersion: "Phiên bản",
    colSkillKind: "Phân loại",
    colSkillDigest: "Vân tay SHA-256",
    colSkillStatus: "Trạng thái",
    kindBuiltin: "Tích hợp sẵn",
    kindKit: "Bộ Kit trả phí",
    kindCustom: "Tùy chỉnh",
    approvalsTitle: "Công cụ cách ly & Hàng đợi phê duyệt",
    approvalsCaption: "Phê duyệt dùng một lần và duyệt vân tay công cụ mới",
    approvalsEmpty: "Không có phiếu phê duyệt hoặc công cụ cách ly nào đang chờ xử lý.",
    colTool: "Công cụ",
    colSubject: "Chủ thể / Kết nối",
    colFingerprint: "Vân tay SHA-256",
    colStatus: "Trạng thái",
    colAction: "Thao tác",
    btnApprove: "Phê duyệt",
    btnDeny: "Từ chối",
    btnApproveFingerprint: "Duyệt vân tay",
    statusQuarantined: "Đang cách ly",
    statusApproved: "Đã duyệt",
    statusBlocked: "Đã chặn",
    statusPending: "Chờ duyệt",
    statusDenied: "Đã từ chối",
    statusConsumed: "Đã tiêu thụ",
    auditTitle: "Nhật ký Kiểm toán & Truy vết",
    auditCaption: "Bản ghi kiểm toán chỉ nối thêm, đã tẩy sạch bí mật",
    auditEmpty: "Chưa có sự kiện kiểm toán nào được ghi nhận.",
    auditExportCsv: "Xuất CSV an toàn",
    colAuditTime: "Thời điểm",
    colAuditAction: "Hành động",
    colAuditResource: "Tài nguyên",
    colAuditOutcome: "Kết quả",
    colAuditTrace: "Mã truy vết",
    settingsTitle: "Cài đặt, Chế độ Xác thực & Chính sách CSP",
    settingsSessionTitle: "Phiên Quản trị Console",
    settingsSessionDesc: "Phiên được lưu trong cookie HttpOnly + SameSite=Strict cùng mã CSRF chỉ nằm trong bộ nhớ trang.",
    settingsTokenLabel: "Mã truy cập quản trị (chỉ gửi một lần để mở phiên)",
    settingsSignInBtn: "Thiết lập phiên",
    settingsSignOutBtn: "Đăng xuất phiên",
    settingsCspTitle: "Chính sách bảo mật nội dung (Strict CSP)",
    settingsCspDesc: "Mọi tệp JS/CSS được đóng gói cục bộ có băm nội dung, không inline script, không CDN ngoài.",
    settingsAuthSummary: "Thông tin chế độ vận hành hiện tại",
    err001: "Phiên đăng nhập không hợp lệ hoặc đã hết hạn (E-mcp-gateway-001).",
    err002: "Token tác tử không được phép thay đổi cấu hình hoặc phê duyệt (E-mcp-gateway-002).",
    err003: "Tài khoản chưa đủ quyền truy cập kỹ năng hoặc tính năng này (E-mcp-gateway-003).",
    err004: "Địa chỉ kết nối thuộc mạng nội bộ không được phép truy cập (E-mcp-gateway-004).",
    err005: "Định nghĩa công cụ đã thay đổi và đang được cách ly bảo vệ (E-mcp-gateway-005).",
    err006: "Kích thước dữ liệu gửi lên vượt giới hạn cho phép của cổng (E-mcp-gateway-006).",
    err007: "Đã chạm giới hạn tần suất của gói hiện tại (E-mcp-gateway-007).",
    err008: "Tham số đầu vào sai định dạng hoặc biểu thức vượt ngưỡng an toàn (E-mcp-gateway-008).",
    errGeneric: "Đã xảy ra lỗi khi giao tiếp với AgentSea MCP Gateway.",
  }),
  en: Object.freeze({
    appTitle: "AgentSea MCP Console",
    appSubtitle: "MCP Orchestration & Skills Gateway — mcp.agentsea.space",
    footerNote: "AgentSea MCP Gateway · Apache-2.0 · Static Strict-CSP Bundle (Zero External CDN)",
    navLabel: "Primary navigation",
    navOverview: "Overview",
    navConnections: "Upstream & Quarantine",
    navSkills: "Skills & Kits",
    navApprovals: "Approvals",
    navAudit: "Audit & Diagnostics",
    navSettings: "Settings & Auth Mode",
    statusOnline: "Operational",
    statusDegraded: "Degraded",
    statusOffline: "Offline",
    statusChecking: "Checking",
    authModeLabel: "Auth Mode",
    authPersonal: "Personal Self-Host",
    authRequired: "Hosted Multi-User (OAuth 2.1)",
    authOptional: "Optional",
    authDisabled: "Loopback Only (Disabled)",
    planLabel: "Plan Tier",
    planFree: "Free",
    planPro: "Pro",
    planTeam: "Team",
    themeLabel: "Theme",
    themeSystem: "System",
    themeLight: "Light",
    themeDark: "Dark",
    localeSwitchLabel: "Switch language",
    stateLoadingTitle: "Loading MCP Gateway state...",
    stateLoadingDesc: "Syncing gateway capabilities, upstream catalog, approval queue, and Shield quota.",
    stateEmptyTitle: "No upstream connections or skills configured yet",
    stateEmptyDesc: "Add your first upstream MCP server or point your MCP client to the Streamable HTTP endpoint.",
    stateEmptyHintLabel: "Streamable HTTP MCP Endpoint:",
    stateEmptyAction: "Add first connection",
    stateErrorTitle: "Unable to complete request",
    stateErrorRetry: "Retry",
    overviewHealthTitle: "Gateway Health",
    overviewConnectionsTitle: "Upstream Connections",
    overviewSkillsTitle: "Skills Catalog",
    overviewApprovalsTitle: "Pending Approvals",
    overviewAuditTitle: "Audit Events",
    shieldQuotaTitle: "AgentSea Shield Quota",
    shieldAvailable: "Connected",
    shieldUnavailable: "Unavailable / Read-Only",
    shieldRemaining: "Remaining Quota",
    shieldHealthyAccounts: "Healthy Accounts",
    shieldReservedAccounts: "Reserved AI Agent Slots",
    shieldReadOnlyNote: "Read-only bridge to ags-gateway-shield; Gateway limits are always enforced independently.",
    refreshCatalogBtn: "Refresh Catalog",
    refreshingLabel: "Refreshing...",
    quarantineBannerTitle: "Tool Fingerprint Quarantine Gate",
    quarantineBannerClean: "All active upstream tools match their approved SHA-256 fingerprints.",
    quarantineBannerAlert: "Quarantined or drifted tools detected. Review and approve the new SHA-256 fingerprint before execution.",
    addConnectionTitle: "Add Upstream MCP Connection",
    addConnectionSubtitle: "Public HTTPS URL required; credentials are sealed once with AES-256-GCM and never displayed again.",
    fieldConnName: "Connection Name",
    fieldConnUrl: "Upstream MCP URL (HTTPS)",
    fieldConnSecret: "Credential (optional, write-once sealed)",
    fieldConnProfile: "Exposure Profile",
    fieldConnSubmit: "Save Connection",
    connEmptyList: "No upstream connections registered yet.",
    connSyncBtn: "Sync",
    connEnabled: "Enabled",
    connDisabled: "Disabled",
    profileOnDemand: "On Demand (on_demand)",
    profileHybrid: "Hybrid (hybrid)",
    profileDirect: "Direct (direct)",
    skillsCaption: "Authorized skills and kit bundles for the active tenant",
    skillsEmpty: "No skills registered in the current catalog.",
    colSkillName: "Skill Name",
    colSkillVersion: "Version",
    colSkillKind: "Kind",
    colSkillDigest: "SHA-256 Digest",
    colSkillStatus: "Status",
    kindBuiltin: "Built-in",
    kindKit: "Paid Kit",
    kindCustom: "Custom",
    approvalsTitle: "Quarantined Tools & Pending Approvals",
    approvalsCaption: "Single-use execution approvals and tool fingerprint reviews",
    approvalsEmpty: "No pending approvals or quarantined tools require action.",
    colTool: "Tool",
    colSubject: "Subject / Connection",
    colFingerprint: "SHA-256 Fingerprint",
    colStatus: "Status",
    colAction: "Action",
    btnApprove: "Approve",
    btnDeny: "Deny",
    btnApproveFingerprint: "Approve Fingerprint",
    statusQuarantined: "Quarantined",
    statusApproved: "Approved",
    statusBlocked: "Blocked",
    statusPending: "Pending",
    statusDenied: "Denied",
    statusConsumed: "Consumed",
    auditTitle: "Audit Log & Diagnostics",
    auditCaption: "Append-only redacted audit stream",
    auditEmpty: "No audit events recorded yet.",
    auditExportCsv: "Export Safe CSV",
    colAuditTime: "Timestamp",
    colAuditAction: "Action",
    colAuditResource: "Resource",
    colAuditOutcome: "Outcome",
    colAuditTrace: "Trace ID",
    settingsTitle: "Settings, Auth Mode & Strict CSP",
    settingsSessionTitle: "Console Admin Session",
    settingsSessionDesc: "Session uses HttpOnly + SameSite=Strict cookies paired with an in-memory X-CSRF-Token header.",
    settingsTokenLabel: "Admin Access Token (exchanged once for HttpOnly session)",
    settingsSignInBtn: "Start Session",
    settingsSignOutBtn: "End Session",
    settingsCspTitle: "Content Security Policy (Strict CSP)",
    settingsCspDesc: "All JS and CSS assets are content-hashed and self-hosted with zero inline scripts and zero external CDNs.",
    settingsAuthSummary: "Active Runtime Mode Summary",
    err001: "Session or token is invalid or expired (E-mcp-gateway-001).",
    err002: "Agent token with mcp:invoke cannot modify configuration or approve actions (E-mcp-gateway-002).",
    err003: "Insufficient scope or expired skill kit lease (E-mcp-gateway-003).",
    err004: "Connection URL targets a private or blocked address (E-mcp-gateway-004).",
    err005: "Tool definition changed and is quarantined pending fingerprint review (E-mcp-gateway-005).",
    err006: "Payload size exceeds gateway limits (E-mcp-gateway-006).",
    err007: "Rate limit or plan quota exceeded (E-mcp-gateway-007).",
    err008: "Input failed JSON Schema or safety validation (E-mcp-gateway-008).",
    errGeneric: "Failed to communicate with AgentSea MCP Gateway.",
  }),
});

export function isSupportedLocale(value: unknown): value is Locale {
  return value === "vi" || value === "en";
}

export function assertSupportedLocale(value: unknown): Locale {
  if (!isSupportedLocale(value)) {
    throw new RangeError(`Unsupported console locale: ${String(value)}`);
  }
  return value;
}

export function t(locale: Locale, key: I18nKey): string {
  const safeLocale = assertSupportedLocale(locale);
  return DICTIONARIES[safeLocale][key];
}

export function createTranslator(locale: Locale): (key: I18nKey) => string {
  const safeLocale = assertSupportedLocale(locale);
  const dict = DICTIONARIES[safeLocale];
  return (key: I18nKey) => dict[key];
}

export function mapErrorCodeToMessage(locale: Locale, specId?: string): string {
  const dict = DICTIONARIES[assertSupportedLocale(locale)];
  switch (specId) {
    case "E-mcp-gateway-001":
      return dict.err001;
    case "E-mcp-gateway-002":
      return dict.err002;
    case "E-mcp-gateway-003":
      return dict.err003;
    case "E-mcp-gateway-004":
      return dict.err004;
    case "E-mcp-gateway-005":
      return dict.err005;
    case "E-mcp-gateway-006":
      return dict.err006;
    case "E-mcp-gateway-007":
      return dict.err007;
    case "E-mcp-gateway-008":
      return dict.err008;
    default:
      return dict.errGeneric;
  }
}
