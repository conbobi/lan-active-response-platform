// Threat Intelligence / CVE Monitoring API (read endpoints follow the operator's Agent scope).
import api from './api.js';

export const getVulnOverview = () => api.get('/vuln-intel/overview');
export const listVulnFindings = (params = {}) => api.get('/vuln-intel/findings', { params });
export const getVulnFinding = (id) => api.get(`/vuln-intel/findings/${encodeURIComponent(id)}`);
export const getAgentInventory = (agentId, params = {}) =>
  api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/inventory`, { params });
export const listSyncRuns = (limit = 20) => api.get('/vuln-intel/sync-runs', { params: { limit } });
export const startVulnSync = () => api.post('/vuln-intel/sync', {});
export const getVulnSettings = () => api.get('/vuln-intel/settings');
export const saveVulnSettings = (body) => api.put('/vuln-intel/settings', body);
export const startVulnAnalysis = (agentId, findingId, force = false) =>
  api.post(`/vuln-intel/agents/${encodeURIComponent(agentId)}/analyses`, {
    ...(findingId ? { finding_id: findingId } : {}), ...(force ? { force: true } : {}),
  });
// Per-Agent assessment lifecycle (inventory → intelligence → correlation → AI → report).
export const listVulnAgents = () => api.get('/vuln-intel/agents');
export const getAgentVulnStatus = (agentId) => api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/status`);
export const requestAgentInventory = (agentId) =>
  api.post(`/vuln-intel/agents/${encodeURIComponent(agentId)}/inventory-requests`, {});
export const startAgentAssessment = (agentId, includeAi = true) =>
  api.post(`/vuln-intel/agents/${encodeURIComponent(agentId)}/assessments`, { include_ai: includeAi });
export const getAgentSoftware = (agentId) => api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/software`);
export const getSoftwareComponent = (id) => api.get(`/vuln-intel/components/${encodeURIComponent(id)}`);
export const listAgentAssessments = (agentId) => api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/assessments`);
export const listVulnAnalyses = (agentId) => api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/analyses`);
export const getVulnReport = (agentId, includeNotAffected = false) =>
  api.get(`/vuln-intel/agents/${encodeURIComponent(agentId)}/report.md`, {
    params: { include_not_affected: includeNotAffected }, responseType: 'text', transformResponse: (d) => d,
  });

export const CLASS_LABELS = {
  CONFIRMED_AFFECTED: 'Xác nhận ảnh hưởng',
  LIKELY_AFFECTED: 'Nhiều khả năng',
  POSSIBLY_AFFECTED: 'Có thể ảnh hưởng',
  NOT_AFFECTED: 'Không ảnh hưởng',
  UNKNOWN: 'Chưa xác định',
};
export const CLASS_COLORS = {
  CONFIRMED_AFFECTED: 'var(--sev-critical-fg)', LIKELY_AFFECTED: 'var(--sev-high-fg)', POSSIBLY_AFFECTED: 'var(--sev-medium-fg)',
  NOT_AFFECTED: 'var(--sev-success-fg)', UNKNOWN: 'var(--sev-neutral-fg)',
};
export const PATCH_LABELS = {
  FIX_AVAILABLE: 'Có bản vá', FIX_ESM_ONLY: 'Bản vá chỉ có qua Ubuntu Pro/ESM', NO_FIX_YET: 'Chưa có bản vá', FIXED_IN_INSTALLED: 'Bản cài đã vá',
  NOT_APPLICABLE: 'Không áp dụng', UNKNOWN: 'Chưa rõ',
};
export const EXPOSURE_LABELS = {
  LISTENING: 'Đang lắng nghe cổng', RUNNING: 'Đang chạy', INSTALLED_ONLY: 'Chỉ cài đặt', UNKNOWN: 'Chưa rõ',
};
export const STEP_LABELS = {
  inventory: 'Inventory', identity_normalization: 'Chuẩn hoá định danh (PURL)', cpe_matching: 'Khớp CPE (NVD)',
  affected_version_evaluation: 'Đánh giá phiên bản ảnh hưởng', backport_validation: 'Kiểm tra backport của distro',
  configuration_verification: 'Kiểm tra cấu hình', exposure_verification: 'Kiểm tra phơi nhiễm',
  cve_enrichment: 'Làm giàu CVE (NVD)', kev_enrichment: 'CISA KEV',
};
export const HISTORY_LABELS = {
  CREATED: 'Phát hiện', CLASSIFICATION: 'Đổi phân loại', PATCH_STATUS: 'Đổi trạng thái vá',
  PATCH_PUBLISHED: 'Đã có bản vá', FIXED_VERSION: 'Đổi bản vá', KEV_STATUS: 'Đổi KEV', KEV_ADDED: 'Thêm vào KEV',
  RESOLVED: 'Đã xử lý', REOPENED: 'Mở lại',
};

export const INVENTORY_STATE_LABELS = {
  INVENTORY_NOT_COLLECTED: 'Chưa thu thập', INVENTORY_COLLECTING: 'Đang thu thập', INVENTORY_READY: 'Sẵn sàng',
  INVENTORY_EMPTY: 'Rỗng', INVENTORY_STALE: 'Đã cũ', INVENTORY_FAILED: 'Thu thập lỗi', UNSUPPORTED_PLATFORM: 'Nền tảng chưa hỗ trợ',
};
export const INTEL_STATE_LABELS = {
  INTELLIGENCE_NOT_INITIALIZED: 'Chưa đồng bộ', INTELLIGENCE_SYNCING: 'Đang đồng bộ', INTELLIGENCE_READY: 'Đủ mới',
  INTELLIGENCE_STALE: 'Đã cũ', INTELLIGENCE_FAILED: 'Đồng bộ lỗi',
};
export const ASSESSMENT_STATE_LABELS = {
  ASSESSMENT_NOT_RUN: 'Chưa đánh giá', ASSESSMENT_RUNNING: 'Đang đánh giá',
  ASSESSMENT_COMPLETED_WITH_FINDINGS: 'Hoàn tất — có CVE phù hợp', ASSESSMENT_COMPLETED_NO_MATCH: 'Hoàn tất — chưa thấy CVE phù hợp',
  ASSESSMENT_PARTIAL: 'Đánh giá một phần', ASSESSMENT_FAILED: 'Đánh giá lỗi', ASSESSMENT_INTERRUPTED: 'Bị gián đoạn',
};
export const SOURCE_STATE_LABELS = {
  NEVER_SYNCED: 'Chưa đồng bộ lần nào', SYNCING: 'Đang đồng bộ', SUCCESS: 'Thành công', PARTIAL: 'Một phần',
  FAILED: 'Lỗi', STALE: 'Đã cũ',
};
const GOOD = 'var(--sev-success-fg)'; const WARN = 'var(--sev-medium-fg)'; const BAD = 'var(--sev-critical-fg)'; const BUSY = 'var(--sev-info-fg)'; const IDLE = 'var(--sev-neutral-fg)';
export const STATE_COLORS = {
  INVENTORY_READY: GOOD, INVENTORY_COLLECTING: BUSY, INVENTORY_STALE: WARN, INVENTORY_NOT_COLLECTED: IDLE,
  INVENTORY_EMPTY: WARN, INVENTORY_FAILED: BAD, UNSUPPORTED_PLATFORM: IDLE,
  INTELLIGENCE_READY: GOOD, INTELLIGENCE_SYNCING: BUSY, INTELLIGENCE_STALE: WARN, INTELLIGENCE_NOT_INITIALIZED: IDLE,
  INTELLIGENCE_FAILED: BAD, ASSESSMENT_COMPLETED_WITH_FINDINGS: BAD, ASSESSMENT_COMPLETED_NO_MATCH: GOOD,
  ASSESSMENT_PARTIAL: WARN, ASSESSMENT_FAILED: BAD, ASSESSMENT_RUNNING: BUSY, ASSESSMENT_NOT_RUN: IDLE,
  ASSESSMENT_INTERRUPTED: BAD, NEVER_SYNCED: IDLE, SYNCING: BUSY, SUCCESS: GOOD, PARTIAL: WARN, FAILED: BAD, STALE: WARN,
};

export const COMPONENT_STATUS_LABELS = {
  ASSESSED: 'Đã đánh giá', ASSESSED_FROM_CACHE: 'Đã đánh giá (cache)', ASSESSED_VIA_PACKAGE: 'Đánh giá qua dpkg',
  UNMANAGED: 'Ngoài dpkg — chưa nhận diện', UNASSESSED_UNIDENTIFIED: 'Chưa nhận diện sản phẩm',
  UNASSESSED_NO_EVIDENCE: 'Thiếu bằng chứng phiên bản', UNASSESSED_NO_INTEL: 'Chưa có dữ liệu CVE',
  UNASSESSED_NO_COORDINATES: 'Không có Maven coordinates',
};
export const VERIFICATION_LABELS = {
  PRECONDITIONS_VERIFIED: 'Điều kiện đã xác minh', MODIFIED_BUILD_VERIFIED: 'Bản build bị sửa đã xác minh',
  NEEDS_VERIFICATION: 'Cần xác minh', VERSION_MATCH: 'Chỉ khớp phiên bản', OSV_VERSION_LISTED: 'OSV liệt kê phiên bản',
  OSV_RANGE_MATCH: 'Trong khoảng OSV', PRECONDITION_NOT_MET: 'Thiếu điều kiện (không ảnh hưởng)',
};
export const INDICATOR_LABELS = {
  NONE: 'Không có', SUSPICIOUS_SOURCE: 'Mã nguồn đáng ngờ', POTENTIALLY_BACKDOORED_BUILD: 'Có thể là bản build có backdoor',
  VERIFIED_MODIFIED_BUILD: 'Bản build bị chỉnh sửa (đã xác minh)', CONFIRMED_MALICIOUS_EXECUTION: 'Đã quan sát thực thi độc hại',
};
