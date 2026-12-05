const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export interface ScanRecord {
  id: string;
  target_api_name: string;
  target_api_type: string;
  scanned_at: string;
  total_findings: number;
  critical_findings: number;
  max_risk_score: number;
  status: "Completed";
}

export interface Advisory {
  provider: string;
  recommendation: string;
  rationale: string;
  implementation_guidance: string;
  expected_security_benefit: string;
}

export interface RiskAssessment {
  risk_score: number;
  risk_level: string;
  cloud_recommendations: Array<{
    provider: string;
    service_name: string;
    recommendation: string;
  }>;
  advisories: Advisory[];
}

export interface FindingRecord {
  id: string;
  vulnerability_type: string;
  severity: string;
  endpoint: string;
  evidence: Record<string, unknown>;
  remediation: string;
  risk_assessment: RiskAssessment | null;
  scan_id?: string;
  target_api_name?: string;
  target_api_type?: string;
  scanned_at?: string;
}

export interface ScanDetail extends ScanRecord {
  findings: FindingRecord[];
}

export interface ScanReport {
  scan_id: string;
  target_api_name: string;
  target_api_type: string;
  scanned_at: string;
  generated_at: string;
  disclaimer: string;
  summary: {
    total_findings: number;
    recorded_items: number;
    max_risk_score: number;
    critical_findings: number;
    advisory_count: number;
  };
  findings: Array<Omit<FindingRecord, "id">>;
}

export interface DashboardSummary {
  apis_scanned: number;
  total_findings: number;
  critical_findings: number;
  average_risk_score: number;
  severity_breakdown: Record<"Critical" | "High" | "Medium" | "Low", number>;
  risk_trend: Array<{ day: string; score: number }>;
  recent_scans: ScanRecord[];
  recent_findings: FindingRecord[];
}

export class ScansApiError extends Error {}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, init);
  } catch {
    throw new ScansApiError("The AegisAPI server is unavailable. Please try again.");
  }
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const message = typeof payload.detail === "string" ? payload.detail : "The scan request could not be completed.";
    throw new ScansApiError(message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export function fetchDashboardSummary(): Promise<DashboardSummary> {
  return request<DashboardSummary>("/api/v1/scans/summary");
}

export function listScans(): Promise<ScanRecord[]> {
  return request<ScanRecord[]>("/api/v1/scans");
}

export function getScanDetail(scanId: string): Promise<ScanDetail> {
  return request<ScanDetail>(`/api/v1/scans/${encodeURIComponent(scanId)}`);
}

export function fetchScanReport(scanId: string): Promise<ScanReport> {
  return request<ScanReport>(`/api/v1/reports/${encodeURIComponent(scanId)}`);
}

export function getReportDownloadUrl(scanId: string, format: "json" | "markdown"): string {
  return `${API_BASE_URL}/api/v1/reports/${encodeURIComponent(scanId)}/download?format=${format}`;
}

export function deleteScan(scanId: string): Promise<void> {
  return request<void>(`/api/v1/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" });
}
