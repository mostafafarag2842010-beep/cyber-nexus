export type Role = "admin" | "manager" | "analyst" | "pentester" | "client_viewer";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface User {
  id: string;
  email: string;
  username: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  mfa_enabled: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface Client {
  id: string;
  name: string;
  code: string;
  contact_name: string;
  contact_email: string;
  phone: string;
  industry: string;
  status: string;
  authorization_signed_at?: string | null;
  authorization_doc_ref: string;
  notes: string;
  created_at: string;
}

export interface Project {
  id: string;
  client_id: string;
  name: string;
  code: string;
  description: string;
  status: string;
  start_date?: string | null;
  end_date?: string | null;
  approved_at?: string | null;
  created_at: string;
}

export type AssetType = "ip" | "cidr" | "domain" | "url" | "android" | "host";

export interface Asset {
  id: string;
  project_id: string;
  name: string;
  asset_type: AssetType;
  value: string;
  environment: string;
  criticality: string;
  authorized: boolean;
  authorization_ref: string;
  owner: string;
  tags: string[];
  last_seen_at?: string | null;
  created_at: string;
}

export interface PortResult {
  port: number;
  protocol: string;
  state: string;
  service: string;
  banner?: string;
  product?: string;
  version?: string;
}

export interface FindingDraft {
  title: string;
  severity: Severity;
  category: string;
  description: string;
  evidence: string;
  recommendation: string;
  cvss_score: number;
  cvss_vector?: string;
  cve_id?: string;
  cwe_id?: string;
}

export interface ScanResult {
  target?: string;
  ip?: string;
  addresses?: string[];
  engine?: string;
  host_up?: boolean;
  ports?: PortResult[];
  findings?: FindingDraft[];
  summary?: Record<string, unknown>;
  checks?: Record<string, unknown>;
  dns?: { records?: Record<string, string[]> };
  [key: string]: unknown;
}

export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface ScanJob {
  id: string;
  project_id: string;
  asset_id?: string | null;
  module: string;
  target: string;
  status: JobStatus;
  engine: string;
  progress: number;
  error: string;
  findings_count: number;
  params: Record<string, unknown>;
  result: ScanResult;
  scope_snapshot: Record<string, unknown>;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}

export interface Finding {
  id: string;
  project_id: string;
  asset_id?: string | null;
  scan_job_id?: string | null;
  title: string;
  category: string;
  module: string;
  severity: Severity;
  cvss_score: number;
  cvss_vector: string;
  cve_id: string;
  cwe_id: string;
  description: string;
  evidence: string;
  recommendation: string;
  references: string[];
  status: string;
  assignee: string;
  metadata_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AlertItem {
  id: string;
  severity: string;
  title: string;
  message: string;
  source: string;
  created_at: string;
}

export interface Overview {
  projects: number;
  assets: number;
  findings: number;
  open_findings: number;
  by_severity: Record<string, number>;
  risk_score: number;
  scans_24h: number;
  active_devices: number;
  alerts: AlertItem[];
  trend: { date: string; findings: number; critical: number; high: number }[];
  recent_scans: {
    id: string;
    module: string;
    target: string;
    status: string;
    progress: number;
    findings: number;
    created_at: string;
  }[];
  module_usage: Record<string, number>;
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
  pages: number;
}

export interface Device {
  id: string;
  serial: string;
  model: string;
  manufacturer: string;
  android_version: string;
  sdk_level: number;
  status: string;
  authorized: boolean;
  last_seen_at?: string | null;
  posture: Record<string, unknown>;
}

export interface CaseItem {
  id: string;
  project_id?: string | null;
  case_number: string;
  title: string;
  description: string;
  status: string;
  analyst: string;
  timeline: { at?: string; event?: string; actor?: string; detail?: string }[];
  created_at: string;
}

export interface EvidenceItem {
  id: string;
  case_id: string;
  filename: string;
  size: number;
  mime: string;
  md5: string;
  sha1: string;
  sha256: string;
  entropy: number;
  file_type: string;
  metadata_json: Record<string, unknown>;
  custody: { at: string; action: string; actor: string; note?: string }[];
  acquired_by: string;
  created_at: string;
}

export interface ReportItem {
  id: string;
  title: string;
  type: string;
  formats: string[];
  summary: Record<string, unknown>;
  generated_by: string;
  created_at: string;
}

export interface VulnItem {
  cve_id: string;
  title: string;
  severity: string;
  cvss_score: number;
  cvss_vector: string;
  cwe_id: string;
  affected: string[];
  description: string;
  references: string[];
}

export interface DatasetItem {
  id: string;
  name: string;
  records: number;
  spec: Record<string, unknown>;
  created_by: string;
  created_at: string;
}

export interface AuditItem {
  id: number;
  created_at: string;
  username: string;
  role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  ip: string;
  detail: Record<string, unknown>;
}
