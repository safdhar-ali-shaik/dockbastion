export type ScanStatus =
  | "not_scanned"
  | "queued"
  | "running"
  | "completed"
  | "failed";

export interface DockerImage {
  image_id: string;
  repo_tags: string[];
  size_bytes: number;
  created_at: string;
  architecture: string | null;
  operating_system: string | null;
  scan_status: ScanStatus;
  last_scanned_at: string | null;
  vulnerability_count: number | null;
  health_score: number | null;
}

export interface ImageListResponse {
  images: DockerImage[];
  total: number;
}

export interface ScanRecord {
  id: string;
  image_id: string;
  source: "local" | "ecr";
  image_tags: string[];
  image_ref: string | null;
  aws_profile: string | null;
  region: string | null;
  account_id: string | null;
  repository: string | null;
  status: Exclude<ScanStatus, "not_scanned">;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  vulnerability_count: number | null;
  error: string | null;
}

export interface ECRProfile {
  name: string;
}

export interface ECRRepository {
  name: string;
  uri: string;
}

export interface ECRImage {
  image_id: string;
  digest: string;
  image_tags: string[];
  image_ref: string;
  size_bytes: number;
  pushed_at: string | null;
  scan_status: ScanStatus;
  last_scanned_at: string | null;
  vulnerability_count: number | null;
  health_score: number | null;
}

export interface ECRImageListResponse {
  images: ECRImage[];
  total: number;
}

export interface ScanHistoryResponse {
  scans: ScanRecord[];
  total: number;
}

export interface VulnerabilityFinding {
  scan_id: string;
  image_id: string;
  target: string;
  cve_id: string;
  title: string;
  severity: string;
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  cvss_score: number | null;
  description: string;
  references: string[];
}

export interface VulnerabilityListResponse {
  findings: VulnerabilityFinding[];
  total: number;
}

export interface HealthResponse {
  status: "healthy" | "degraded";
  application: string;
  docker_engine: "available" | "unavailable";
  scan_workers: number;
}

export interface ScanAllResponse {
  queued: Array<{
    scan_id: string;
    image_id: string;
    status: Exclude<ScanStatus, "not_scanned">;
  }>;
  total_images: number;
  skipped: number;
}

export type MonitoringEventType =
  | "image_discovered"
  | "image_removed"
  | "image_tags_changed"
  | "findings_changed";

export interface MonitoringEvent {
  id: string;
  event_type: MonitoringEventType;
  image_id: string;
  image_tags: string[];
  occurred_at: string;
  message: string;
  previous_count: number | null;
  current_count: number | null;
  added_count: number | null;
  removed_count: number | null;
}

export interface MonitoringEventListResponse {
  events: MonitoringEvent[];
  total: number;
  images_monitored: number;
  last_checked_at: string | null;
}
