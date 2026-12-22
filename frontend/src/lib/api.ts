import type {
  DockerImage,
  ECRImageListResponse,
  ECRProfile,
  ECRRepository,
  HealthResponse,
  ImageListResponse,
  MonitoringEventListResponse,
  ScanAllResponse,
  ScanHistoryResponse,
  ScanRecord,
  VulnerabilityFinding,
  VulnerabilityListResponse,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";
const PAGE_SIZE = 500;

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body: unknown = await response.json();
      if (
        typeof body === "object" &&
        body !== null &&
        "detail" in body &&
        typeof body.detail === "string"
      ) {
        message = body.detail;
      }
    } catch {
      message = response.statusText || message;
    }
    throw new ApiError(message, response.status);
  }
  return response.json() as Promise<T>;
}

async function postJson<T>(path: string, data?: unknown): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      ...(data === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body: unknown = await response.json();
      if (
        typeof body === "object" &&
        body !== null &&
        "detail" in body &&
        typeof body.detail === "string"
      ) {
        message = body.detail;
      }
    } catch {
      message = response.statusText || message;
    }
    throw new ApiError(message, response.status);
  }
  return response.json() as Promise<T>;
}

async function getAllPages<T>(
  readPage: (offset: number, limit: number) => Promise<{ items: T[]; total: number }>,
): Promise<T[]> {
  const items: T[] = [];
  let offset = 0;
  let total = 0;
  do {
    const page = await readPage(offset, PAGE_SIZE);
    items.push(...page.items);
    total = page.total;
    offset += page.items.length;
    if (page.items.length === 0) break;
  } while (offset < total);
  return items;
}

export function getImages(): Promise<DockerImage[]> {
  return getAllPages(async (offset, limit) => {
    const query = new URLSearchParams({ offset: String(offset), limit: String(limit) });
    const response = await getJson<ImageListResponse>(`/images?${query}`);
    return { items: response.images, total: response.total };
  });
}

export function getImage(imageId: string): Promise<DockerImage> {
  return getJson<DockerImage>(`/images/${encodeURIComponent(imageId)}`);
}

export function getScans(): Promise<ScanRecord[]> {
  return getAllPages(async (offset, limit) => {
    const query = new URLSearchParams({ offset: String(offset), limit: String(limit) });
    const response = await getJson<ScanHistoryResponse>(`/scans?${query}`);
    return { items: response.scans, total: response.total };
  });
}

export function getVulnerabilities(): Promise<VulnerabilityFinding[]> {
  return getAllPages(async (offset, limit) => {
    const query = new URLSearchParams({ offset: String(offset), limit: String(limit) });
    const response = await getJson<VulnerabilityListResponse>(
      `/vulnerabilities?${query}`,
    );
    return { items: response.findings, total: response.total };
  });
}

export function getHealth(): Promise<HealthResponse> {
  return getJson<HealthResponse>("/health");
}

export function scanImage(imageId: string): Promise<ScanRecord> {
  return postJson<ScanRecord>(`/images/${encodeURIComponent(imageId)}/scan`);
}

export function scanAllImages(): Promise<ScanAllResponse> {
  return postJson<ScanAllResponse>("/scans");
}

export function getECRProfiles(): Promise<ECRProfile[]> {
  return getJson<ECRProfile[]>("/ecr/profiles");
}

export function getECRRepositories(
  profile: string,
  region: string,
): Promise<ECRRepository[]> {
  const query = new URLSearchParams({ profile, region });
  return getJson<ECRRepository[]>(`/ecr/repositories?${query}`);
}

export function getECRImages(
  profile: string,
  region: string,
  repository: string,
): Promise<ECRImageListResponse> {
  const query = new URLSearchParams({ profile, region, repository });
  return getJson<ECRImageListResponse>(`/ecr/images?${query}`);
}

export function scanECRImage(
  profile: string,
  region: string,
  repository: string,
  digest: string,
): Promise<ScanRecord> {
  return postJson<ScanRecord>("/ecr/scans", {
    profile,
    region,
    repository,
    digest,
  });
}

export function getMonitoringEvents(): Promise<MonitoringEventListResponse> {
  let summary: MonitoringEventListResponse | null = null;
  return getAllPages(async (offset, limit) => {
    const query = new URLSearchParams({
      offset: String(offset),
      limit: String(limit),
    });
    const response = await getJson<MonitoringEventListResponse>(
      `/monitoring/events?${query}`,
    );
    summary = response;
    return { items: response.events, total: response.total };
  }).then((events) => {
    if (!summary) {
      throw new ApiError("Monitoring API returned no inventory status.", 500);
    }
    return { ...summary, events };
  });
}

export function getVulnerabilityReportUrl(
  format: "csv" | "json" | "pdf",
): string {
  return `${API_BASE}/reports/${format}`;
}
