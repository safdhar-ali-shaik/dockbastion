import { useCallback, useEffect, useState } from "react";

import {
  getHealth,
  getImages,
  getScans,
  getVulnerabilities,
} from "../lib/api";
import { dashboardConfig } from "../lib/config";
import type {
  DockerImage,
  HealthResponse,
  ScanRecord,
  VulnerabilityFinding,
} from "../lib/types";

type DataKey = "images" | "scans" | "findings" | "health";

export interface DashboardData {
  images: DockerImage[];
  scans: ScanRecord[];
  findings: VulnerabilityFinding[];
  health: HealthResponse | null;
  errors: Partial<Record<DataKey, string>>;
  loading: boolean;
  refreshing: boolean;
  updatedAt: string | null;
  refresh: (quiet?: boolean) => Promise<void>;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "Unexpected request error.";
}

export function useDashboardData(): DashboardData {
  const [images, setImages] = useState<DockerImage[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<VulnerabilityFinding[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [errors, setErrors] = useState<Partial<Record<DataKey, string>>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);

  const refresh = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true);
    else setLoading(true);

    const [imageResult, scanResult, findingResult, healthResult] =
      await Promise.allSettled([
        getImages(),
        getScans(),
        getVulnerabilities(),
        getHealth(),
      ]);
    const nextErrors: Partial<Record<DataKey, string>> = {};

    if (imageResult.status === "fulfilled") setImages(imageResult.value);
    else nextErrors.images = messageOf(imageResult.reason);
    if (scanResult.status === "fulfilled") setScans(scanResult.value);
    else nextErrors.scans = messageOf(scanResult.reason);
    if (findingResult.status === "fulfilled") setFindings(findingResult.value);
    else nextErrors.findings = messageOf(findingResult.reason);
    if (healthResult.status === "fulfilled") setHealth(healthResult.value);
    else nextErrors.health = messageOf(healthResult.reason);

    setErrors(nextErrors);
    setUpdatedAt(new Date().toISOString());
    setLoading(false);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const hasActiveScan = images.some(
    (image) => image.scan_status === "queued" || image.scan_status === "running",
  );
  useEffect(() => {
    if (!hasActiveScan) return;
    const interval = window.setInterval(() => {
      void refresh(true);
    }, dashboardConfig.scanPollIntervalMs);
    return () => window.clearInterval(interval);
  }, [hasActiveScan, refresh]);

  return {
    images,
    scans,
    findings,
    health,
    errors,
    loading,
    refreshing,
    updatedAt,
    refresh,
  };
}
