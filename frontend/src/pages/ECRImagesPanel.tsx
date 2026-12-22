import { useCallback, useEffect, useState } from "react";
import { HardDrive, RefreshCw, ScanLine } from "lucide-react";

import {
  getECRImages,
  getECRProfiles,
  getECRRepositories,
} from "../lib/api";
import { dashboardConfig } from "../lib/config";
import type { ECRImage, ECRProfile, ECRRepository } from "../lib/types";
import { formatBytes, formatDate, formatRelative, shortImageId } from "../lib/format";
import {
  Button,
  EmptyState,
  ErrorState,
  ImageHealthBadge,
  Panel,
  ScanStatusBadge,
  SectionHeading,
} from "../components/ui";

interface ECRImagesPanelProps {
  scanningIds: Set<string>;
  onScan: (
    profile: string,
    region: string,
    repository: string,
    image: ECRImage,
  ) => Promise<void>;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "Unexpected ECR request error.";
}

export function ECRImagesPanel({
  scanningIds,
  onScan,
}: ECRImagesPanelProps) {
  const [profiles, setProfiles] = useState<ECRProfile[]>([]);
  const [profile, setProfile] = useState("");
  const [region, setRegion] = useState("us-east-1");
  const [repositories, setRepositories] = useState<ECRRepository[]>([]);
  const [repository, setRepository] = useState("");
  const [images, setImages] = useState<ECRImage[]>([]);
  const [profilesError, setProfilesError] = useState<string | null>(null);
  const [repositoriesError, setRepositoriesError] = useState<string | null>(null);
  const [imagesError, setImagesError] = useState<string | null>(null);
  const [loadingProfiles, setLoadingProfiles] = useState(true);
  const [loadingRepositories, setLoadingRepositories] = useState(false);
  const [loadingImages, setLoadingImages] = useState(false);

  const refreshProfiles = useCallback(async () => {
    setLoadingProfiles(true);
    setProfilesError(null);
    try {
      const result = await getECRProfiles();
      setProfiles(result);
      setProfile((current) => current || result[0]?.name || "");
    } catch (error) {
      setProfilesError(messageOf(error));
    } finally {
      setLoadingProfiles(false);
    }
  }, []);

  useEffect(() => {
    void refreshProfiles();
  }, [refreshProfiles]);

  const refreshImages = useCallback(async () => {
    if (!profile || !region || !repository) return;
    setLoadingImages(true);
    setImagesError(null);
    try {
      const result = await getECRImages(profile, region, repository);
      setImages(result.images);
    } catch (error) {
      setImagesError(messageOf(error));
    } finally {
      setLoadingImages(false);
    }
  }, [profile, region, repository]);

  useEffect(() => {
    setRepositories([]);
    setRepository("");
    setImages([]);
    setRepositoriesError(null);
  }, [profile, region]);

  useEffect(() => {
    if (repository) void refreshImages();
  }, [repository, refreshImages]);

  const hasActiveScan = images.some(
    (image) => image.scan_status === "queued" || image.scan_status === "running",
  );
  useEffect(() => {
    if (!hasActiveScan) return;
    const interval = window.setInterval(
      () => void refreshImages(),
      dashboardConfig.scanPollIntervalMs,
    );
    return () => window.clearInterval(interval);
  }, [hasActiveScan, refreshImages]);

  async function loadRepositories() {
    if (!profile || !region.trim()) return;
    setLoadingRepositories(true);
    setRepositoriesError(null);
    setRepositories([]);
    setRepository("");
    setImages([]);
    try {
      const result = await getECRRepositories(profile, region.trim());
      setRepositories(result);
      setRepository(result[0]?.name || "");
    } catch (error) {
      setRepositoriesError(messageOf(error));
    } finally {
      setLoadingRepositories(false);
    }
  }

  async function queueScan(image: ECRImage) {
    await onScan(profile, region, repository, image);
    await refreshImages();
  }

  return (
    <Panel className="overflow-hidden">
      <div className="border-b border-line/70 px-5 py-5">
        <SectionHeading
          eyebrow="Amazon ECR"
          title="Select a registry image"
          description="Uses the selected AWS profile from your mounted AWS config. Images are scanned by digest and are not imported into Docker."
        />
        <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto]">
          <label className="text-[10px] font-medium text-slate-400">
            AWS profile
            <select
              className="select-field mt-1.5 w-full"
              aria-label="AWS profile"
              value={profile}
              onChange={(event) => setProfile(event.target.value)}
              disabled={loadingProfiles || profiles.length === 0}
            >
              {profiles.length === 0 && <option value="">No profiles found</option>}
              {profiles.map((item) => (
                <option key={item.name} value={item.name}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label className="text-[10px] font-medium text-slate-400">
            AWS region
            <input
              className="input-field mt-1.5 w-full"
              aria-label="AWS region"
              value={region}
              onChange={(event) => setRegion(event.target.value)}
              placeholder="us-east-1"
            />
          </label>
          <div className="flex items-end">
            <Button
              variant="secondary"
              icon={RefreshCw}
              onClick={() => void loadRepositories()}
              disabled={loadingProfiles || loadingRepositories || !profile || !region.trim()}
            >
              {loadingRepositories ? "Loading…" : "Load repositories"}
            </Button>
          </div>
        </div>
        {profiles.length === 0 && !loadingProfiles && !profilesError && (
          <p className="mt-3 text-xs leading-5 text-amber-200/80">
            No AWS profiles were found. Mount your local AWS config read-only and select a configured profile.
          </p>
        )}
      </div>

      {profilesError && (
        <div className="p-5">
          <ErrorState message={profilesError} onRetry={() => void refreshProfiles()} />
        </div>
      )}
      {repositoriesError && (
        <div className="p-5">
          <ErrorState message={repositoriesError} onRetry={() => void loadRepositories()} />
        </div>
      )}
      {imagesError && (
        <div className="p-5">
          <ErrorState message={imagesError} onRetry={() => void refreshImages()} />
        </div>
      )}

      {repositories.length > 0 && (
        <>
          <div className="flex flex-wrap items-end justify-between gap-3 border-b border-line/60 px-5 py-4">
            <label className="min-w-[220px] flex-1 text-[10px] font-medium text-slate-400">
              Repository
              <select
                className="select-field mt-1.5 w-full"
                aria-label="ECR repository"
                value={repository}
                onChange={(event) => setRepository(event.target.value)}
              >
                {repositories.map((item) => (
                  <option key={item.name} value={item.name}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <Button
              variant="ghost"
              icon={RefreshCw}
              onClick={() => void refreshImages()}
              disabled={loadingImages}
            >
              Refresh images
            </Button>
          </div>
          {loadingImages && images.length === 0 ? (
            <div className="p-5 text-xs text-slate-500">Loading ECR images…</div>
          ) : images.length === 0 ? (
            <EmptyState
              icon={HardDrive}
              title="No images in this repository"
              description="Choose another repository or push an image to this ECR repository."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="data-table min-w-[900px]">
                <thead>
                  <tr>
                    <th>Image tags</th>
                    <th>Digest</th>
                    <th>Size</th>
                    <th>Pushed</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th>Health score</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {images.map((image) => {
                    const active =
                      image.scan_status === "queued" ||
                      image.scan_status === "running" ||
                      scanningIds.has(image.image_id);
                    return (
                      <tr key={image.digest}>
                        <td className="max-w-[260px]">
                          <span className="block truncate text-xs text-slate-200">
                            {image.image_tags.join(", ") || "Untagged"}
                          </span>
                        </td>
                        <td className="font-mono text-[11px] text-slate-500" title={image.digest}>
                          {shortImageId(image.digest)}
                        </td>
                        <td className="font-mono text-xs text-slate-400">
                          {formatBytes(image.size_bytes)}
                        </td>
                        <td className="text-xs text-slate-400" title={formatDate(image.pushed_at)}>
                          {formatRelative(image.pushed_at)}
                        </td>
                        <td><ScanStatusBadge status={image.scan_status} /></td>
                        <td className="font-mono text-xs text-slate-300">
                          {image.vulnerability_count ?? "—"}
                        </td>
                        <td><ImageHealthBadge score={image.health_score} /></td>
                        <td>
                          <Button
                            variant="ghost"
                            icon={ScanLine}
                            className="!px-2.5 !py-1.5"
                            disabled={active}
                            onClick={() => void queueScan(image)}
                            title={active ? "A scan is already queued or running" : "Scan ECR image"}
                          >
                            {scanningIds.has(image.image_id) ? "Queueing" : "Scan"}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="border-t border-line/60 px-5 py-3 text-[10px] text-slate-500">
            Showing {images.length} immutable image digests from {repository}.
          </div>
        </>
      )}

      {!loadingProfiles && profiles.length > 0 && repositories.length === 0 && !repositoriesError && (
        <div className="px-5 py-4 text-xs text-slate-500">
          Load repositories to browse images in the selected account and region.
        </div>
      )}
    </Panel>
  );
}
