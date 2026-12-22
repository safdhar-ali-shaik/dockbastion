import type { DockerImage, ScanStatus } from "./types";

const byteUnits = ["B", "KB", "MB", "GB", "TB"];

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes === 0) return "0 B";
  const unitIndex = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    byteUnits.length - 1,
  );
  const value = bytes / 1024 ** unitIndex;
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${byteUnits[unitIndex]}`;
}

export function formatDate(value: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatRelative(value: string | null): string {
  if (!value) return "Never";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const difference = Date.now() - date.getTime();
  const seconds = Math.max(0, Math.floor(difference / 1000));
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export function formatDuration(milliseconds: number | null): string {
  if (milliseconds === null) return "—";
  if (milliseconds < 1000) return `${milliseconds} ms`;
  const seconds = milliseconds / 1000;
  return seconds < 60
    ? `${seconds.toFixed(1)} sec`
    : `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

export function imageName(image: DockerImage): string {
  const tag = image.repo_tags[0];
  if (!tag || tag === "<none>:<none>") return "Untagged image";
  const lastSlash = tag.lastIndexOf("/");
  const lastColon = tag.lastIndexOf(":");
  return lastColon > lastSlash ? tag.slice(0, lastColon) : tag;
}

export function imageTag(image: DockerImage): string {
  const tag = image.repo_tags[0];
  if (!tag || tag === "<none>:<none>") return "—";
  const lastSlash = tag.lastIndexOf("/");
  const lastColon = tag.lastIndexOf(":");
  return lastColon > lastSlash ? tag.slice(lastColon + 1) : "latest";
}

export function shortImageId(imageId: string): string {
  return imageId.replace(/^sha256:/, "").slice(0, 12);
}

export function statusLabel(status: ScanStatus): string {
  const labels: Record<ScanStatus, string> = {
    not_scanned: "Not scanned",
    queued: "Queued",
    running: "Scanning",
    completed: "Complete",
    failed: "Failed",
  };
  return labels[status];
}
