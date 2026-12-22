import { useEffect, useMemo, useState } from "react";
import {
  ArrowDownWideNarrow,
  ArrowUpDown,
  Boxes,
  CalendarDays,
  HardDrive,
  Info,
  PackageSearch,
  RefreshCw,
  ScanLine,
  Search,
  X,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import type { ECRImage, ScanStatus } from "../lib/types";
import {
  formatBytes,
  formatDate,
  formatRelative,
  imageName,
  imageTag,
  shortImageId,
} from "../lib/format";
import { ECRImagesPanel } from "./ECRImagesPanel";
import {
  Button,
  EmptyState,
  ErrorState,
  ImageHealthBadge,
  Panel,
  ScanStatusBadge,
  SectionHeading,
  SeverityBadge,
} from "../components/ui";

type SortKey = "name" | "size" | "created" | "findings";
type StatusFilter = "all" | ScanStatus;

interface ImagesPageProps {
  data: DashboardData;
  initialStatusFilter: StatusFilter;
  filterRequestId: number;
  scanningIds: Set<string>;
  scanAllPending: boolean;
  onScan: (imageId: string) => void;
  onScanECR: (
    profile: string,
    region: string,
    repository: string,
    image: ECRImage,
  ) => Promise<void>;
  onScanAll: () => void;
  onRetry: () => void;
}

const statusOptions: Array<{ value: StatusFilter; label: string }> = [
  { value: "all", label: "All statuses" },
  { value: "not_scanned", label: "Not scanned" },
  { value: "queued", label: "Queued" },
  { value: "running", label: "Scanning" },
  { value: "completed", label: "Complete" },
  { value: "failed", label: "Failed" },
];

export function ImagesPage({
  data,
  initialStatusFilter,
  filterRequestId,
  scanningIds,
  scanAllPending,
  onScan,
  onScanECR,
  onScanAll,
  onRetry,
}: ImagesPageProps) {
  const [source, setSource] = useState<"local" | "ecr">("local");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [sortKey, setSortKey] = useState<SortKey>("name");
  const [descending, setDescending] = useState(false);
  const [selectedImageId, setSelectedImageId] = useState<string | null>(null);

  useEffect(() => {
    setSource("local");
    setQuery("");
    setStatusFilter(initialStatusFilter);
    setSelectedImageId(null);
  }, [filterRequestId, initialStatusFilter]);

  const visibleImages = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    const filtered = data.images.filter((image) => {
      const matchesQuery =
        !normalizedQuery ||
        image.repo_tags.some((tag) => tag.toLowerCase().includes(normalizedQuery)) ||
        image.image_id.toLowerCase().includes(normalizedQuery);
      return (
        matchesQuery &&
        (statusFilter === "all" || image.scan_status === statusFilter)
      );
    });

    return filtered.sort((left, right) => {
      let comparison = 0;
      if (sortKey === "name") {
        comparison = imageName(left).localeCompare(imageName(right));
      } else if (sortKey === "size") {
        comparison = left.size_bytes - right.size_bytes;
      } else if (sortKey === "created") {
        comparison =
          new Date(left.created_at).getTime() - new Date(right.created_at).getTime();
      } else {
        comparison =
          (left.vulnerability_count ?? -1) - (right.vulnerability_count ?? -1);
      }
      return descending ? -comparison : comparison;
    });
  }, [data.images, descending, query, sortKey, statusFilter]);

  const selectedImage = data.images.find(
    (image) => image.image_id === selectedImageId,
  );
  const selectedFindings = selectedImage
    ? data.findings.filter((finding) => finding.image_id === selectedImage.image_id)
    : [];
  const selectedScans = selectedImage
    ? data.scans.filter((scan) => scan.image_id === selectedImage.image_id)
    : [];

  function changeSort(nextSort: SortKey) {
    if (sortKey === nextSort) setDescending((value) => !value);
    else {
      setSortKey(nextSort);
      setDescending(nextSort !== "name");
    }
  }

  const sourceTabs = (
    <div className="flex gap-2" role="tablist" aria-label="Image source">
      <button
        className={`rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
          source === "local"
            ? "border-mint/30 bg-mint/10 text-mint"
            : "border-line bg-panel/60 text-slate-400 hover:text-slate-200"
        }`}
        role="tab"
        aria-selected={source === "local"}
        onClick={() => setSource("local")}
      >
        Local Docker
      </button>
      <button
        className={`rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
          source === "ecr"
            ? "border-mint/30 bg-mint/10 text-mint"
            : "border-line bg-panel/60 text-slate-400 hover:text-slate-200"
        }`}
        role="tab"
        aria-selected={source === "ecr"}
        onClick={() => setSource("ecr")}
      >
        Amazon ECR
      </button>
    </div>
  );

  if (source === "ecr") {
    return (
      <div className="space-y-5">
        {sourceTabs}
        <ECRImagesPanel
          scanningIds={scanningIds}
          onScan={onScanECR}
        />
      </div>
    );
  }

  if (data.loading) {
    return (
      <Panel>
        <div className="space-y-3 p-5">
          {[0, 1, 2, 3].map((row) => (
            <div key={row} className="h-14 animate-pulse rounded-lg bg-white/[0.025]" />
          ))}
        </div>
      </Panel>
    );
  }

  return (
    <div className="space-y-5">
      {sourceTabs}
      {data.errors.images && (
        <ErrorState message={data.errors.images} onRetry={onRetry} />
      )}
      <Panel className="overflow-hidden">
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line/70 px-5 py-5">
          <SectionHeading
            eyebrow="Local Docker Engine"
            title={`${data.errors.images ? "—" : data.images.length} images discovered`}
            description="Only images already present locally are listed. DockBastion never pulls or pushes images."
          />
          <Button
            variant="primary"
            icon={ScanLine}
            onClick={onScanAll}
            disabled={
              scanAllPending ||
              !!data.errors.images ||
              data.images.length === 0
            }
          >
            {scanAllPending ? "Queueing scans…" : "Scan all"}
          </Button>
        </div>

        <div className="flex flex-col gap-3 border-b border-line/60 px-5 py-4 md:flex-row md:items-center">
          <label className="search-field flex-1">
            <Search size={15} className="shrink-0 text-slate-500" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search image name, tag, or ID…"
              aria-label="Search Docker images"
            />
            {query && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => setQuery("")}
                className="text-slate-500 hover:text-slate-200"
              >
                <X size={14} />
              </button>
            )}
          </label>
          <select
            className="select-field md:w-44"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
            aria-label="Filter images by scan status"
          >
            {statusOptions.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
          <Button
            variant="ghost"
            icon={RefreshCw}
            onClick={onRetry}
            aria-label="Refresh images"
          >
            Refresh
          </Button>
        </div>

        {data.errors.images ? null : data.images.length === 0 ? (
          <EmptyState
            icon={Boxes}
            title="No local Docker images"
            description="Image inventory is empty. Pull an image into your local Docker Engine, then refresh discovery."
            action={<Button variant="secondary" icon={RefreshCw} onClick={onRetry}>Refresh inventory</Button>}
          />
        ) : visibleImages.length === 0 ? (
          <EmptyState
            icon={PackageSearch}
            title="No matching images"
            description="Try a different search term or scan status filter."
            action={
              <Button
                variant="ghost"
                onClick={() => {
                  setQuery("");
                  setStatusFilter("all");
                }}
              >
                Clear filters
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[980px]">
              <thead>
                <tr>
                  <th>
                    <button className="table-sort" onClick={() => changeSort("name")}>
                      Image <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Tag</th>
                  <th>Image ID</th>
                  <th>
                    <button className="table-sort" onClick={() => changeSort("size")}>
                      Size <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>
                    <button className="table-sort" onClick={() => changeSort("created")}>
                      Created <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Status</th>
                  <th>
                    <button className="table-sort" onClick={() => changeSort("findings")}>
                      Findings <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Health score</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {visibleImages.map((image) => {
                  const isScanning = scanningIds.has(image.image_id);
                  const scanDisabled =
                    isScanning ||
                    image.scan_status === "queued" ||
                    image.scan_status === "running";
                  return (
                    <tr
                      key={image.image_id}
                      className={
                        selectedImageId === image.image_id ? "table-row-selected" : ""
                      }
                    >
                      <td>
                        <button
                          className="group flex min-w-[190px] items-center gap-3 text-left"
                          onClick={() => setSelectedImageId(image.image_id)}
                        >
                          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-line bg-panelRaised/60 text-slate-400 transition-colors group-hover:border-mint/30 group-hover:text-mint">
                            <Boxes size={15} />
                          </span>
                          <span className="min-w-0">
                            <span className="block truncate text-xs font-medium text-slate-200">
                              {imageName(image)}
                            </span>
                            <span className="mt-1 block truncate text-[10px] text-slate-500">
                              {image.repo_tags.length > 1
                                ? `${image.repo_tags.length} tags`
                                : image.architecture || "Image"}
                            </span>
                          </span>
                        </button>
                      </td>
                      <td className="font-mono text-xs text-slate-400">
                        {imageTag(image)}
                      </td>
                      <td>
                        <button
                          className="font-mono text-[11px] text-slate-500 hover:text-mint"
                          title={image.image_id}
                          onClick={() => setSelectedImageId(image.image_id)}
                        >
                          {shortImageId(image.image_id)}
                        </button>
                      </td>
                      <td className="font-mono text-xs text-slate-400">
                        {formatBytes(image.size_bytes)}
                      </td>
                      <td className="text-xs text-slate-400" title={formatDate(image.created_at)}>
                        {formatRelative(image.created_at)}
                      </td>
                      <td><ScanStatusBadge status={image.scan_status} /></td>
                      <td>
                        {image.vulnerability_count === null ? (
                          <span className="text-xs text-slate-600">—</span>
                        ) : (
                          <span className="font-mono text-xs text-slate-300">
                            {image.vulnerability_count}
                          </span>
                        )}
                      </td>
                      <td><ImageHealthBadge score={image.health_score} /></td>
                      <td>
                        <Button
                          variant="ghost"
                          icon={ScanLine}
                          className="!px-2.5 !py-1.5"
                          disabled={scanDisabled}
                          onClick={() => onScan(image.image_id)}
                          title={
                            scanDisabled
                              ? "A scan is already queued or running"
                              : "Scan this image"
                          }
                        >
                          {isScanning ? "Queueing" : "Scan"}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {!data.errors.images && data.images.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/60 px-5 py-3 text-[10px] text-slate-500">
            <span>
              Showing {visibleImages.length} of {data.images.length} local images
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Info size={12} />
              Findings remain from the latest successful scan until a newer scan completes.
            </span>
          </div>
        )}
      </Panel>

      {selectedImage && (
        <Panel className="overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line/70 px-5 py-4">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-line bg-panelRaised text-mint">
                <Boxes size={17} />
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                  Image details
                </p>
                <h2 className="mt-1 text-sm font-semibold text-slate-100">
                  {imageName(selectedImage)}
                  <span className="ml-2 font-mono text-xs font-normal text-slate-500">
                    :{imageTag(selectedImage)}
                  </span>
                </h2>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <ScanStatusBadge status={selectedImage.scan_status} />
              <button
                className="icon-button"
                aria-label="Close image details"
                onClick={() => setSelectedImageId(null)}
              >
                <X size={15} />
              </button>
            </div>
          </div>
          <div className="grid gap-5 p-5 lg:grid-cols-[0.8fr_1.2fr]">
            <div>
              <div className="grid grid-cols-2 gap-3">
                <Detail label="Image ID" value={selectedImage.image_id} mono />
                <Detail label="Size" value={formatBytes(selectedImage.size_bytes)} icon={HardDrive} />
                <Detail label="Created" value={formatDate(selectedImage.created_at)} icon={CalendarDays} />
                <Detail
                  label="Last scanned"
                  value={formatDate(selectedImage.last_scanned_at)}
                  icon={ScanLine}
                />
                <Detail label="Architecture" value={selectedImage.architecture ?? "Unknown"} />
                <Detail label="OS" value={selectedImage.operating_system ?? "Unknown"} />
                <div className="col-span-2 rounded-lg border border-line/70 bg-panelRaised/40 p-3">
                  <p className="text-[10px] text-slate-500">Vulnerability health score</p>
                  <div className="mt-2">
                    <ImageHealthBadge score={selectedImage.health_score} />
                  </div>
                </div>
              </div>
              {selectedImage.repo_tags.length > 1 && (
                <div className="mt-4 rounded-lg border border-line/70 bg-panelRaised/40 p-3">
                  <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                    All tags
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedImage.repo_tags.map((tag) => (
                      <span key={tag} className="rounded-md border border-line bg-panel px-2 py-1 font-mono text-[10px] text-slate-400">
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {selectedScans[0]?.error && (
                <div className="mt-4 rounded-lg border border-rose-500/20 bg-rose-500/[0.05] p-3 text-xs leading-5 text-rose-200/75">
                  Latest scan error: {selectedScans[0].error}
                </div>
              )}
            </div>
            <div>
              <div className="mb-3 flex items-center justify-between gap-3">
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">Latest findings</h3>
                  <p className="mt-1 text-[10px] text-slate-500">
                    {selectedFindings.length} finding{selectedFindings.length === 1 ? "" : "s"} from persisted scan results
                  </p>
                </div>
                <Button
                  variant="secondary"
                  icon={ScanLine}
                  disabled={
                    selectedImage.scan_status === "queued" ||
                    selectedImage.scan_status === "running" ||
                    scanningIds.has(selectedImage.image_id)
                  }
                  onClick={() => onScan(selectedImage.image_id)}
                >
                  Rescan
                </Button>
              </div>
              {selectedImage.vulnerability_count === null ? (
                <div className="rounded-lg border border-line/70 bg-panelRaised/35 px-4 py-8 text-center text-xs text-slate-500">
                  Findings are not available until this image has a successful scan.
                </div>
              ) : selectedFindings.length === 0 ? (
                <div className="rounded-lg border border-line/70 bg-panelRaised/35 px-4 py-8 text-center text-xs text-slate-500">
                  The latest successful scan reported no vulnerabilities.
                </div>
              ) : (
                <div className="max-h-[320px] overflow-auto rounded-lg border border-line/70">
                  <table className="data-table min-w-[540px]">
                    <thead>
                      <tr>
                        <th>CVE</th>
                        <th>Severity</th>
                        <th>Package</th>
                        <th>Installed</th>
                        <th>Fixed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedFindings.slice(0, 30).map((finding) => (
                        <tr key={`${finding.scan_id}-${finding.cve_id}-${finding.package_name}`}>
                          <td className="font-mono text-[11px] text-slate-200">{finding.cve_id}</td>
                          <td><SeverityBadge severity={finding.severity} /></td>
                          <td className="text-slate-300">{finding.package_name}</td>
                          <td className="font-mono text-[11px] text-slate-400">{finding.installed_version}</td>
                          <td className="font-mono text-[11px] text-slate-400">{finding.fixed_version ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {selectedImage.scan_status === "failed" &&
                selectedImage.vulnerability_count !== null && (
                  <p className="mt-2 text-[10px] leading-5 text-amber-300/80">
                    The latest rescan failed. Findings shown are retained from the previous successful scan.
                  </p>
                )}
              {selectedFindings.length > 30 && (
                <p className="mt-2 text-[10px] text-slate-500">
                  Showing 30 of {selectedFindings.length} findings.
                </p>
              )}
            </div>
          </div>
        </Panel>
      )}

      {data.images.length > 0 && (
        <div className="flex items-center gap-2 px-1 text-[10px] text-slate-600">
          <ArrowDownWideNarrow size={13} />
          Sort by:
          {(["name", "size", "created", "findings"] as SortKey[]).map((key) => (
            <button
              key={key}
              className={`capitalize hover:text-slate-300 ${sortKey === key ? "text-mint" : ""}`}
              onClick={() => changeSort(key)}
            >
              {key}
            </button>
          ))}
          {descending && <span className="text-slate-600">(descending)</span>}
        </div>
      )}
    </div>
  );
}

function Detail({
  label,
  value,
  mono = false,
  icon: Icon,
}: {
  label: string;
  value: string;
  mono?: boolean;
  icon?: typeof HardDrive;
}) {
  return (
    <div className="min-w-0 rounded-lg border border-line/70 bg-panelRaised/35 p-3">
      <p className="flex items-center gap-1.5 text-[10px] text-slate-500">
        {Icon && <Icon size={12} />}
        {label}
      </p>
      <p className={`mt-2 truncate text-xs text-slate-200 ${mono ? "font-mono" : ""}`} title={value}>
        {value}
      </p>
    </div>
  );
}
