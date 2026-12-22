import { useMemo, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Clock3,
  Search,
  X,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import { formatDate, formatDuration, imageName, shortImageId } from "../lib/format";
import type { ScanRecord, ScanStatus } from "../lib/types";
import {
  EmptyState,
  ErrorState,
  Panel,
  ScanStatusBadge,
  SectionHeading,
} from "../components/ui";

type HistoryStatus = "all" | Exclude<ScanStatus, "not_scanned">;

interface HistoryPageProps {
  data: DashboardData;
  onRetry: () => void;
}

export function HistoryPage({ data, onRetry }: HistoryPageProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<HistoryStatus>("all");
  const [selectedScan, setSelectedScan] = useState<ScanRecord | null>(null);

  const scans = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return data.scans.filter((scan) => {
      const matchesStatus = statusFilter === "all" || scan.status === statusFilter;
      const matchesQuery =
        !needle ||
        scan.image_tags.join(" ").toLowerCase().includes(needle) ||
        scan.image_id.toLowerCase().includes(needle) ||
        scan.id.toLowerCase().includes(needle);
      return matchesStatus && matchesQuery;
    });
  }, [data.scans, query, statusFilter]);

  const completed = data.scans.filter((scan) => scan.status === "completed").length;
  const failed = data.scans.filter((scan) => scan.status === "failed").length;
  const active = data.scans.filter(
    (scan) => scan.status === "queued" || scan.status === "running",
  ).length;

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
      {data.errors.scans && (
        <ErrorState message={data.errors.scans} onRetry={onRetry} />
      )}
      <div className="grid gap-3 sm:grid-cols-3">
        <HistoryMetric label="Completed scans" value={data.errors.scans ? "—" : completed} icon={CheckCircle2} tint="mint" />
        <HistoryMetric label="In progress" value={data.errors.scans ? "—" : active} icon={Clock3} tint="blue" />
        <HistoryMetric label="Failed scans" value={data.errors.scans ? "—" : failed} icon={AlertCircle} tint="rose" />
      </div>

      <Panel className="overflow-hidden">
        <div className="border-b border-line/70 px-5 py-5">
          <SectionHeading
            eyebrow="Persistent local state"
            title="Scan history"
            description="Scan records are stored in the local application data volume."
          />
        </div>
        <div className="flex flex-col gap-3 border-b border-line/60 px-5 py-4 sm:flex-row">
          <label className="search-field flex-1">
            <Search size={15} className="shrink-0 text-slate-500" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search image, tag, or scan ID…"
              aria-label="Search scan history"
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
            className="select-field sm:w-44"
            value={statusFilter}
            onChange={(event) =>
              setStatusFilter(event.target.value as HistoryStatus)
            }
            aria-label="Filter scan history by status"
          >
            <option value="all">All statuses</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>

        {data.errors.scans ? null : data.scans.length === 0 ? (
          <EmptyState
            icon={Clock3}
            title="No scan history"
            description="Start a scan on one of your local images to create the first history record."
          />
        ) : scans.length === 0 ? (
          <EmptyState
            icon={Search}
            title="No matching scans"
            description="Try a different query or status filter."
            action={
              <button
                className="text-xs font-medium text-mint"
                onClick={() => {
                  setQuery("");
                  setStatusFilter("all");
                }}
              >
                Clear filters
              </button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[840px]">
              <thead>
                <tr>
                  <th>Image</th>
                  <th>Started</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Duration</th>
                  <th>Scan ID</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => {
                  const image = data.images.find(
                    (item) => item.image_id === scan.image_id,
                  );
                  return (
                    <tr
                      key={scan.id}
                      className={
                        selectedScan?.id === scan.id ? "table-row-selected" : ""
                      }
                    >
                      <td className="max-w-[210px]">
                        <span className="block truncate text-xs font-medium text-slate-200">
                          {scan.image_tags[0] ||
                            (image ? imageName(image) : shortImageId(scan.image_id))}
                        </span>
                        <span className="mt-1 block font-mono text-[10px] text-slate-600">
                          {shortImageId(scan.image_id)}
                        </span>
                      </td>
                      <td className="text-xs text-slate-400">{formatDate(scan.started_at)}</td>
                      <td><ScanStatusBadge status={scan.status} /></td>
                      <td className="font-mono text-xs text-slate-300">
                        {scan.vulnerability_count === null ? "—" : scan.vulnerability_count}
                      </td>
                      <td className="font-mono text-xs text-slate-400">{formatDuration(scan.duration_ms)}</td>
                      <td className="font-mono text-[10px] text-slate-500">{scan.id.slice(0, 12)}</td>
                      <td>
                        <button
                          className="text-[11px] font-medium text-mint/80 hover:text-mint"
                          onClick={() => setSelectedScan(scan)}
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selectedScan && (
        <Panel className="overflow-hidden">
          <div className="flex items-start justify-between gap-4 border-b border-line/70 px-5 py-4">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                Scan details
              </p>
              <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
                {selectedScan.image_tags[0] ||
                  shortImageId(selectedScan.image_id)}
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <ScanStatusBadge status={selectedScan.status} />
              <button
                className="icon-button"
                aria-label="Close scan details"
                onClick={() => setSelectedScan(null)}
              >
                <X size={15} />
              </button>
            </div>
          </div>
          <div className="grid gap-3 p-5 sm:grid-cols-2 lg:grid-cols-4">
            <Detail label="Scan ID" value={selectedScan.id} />
            <Detail label="Image ID" value={selectedScan.image_id} />
            <Detail label="Started" value={formatDate(selectedScan.started_at)} />
            <Detail label="Finished" value={formatDate(selectedScan.finished_at)} />
            <Detail label="Duration" value={formatDuration(selectedScan.duration_ms)} />
            <Detail
              label="Vulnerabilities"
              value={
                selectedScan.vulnerability_count === null
                  ? "Not available"
                  : String(selectedScan.vulnerability_count)
              }
            />
            {selectedScan.error && (
              <div className="rounded-lg border border-rose-500/20 bg-rose-500/[0.05] p-3 sm:col-span-2 lg:col-span-4">
                <p className="text-[10px] font-medium uppercase tracking-wide text-rose-300">
                  Scan error
                </p>
                <p className="mt-2 break-words text-xs leading-5 text-rose-100/70">
                  {selectedScan.error}
                </p>
              </div>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}

function HistoryMetric({
  label,
  value,
  icon: Icon,
  tint,
}: {
  label: string;
  value: string | number;
  icon: typeof Clock3;
  tint: "mint" | "blue" | "rose";
}) {
  return (
    <div className="metric-card flex items-center justify-between gap-4">
      <div>
        <p className="text-xs font-medium text-slate-400">{label}</p>
        <p className="mt-3 text-[26px] font-semibold leading-none tracking-[-0.04em] text-slate-100">
          {value}
        </p>
      </div>
      <div className={`metric-icon metric-icon-${tint}`}>
        <Icon size={17} />
      </div>
    </div>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 rounded-lg border border-line/70 bg-panelRaised/40 p-3">
      <p className="text-[10px] text-slate-500">{label}</p>
      <p className="mt-1.5 break-all font-mono text-[11px] text-slate-200">{value}</p>
    </div>
  );
}
