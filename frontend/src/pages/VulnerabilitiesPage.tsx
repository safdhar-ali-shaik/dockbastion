import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  AlertTriangle,
  ExternalLink,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import { imageName, shortImageId } from "../lib/format";
import type { VulnerabilityFinding } from "../lib/types";
import {
  EmptyState,
  ErrorState,
  Panel,
  SectionHeading,
  SeverityBadge,
} from "../components/ui";

type SeverityFilter = "all" | "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
type SortKey = "severity" | "cvss" | "package" | "cve";

interface VulnerabilitiesPageProps {
  data: DashboardData;
  onRetry: () => void;
}

const severityRank: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNKNOWN: 4,
};

const severityColors: Record<string, string> = {
  CRITICAL: "#fb7185",
  HIGH: "#fb923c",
  MEDIUM: "#fbbf24",
  LOW: "#60a5fa",
  UNKNOWN: "#94a3b8",
};

export function VulnerabilitiesPage({
  data,
  onRetry,
}: VulnerabilitiesPageProps) {
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [descending, setDescending] = useState(false);
  const [selectedFinding, setSelectedFinding] =
    useState<VulnerabilityFinding | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const selectedFindingImage = selectedFinding
    ? data.images.find((item) => item.image_id === selectedFinding.image_id)
    : undefined;

  useEffect(() => {
    if (!selectedFinding) return;
    const previousFocus =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeButtonRef.current?.focus();
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelectedFinding(null);
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus();
    };
  }, [selectedFinding]);

  const findings = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = data.findings.filter((finding) => {
      const matchesSeverity =
        severityFilter === "all" ||
        finding.severity.toUpperCase() === severityFilter;
      const matchesQuery =
        !needle ||
        [
          finding.cve_id,
          finding.title,
          finding.package_name,
          finding.installed_version,
          finding.target,
          finding.image_id,
          finding.description,
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle);
      return matchesSeverity && matchesQuery;
    });

    return filtered.sort((left, right) => {
      let comparison = 0;
      if (sortKey === "severity") {
        comparison =
          (severityRank[left.severity.toUpperCase()] ?? 5) -
          (severityRank[right.severity.toUpperCase()] ?? 5);
      } else if (sortKey === "cvss") {
        comparison = (left.cvss_score ?? -1) - (right.cvss_score ?? -1);
      } else if (sortKey === "package") {
        comparison = left.package_name.localeCompare(right.package_name);
      } else {
        comparison = left.cve_id.localeCompare(right.cve_id);
      }
      return descending ? -comparison : comparison;
    });
  }, [data.findings, descending, query, severityFilter, sortKey]);
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const finding of data.findings) {
      const severity = finding.severity.toUpperCase();
      counts[severity] = (counts[severity] ?? 0) + 1;
    }
    return counts;
  }, [data.findings]);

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
      {data.errors.findings && (
        <ErrorState message={data.errors.findings} onRetry={onRetry} />
      )}
      <Panel className="overflow-hidden">
        <div className="border-b border-line/70 px-5 py-5">
          <SectionHeading
            eyebrow="Latest successful scans"
            title={data.errors.findings ? "— findings" : `${data.findings.length} findings`}
            description="Findings are retained from each image's latest successful Trivy scan."
          />
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const).map(
              (severity) => {
                const count = severityCounts[severity] ?? 0;
                const share = !data.errors.findings && data.findings.length
                ? (count / data.findings.length) * 100
                : 0;
                return (
                  <button
                    key={severity}
                    type="button"
                    aria-pressed={severityFilter === severity}
                    title={`Filter to ${count} ${severity.toLowerCase()} findings`}
                    className={`group rounded-lg border px-3 py-2.5 text-left transition-all duration-150 hover:-translate-y-0.5 ${
                      severityFilter === severity
                        ? "border-mint/30 bg-mint/[0.07] text-slate-100"
                        : "border-line/80 bg-panelRaised/25 text-slate-400 hover:border-slate-500/60 hover:bg-panelRaised/50"
                    }`}
                    onClick={() =>
                      setSeverityFilter((current) =>
                        current === severity ? "all" : severity,
                      )
                    }
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="text-[9px] font-semibold uppercase tracking-[0.12em]">
                        {severity}
                      </span>
                      <span className="font-mono text-sm font-semibold text-slate-100">
                        {data.errors.findings ? "—" : count.toLocaleString()}
                      </span>
                    </span>
                    <span className="mt-2 block h-1 overflow-hidden rounded-full bg-white/[0.06]">
                      <span
                        className="block h-full rounded-full transition-[width] duration-300"
                        style={{
                          width: `${share}%`,
                          backgroundColor: severityColors[severity],
                        }}
                      />
                    </span>
                  </button>
                );
              },
            )}
          </div>
        </div>

        <div className="flex flex-col gap-3 border-b border-line/60 px-5 py-4 sm:flex-row">
          <label className="search-field flex-1">
            <Search size={15} className="shrink-0 text-slate-500" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search CVE, package, image, or description…"
              aria-label="Search vulnerabilities"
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
            className="select-field sm:w-40"
            value={severityFilter}
            onChange={(event) =>
              setSeverityFilter(event.target.value as SeverityFilter)
            }
            aria-label="Filter by severity"
          >
            <option value="all">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="UNKNOWN">Unknown</option>
          </select>
          <select
            className="select-field sm:w-40"
            value={sortKey}
            onChange={(event) => setSortKey(event.target.value as SortKey)}
            aria-label="Sort vulnerabilities"
          >
            <option value="severity">Sort: severity</option>
            <option value="cvss">Sort: CVSS score</option>
            <option value="package">Sort: package</option>
            <option value="cve">Sort: CVE ID</option>
          </select>
          <button
            className="icon-button"
            aria-label={descending ? "Sort ascending" : "Sort descending"}
            title={descending ? "Sort ascending" : "Sort descending"}
            onClick={() => setDescending((value) => !value)}
          >
            <span className="font-mono text-[10px]">{descending ? "↓" : "↑"}</span>
          </button>
        </div>

        {data.errors.findings ? null : data.findings.length === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title={data.scans.some((scan) => scan.status === "completed") ? "No findings reported" : "No scan results yet"}
            description={
              data.scans.some((scan) => scan.status === "completed")
                ? "The latest successful scans returned no vulnerability findings."
                : "Scan a local Docker or ECR image with Trivy to see actual findings here."
            }
          />
        ) : findings.length === 0 ? (
          <EmptyState
            icon={AlertTriangle}
            title="No matching vulnerabilities"
            description="Try changing the search text or severity filter."
            action={
              <button
                className="text-xs font-medium text-mint hover:text-mint/80"
                onClick={() => {
                  setQuery("");
                  setSeverityFilter("all");
                }}
              >
                Clear filters
              </button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[980px]">
              <thead>
                <tr>
                  <th>CVE / vulnerability</th>
                  <th>Severity</th>
                  <th>Package</th>
                  <th>Installed</th>
                  <th>Fixed version</th>
                  <th>Image</th>
                  <th>CVSS</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {findings.map((finding, index) => {
                  const image = data.images.find(
                    (item) => item.image_id === finding.image_id,
                  );
                  return (
                    <tr
                      key={`${finding.scan_id}-${finding.cve_id}-${finding.package_name}-${index}`}
                      className={
                        selectedFinding === finding ? "table-row-selected" : ""
                      }
                    >
                      <td className="max-w-[240px]">
                        <button
                          className="block text-left"
                          title="Open vulnerability details"
                          onClick={() => setSelectedFinding(finding)}
                        >
                          <span className="font-mono text-xs font-medium text-slate-200">
                            {finding.cve_id}
                          </span>
                          <span className="mt-1 block truncate text-[10px] text-slate-500">
                            {finding.title || "Vulnerability details"}
                          </span>
                        </button>
                      </td>
                      <td><SeverityBadge severity={finding.severity} /></td>
                      <td className="text-xs text-slate-300">{finding.package_name}</td>
                      <td className="font-mono text-[11px] text-slate-400">{finding.installed_version}</td>
                      <td className="font-mono text-[11px] text-slate-400">{finding.fixed_version ?? "—"}</td>
                      <td
                        className="max-w-[160px] truncate text-xs text-slate-400"
                        title={image?.repo_tags.join(", ") ?? finding.image_id}
                      >
                        {image ? imageName(image) : shortImageId(finding.image_id)}
                      </td>
                      <td className="font-mono text-xs text-slate-300">
                        {finding.cvss_score?.toFixed(1) ?? "—"}
                      </td>
                      <td>
                        <button
                          className="icon-button h-7 w-7"
                          aria-label={`View ${finding.cve_id} details`}
                          onClick={() => setSelectedFinding(finding)}
                        >
                          <ExternalLink size={13} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {findings.length > 0 && (
          <div className="border-t border-line/60 px-5 py-3 text-[10px] text-slate-500">
            Showing {findings.length} finding{findings.length === 1 ? "" : "s"} · sorted by{" "}
            {sortKey}
          </div>
        )}
      </Panel>

      {selectedFinding && createPortal(
        <div
          className="modal-backdrop fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setSelectedFinding(null);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="finding-title"
            className="modal-content max-h-[90vh] w-full max-w-2xl overflow-auto rounded-2xl border border-line bg-[#111a27] shadow-2xl shadow-black/50"
          >
            <div className="flex items-start justify-between gap-4 border-b border-line/70 p-5">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2
                    id="finding-title"
                    className="font-mono text-base font-semibold text-slate-100"
                  >
                    {selectedFinding.cve_id}
                  </h2>
                  <SeverityBadge severity={selectedFinding.severity} />
                </div>
                <p className="mt-2 text-sm text-slate-300">
                  {selectedFinding.title || "Vulnerability finding"}
                </p>
              </div>
              <button
                ref={closeButtonRef}
                className="icon-button"
                aria-label="Close vulnerability details"
                onClick={() => setSelectedFinding(null)}
              >
                <X size={16} />
              </button>
            </div>
            <div className="space-y-5 p-5">
              <div className="grid gap-3 sm:grid-cols-3">
                <DetailBox label="Package" value={selectedFinding.package_name} />
                <DetailBox label="Installed version" value={selectedFinding.installed_version} />
                <DetailBox label="Fixed version" value={selectedFinding.fixed_version ?? "No fix listed"} />
                <DetailBox label="CVSS" value={selectedFinding.cvss_score?.toFixed(1) ?? "Not scored"} />
                <DetailBox
                  label="Target image"
                  value={
                    selectedFindingImage
                      ? imageName(selectedFindingImage)
                      : shortImageId(selectedFinding.image_id)
                  }
                />
                <DetailBox label="Target" value={selectedFinding.target || "—"} />
              </div>
              {selectedFinding.description && (
                <div>
                  <h3 className="mb-2 text-xs font-semibold text-slate-200">Description</h3>
                  <p className="whitespace-pre-line text-xs leading-6 text-slate-400">
                    {selectedFinding.description}
                  </p>
                </div>
              )}
              {selectedFinding.references.length > 0 && (
                <div>
                  <h3 className="mb-2 text-xs font-semibold text-slate-200">
                    References ({selectedFinding.references.length})
                  </h3>
                  <ul className="space-y-2">
                    {selectedFinding.references.map((reference) => (
                      <li key={reference}>
                        <a
                          className="inline-flex max-w-full items-center gap-1.5 break-all text-[11px] text-sky-300 hover:text-sky-200"
                          href={reference}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {reference}
                          <ExternalLink size={11} className="shrink-0" />
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="border-t border-line/70 pt-4 text-[10px] leading-5 text-slate-600">
                Security findings are presented as reported by Trivy. Review upstream advisories and package maintainers before making remediation decisions.
              </p>
            </div>
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}

function DetailBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 rounded-lg border border-line/70 bg-panelRaised/40 p-3">
      <p className="text-[10px] text-slate-500">{label}</p>
      <p className="mt-1.5 break-words text-xs text-slate-200">{value}</p>
    </div>
  );
}
