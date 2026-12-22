import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Boxes,
  CheckCircle2,
  Clock3,
  ScanLine,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { DashboardData } from "../hooks/useDashboardData";
import {
  formatDate,
  formatDuration,
  formatRelative,
  imageName,
  shortImageId,
} from "../lib/format";
import type { PageKey } from "../app/navigation";
import { getMonitoringEvents } from "../lib/api";
import { dashboardConfig } from "../lib/config";
import {
  Button,
  EmptyState,
  ErrorState,
  MetricCard,
  Panel,
  ScanStatusBadge,
  SeverityBadge,
} from "../components/ui";
import type { MonitoringEventListResponse, ScanStatus } from "../lib/types";

interface OverviewPageProps {
  data: DashboardData;
  scanAllPending: boolean;
  onNavigate: (page: PageKey) => void;
  onShowImages: (filter: "all" | ScanStatus) => void;
  onScanAll: () => void;
  onRetry: () => void;
}

const severityColors = {
  CRITICAL: "#fb7185",
  HIGH: "#fb923c",
  MEDIUM: "#fbbf24",
  LOW: "#60a5fa",
  UNKNOWN: "#94a3b8",
};

type ActivityRange = 7 | 30;

function dateKey(date: Date): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

export function OverviewPage({
  data,
  scanAllPending,
  onNavigate,
  onShowImages,
  onScanAll,
  onRetry,
}: OverviewPageProps) {
  const [activityRange, setActivityRange] = useState<ActivityRange>(7);
  const [monitoring, setMonitoring] =
    useState<MonitoringEventListResponse | null>(null);
  const [monitoringError, setMonitoringError] = useState<string | null>(null);
  const monitoringInFlight = useRef(false);
  const refreshMonitoring = useCallback(async () => {
    if (monitoringInFlight.current) return;
    monitoringInFlight.current = true;
    try {
      setMonitoring(await getMonitoringEvents());
      setMonitoringError(null);
    } catch (error) {
      setMonitoringError(
        error instanceof Error ? error.message : "Could not load recent changes.",
      );
    } finally {
      monitoringInFlight.current = false;
    }
  }, []);
  useEffect(() => {
    void refreshMonitoring();
    const intervalId = window.setInterval(
      () => void refreshMonitoring(),
      dashboardConfig.monitoringPollIntervalMs,
    );
    return () => window.clearInterval(intervalId);
  }, [refreshMonitoring]);
  const completedScans = data.scans.filter((scan) => scan.status === "completed");
  const scannedLocalImages = data.images.filter(
    (image) => image.scan_status === "completed",
  );
  const scannedImageCount = scannedLocalImages.length;
  const scoredImages = scannedLocalImages.filter(
    (image) => image.health_score !== null,
  );
  const averageHealthScore =
    scoredImages.length === 0
      ? null
      : Math.round(
          scoredImages.reduce(
            (total, image) => total + (image.health_score ?? 0),
            0,
          ) /
            scoredImages.length,
        );
  const awaitingScans = data.images.filter(
    (image) => image.scan_status === "not_scanned",
  ).length;
  const failedScans = data.images.filter((image) => image.scan_status === "failed").length;
  const severityCounts = [
    { name: "Critical", key: "CRITICAL", count: 0 },
    { name: "High", key: "HIGH", count: 0 },
    { name: "Medium", key: "MEDIUM", count: 0 },
    { name: "Low", key: "LOW", count: 0 },
    { name: "Unknown", key: "UNKNOWN", count: 0 },
  ];
  for (const finding of data.findings) {
    const bucket = severityCounts.find(
      (item) => item.key === finding.severity.toUpperCase(),
    );
    if (bucket) bucket.count += 1;
  }
  const activityData = useMemo(() => {
    const now = new Date();
    const days = new Map<
      string,
      { day: string; completed: number; failed: number }
    >();

    for (let offset = activityRange - 1; offset >= 0; offset -= 1) {
      const date = new Date(now);
      date.setHours(0, 0, 0, 0);
      date.setDate(date.getDate() - offset);
      const key = dateKey(date);
      days.set(key, {
        day:
          activityRange === 7
            ? date.toLocaleDateString(undefined, { weekday: "short" })
            : date.toLocaleDateString(undefined, {
                month: "short",
                day: "numeric",
              }),
        completed: 0,
        failed: 0,
      });
    }

    for (const scan of data.scans) {
      if (scan.status !== "completed" && scan.status !== "failed") continue;
      const date = new Date(scan.started_at);
      if (Number.isNaN(date.getTime())) continue;
      const bucket = days.get(dateKey(date));
      if (bucket) bucket[scan.status] += 1;
    }

    return Array.from(days.values());
  }, [activityRange, data.scans]);
  const hasCompletedScans = completedScans.length > 0;
  const imageError = data.errors.images;

  if (data.loading) {
    return (
      <div className="space-y-5">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }, (_, index) => (
            <div key={index} className="metric-card h-[132px] animate-pulse">
              <div className="h-3 w-24 rounded bg-white/5" />
              <div className="mt-5 h-7 w-16 rounded bg-white/5" />
              <div className="mt-4 h-3 w-32 rounded bg-white/5" />
            </div>
          ))}
        </div>
        <Panel>
          <div className="h-[280px] animate-pulse rounded-xl bg-white/[0.025]" />
        </Panel>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {(data.errors.images || data.errors.scans || data.errors.findings) && (
        <ErrorState
          message={
            [
              data.errors.images && `Images: ${data.errors.images}`,
              data.errors.scans && `Scans: ${data.errors.scans}`,
              data.errors.findings && `Findings: ${data.errors.findings}`,
            ]
              .filter(Boolean)
              .join(" · ")
          }
          onRetry={onRetry}
        />
      )}

      <section className="overview-hero relative overflow-hidden rounded-2xl border border-mint/15 bg-panel/80 px-5 py-6 shadow-panel sm:px-7">
        <div className="pointer-events-none absolute -right-20 -top-32 h-72 w-72 rounded-full bg-mint/[0.08] blur-3xl" />
        <div className="relative flex flex-wrap items-center justify-between gap-5">
          <div className="max-w-2xl">
            <p className="inline-flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.18em] text-mint/80">
              <ShieldCheck size={13} />
              Local-first image security, with ECR support
            </p>
            <h1 className="mt-3 text-xl font-semibold tracking-[-0.035em] text-slate-50 sm:text-2xl">
              Know what’s inside your images.
            </h1>
            <p className="mt-2 max-w-xl text-xs leading-6 text-slate-400 sm:text-sm">
              Scan local Docker inventory or ECR images with Trivy, then follow scan results over time.
            </p>
          </div>
          <Button
            variant="primary"
            icon={ScanLine}
            className="!min-h-10 !px-4"
            onClick={onScanAll}
            disabled={scanAllPending || imageError !== undefined || data.images.length === 0}
          >
            {scanAllPending ? "Queueing scans…" : "Scan local inventory"}
          </Button>
        </div>
      </section>

      <div className="overview-metrics grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <MetricCard
          label="Local images"
          value={imageError ? "—" : data.images.length}
          helper="Discovered on this Docker Engine"
          icon={Boxes}
          tint="blue"
          onClick={() => onShowImages("all")}
        />
        <MetricCard
          label="Scanned local images"
          value={data.errors.scans ? "—" : scannedImageCount}
          helper="Local images with a successful scan"
          icon={CheckCircle2}
          tint="mint"
          onClick={() => onShowImages("completed")}
        />
        <MetricCard
          label="Awaiting scan"
          value={imageError ? "—" : awaitingScans}
          helper={failedScans ? `${failedScans} local failed · retry available` : "Local images not yet scanned"}
          icon={ScanLine}
          tint="amber"
          onClick={() => onShowImages("not_scanned")}
        />
        <MetricCard
          label="Average health score"
          value={averageHealthScore === null ? "—" : `${averageHealthScore}/100`}
          helper="Successful local scans only"
          icon={ShieldCheck}
          tint="blue"
          onClick={() => onShowImages("completed")}
        />
        <MetricCard
          label="Current findings"
          value={
            data.errors.findings
              ? "—"
              : hasCompletedScans
                ? data.findings.length
                : "—"
          }
          helper={hasCompletedScans ? "From latest local and ECR scans" : "No completed scans yet"}
          icon={ShieldCheck}
          tint="rose"
          onClick={() => onNavigate("vulnerabilities")}
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.4fr_0.85fr]">
        <Panel className="overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-4 px-5 pt-5">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                Vulnerability posture
              </p>
              <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
                Severity distribution
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Severity breakdown from the latest completed scans
              </p>
            </div>
            <span className="rounded-full border border-line bg-panelRaised/50 px-2.5 py-1 text-[10px] text-slate-400">
              {data.findings.length.toLocaleString()} total
            </span>
          </div>

          {data.errors.findings ? (
            <div className="px-5 pb-5 pt-6">
              <ErrorState message={data.errors.findings} onRetry={onRetry} />
            </div>
          ) : !hasCompletedScans ? (
            <EmptyState
              icon={ShieldCheck}
              title="No completed scans yet"
              description="Run a Trivy scan on a local image to populate severity counts with real findings."
              action={
                <Button
                  variant="primary"
                  icon={ScanLine}
                  onClick={onScanAll}
                  disabled={scanAllPending || data.images.length === 0}
                >
                  {data.images.length === 0 ? "No local images" : "Scan local inventory"}
                </Button>
              }
            />
          ) : data.findings.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="No vulnerabilities found"
              description="The latest completed scans reported no vulnerability findings."
            />
          ) : (
            <div className="grid gap-2 px-5 pb-5 pt-4 sm:grid-cols-[minmax(0,1fr)_170px]">
              <div className="relative h-[230px] min-w-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Tooltip
                      contentStyle={{
                        background: "var(--chart-tooltip-surface)",
                        border: "1px solid var(--chart-tooltip-border)",
                        borderRadius: 12,
                        fontSize: 11,
                        boxShadow: "0 12px 32px rgba(0,0,0,.32)",
                      }}
                      itemStyle={{ color: "var(--chart-tooltip-text)" }}
                      labelStyle={{ color: "var(--chart-tooltip-muted)" }}
                      formatter={(value, name) => [
                        Number(value).toLocaleString(),
                        `${name} findings`,
                      ]}
                    />
                    <Pie
                      data={severityCounts}
                      dataKey="count"
                      nameKey="name"
                      innerRadius="62%"
                      outerRadius="84%"
                      paddingAngle={3}
                      stroke="none"
                      isAnimationActive
                      animationDuration={760}
                      animationEasing="ease-out"
                    >
                      {severityCounts.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={severityColors[entry.key as keyof typeof severityColors]}
                          className="chart-segment"
                        />
                      ))}
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-2xl font-semibold tracking-tight text-slate-100">
                    {data.findings.length.toLocaleString()}
                  </span>
                  <span className="mt-1 text-[9px] font-medium uppercase tracking-[0.14em] text-slate-500">
                    findings
                  </span>
                </div>
              </div>
              <div className="flex flex-col justify-center gap-1 border-t border-line/60 pt-3 sm:border-l sm:border-t-0 sm:pl-5 sm:pt-0">
                {severityCounts.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between gap-3 rounded-lg px-2 py-2 transition-colors hover:bg-white/[0.035]"
                    title={`${item.count.toLocaleString()} ${item.name.toLowerCase()} findings`}
                  >
                    <div className="flex items-center gap-2.5">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{
                          backgroundColor:
                            severityColors[item.key as keyof typeof severityColors],
                        }}
                      />
                      <span className="text-xs text-slate-400">{item.name}</span>
                    </div>
                    <span className="font-mono text-xs font-medium text-slate-200">
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>

        <Panel className="overflow-hidden">
          <div className="flex items-center justify-between border-b border-line/70 px-5 py-4">
            <div className="flex items-center gap-2">
              <Activity size={15} className="text-mint" />
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                  Monitoring
                </p>
                <h2 className="mt-1 text-sm font-semibold text-slate-100">
                  Recent changes
                </h2>
              </div>
            </div>
            <span className="text-[10px] text-slate-500">
              Updates every {Math.round(dashboardConfig.monitoringPollIntervalMs / 1000)}s
            </span>
          </div>
          {monitoringError ? (
            <div className="p-5">
              <ErrorState
                message={monitoringError}
                onRetry={() => void refreshMonitoring()}
              />
            </div>
          ) : monitoring === null ? (
            <div className="h-24 animate-pulse bg-white/[0.015]" />
          ) : monitoring.events.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No changes recorded yet"
              description="New local images, tag changes, and changed findings from rescans will appear here."
            />
          ) : (
            <div className="divide-y divide-line/50">
              {monitoring.events.slice(0, 5).map((event) => (
                <div key={event.id} className="flex items-start gap-3 px-5 py-3.5">
                  <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-mint/80" />
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium text-slate-200">
                      {event.message}
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-slate-600">
                      {shortImageId(event.image_id)}
                    </p>
                  </div>
                  <span
                    className="shrink-0 text-[10px] text-slate-600"
                    title={formatDate(event.occurred_at)}
                  >
                    {formatRelative(event.occurred_at)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel className="flex flex-col gap-3 p-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">
              Compliance
            </p>
            <p className="mt-1 text-sm font-semibold text-slate-200">
              Not assessed
            </p>
            <p className="mt-1 text-xs text-slate-500">
              No compliance benchmark is configured. Health scores summarize
              Trivy vulnerability findings only.
            </p>
          </div>
          <span className="rounded-full border border-amber-400/20 bg-amber-400/[0.07] px-3 py-1.5 text-[10px] font-medium text-amber-200">
            Benchmark not configured
          </span>
        </Panel>

        <Panel className="overflow-hidden">
          <div className="flex items-center justify-between border-b border-line/70 px-5 py-4">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                Activity
              </p>
              <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
                Recent scans
              </h2>
            </div>
            <button
              className="text-[11px] font-medium text-mint/90 hover:text-mint"
              onClick={() => onNavigate("history")}
            >
              View history <ArrowRight size={13} className="ml-1 inline" />
            </button>
          </div>
          {data.errors.scans ? (
            <div className="p-5">
              <ErrorState message={data.errors.scans} onRetry={onRetry} />
            </div>
          ) : data.scans.length === 0 ? (
            <EmptyState
              icon={Clock3}
              title="No scan activity"
              description="Queued and completed image scans will appear here."
            />
          ) : (
            <div className="divide-y divide-line/50">
              {data.scans.slice(0, 5).map((scan) => (
                <div key={scan.id} className="flex items-center gap-3 px-5 py-3.5">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-line bg-panelRaised/60 text-slate-400">
                    <ScanLine size={15} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-medium text-slate-200">
                      {scan.image_tags[0] || scan.image_id.slice(0, 19)}
                    </p>
                    <p className="mt-1 text-[10px] text-slate-500">
                      {formatRelative(scan.started_at)}
                      {scan.duration_ms !== null && ` · ${formatDuration(scan.duration_ms)}`}
                    </p>
                  </div>
                  <ScanStatusBadge status={scan.status} />
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <Panel className="overflow-hidden">
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line/70 px-5 py-4">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
              Scan history
            </p>
            <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
              Scan activity
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Completed and failed scans by day
            </p>
          </div>
          <div className="inline-flex rounded-lg border border-line bg-[#0d1521] p-1" aria-label="Scan activity range">
            {([7, 30] as const).map((range) => (
              <button
                key={range}
                type="button"
                aria-pressed={activityRange === range}
                className={`rounded-md px-3 py-1.5 text-[10px] font-medium transition-all duration-150 ${
                  activityRange === range
                    ? "bg-panelRaised text-slate-100 shadow-sm"
                    : "text-slate-500 hover:text-slate-300"
                }`}
                onClick={() => setActivityRange(range)}
              >
                {range} days
              </button>
            ))}
          </div>
        </div>
        {data.errors.scans ? (
          <div className="p-5">
            <ErrorState message={data.errors.scans} onRetry={onRetry} />
          </div>
        ) : !data.scans.some(
            (scan) => scan.status === "completed" || scan.status === "failed",
          ) ? (
          <EmptyState
            icon={Clock3}
            title="No scan activity yet"
            description="Completed and failed scan records will appear here."
          />
        ) : (
          <div className="h-[240px] px-3 py-4 sm:px-5">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                key={activityRange}
                data={activityData}
                margin={{ top: 8, right: 10, left: -18, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="completedScansFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#6de0b0" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#6de0b0" stopOpacity={0.01} />
                  </linearGradient>
                  <linearGradient id="failedScansFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#fb7185" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#fb7185" stopOpacity={0.01} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke="#263447" strokeDasharray="3 5" />
                <XAxis
                  dataKey="day"
                  tick={{ fill: "#8290a4", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  minTickGap={20}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: "#66758a", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "#111a27",
                    border: "1px solid #263447",
                    borderRadius: 12,
                    color: "#e2e8f0",
                    fontSize: 11,
                    boxShadow: "0 12px 32px rgba(0,0,0,.32)",
                  }}
                  formatter={(value, name) => [
                    Number(value).toLocaleString(),
                    name === "completed" ? "Completed" : "Failed",
                  ]}
                />
                <Area
                  type="monotone"
                  dataKey="completed"
                  name="completed"
                  stroke="#6de0b0"
                  strokeWidth={2}
                  fill="url(#completedScansFill)"
                  activeDot={{ r: 4, strokeWidth: 0 }}
                  isAnimationActive
                  animationDuration={720}
                  animationEasing="ease-out"
                />
                <Area
                  type="monotone"
                  dataKey="failed"
                  name="failed"
                  stroke="#fb7185"
                  strokeWidth={2}
                  fill="url(#failedScansFill)"
                  activeDot={{ r: 4, strokeWidth: 0 }}
                  isAnimationActive
                  animationDuration={720}
                  animationEasing="ease-out"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
        <div className="flex items-center gap-5 border-t border-line/60 px-5 py-3 text-[10px] text-slate-500">
          <span className="inline-flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-mint" />
            Completed
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-rose-400" />
            Failed
          </span>
          <span className="ml-auto">Derived from persisted scan history</span>
        </div>
      </Panel>

      <Panel className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-line/70 px-5 py-4">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
              Latest findings
            </p>
            <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
              Vulnerabilities requiring attention
            </h2>
          </div>
          <button
            className="text-[11px] font-medium text-mint/90 hover:text-mint"
            onClick={() => onNavigate("vulnerabilities")}
          >
            View findings <ArrowRight size={13} className="ml-1 inline" />
          </button>
        </div>
        {data.errors.findings ? (
          <div className="p-5">
            <ErrorState message={data.errors.findings} onRetry={onRetry} />
          </div>
        ) : !hasCompletedScans || data.findings.length === 0 ? (
          <EmptyState
            icon={AlertTriangle}
            title={hasCompletedScans ? "No findings to show" : "Findings appear after a scan"}
            description={
              hasCompletedScans
                ? "No vulnerabilities were reported by the latest completed scans."
                : "DockBastion displays only results returned by Trivy; it never invents or estimates findings."
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[690px]">
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Severity</th>
                  <th>Package</th>
                  <th>Installed</th>
                  <th>Fixed version</th>
                  <th>Image</th>
                  <th>CVSS</th>
                </tr>
              </thead>
              <tbody>
                {data.findings.slice(0, 6).map((finding) => {
                  const image = data.images.find(
                    (candidate) => candidate.image_id === finding.image_id,
                  );
                  return (
                    <tr key={`${finding.scan_id}-${finding.cve_id}-${finding.package_name}`}>
                      <td className="font-mono text-xs text-slate-200">{finding.cve_id}</td>
                      <td><SeverityBadge severity={finding.severity} /></td>
                      <td className="text-slate-300">{finding.package_name}</td>
                      <td className="font-mono text-xs text-slate-400">{finding.installed_version}</td>
                      <td className="font-mono text-xs text-slate-400">{finding.fixed_version ?? "—"}</td>
                      <td className="max-w-[150px] truncate text-slate-400">
                        {image ? imageName(image) : finding.image_id.slice(0, 19)}
                      </td>
                      <td className="font-mono text-xs text-slate-300">
                        {finding.cvss_score?.toFixed(1) ?? "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {data.findings.length > 6 && (
          <div className="border-t border-line/60 px-5 py-3 text-center text-[11px] text-slate-500">
            Showing 6 of {data.findings.length} findings
          </div>
        )}
      </Panel>

      <div className="flex flex-wrap items-center justify-between gap-3 px-1 text-[10px] text-slate-600">
        <span>
          {data.updatedAt
            ? `Data refreshed ${formatDate(data.updatedAt)}`
            : "Waiting for first data refresh"}
        </span>
        <span>Inventory counts are local Docker; findings and history can include ECR.</span>
      </div>
    </div>
  );
}
