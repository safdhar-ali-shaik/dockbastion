import {
  ArrowDownToLine,
  CheckCircle2,
  CircleAlert,
  FileJson2,
  FileSpreadsheet,
  FileText,
  LockKeyhole,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import { getVulnerabilityReportUrl } from "../lib/api";
import { Panel, SectionHeading } from "../components/ui";

interface ReportsPageProps {
  data: DashboardData;
}

export function ReportsPage({ data }: ReportsPageProps) {
  const canExport = !data.errors.findings;
  const hasSuccessfulScan =
    data.findings.length > 0 ||
    data.scans.some((scan) => scan.status === "completed");
  const scanSummaryUnavailable = !!data.errors.scans && !hasSuccessfulScan;
  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

  return (
    <div className="space-y-5">
      <Panel className="overflow-hidden">
        <div className="border-b border-line/70 px-5 py-5">
          <SectionHeading
            eyebrow="Export center"
            title="Security reports"
            description="Download findings from the latest successful Trivy scan for each eligible local or ECR image."
          />
        </div>
        <div className="grid gap-3 p-5 sm:grid-cols-2 xl:grid-cols-4">
          <div className="rounded-lg border border-line/70 bg-panelRaised/35 p-4 sm:col-span-2 xl:col-span-1">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
              Current findings
            </p>
            <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">
              {data.errors.findings ? "—" : data.findings.length}
            </p>
            <p className="mt-1 text-[10px] text-slate-500">
              {data.errors.findings || scanSummaryUnavailable
                ? "Scan results are unavailable"
                : !hasSuccessfulScan
                ? "No successful scan results yet"
                : "Across latest successful image scans"}
            </p>
          </div>
          {severities.map((severity) => {
            const count = data.findings.filter(
              (finding) => finding.severity.toUpperCase() === severity,
            ).length;
            return (
              <div
                key={severity}
                className="rounded-lg border border-line/70 bg-panelRaised/35 p-4"
              >
                <p className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                  {severity}
                </p>
                <p className="mt-2 font-mono text-lg font-semibold text-slate-200">
                  {data.errors.findings ? "—" : count}
                </p>
              </div>
            );
          })}
        </div>
        {data.errors.findings && (
          <div className="mx-5 mb-5 flex items-start gap-2 rounded-lg border border-rose-400/15 bg-rose-400/[0.05] p-3 text-xs text-rose-200/80">
            <CircleAlert size={15} className="mt-0.5 shrink-0" />
            Findings could not be loaded. Exports are disabled until the API data is available.
          </div>
        )}
      </Panel>

      <div className="grid gap-3 md:grid-cols-3">
        <ReportFormat
          icon={FileSpreadsheet}
          name="CSV"
          detail="Spreadsheet-ready vulnerability findings"
          href={getVulnerabilityReportUrl("csv")}
          disabled={!canExport}
        />
        <ReportFormat
          icon={FileJson2}
          name="JSON"
          detail="Machine-readable report with scan IDs and metadata"
          href={getVulnerabilityReportUrl("json")}
          disabled={!canExport}
        />
        <ReportFormat
          icon={ArrowDownToLine}
          name="PDF"
          detail="Downloadable severity summary and finding details"
          href={getVulnerabilityReportUrl("pdf")}
          disabled={!canExport}
        />
      </div>
      <div className="flex items-start gap-3 rounded-xl border border-line/70 bg-panel/60 p-4">
        {canExport ? (
          <CheckCircle2 size={15} className="mt-0.5 shrink-0 text-mint" />
        ) : (
          <LockKeyhole size={15} className="mt-0.5 shrink-0 text-slate-500" />
        )}
        <p className="text-[11px] leading-5 text-slate-500">
          Reports are generated locally from persisted scan results; no data is sent to a third party. An export with no completed findings will contain a real empty result, not sample data.
        </p>
      </div>
      {data.refreshing && (
        <p className="text-right text-[10px] text-slate-600">
          Refreshing current scan summary…
        </p>
      )}
    </div>
  );
}

function ReportFormat({
  icon: Icon,
  name,
  detail,
  href,
  disabled,
}: {
  icon: typeof FileText;
  name: string;
  detail: string;
  href: string;
  disabled: boolean;
}) {
  return (
    <div
      className={`rounded-xl border border-line/70 bg-panel/60 p-4 transition-colors duration-150 ${
        disabled ? "opacity-55" : "hover:border-slate-500/60 hover:bg-panel/90"
      }`}
    >
      <div className="flex items-center justify-between">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-panelRaised/70 text-slate-400">
          <Icon size={16} />
        </span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[9px] font-medium uppercase tracking-wide ${
            disabled
              ? "border-slate-500/15 text-slate-500"
              : "border-mint/15 bg-mint/[0.05] text-mint/80"
          }`}
        >
          {disabled ? "Unavailable" : "Ready"}
        </span>
      </div>
      <p className="mt-4 text-sm font-semibold text-slate-200">{name}</p>
      <p className="mt-1 text-[11px] text-slate-500">{detail}</p>
      <a
        href={disabled ? undefined : href}
        aria-disabled={disabled}
        tabIndex={disabled ? -1 : undefined}
        className={`mt-4 inline-flex min-h-8 items-center gap-2 rounded-lg border px-3 py-1.5 text-[10px] font-semibold transition-colors ${
          disabled
            ? "pointer-events-none border-line/70 text-slate-600"
            : "border-mint/20 bg-mint text-[#082218] hover:bg-[#83e8bd]"
        }`}
      >
        <FileText size={13} />
        Download {name}
      </a>
    </div>
  );
}
