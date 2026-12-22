import {
  Activity,
  Check,
  CircleHelp,
  Clock3,
  Container,
  ExternalLink,
  Network,
  RefreshCw,
  ScanLine,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import { dashboardConfig, formatInterval } from "../lib/config";
import { Button, ErrorState, Panel, SectionHeading } from "../components/ui";

interface SettingsPageProps {
  data: DashboardData;
  onRetry: () => void;
}

export function SettingsPage({ data, onRetry }: SettingsPageProps) {
  const backendHealthy = data.health?.status === "healthy";
  const dockerAvailable = data.health?.docker_engine === "available";

  return (
    <div className="space-y-5">
      {data.errors.health && (
        <ErrorState message={data.errors.health} onRetry={onRetry} />
      )}
      <Panel className="overflow-hidden">
        <div className="border-b border-line/70 px-5 py-5">
          <SectionHeading
            eyebrow="Local configuration"
            title="Application settings"
            description="Current behavior and service status for this local DockBastion deployment."
          />
        </div>
        <div className="divide-y divide-line/60">
          <SettingRow
            icon={ScanLine}
            title="Scan queue"
            detail="Scans start when requested and run concurrently up to the configured worker limit."
            value="Manual"
          />
          <SettingRow
            icon={Activity}
            title="Parallel workers"
            detail="Set SCAN_WORKERS from 1 to 16. Concurrent Trivy scans use memory for scan caching."
            value={data.health ? `${data.health.scan_workers} workers` : "Loading"}
          />
          <SettingRow
            icon={Container}
            title="Image source"
            detail="Local Docker Engine images and ECR repositories available to configured AWS profiles."
            value="Local + ECR"
          />
          <SettingRow
            icon={ShieldAlert}
            title="Scanner"
            detail="Trivy scans a temporary local archive or reads an ECR image by digest without importing it into Docker."
            value="Trivy"
          />
          <SettingRow
            icon={RefreshCw}
            title="Active scan polling"
            detail="Status refreshes automatically while scans are queued or running. Set the interval in .env and rebuild the frontend."
            value={`Every ${formatInterval(dashboardConfig.scanPollIntervalMs)}`}
          />
          <SettingRow
            icon={Clock3}
            title="Overview updates"
            detail="Inventory checks and recent changes refresh while Overview is open. Set the interval in .env and rebuild the frontend."
            value={`Every ${formatInterval(dashboardConfig.monitoringPollIntervalMs)}`}
          />
          <SettingRow
            icon={Network}
            title="Vulnerability database"
            detail="The app needs outbound network access for Trivy database updates and remote ECR scans."
            value="App only"
          />
        </div>
      </Panel>

      <Panel className="overflow-hidden">
        <div className="border-b border-line/70 px-5 py-4">
          <div className="flex items-center gap-2">
            <Activity size={15} className="text-mint" />
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                Service status
              </p>
              <h2 className="mt-1 text-sm font-semibold text-slate-100">
                Application health
              </h2>
            </div>
          </div>
        </div>
        <div className="grid gap-3 p-5 sm:grid-cols-2">
          <HealthCard
            label="Backend API"
            state={
              data.errors.health
                ? "error"
                : data.health
                  ? backendHealthy
                    ? "ok"
                    : "degraded"
                  : "unknown"
            }
            value={
              data.errors.health
                ? "Unreachable"
                : data.health
                  ? data.health.status === "healthy"
                    ? "Healthy"
                    : "Degraded"
                  : "Checking"
            }
            detail={data.health?.application ?? "Waiting for health response"}
          />
          <HealthCard
            label="Docker Engine"
            state={
              data.errors.health
                ? "unknown"
                : data.health
                  ? dockerAvailable
                    ? "ok"
                    : "error"
                  : "unknown"
            }
            value={
              data.errors.health
                ? "Status unavailable"
                : data.health
                  ? dockerAvailable
                    ? "Connected"
                    : "Unavailable"
                  : "Checking"
            }
            detail="Read-only operations are restricted by the internal API proxy."
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line/60 px-5 py-3">
          <p className="inline-flex items-center gap-1.5 text-[10px] text-slate-600">
            <Clock3 size={12} />
            Health is checked when the dashboard refreshes.
          </p>
          <Button
            variant="ghost"
            icon={RefreshCw}
            className="!py-1.5"
            onClick={onRetry}
            disabled={data.refreshing}
          >
            {data.refreshing ? "Checking…" : "Check now"}
          </Button>
        </div>
      </Panel>

      <Panel className="p-5">
        <div className="flex items-start gap-3">
          <Shield size={17} className="mt-0.5 text-amber-300" />
          <div>
            <h2 className="text-xs font-semibold text-slate-200">
              Docker socket security
            </h2>
            <p className="mt-1.5 max-w-3xl text-[11px] leading-5 text-slate-500">
              Only the private Docker API proxy mounts the Docker socket. The backend reaches it through a strict GET-only allowlist. A read-only socket mount does not make Docker API requests read-only; access to the Docker socket remains highly privileged.
            </p>
          </div>
        </div>
      </Panel>

      <Panel className="p-5">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <CircleHelp size={17} className="mt-0.5 text-slate-400" />
            <div>
              <h2 className="text-xs font-semibold text-slate-200">
                About DockBastion
              </h2>
              <p className="mt-1.5 text-[11px] leading-5 text-slate-500">
                A local-first container image security dashboard. Inventory comes from Docker or ECR; findings are sourced from Trivy, not sample data.
              </p>
            </div>
          </div>
          <a
            className="icon-button"
            href="https://aquasecurity.github.io/trivy/"
            target="_blank"
            rel="noreferrer"
            aria-label="Open Trivy documentation"
            title="Trivy documentation"
          >
            <ExternalLink size={14} />
          </a>
        </div>
      </Panel>
    </div>
  );
}

function SettingRow({
  icon: Icon,
  title,
  detail,
  value,
}: {
  icon: typeof ScanLine;
  title: string;
  detail: string;
  value: string;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-4">
      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-line bg-panelRaised/60 text-slate-400">
        <Icon size={15} />
      </span>
      <div className="min-w-[220px] flex-1">
        <p className="text-xs font-medium text-slate-200">{title}</p>
        <p className="mt-1 text-[10px] leading-5 text-slate-500">{detail}</p>
      </div>
      <span className="rounded-md border border-line bg-panelRaised/40 px-2.5 py-1 text-[10px] font-medium text-slate-400">
        {value}
      </span>
    </div>
  );
}

function HealthCard({
  label,
  value,
  detail,
  state,
}: {
  label: string;
  value: string;
  detail: string;
  state: "ok" | "error" | "degraded" | "unknown";
}) {
  const Icon = state === "ok" ? Check : state === "unknown" ? Clock3 : X;
  return (
    <div className="rounded-xl border border-line/70 bg-panelRaised/30 p-4">
      <div className="flex items-center justify-between">
        <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
          {label}
        </p>
        <span
          className={`flex h-6 w-6 items-center justify-center rounded-md ${
            state === "ok"
              ? "bg-mint/10 text-mint"
              : state === "unknown"
                ? "bg-slate-500/10 text-slate-400"
                : "bg-rose-400/10 text-rose-300"
          }`}
        >
          <Icon size={13} />
        </span>
      </div>
      <p
        className={`mt-3 text-sm font-semibold ${
          state === "ok" ? "text-mint" : state === "error" ? "text-rose-300" : "text-slate-200"
        }`}
      >
        {value}
      </p>
      <p className="mt-1 text-[10px] text-slate-500">{detail}</p>
      {state === "degraded" && (
        <p className="mt-2 text-[10px] text-amber-300">
          The backend reports degraded health.
        </p>
      )}
    </div>
  );
}
