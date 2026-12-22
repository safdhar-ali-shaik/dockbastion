import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Clock3,
  RefreshCw,
  ShieldAlert,
  Tags,
} from "lucide-react";

import type { DashboardData } from "../hooks/useDashboardData";
import { getMonitoringEvents } from "../lib/api";
import { dashboardConfig, formatInterval } from "../lib/config";
import { formatDate, formatRelative, shortImageId } from "../lib/format";
import type {
  MonitoringEvent,
  MonitoringEventListResponse,
  MonitoringEventType,
} from "../lib/types";
import {
  Button,
  EmptyState,
  ErrorState,
  Panel,
  ScanStatusBadge,
  SectionHeading,
} from "../components/ui";

interface MonitoringPageProps {
  data: DashboardData;
  active: boolean;
  onRetry: () => void;
}

export function MonitoringPage({ data, active, onRetry }: MonitoringPageProps) {
  const [monitoring, setMonitoring] =
    useState<MonitoringEventListResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const inFlight = useRef(false);

  const refreshMonitoring = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setRefreshing(true);
    try {
      const response = await getMonitoringEvents();
      setMonitoring(response);
      setError(null);
    } catch (requestError) {
      setError(
        requestError instanceof Error
          ? requestError.message
          : "Could not load persisted monitoring events.",
      );
    } finally {
      inFlight.current = false;
      setRefreshing(false);
    }
  }, []);

  const refreshAll = useCallback(() => {
    void refreshMonitoring();
    onRetry();
  }, [onRetry, refreshMonitoring]);

  useEffect(() => {
    if (!active) return;
    void refreshMonitoring();
    const intervalId = window.setInterval(() => {
      void refreshMonitoring();
      void data.refresh(true);
    }, dashboardConfig.monitoringPollIntervalMs);
    return () => window.clearInterval(intervalId);
  }, [active, data.refresh, refreshMonitoring]);

  const notScanned = data.images.filter(
    (image) => image.scan_status === "not_scanned",
  ).length;
  const activeScans = data.images.filter(
    (image) => image.scan_status === "queued" || image.scan_status === "running",
  ).length;
  return (
    <div className="space-y-5">
      {data.errors.images && (
        <ErrorState message={data.errors.images} onRetry={refreshAll} />
      )}
      {error && <ErrorState message={error} onRetry={refreshAll} />}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <SectionHeading
          eyebrow="Persistent local inventory observer"
          title="Monitor image changes"
          description="Image and tag changes are recorded while this page polls the local Docker Engine."
        />
        <Button
          variant="secondary"
          icon={RefreshCw}
          onClick={refreshAll}
          disabled={refreshing}
        >
          {refreshing ? "Refreshing…" : "Refresh now"}
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <MonitorMetric
          label="Images in inventory"
          value={
            data.errors.images
              ? "—"
              : monitoring?.images_monitored ?? data.images.length
          }
          icon={Activity}
          tint="blue"
        />
        <MonitorMetric
          label="Awaiting first scan"
          value={data.errors.images ? "—" : notScanned}
          icon={ShieldAlert}
          tint="amber"
        />
        <MonitorMetric
          label="Scans in progress"
          value={data.errors.images ? "—" : activeScans}
          icon={Clock3}
          tint="mint"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.3fr_0.7fr]">
        <Panel className="overflow-hidden">
          <div className="border-b border-line/70 px-5 py-4">
            <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
              Persisted events
            </p>
            <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
              Inventory and scan changes
            </h2>
          </div>
          {monitoring?.events.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No changes recorded"
              description="A baseline is stored on the first check. New or removed images, tag changes, and changed findings from rescans will appear here."
            />
          ) : !monitoring ? (
            !error && (
              <div className="min-h-[180px] animate-pulse bg-white/[0.015]" />
            )
          ) : (
            <div className="max-h-[620px] divide-y divide-line/50 overflow-y-auto">
              {monitoring.events.map((event) => (
                <MonitoringEventRow key={event.id} event={event} />
              ))}
            </div>
          )}
          <div className="border-t border-line/60 px-5 py-3 text-[10px] leading-5 text-slate-600">
            Events and inventory snapshot are stored in the local application data volume and survive container restarts.
          </div>
        </Panel>

        <div className="space-y-5">
          <Panel className="p-5">
            <div className="flex items-center gap-2">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-mint/15 bg-mint/[0.07] text-mint">
                <Clock3 size={15} />
              </span>
              <div>
                <p className="text-xs font-semibold text-slate-200">Refresh cadence</p>
                <p className="mt-1 text-[10px] text-slate-500">
                  Every {formatInterval(dashboardConfig.monitoringPollIntervalMs)} while this page is open
                </p>
              </div>
            </div>
            <p className="mt-4 text-[11px] leading-5 text-slate-500">
              Inventory is polled only while Monitoring is open, during an active scan, or when you request a refresh. The service does not continuously poll in the background.
            </p>
            {monitoring?.last_checked_at && (
              <p className="mt-3 border-t border-line/60 pt-3 text-[10px] text-slate-600">
                Last inventory check: {formatDate(monitoring.last_checked_at)}
              </p>
            )}
          </Panel>

          <Panel className="overflow-hidden">
            <div className="border-b border-line/70 px-5 py-4">
              <p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
                Current image status
              </p>
              <h2 className="mt-1.5 text-sm font-semibold text-slate-100">
                Inventory snapshot
              </h2>
            </div>
            {data.errors.images ? (
              <div className="p-4 text-xs text-slate-500">
                Image inventory could not be loaded.
              </div>
            ) : data.images.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="No images"
                description="The local Docker Engine currently reports an empty image inventory."
              />
            ) : (
              <div className="max-h-[320px] divide-y divide-line/50 overflow-y-auto">
                {data.images.slice(0, 12).map((image) => (
                  <div key={image.image_id} className="flex items-center gap-3 px-4 py-3">
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-xs font-medium text-slate-300">
                        {image.repo_tags[0] ?? "Untagged image"}
                      </p>
                      <p className="mt-1 font-mono text-[10px] text-slate-600">
                        {shortImageId(image.image_id)}
                      </p>
                    </div>
                    <ScanStatusBadge status={image.scan_status} />
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

function MonitoringEventRow({ event }: { event: MonitoringEvent }) {
  const isRemoved = event.event_type === "image_removed";
  const isFindingChange = event.event_type === "findings_changed";
  return (
    <div className="flex items-start gap-3 px-5 py-4">
      <div
        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
          isRemoved
            ? "border-rose-400/15 bg-rose-400/[0.07] text-rose-300"
            : isFindingChange
              ? "border-amber-400/15 bg-amber-400/[0.07] text-amber-300"
              : "border-mint/15 bg-mint/[0.07] text-mint"
        }`}
      >
        <EventIcon type={event.event_type} />
      </div>
      <div className="min-w-0 flex-1">
        <p className="text-xs font-medium text-slate-200">
          {event.event_type === "image_discovered"
            ? "Image discovered"
            : event.event_type === "image_removed"
              ? "Image removed"
              : event.event_type === "image_tags_changed"
                ? "Image tags changed"
                : "Vulnerability findings changed"}
        </p>
        <p className="mt-1 break-words text-[11px] leading-5 text-slate-500">
          {event.message}
        </p>
        <p className="mt-1 font-mono text-[9px] text-slate-600">
          {shortImageId(event.image_id)}
        </p>
      </div>
      <span className="shrink-0 text-[10px] text-slate-600" title={formatDate(event.occurred_at)}>
        {formatRelative(event.occurred_at)}
      </span>
    </div>
  );
}

function EventIcon({ type }: { type: MonitoringEventType }) {
  if (type === "image_discovered") return <ArrowUpRight size={15} />;
  if (type === "image_removed") return <ArrowDownLeft size={15} />;
  if (type === "image_tags_changed") return <Tags size={15} />;
  return <ShieldAlert size={15} />;
}

function MonitorMetric({
  label,
  value,
  icon: Icon,
  tint,
}: {
  label: string;
  value: string | number;
  icon: typeof Activity;
  tint: "blue" | "amber" | "mint";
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
