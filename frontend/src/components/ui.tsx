import type { ButtonHTMLAttributes, ReactNode } from "react";
import {
  AlertCircle,
  ArrowUpRight,
  LoaderCircle,
  type LucideIcon,
} from "lucide-react";

import type { ScanStatus } from "../lib/types";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  icon?: LucideIcon;
}

export function Button({
  children,
  className = "",
  icon: Icon,
  variant = "secondary",
  ...props
}: ButtonProps) {
  return (
    <button
      className={`button button-${variant} ${className}`}
      {...props}
    >
      {Icon && <Icon size={15} strokeWidth={2} />}
      {children}
    </button>
  );
}

export function SectionHeading({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div>
        {eyebrow && (
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">
            {eyebrow}
          </p>
        )}
        <h2 className="text-base font-semibold tracking-[-0.015em] text-slate-100">
          {title}
        </h2>
        {description && (
          <p className="mt-1 text-xs leading-5 text-slate-500">{description}</p>
        )}
      </div>
      {action}
    </div>
  );
}

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel-surface ${className}`}>
      {children}
    </section>
  );
}

export function MetricCard({
  label,
  value,
  helper,
  icon: Icon,
  tint = "mint",
  onClick,
}: {
  label: string;
  value: string | number;
  helper: string;
  icon: LucideIcon;
  tint?: "mint" | "blue" | "amber" | "rose";
  onClick?: () => void;
}) {
  const content = (
    <>
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-slate-400">{label}</p>
          <p className="mt-3 text-[27px] font-semibold leading-none tracking-[-0.045em] text-slate-100">
            <span key={String(value)} className="metric-value">
              {value}
            </span>
          </p>
        </div>
        <div className={`metric-icon metric-icon-${tint}`}>
          <Icon size={17} strokeWidth={1.9} />
        </div>
      </div>
      <div className="mt-4 flex items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>{helper}</span>
        {onClick && (
          <ArrowUpRight
            aria-hidden="true"
            className="metric-open-icon"
            size={14}
          />
        )}
      </div>
    </>
  );
  const className = `metric-card ${onClick ? "w-full cursor-pointer text-left" : ""}`;
  return onClick ? (
    <button type="button" className={className} onClick={onClick}>
      {content}
    </button>
  ) : (
    <div className={className}>{content}</div>
  );
}

export function ImageHealthBadge({
  score,
}: {
  score: number | null;
}) {
  if (score === null) {
    return (
      <span
        className="status-badge status-neutral"
        title="A completed scan is required to calculate a health score."
      >
        Not assessed
      </span>
    );
  }

  const category =
    score >= 90
      ? { label: "Healthy", classes: "border-mint/20 bg-mint/[0.07] text-mint" }
      : score >= 70
        ? { label: "At risk", classes: "border-amber-400/20 bg-amber-400/[0.07] text-amber-200" }
        : { label: "Poor", classes: "border-rose-400/20 bg-rose-400/[0.07] text-rose-200" };

  return (
    <span
      className={`status-badge ${category.classes}`}
      aria-label={`Health score ${score} out of 100: ${category.label}`}
      title={`Vulnerability-based score: ${score}/100`}
    >
      {score} · {category.label}
    </span>
  );
}

const scanStatusClasses: Record<ScanStatus, string> = {
  not_scanned: "status-neutral",
  queued: "status-queued",
  running: "status-running",
  completed: "status-completed",
  failed: "status-failed",
};

const scanStatusLabels: Record<ScanStatus, string> = {
  not_scanned: "Not scanned",
  queued: "Queued",
  running: "Scanning",
  completed: "Complete",
  failed: "Failed",
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return (
    <span className={`status-badge ${scanStatusClasses[status]}`}>
      {status === "running" && <LoaderCircle size={12} className="animate-spin" />}
      {status !== "running" && <span className="status-dot" />}
      {scanStatusLabels[status]}
    </span>
  );
}

const severityClasses: Record<string, string> = {
  CRITICAL: "severity-critical",
  HIGH: "severity-high",
  MEDIUM: "severity-medium",
  LOW: "severity-low",
  UNKNOWN: "severity-unknown",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const normalized = severity.toUpperCase();
  return (
    <span className={`severity-badge ${severityClasses[normalized] ?? "severity-unknown"}`}>
      {normalized}
    </span>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex min-h-[220px] flex-col items-center justify-center px-6 py-10 text-center">
      <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-line bg-panelRaised/70 text-slate-400">
        <Icon size={20} strokeWidth={1.7} />
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1.5 max-w-sm text-xs leading-5 text-slate-500">
        {description}
      </p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-rose-500/20 bg-rose-500/[0.06] p-4">
      <AlertCircle size={17} className="mt-0.5 shrink-0 text-rose-300" />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-rose-100">Could not load live data</p>
        <p className="mt-1 break-words text-xs leading-5 text-rose-100/60">{message}</p>
      </div>
      {onRetry && (
        <button className="icon-button" aria-label="Retry request" onClick={onRetry}>
          <ArrowUpRight size={15} />
        </button>
      )}
    </div>
  );
}

export function LoadingState({ label = "Loading local data" }: { label?: string }) {
  return (
    <div className="flex min-h-[220px] items-center justify-center gap-2 text-xs text-slate-500">
      <LoaderCircle size={15} className="animate-spin text-mint" />
      {label}
    </div>
  );
}

export function TableEmpty({
  message,
  columns,
}: {
  message: string;
  columns: number;
}) {
  return (
    <tr>
      <td colSpan={columns}>
        <div className="py-12 text-center text-xs text-slate-500">{message}</div>
      </td>
    </tr>
  );
}
