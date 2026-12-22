import { Suspense, lazy, useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  Menu,
  RefreshCw,
  X,
} from "lucide-react";

import { Sidebar } from "../components/Sidebar";
import { useDashboardData } from "../hooks/useDashboardData";
import type { PageKey } from "./navigation";
import { pageTitles } from "./navigation";
import { HistoryPage } from "../pages/HistoryPage";
import { ImagesPage } from "../pages/ImagesPage";
import { ReportsPage } from "../pages/ReportsPage";
import { SettingsPage } from "../pages/SettingsPage";
import { VulnerabilitiesPage } from "../pages/VulnerabilitiesPage";
import { scanAllImages, scanECRImage, scanImage } from "../lib/api";
import { LoadingState } from "../components/ui";
import type { ECRImage, ScanStatus } from "../lib/types";

const OverviewPage = lazy(() =>
  import("../pages/OverviewPage").then((module) => ({
    default: module.OverviewPage,
  })),
);

type Toast = {
  kind: "success" | "error";
  message: string;
};

export default function App() {
  const data = useDashboardData();
  const [activePage, setActivePage] = useState<PageKey>("overview");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [scanAllPending, setScanAllPending] = useState(false);
  const [scanningIds, setScanningIds] = useState<Set<string>>(() => new Set());
  const [imageFilterRequest, setImageFilterRequest] = useState<{
    filter: "all" | ScanStatus;
    requestId: number;
  }>({ filter: "all", requestId: 0 });
  const [toast, setToast] = useState<Toast | null>(null);
  const toastTimer = useRef<number | null>(null);

  function showImages(filter: "all" | ScanStatus) {
    setImageFilterRequest((current) => ({
      filter,
      requestId: current.requestId + 1,
    }));
    setActivePage("images");
  }

  function navigateTo(page: PageKey) {
    if (page === "images") showImages("all");
    else setActivePage(page);
  }

  useEffect(
    () => () => {
      if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    },
    [],
  );

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [activePage]);

  function notify(nextToast: Toast) {
    setToast(nextToast);
    if (toastTimer.current !== null) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 4200);
  }

  async function handleScanImage(imageId: string) {
    setScanningIds((current) => new Set(current).add(imageId));
    try {
      const scan = await scanImage(imageId);
      notify({
        kind: "success",
        message:
          scan.status === "queued"
            ? "Image scan added to the queue."
            : `Scan status: ${scan.status}.`,
      });
      await data.refresh(true);
    } catch (error) {
      notify({
        kind: "error",
        message:
          error instanceof Error ? error.message : "Could not queue image scan.",
      });
    } finally {
      setScanningIds((current) => {
        const next = new Set(current);
        next.delete(imageId);
        return next;
      });
    }
  }

  async function handleScanECRImage(
    profile: string,
    region: string,
    repository: string,
    image: ECRImage,
  ) {
    setScanningIds((current) => new Set(current).add(image.image_id));
    try {
      const scan = await scanECRImage(profile, region, repository, image.digest);
      notify({
        kind: "success",
        message:
          scan.status === "queued"
            ? "ECR image scan added to the queue."
            : `Scan status: ${scan.status}.`,
      });
      await data.refresh(true);
    } catch (error) {
      notify({
        kind: "error",
        message:
          error instanceof Error ? error.message : "Could not queue ECR image scan.",
      });
    } finally {
      setScanningIds((current) => {
        const next = new Set(current);
        next.delete(image.image_id);
        return next;
      });
    }
  }

  async function handleScanAll() {
    setScanAllPending(true);
    try {
      const result = await scanAllImages();
      const queued = result.queued.length;
      const skipped = result.skipped;
      notify({
        kind: "success",
        message:
          queued === 0
            ? `No scans queued. ${skipped} image${skipped === 1 ? " is" : "s are"} already queued or running.`
            : `Queued ${queued} scan${queued === 1 ? "" : "s"}${skipped ? ` · ${skipped} already active` : ""}.`,
      });
      await data.refresh(true);
    } catch (error) {
      notify({
        kind: "error",
        message:
          error instanceof Error ? error.message : "Could not queue image scans.",
      });
    } finally {
      setScanAllPending(false);
    }
  }

  const connectionState = data.errors.health
    ? "unavailable"
    : data.health?.docker_engine === "available"
      ? "connected"
      : data.health?.docker_engine === "unavailable"
        ? "disconnected"
        : "checking";

  return (
    <div className="app-shell min-h-screen text-slate-100 lg:flex">
      <Sidebar
        activePage={activePage}
        open={mobileMenuOpen}
        onNavigate={navigateTo}
        onClose={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-h-screen min-w-0 flex-1 flex-col">
        <header className="topbar sticky top-0 z-20 flex h-[68px] items-center justify-between border-b border-cyan-100/[0.07] bg-[#081723]/80 px-4 backdrop-blur-2xl sm:px-7 lg:px-9">
          <div className="flex min-w-0 items-center gap-3">
            <button
              className="icon-button lg:hidden"
              aria-label="Open navigation"
              onClick={() => setMobileMenuOpen(true)}
            >
              <Menu size={17} />
            </button>
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold text-slate-100">
                {pageTitles[activePage].title}
              </div>
              <div className="mt-1 hidden truncate text-[10px] text-slate-500 sm:block">
                {pageTitles[activePage].subtitle}
              </div>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2 sm:gap-3">
            <div
              className={`hidden items-center gap-2 rounded-full border px-2.5 py-1.5 sm:flex ${
                connectionState === "connected"
                  ? "border-mint/15 bg-mint/[0.05]"
                  : connectionState === "disconnected" ||
                      connectionState === "unavailable"
                    ? "border-rose-400/15 bg-rose-400/[0.05]"
                    : "border-line bg-panel/60"
              }`}
              title={
                connectionState === "connected"
                  ? "Docker Engine connected"
                  : connectionState === "disconnected"
                    ? "Docker Engine unavailable"
                    : "Checking Docker Engine"
              }
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  connectionState === "connected"
                    ? "bg-mint"
                    : connectionState === "disconnected" ||
                        connectionState === "unavailable"
                      ? "bg-rose-400"
                      : "bg-slate-500"
                }`}
              />
              <span className="text-[10px] font-medium text-slate-400">
                {connectionState === "connected"
                  ? "Engine connected"
                  : connectionState === "disconnected"
                    ? "Engine offline"
                    : connectionState === "unavailable"
                      ? "API unavailable"
                      : "Connecting"}
              </span>
            </div>
            <button
              className="icon-button"
              aria-label="Refresh dashboard data"
              title="Refresh dashboard data"
              disabled={data.refreshing}
              onClick={() => void data.refresh(true)}
            >
              <RefreshCw
                size={15}
                className={data.refreshing ? "animate-spin" : ""}
              />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1540px] flex-1 px-4 py-6 sm:px-7 sm:py-7 lg:px-9 lg:py-8">
          <div className="mb-6 sm:hidden">
            <p className="max-w-xl text-xs leading-5 text-slate-500">
              {pageTitles[activePage].subtitle}
            </p>
          </div>

          {activePage === "overview" && (
            <div className="page-transition">
              <Suspense fallback={<LoadingState label="Loading overview" />}>
                <OverviewPage
                  data={data}
                  scanAllPending={scanAllPending}
                  onNavigate={setActivePage}
                  onShowImages={showImages}
                  onScanAll={() => void handleScanAll()}
                  onRetry={() => void data.refresh(true)}
                />
              </Suspense>
            </div>
          )}
          <div className={`page-transition ${activePage === "images" ? "" : "hidden"}`}>
            <ImagesPage
              data={data}
              initialStatusFilter={imageFilterRequest.filter}
              filterRequestId={imageFilterRequest.requestId}
              scanningIds={scanningIds}
              scanAllPending={scanAllPending}
              onScan={(imageId) => void handleScanImage(imageId)}
              onScanECR={(profile, region, repository, image) =>
                handleScanECRImage(profile, region, repository, image)
              }
              onScanAll={() => void handleScanAll()}
              onRetry={() => void data.refresh(true)}
            />
          </div>
          <div className={`page-transition ${activePage === "vulnerabilities" ? "" : "hidden"}`}>
            <VulnerabilitiesPage
              data={data}
              onRetry={() => void data.refresh(true)}
            />
          </div>
          <div className={`page-transition ${activePage === "history" ? "" : "hidden"}`}>
            <HistoryPage
              data={data}
              onRetry={() => void data.refresh(true)}
            />
          </div>
          <div className={`page-transition ${activePage === "reports" ? "" : "hidden"}`}>
            <ReportsPage data={data} />
          </div>
          <div className={`page-transition ${activePage === "settings" ? "" : "hidden"}`}>
            <SettingsPage
              data={data}
              onRetry={() => void data.refresh(true)}
            />
          </div>
        </main>
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-line/60 px-4 py-3.5 text-[9px] text-slate-600 sm:px-7 lg:px-9">
          <span>DockBastion · Container image security</span>
          <span>Docker socket access is isolated behind the private proxy.</span>
        </footer>
      </div>

      {toast && (
        <div
          role={toast.kind === "error" ? "alert" : "status"}
          className={`toast-card fixed bottom-5 right-5 z-[60] flex max-w-[calc(100vw-2.5rem)] items-start gap-3 rounded-xl border px-4 py-3 shadow-panel ${
            toast.kind === "success"
              ? "border-mint/20 bg-[#11251f] text-mint"
              : "border-rose-400/20 bg-[#2a171d] text-rose-200"
          }`}
        >
          {toast.kind === "success" ? (
            <CheckCircle2 size={16} className="mt-0.5 shrink-0" />
          ) : (
            <X size={16} className="mt-0.5 shrink-0" />
          )}
          <p className="text-xs leading-5">{toast.message}</p>
          <button
            className="ml-1 rounded p-0.5 opacity-60 hover:opacity-100"
            aria-label="Dismiss notification"
            onClick={() => setToast(null)}
          >
            <X size={13} />
          </button>
        </div>
      )}
    </div>
  );
}
