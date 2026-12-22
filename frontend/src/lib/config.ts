const DEFAULT_SCAN_POLL_INTERVAL_MS = 2_500;
const DEFAULT_MONITORING_POLL_INTERVAL_MS = 30_000;

function readInterval(value: string | undefined, fallback: number, name: string) {
  if (value === undefined || value.trim() === "") return fallback;

  const parsed = Number(value);
  if (Number.isSafeInteger(parsed) && parsed >= 1_000) return parsed;

  console.warn(`${name} must be an integer of at least 1000ms; using ${fallback}ms.`);
  return fallback;
}

export const dashboardConfig = {
  scanPollIntervalMs: readInterval(
    import.meta.env.VITE_SCAN_POLL_INTERVAL_MS,
    DEFAULT_SCAN_POLL_INTERVAL_MS,
    "VITE_SCAN_POLL_INTERVAL_MS",
  ),
  monitoringPollIntervalMs: readInterval(
    import.meta.env.VITE_MONITORING_POLL_INTERVAL_MS,
    DEFAULT_MONITORING_POLL_INTERVAL_MS,
    "VITE_MONITORING_POLL_INTERVAL_MS",
  ),
};

export function formatInterval(milliseconds: number): string {
  const seconds = milliseconds / 1_000;
  if (seconds < 60) {
    return `${Number.isInteger(seconds) ? seconds : seconds.toFixed(1)} seconds`;
  }

  const minutes = milliseconds / 60_000;
  return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)} minutes`;
}
