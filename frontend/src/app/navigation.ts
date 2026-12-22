import {
  Activity,
  Boxes,
  Clock3,
  FileText,
  LayoutDashboard,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";

export type PageKey =
  | "overview"
  | "images"
  | "vulnerabilities"
  | "history"
  | "monitoring"
  | "reports"
  | "settings";

export interface NavigationItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
}

export const navigationItems: NavigationItem[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "images", label: "Docker images", icon: Boxes },
  { key: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
  { key: "history", label: "Scan history", icon: Clock3 },
  { key: "monitoring", label: "Monitoring", icon: Activity },
  { key: "reports", label: "Reports", icon: FileText },
  { key: "settings", label: "Settings", icon: Settings2 },
];

export const pageTitles: Record<PageKey, { title: string; subtitle: string }> = {
  overview: {
    title: "Security overview",
    subtitle: "A clear view of your local image security posture.",
  },
  images: {
    title: "Docker images",
    subtitle: "Discover and scan images already present on your Docker Engine.",
  },
  vulnerabilities: {
    title: "Vulnerabilities",
    subtitle: "Findings from the latest completed local image scans.",
  },
  history: {
    title: "Scan history",
    subtitle: "Review scan status, duration, and findings over time.",
  },
  monitoring: {
    title: "Monitoring",
    subtitle: "Review persisted local image and vulnerability changes.",
  },
  reports: {
    title: "Reports",
    subtitle: "Download CSV, JSON, or PDF reports from real Trivy findings.",
  },
  settings: {
    title: "Settings",
    subtitle: "Local scan preferences and service health.",
  },
};

export const brandIcon = ShieldCheck;
