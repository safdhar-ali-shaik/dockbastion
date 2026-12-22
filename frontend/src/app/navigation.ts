import {
  Boxes,
  Clock3,
  FileText,
  LayoutDashboard,
  Settings2,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react";

export type PageKey =
  | "overview"
  | "images"
  | "vulnerabilities"
  | "history"
  | "reports"
  | "settings";

export interface NavigationItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
}

export const navigationItems: NavigationItem[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "images", label: "Images", icon: Boxes },
  { key: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
  { key: "history", label: "Scan history", icon: Clock3 },
  { key: "reports", label: "Reports", icon: FileText },
  { key: "settings", label: "Settings", icon: Settings2 },
];

export const pageTitles: Record<PageKey, { title: string; subtitle: string }> = {
  overview: {
    title: "Security overview",
    subtitle: "A clear view of your local and ECR image security posture.",
  },
  images: {
    title: "Images",
    subtitle: "Browse local Docker images and configured Amazon ECR repositories.",
  },
  vulnerabilities: {
    title: "Vulnerabilities",
    subtitle: "Findings from the latest completed local and ECR image scans.",
  },
  history: {
    title: "Scan history",
    subtitle: "Review scan status, duration, and findings over time.",
  },
  reports: {
    title: "Reports",
    subtitle: "Download CSV, JSON, or PDF reports from real Trivy findings.",
  },
  settings: {
    title: "Settings",
    subtitle: "Scan preferences, source access, and service health.",
  },
};
