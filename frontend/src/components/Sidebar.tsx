import { X } from "lucide-react";

import { navigationItems, type PageKey } from "../app/navigation";

interface SidebarProps {
  activePage: PageKey;
  open: boolean;
  onNavigate: (page: PageKey) => void;
  onClose: () => void;
}

export function Sidebar({
  activePage,
  open,
  onNavigate,
  onClose,
}: SidebarProps) {
  return (
    <>
      {open && (
        <button
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          aria-label="Close navigation"
          onClick={onClose}
        />
      )}
      <aside
        className={`sidebar-shell fixed inset-y-0 left-0 z-40 flex w-[248px] flex-col overflow-y-auto border-r border-line/80 bg-[#0d1420] transition-transform duration-200 lg:static lg:z-auto lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-[76px] items-center justify-between border-b border-line/70 px-5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center">
              <img
                src="/dockbastion-mark.svg"
                alt=""
                aria-hidden="true"
                className="h-10 w-10"
              />
            </div>
            <div>
              <div className="text-[15px] font-semibold tracking-[0.01em] text-slate-100">
                DockBastion
              </div>
              <div className="mt-0.5 text-[10px] font-medium uppercase tracking-[0.17em] text-slate-500">
                Image security
              </div>
            </div>
          </div>
          <button
            className="rounded-lg p-2 text-slate-500 hover:bg-white/5 hover:text-slate-200 lg:hidden"
            aria-label="Close menu"
            onClick={onClose}
          >
            <X size={18} />
          </button>
        </div>

        <div className="px-4 pt-6">
          <p className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">
            Workspace
          </p>
          <nav aria-label="Main navigation" className="space-y-1">
            {navigationItems.map(({ key, label, icon: Icon }) => {
              const isActive = activePage === key;
              return (
                <button
                  key={key}
                  onClick={() => {
                    onNavigate(key);
                    onClose();
                  }}
                  className={`nav-item ${isActive ? "nav-item-active" : ""}`}
                  aria-current={isActive ? "page" : undefined}
                >
                  <Icon size={17} strokeWidth={1.8} />
                  <span>{label}</span>
                  {key === "vulnerabilities" && (
                    <span className="ml-auto h-1.5 w-1.5 rounded-full bg-rose-400/80" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="mt-auto p-4">
          <div className="rounded-xl border border-line/80 bg-panel/70 p-3.5">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-mint/40" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-mint" />
              </span>
              <span className="text-xs font-medium text-slate-300">Scan sources</span>
            </div>
            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Scan local Docker images or browse configured Amazon ECR profiles.
            </p>
          </div>
          <div className="mt-4 flex items-center justify-between px-1 text-[10px] uppercase tracking-[0.12em] text-slate-600">
            <span>DockBastion</span>
            <span>0.1.0</span>
          </div>
        </div>
      </aside>
    </>
  );
}
