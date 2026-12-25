import {
  FileBarChart2,
  LayoutDashboard,
  PlusCircle,
  ShieldCheck,
  TableProperties,
  X,
} from 'lucide-react';
import type {PageKey} from '../types.ts';

interface SidebarProps {
  activePage: PageKey;
  onNavigate: (page: PageKey) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  scanCount: number;
}

const NAV_ITEMS: Array<{key: PageKey; label: string; icon: typeof LayoutDashboard}> = [
  {key: 'dashboard', label: 'Dashboard', icon: LayoutDashboard},
  {key: 'new-scan', label: 'New Scan', icon: PlusCircle},
  {key: 'results', label: 'Scan Results', icon: TableProperties},
  {key: 'reports', label: 'Reports', icon: FileBarChart2},
];

export function Sidebar({activePage, onNavigate, mobileOpen, onCloseMobile, scanCount}: SidebarProps) {
  const handleSelect = (key: PageKey) => {
    onNavigate(key);
    onCloseMobile();
  };

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-slate-800/90 bg-[#0b1120] transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/90 px-5">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldCheck className="h-5 w-5 shrink-0 text-blue-500" />
            <span className="truncate text-sm font-semibold tracking-tight text-slate-100">
              SecOps Engine
            </span>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {NAV_ITEMS.map(({key, label, icon: Icon}) => {
            const active = activePage === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => handleSelect(key)}
                className={`flex w-full items-center justify-between rounded-md px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/15 text-blue-300'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`} />
                  {label}
                </span>
                {key === 'reports' && scanCount > 0 && (
                  <span className="font-mono text-xs text-slate-500 tabular-nums">{scanCount}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/90 p-4 text-xs text-slate-500">
          <div className="font-medium text-slate-400">Authorized Scope</div>
          <p className="mt-1 leading-relaxed">
            Loopback labs only. Redirects outside the configured target origin are blocked.
          </p>
        </div>
      </aside>
    </>
  );
}
