import {Menu, Plus} from 'lucide-react';
import type {PageKey} from '../types.ts';

interface TopBarProps {
  activePage: PageKey;
  onOpenMobile: () => void;
  onNewScan: () => void;
}

const PAGE_TITLES: Record<PageKey, string> = {
  dashboard: 'Overview',
  'new-scan': 'New Scan',
  results: 'Scan Results',
  reports: 'Reports',
};

export function TopBar({activePage, onOpenMobile, onNewScan}: TopBarProps) {
  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-800/90 bg-[#090e1a]/95 px-4 backdrop-blur sm:px-8">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          className="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-500 whitespace-nowrap">Security Assessment</span>
          <span className="text-slate-700" aria-hidden="true">
            /
          </span>
          <h1 className="truncate font-semibold text-slate-100">{PAGE_TITLES[activePage]}</h1>
        </div>
      </div>

      {activePage !== 'new-scan' && (
        <button
          type="button"
          onClick={onNewScan}
          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 whitespace-nowrap shrink-0"
        >
          <Plus className="h-3.5 w-3.5" />
          New Scan
        </button>
      )}
    </header>
  );
}
