import {useCallback, useEffect, useState} from 'react';
import {Sidebar} from './components/Sidebar.tsx';
import {TopBar} from './components/TopBar.tsx';
import {DashboardPage} from './pages/DashboardPage.tsx';
import {NewScanPage} from './pages/NewScanPage.tsx';
import {ReportsPage} from './pages/ReportsPage.tsx';
import {ScanResultsPage} from './pages/ScanResultsPage.tsx';
import {fetchScans} from './services/api.ts';
import type {PageKey, ScanRecord} from './types.ts';

export default function App() {
  const [activePage, setActivePage] = useState<PageKey>('dashboard');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    try {
      setError(null);
      const data = await fetchScans();
      setScans(data);
      setSelectedScanId((prev) => prev ?? (data[0]?.scan_id || null));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to connect to the assessment API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  const handleScanComplete = (record: ScanRecord) => {
    setScans((prev) => [record, ...prev.filter((s) => s.scan_id !== record.scan_id)]);
    setSelectedScanId(record.scan_id);
    setActivePage('results');
  };

  const handleViewScan = (scanId: string) => {
    setSelectedScanId(scanId);
    setActivePage('results');
  };

  return (
    <div className="flex min-h-screen bg-[#090e1a] text-slate-100">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        scanCount={scans.length}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          activePage={activePage}
          onOpenMobile={() => setMobileOpen(true)}
          onNewScan={() => setActivePage('new-scan')}
        />
        <main className="mx-auto w-full max-w-[1280px] flex-1 p-4 sm:p-8">
          {activePage === 'dashboard' && (
            <DashboardPage
              scans={scans}
              loading={loading}
              error={error}
              onStartNewScan={() => setActivePage('new-scan')}
              onViewScan={handleViewScan}
            />
          )}
          {activePage === 'new-scan' && <NewScanPage onScanComplete={handleScanComplete} />}
          {activePage === 'results' && (
            <ScanResultsPage
              scans={scans}
              selectedScanId={selectedScanId}
              onSelectScan={setSelectedScanId}
              onStartNewScan={() => setActivePage('new-scan')}
            />
          )}
          {activePage === 'reports' && (
            <ReportsPage
              scans={scans}
              onViewScan={handleViewScan}
              onStartNewScan={() => setActivePage('new-scan')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
