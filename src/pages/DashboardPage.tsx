import {ArrowRight, Download, ShieldAlert} from 'lucide-react';
import {AggregateOutcomeChart, ScoreTrendChart} from '../components/Charts.tsx';
import {MetricCard} from '../components/MetricCard.tsx';
import {ScanStatusLabel} from '../components/StatusBadge.tsx';
import {getCsvReportUrl, getHtmlReportUrl} from '../services/api.ts';
import type {ScanRecord} from '../types.ts';

interface DashboardPageProps {
  scans: ScanRecord[];
  loading: boolean;
  error: string | null;
  onStartNewScan: () => void;
  onViewScan: (scanId: string) => void;
}

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function DashboardPage({scans, loading, error, onStartNewScan, onViewScan}: DashboardPageProps) {
  const totalScans = scans.length;
  const completedScans = scans.filter((s) => s.status === 'completed').length;
  const failedChecks = scans.reduce((sum, s) => sum + s.summary.failed, 0);
  const totalFindings = scans.reduce((sum, s) => sum + s.summary.total_checks, 0);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-28 animate-pulse rounded-lg border border-slate-800/80 bg-[#101726]" />
          ))}
        </div>
        <div className="h-72 animate-pulse rounded-lg border border-slate-800/80 bg-[#101726]" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 p-4 text-sm text-rose-200">
          {error}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Total Scans"
          value={totalScans}
          detail="Recorded assessment runs"
          accent="blue"
        />
        <MetricCard
          label="Completed Scans"
          value={completedScans}
          detail="Finished without transport errors"
          accent="emerald"
        />
        <MetricCard
          label="Failed Checks"
          value={failedChecks}
          detail="Controls requiring remediation"
          accent={failedChecks > 0 ? 'rose' : 'slate'}
        />
        <MetricCard
          label="Total Findings"
          value={totalFindings}
          detail="Individual check evaluations"
          accent="violet"
        />
      </div>

      {scans.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800/90 bg-[#101726] px-6 py-16 text-center">
          <ShieldAlert className="h-8 w-8 text-blue-400" />
          <h2 className="mt-4 text-base font-semibold text-slate-100">No security assessments recorded yet</h2>
          <p className="mt-2 max-w-md text-sm text-slate-400">
            Configure an authorized loopback lab target such as <span className="font-mono text-slate-300">http://127.0.0.1:8081</span> or{' '}
            <span className="font-mono text-slate-300">http://127.0.0.1:8082</span> and run a Public or Full assessment to inspect real findings.
          </p>
          <button
            type="button"
            onClick={onStartNewScan}
            className="mt-6 inline-flex items-center gap-2 rounded-md bg-blue-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500"
          >
            Run First Assessment
            <ArrowRight className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <AggregateOutcomeChart scans={scans} />
            <ScoreTrendChart scans={scans} />
          </div>

          <div className="rounded-lg border border-slate-800/90 bg-[#101726]">
            <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Recent Scan History</h2>
                <p className="mt-0.5 text-xs text-slate-500">Latest authorized assessments stored in SQLite</p>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800/90 text-xs font-medium text-slate-400">
                    <th className="px-5 py-3">Target Origin</th>
                    <th className="px-4 py-3">Mode</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Score</th>
                    <th className="px-4 py-3 text-right">Pass / Fail</th>
                    <th className="px-4 py-3">Completed</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {scans.map((scan) => (
                    <tr key={scan.scan_id} className="transition-colors hover:bg-slate-800/35">
                      <td className="px-5 py-3">
                        <button
                          type="button"
                          onClick={() => onViewScan(scan.scan_id)}
                          className="font-mono text-xs font-medium text-blue-300 hover:text-blue-200 hover:underline whitespace-nowrap"
                        >
                          {scan.target_origin}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-300 capitalize whitespace-nowrap">
                        {scan.scan_mode}
                      </td>
                      <td className="px-4 py-3">
                        <ScanStatusLabel status={scan.status} />
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-100 tabular-nums whitespace-nowrap">
                        {scan.summary.security_score !== null ? `${scan.summary.security_score}%` : 'N/A'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs tabular-nums whitespace-nowrap">
                        <span className="text-emerald-400">{scan.summary.passed}</span>
                        <span className="mx-1 text-slate-600">/</span>
                        <span className="text-rose-400">{scan.summary.failed}</span>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400 whitespace-nowrap tabular-nums">
                        {formatTimestamp(scan.completed_at)}
                      </td>
                      <td className="px-5 py-3">
                        <div className="flex items-center justify-end gap-3 text-xs whitespace-nowrap">
                          <a
                            href={getHtmlReportUrl(scan.scan_id)}
                            className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100"
                          >
                            <Download className="h-3.5 w-3.5" />
                            HTML
                          </a>
                          <a
                            href={getCsvReportUrl(scan.scan_id)}
                            className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100"
                          >
                            <Download className="h-3.5 w-3.5" />
                            CSV
                          </a>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
