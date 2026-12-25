import {Download, ExternalLink, FileSpreadsheet} from 'lucide-react';
import {ScanStatusLabel} from '../components/StatusBadge.tsx';
import {getCsvReportUrl, getHtmlReportUrl} from '../services/api.ts';
import type {ScanRecord} from '../types.ts';

interface ReportsPageProps {
  scans: ScanRecord[];
  onViewScan: (scanId: string) => void;
  onStartNewScan: () => void;
}

export function ReportsPage({scans, onViewScan, onStartNewScan}: ReportsPageProps) {
  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-5">
        <h2 className="text-base font-semibold text-slate-100">Assessment Report Exports</h2>
        <p className="mt-1 text-xs text-slate-400">
          JSON, HTML, and CSV exports are generated from the same canonical assessment records. HTML outputs escape untrusted target data, CSV outputs neutralize spreadsheet formulas, and authentication secrets are excluded.
        </p>
      </div>

      {scans.length === 0 ? (
        <div className="rounded-lg border border-slate-800/90 bg-[#101726] px-6 py-14 text-center">
          <p className="text-sm text-slate-400">No scans available to export yet.</p>
          <button
            type="button"
            onClick={onStartNewScan}
            className="mt-4 rounded-md bg-blue-600 px-5 py-2 text-sm font-medium text-white hover:bg-blue-500"
          >
            Start First Scan
          </button>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800/90 bg-[#101726] overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800/90 text-xs font-medium text-slate-400">
                <th className="px-5 py-3">Scan ID</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Mode</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Score</th>
                <th className="px-4 py-3 text-right">Findings</th>
                <th className="px-5 py-3 text-right">Downloads</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((scan) => (
                <tr key={scan.scan_id} className="transition-colors hover:bg-slate-800/35">
                  <td className="px-5 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                    {scan.scan_id.slice(0, 12)}…
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-200 whitespace-nowrap">
                    {scan.target_origin}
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
                  <td className="px-4 py-3 text-right font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                    {scan.summary.total_checks}
                  </td>
                  <td className="px-5 py-3">
                    <div className="flex items-center justify-end gap-3 text-xs whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onViewScan(scan.scan_id)}
                        className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        View
                      </button>
                      <a
                        href={getHtmlReportUrl(scan.scan_id)}
                        className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
                      >
                        <Download className="h-3.5 w-3.5" />
                        HTML
                      </a>
                      <a
                        href={getCsvReportUrl(scan.scan_id)}
                        className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
                      >
                        <FileSpreadsheet className="h-3.5 w-3.5" />
                        CSV
                      </a>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
