import {Download, FileSpreadsheet, FileText} from 'lucide-react';
import {ScanSeverityChart} from '../components/Charts.tsx';
import {FindingsTable} from '../components/FindingsTable.tsx';
import {MetricCard} from '../components/MetricCard.tsx';
import {ScanStatusLabel} from '../components/StatusBadge.tsx';
import {getCsvReportUrl, getHtmlReportUrl} from '../services/api.ts';
import type {ScanRecord} from '../types.ts';

interface ScanResultsPageProps {
  scans: ScanRecord[];
  selectedScanId: string | null;
  onSelectScan: (scanId: string) => void;
  onStartNewScan: () => void;
}

export function ScanResultsPage({
  scans,
  selectedScanId,
  onSelectScan,
  onStartNewScan,
}: ScanResultsPageProps) {
  const scan = scans.find((s) => s.scan_id === selectedScanId) || scans[0] || null;

  if (!scan) {
    return (
      <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800/90 bg-[#101726] px-6 py-16 text-center">
        <FileText className="h-8 w-8 text-slate-500" />
        <h2 className="mt-4 text-base font-semibold text-slate-100">No scan results available</h2>
        <p className="mt-2 text-sm text-slate-400">Run an assessment first to inspect findings and export reports.</p>
        <button
          type="button"
          onClick={onStartNewScan}
          className="mt-6 rounded-md bg-blue-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-500"
        >
          Configure New Scan
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 rounded-lg border border-slate-800/90 bg-[#101726] p-5 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <ScanStatusLabel status={scan.status} />
            <span aria-hidden="true">·</span>
            <span className="capitalize">{scan.scan_mode} scan</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{scan.target_origin}</span>
          </div>
          <div className="font-mono text-xs text-slate-500 break-all">Scan ID: {scan.scan_id}</div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {scans.length > 1 && (
            <select
              value={scan.scan_id}
              onChange={(e) => onSelectScan(e.target.value)}
              aria-label="Select assessment"
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.target_origin} ({s.scan_mode}) · {s.scan_id.slice(0, 8)}
                </option>
              ))}
            </select>
          )}
          <a
            href={getHtmlReportUrl(scan.scan_id)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0b1120] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-blue-500 hover:text-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            HTML Report
          </a>
          <a
            href={getCsvReportUrl(scan.scan_id)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0b1120] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-violet-500 hover:text-white whitespace-nowrap"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            CSV Report
          </a>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <MetricCard
          label="Security Score"
          value={scan.summary.security_score !== null ? `${scan.summary.security_score}%` : 'N/A'}
          detail="Applicable pass / (pass + fail)"
          accent="violet"
        />
        <MetricCard
          label="Passed"
          value={scan.summary.passed}
          detail="Controls verified"
          accent="emerald"
        />
        <MetricCard
          label="Failed"
          value={scan.summary.failed}
          detail="Issues identified"
          accent={scan.summary.failed > 0 ? 'rose' : 'slate'}
        />
        <MetricCard
          label="Inconclusive"
          value={scan.summary.inconclusive}
          detail="Coverage gaps or unverified auth"
          accent={scan.summary.inconclusive > 0 ? 'amber' : 'slate'}
        />
        <MetricCard
          label="Errors"
          value={scan.summary.error}
          detail="Transport or origin blocks"
          accent={scan.summary.error > 0 ? 'amber' : 'slate'}
        />
      </div>

      <ScanSeverityChart findings={scan.findings} />

      <FindingsTable findings={scan.findings} />
    </div>
  );
}
