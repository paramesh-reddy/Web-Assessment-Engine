import {ChevronDown, ChevronRight, Search} from 'lucide-react';
import {Fragment, useMemo, useState} from 'react';
import type {Finding, ResultStatus} from '../types.ts';
import {ResultStatusLabel, SeverityText} from './StatusBadge.tsx';

const STATUS_FILTERS: Array<{key: 'all' | ResultStatus; label: string}> = [
  {key: 'all', label: 'All'},
  {key: 'pass', label: 'Pass'},
  {key: 'fail', label: 'Fail'},
  {key: 'inconclusive', label: 'Inconclusive'},
  {key: 'error', label: 'Error'},
  {key: 'not_applicable', label: 'N/A'},
];

const SEVERITY_FILTERS = ['all', 'High', 'Medium', 'Low'] as const;

export function FindingsTable({findings}: {findings: Finding[]}) {
  const [statusFilter, setStatusFilter] = useState<'all' | ResultStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (q) {
        const hay = `${f.check_id} ${f.title} ${f.resource} ${f.evidence} ${f.explanation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, statusFilter, severityFilter, query]);

  const toggleRow = (checkId: string) => {
    setExpanded((prev) => ({...prev, [checkId]: !prev[checkId]}));
  };

  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#101726]">
      <div className="flex flex-col gap-3 border-b border-slate-800/90 p-4 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex flex-wrap items-center gap-1 rounded-md bg-[#0b1120] p-1">
          {STATUS_FILTERS.map((item) => {
            const active = statusFilter === item.key;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => setStatusFilter(item.key)}
                className={`rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/20 text-blue-300'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search check, path, or evidence"
              className="w-56 rounded-md border border-slate-800 bg-[#0b1120] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-md border border-slate-800 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            {SEVERITY_FILTERS.map((sev) => (
              <option key={sev} value={sev}>
                {sev === 'all' ? 'All severities' : sev}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800/90 text-xs font-medium text-slate-400">
              <th className="w-8 px-4 py-3" />
              <th className="px-4 py-3">Check</th>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Context</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Severity</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-xs text-slate-500">
                  No findings match the current filters.
                </td>
              </tr>
            ) : (
              filtered.map((finding) => {
                const isOpen = Boolean(expanded[finding.check_id]);
                return (
                  <Fragment key={finding.check_id}>
                    <tr
                      onClick={() => toggleRow(finding.check_id)}
                      className="cursor-pointer transition-colors hover:bg-slate-800/40"
                    >
                      <td className="px-4 py-3 text-slate-500">
                        {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs font-medium text-blue-300 whitespace-nowrap">
                        {finding.check_id}
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-100 whitespace-nowrap">{finding.title}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                        {finding.resource}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400 whitespace-nowrap">
                        {finding.auth_context}
                      </td>
                      <td className="px-4 py-3">
                        <ResultStatusLabel status={finding.status} />
                      </td>
                      <td className="px-4 py-3">
                        <SeverityText severity={finding.severity} />
                      </td>
                    </tr>
                    {isOpen && (
                      <tr className="bg-[#0b1120]/80">
                        <td colSpan={7} className="px-6 py-4">
                          <div className="grid gap-4 md:grid-cols-2">
                            <div>
                              <div className="text-xs font-medium text-slate-400">Evidence</div>
                              <div className="mt-1 rounded-md border border-slate-800 bg-[#090e1a] p-3 font-mono text-xs text-slate-200 break-words">
                                {finding.evidence || 'No evidence recorded.'}
                              </div>
                              <div className="mt-3 text-xs font-medium text-slate-400">Explanation</div>
                              <p className="mt-1 text-xs leading-relaxed text-slate-300">{finding.explanation}</p>
                            </div>
                            <div className="space-y-3">
                              {finding.rationale && (
                                <div>
                                  <div className="text-xs font-medium text-slate-400">Risk Rationale</div>
                                  <p className="mt-1 text-xs leading-relaxed text-rose-200/90">{finding.rationale}</p>
                                </div>
                              )}
                              <div>
                                <div className="text-xs font-medium text-slate-400">Remediation</div>
                                <p className="mt-1 text-xs leading-relaxed text-slate-300">
                                  {finding.remediation || 'No remediation required for this finding.'}
                                </p>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
