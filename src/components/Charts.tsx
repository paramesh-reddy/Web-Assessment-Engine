import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {Finding, ScanRecord} from '../types.ts';

const STATUS_COLORS: Record<string, string> = {
  Pass: '#34d399',
  Fail: '#fb7185',
  Inconclusive: '#fbbf24',
  Error: '#fb923c',
  'N/A': '#64748b',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#0f172a',
  border: '1px solid #334155',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#f1f5f9',
};

export function AggregateOutcomeChart({scans}: {scans: ScanRecord[]}) {
  const counts = scans.reduce(
    (acc, scan) => {
      acc.Pass += scan.summary.passed;
      acc.Fail += scan.summary.failed;
      acc.Inconclusive += scan.summary.inconclusive;
      acc.Error += scan.summary.error;
      acc['N/A'] += scan.summary.not_applicable;
      return acc;
    },
    {Pass: 0, Fail: 0, Inconclusive: 0, Error: 0, 'N/A': 0},
  );

  const data = Object.entries(counts).map(([name, value]) => ({name, value}));

  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-5">
      <div className="mb-4">
        <h2 className="text-sm font-semibold text-slate-100">Findings by Outcome</h2>
        <p className="mt-0.5 text-xs text-slate-500">Aggregated across recorded assessments</p>
      </div>
      <div className="h-60 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{top: 8, right: 8, left: -16, bottom: 0}}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            <XAxis dataKey="name" tick={{fill: '#94a3b8', fontSize: 12}} axisLine={false} tickLine={false} />
            <YAxis allowDecimals={false} tick={{fill: '#64748b', fontSize: 12}} axisLine={false} tickLine={false} />
            <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{fill: 'rgba(148, 163, 184, 0.08)'}} />
            <Bar dataKey="value" radius={[4, 4, 0, 0]} maxBarSize={48}>
              {data.map((entry) => (
                <Cell key={entry.name} fill={STATUS_COLORS[entry.name] || '#3b82f6'} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function ScoreTrendChart({scans}: {scans: ScanRecord[]}) {
  const ordered = [...scans]
    .reverse()
    .filter((s) => s.summary.security_score !== null)
    .map((s, idx) => ({
      label: `#${idx + 1}`,
      origin: s.target_origin.replace(/^https?:\/\//, ''),
      score: s.summary.security_score as number,
    }));

  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-5">
      <div className="mb-4">
        <h2 className="text-sm font-semibold text-slate-100">Security Score History</h2>
        <p className="mt-0.5 text-xs text-slate-500">Percentage of applicable completed checks passed</p>
      </div>
      {ordered.length === 0 ? (
        <div className="flex h-60 items-center justify-center text-xs text-slate-500">
          No scored assessments available yet.
        </div>
      ) : (
        <div className="h-60 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={ordered} margin={{top: 8, right: 12, left: -16, bottom: 0}}>
              <defs>
                <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis dataKey="label" tick={{fill: '#94a3b8', fontSize: 12}} axisLine={false} tickLine={false} />
              <YAxis domain={[0, 100]} tick={{fill: '#64748b', fontSize: 12}} axisLine={false} tickLine={false} />
              <Tooltip
                contentStyle={TOOLTIP_STYLE}
                formatter={(val) => [`${String(val)}%`, 'Score']}
                labelFormatter={(_, items) => {
                  const first = items?.[0]?.payload as {origin?: string} | undefined;
                  return first?.origin ? `Target: ${first.origin}` : '';
                }}
              />
              <Area
                type="monotone"
                dataKey="score"
                stroke="#6366f1"
                strokeWidth={2}
                fill="url(#scoreGradient)"
                dot={{fill: '#3b82f6', r: 3.5, strokeWidth: 0}}
                activeDot={{fill: '#8b5cf6', r: 5}}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

export function ScanSeverityChart({findings}: {findings: Finding[]}) {
  const counts = findings.reduce(
    (acc, f) => {
      if (f.status === 'fail') {
        const sev = f.severity || 'Unspecified';
        acc[sev] = (acc[sev] || 0) + 1;
      }
      return acc;
    },
    {} as Record<string, number>,
  );

  const data = [
    {name: 'High', value: counts.High || 0, color: '#fb7185'},
    {name: 'Medium', value: counts.Medium || 0, color: '#fbbf24'},
    {name: 'Low', value: counts.Low || 0, color: '#38bdf8'},
  ];

  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-5">
      <div className="mb-4">
        <h2 className="text-sm font-semibold text-slate-100">Failed Checks by Severity</h2>
        <p className="mt-0.5 text-xs text-slate-500">Breakdown for the selected assessment</p>
      </div>
      <div className="h-44 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} layout="vertical" margin={{top: 0, right: 16, left: 8, bottom: 0}}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
            <XAxis type="number" allowDecimals={false} tick={{fill: '#64748b', fontSize: 12}} axisLine={false} tickLine={false} />
            <YAxis type="category" dataKey="name" tick={{fill: '#cbd5e1', fontSize: 12}} axisLine={false} tickLine={false} width={60} />
            <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{fill: 'rgba(148, 163, 184, 0.08)'}} />
            <Bar dataKey="value" radius={[0, 4, 4, 0]} maxBarSize={24}>
              {data.map((entry) => (
                <Cell key={entry.name} fill={entry.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
