interface MetricCardProps {
  label: string;
  value: string | number;
  detail: string;
  accent?: 'blue' | 'violet' | 'emerald' | 'rose' | 'amber' | 'slate';
}

const VALUE_COLOR: Record<NonNullable<MetricCardProps['accent']>, string> = {
  blue: 'text-blue-400',
  violet: 'text-violet-400',
  emerald: 'text-emerald-400',
  rose: 'text-rose-400',
  amber: 'text-amber-400',
  slate: 'text-slate-100',
};

export function MetricCard({label, value, detail, accent = 'slate'}: MetricCardProps) {
  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#101726] p-5">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className={`mt-2 font-mono text-3xl font-semibold tracking-tight tabular-nums ${VALUE_COLOR[accent]}`}>
        {value}
      </div>
      <div className="mt-1.5 text-xs text-slate-500">{detail}</div>
    </div>
  );
}
