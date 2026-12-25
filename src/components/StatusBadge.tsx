import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  MinusCircle,
  XCircle,
} from 'lucide-react';
import type {ResultStatus, ScanStatus} from '../types.ts';

export function ResultStatusLabel({status}: {status: ResultStatus}) {
  switch (status) {
    case 'pass':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          Pass
        </span>
      );
    case 'fail':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <XCircle className="h-3.5 w-3.5 shrink-0" />
          Fail
        </span>
      );
    case 'inconclusive':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          Inconclusive
        </span>
      );
    case 'error':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-400 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          Error
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <MinusCircle className="h-3.5 w-3.5 shrink-0" />
          Not applicable
        </span>
      );
  }
}

export function ScanStatusLabel({status}: {status: ScanStatus}) {
  switch (status) {
    case 'completed':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          Completed
        </span>
      );
    case 'partial':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          Partial
        </span>
      );
    case 'failed':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <XCircle className="h-3.5 w-3.5 shrink-0" />
          Failed
        </span>
      );
  }
}

export function SeverityText({severity}: {severity: string}) {
  if (!severity) return <span className="text-xs text-slate-500">—</span>;
  const color =
    severity === 'High'
      ? 'text-rose-400'
      : severity === 'Medium'
        ? 'text-amber-400'
        : 'text-sky-400';
  return <span className={`text-xs font-medium ${color}`}>{severity}</span>;
}
