import type {ScanRecord, StartScanPayload} from '../types.ts';

async function handleJson<T>(response: Response): Promise<T> {
  const data = (await response.json().catch(() => ({}))) as {error?: string} & T;
  if (!response.ok) {
    throw new Error(data.error || `Request failed with HTTP ${response.status}`);
  }
  return data;
}

export async function fetchScans(): Promise<ScanRecord[]> {
  const res = await fetch('/api/scans');
  const data = await handleJson<{scans: ScanRecord[]}>(res);
  return data.scans || [];
}

export async function fetchScanById(scanId: string): Promise<ScanRecord> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  return handleJson<ScanRecord>(res);
}

export async function startScan(payload: StartScanPayload): Promise<ScanRecord> {
  const res = await fetch('/api/scans', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  return handleJson<ScanRecord>(res);
}

export function getHtmlReportUrl(scanId: string): string {
  return `/api/scans/${encodeURIComponent(scanId)}/report/html`;
}

export function getCsvReportUrl(scanId: string): string {
  return `/api/scans/${encodeURIComponent(scanId)}/report/csv`;
}

export async function checkApiHealth(): Promise<boolean> {
  try {
    const res = await fetch('/api/health');
    return res.ok;
  } catch {
    return false;
  }
}
