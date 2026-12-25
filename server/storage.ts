import fs from 'node:fs';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import type {ScanRecord} from './types.ts';

interface ScanRow {
  scan_id: string;
  target_origin: string;
  scan_mode: string;
  status: string;
  started_at: string;
  completed_at: string;
  config_json: string;
  summary_json: string;
  findings_json: string;
}

export class ScanStorage {
  private db: DatabaseSync;

  constructor(dbPath: string) {
    const resolved = path.resolve(dbPath);
    fs.mkdirSync(path.dirname(resolved), {recursive: true});
    this.db = new DatabaseSync(resolved);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        target_origin TEXT NOT NULL,
        scan_mode TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        config_json TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        findings_json TEXT NOT NULL
      )
    `);
  }

  save(record: ScanRecord): void {
    const stmt = this.db.prepare(`
      INSERT INTO scans (
        scan_id, target_origin, scan_mode, status,
        started_at, completed_at, config_json, summary_json, findings_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(scan_id) DO UPDATE SET
        status = excluded.status,
        completed_at = excluded.completed_at,
        summary_json = excluded.summary_json,
        findings_json = excluded.findings_json
    `);
    stmt.run(
      record.scan_id,
      record.target_origin,
      record.scan_mode,
      record.status,
      record.started_at,
      record.completed_at,
      JSON.stringify(record.config),
      JSON.stringify(record.summary),
      JSON.stringify(record.findings),
    );
  }

  get(scanId: string): ScanRecord | null {
    const stmt = this.db.prepare('SELECT * FROM scans WHERE scan_id = ?');
    const row = stmt.get(scanId) as ScanRow | undefined;
    return row ? this.rowToRecord(row) : null;
  }

  listAll(): ScanRecord[] {
    const stmt = this.db.prepare('SELECT * FROM scans ORDER BY started_at DESC');
    const rows = stmt.all() as unknown as ScanRow[];
    return rows.map((row) => this.rowToRecord(row));
  }

  private rowToRecord(row: ScanRow): ScanRecord {
    return {
      scan_id: row.scan_id,
      target_origin: row.target_origin,
      scan_mode: row.scan_mode as ScanRecord['scan_mode'],
      status: row.status as ScanRecord['status'],
      started_at: row.started_at,
      completed_at: row.completed_at,
      config: JSON.parse(row.config_json),
      summary: JSON.parse(row.summary_json),
      findings: JSON.parse(row.findings_json),
    };
  }
}
