"""SQLite persistence layer using parameterized queries for scan history and results."""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from scanner.models import Finding, ScanRecord, ScanSummary


class ScanStorage:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_origin TEXT NOT NULL,
                    scan_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    config_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save(self, record: ScanRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, target_origin, scan_mode, status,
                    started_at, completed_at, config_json, summary_json, findings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status = excluded.status,
                    completed_at = excluded.completed_at,
                    summary_json = excluded.summary_json,
                    findings_json = excluded.findings_json
                """,
                (
                    record.scan_id,
                    record.target_origin,
                    record.scan_mode,
                    record.status,
                    record.started_at,
                    record.completed_at,
                    json.dumps(record.config),
                    json.dumps(record.summary.to_dict()),
                    json.dumps([f.to_dict() for f in record.findings]),
                ),
            )
            conn.commit()

    def get(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            return self._row_to_dict(row)

    def list_all(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC").fetchall()
            return [self._row_to_dict(row) for row in rows]

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "scan_id": row["scan_id"],
            "target_origin": row["target_origin"],
            "scan_mode": row["scan_mode"],
            "status": row["status"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "config": json.loads(row["config_json"]),
            "summary": json.loads(row["summary_json"]),
            "findings": json.loads(row["findings_json"]),
        }
