"""SQLite persistence layer using WAL mode for snapshots, findings, and remediations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from endpoint_doctor.models import Finding, RemediationRecord, Snapshot

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    os_family TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    target TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    remediable INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remediations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER,
    rule_id TEXT NOT NULL,
    target TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    output TEXT NOT NULL,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_host ON snapshots(hostname, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_snapshot ON findings(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_remediations_executed ON remediations(id DESC);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.executescript(SCHEMA_SQL)
    return conn


def save_snapshot(
    conn: sqlite3.Connection,
    snapshot: Snapshot,
    findings: list[Finding],
) -> tuple[int, list[int]]:
    """Persist a snapshot and its findings in a single transaction."""
    with conn:
        cur = conn.execute(
            """
            INSERT INTO snapshots (hostname, os_family, collected_at, raw_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                snapshot.hostname,
                snapshot.os_family,
                snapshot.collected_at,
                json.dumps(snapshot.to_dict()),
            ),
        )
        snapshot_id = int(cur.lastrowid)
        finding_ids: list[int] = []
        for f in findings:
            fcur = conn.execute(
                """
                INSERT INTO findings (
                    snapshot_id, rule_id, severity, target, summary, details_json, remediable
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    f.rule_id,
                    f.severity,
                    f.target,
                    f.summary,
                    json.dumps(f.details),
                    int(f.remediable),
                ),
            )
            finding_ids.append(int(fcur.lastrowid))
    return snapshot_id, finding_ids


def log_remediation(conn: sqlite3.Connection, record: RemediationRecord) -> int:
    with conn:
        cur = conn.execute(
            """
            INSERT INTO remediations (
                finding_id, rule_id, target, action, mode, status, output, executed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.finding_id,
                record.rule_id,
                record.target,
                record.action,
                record.mode,
                record.status,
                record.output,
                record.executed_at,
            ),
        )
        return int(cur.lastrowid)


def get_latest_snapshots(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT s.id, s.hostname, s.os_family, s.collected_at,
               SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
               SUM(CASE WHEN f.severity = 'warning' THEN 1 ELSE 0 END) AS warning_count,
               SUM(CASE WHEN f.severity = 'info' THEN 1 ELSE 0 END) AS info_count,
               COUNT(f.id) AS total_findings
        FROM snapshots s
        INNER JOIN (
            SELECT hostname, MAX(id) AS max_id
            FROM snapshots
            GROUP BY hostname
        ) latest ON latest.max_id = s.id
        LEFT JOIN findings f ON f.snapshot_id = s.id
        GROUP BY s.id
        ORDER BY s.hostname ASC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def get_snapshot_history(
    conn: sqlite3.Connection,
    hostname: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    if hostname:
        rows = conn.execute(
            """
            SELECT id, hostname, os_family, collected_at,
                   (SELECT COUNT(*) FROM findings f WHERE f.snapshot_id = s.id) AS total_findings
            FROM snapshots s
            WHERE hostname = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (hostname, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, hostname, os_family, collected_at,
                   (SELECT COUNT(*) FROM findings f WHERE f.snapshot_id = s.id) AS total_findings
            FROM snapshots s
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_findings_for_snapshot(
    conn: sqlite3.Connection,
    snapshot_id: int,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, snapshot_id, rule_id, severity, target, summary, details_json, remediable
        FROM findings
        WHERE snapshot_id = ?
        ORDER BY
            CASE severity WHEN 'critical' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END,
            id ASC
        """,
        (snapshot_id,),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        item["remediable"] = bool(item["remediable"])
        result.append(item)
    return result


def get_recent_findings(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT f.id, f.snapshot_id, s.hostname, s.os_family, s.collected_at,
               f.rule_id, f.severity, f.target, f.summary, f.details_json, f.remediable
        FROM findings f
        JOIN snapshots s ON s.id = f.snapshot_id
        ORDER BY f.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        item["remediable"] = bool(item["remediable"])
        result.append(item)
    return result


def get_recent_remediations(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, finding_id, rule_id, target, action, mode, status, output, executed_at
        FROM remediations
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_latest_snapshot_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT id FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
    return int(row["id"]) if row else None
