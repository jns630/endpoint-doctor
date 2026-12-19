"""Unit tests for SQLite persistence layer."""

from pathlib import Path

from endpoint_doctor import db
from endpoint_doctor.models import RemediationRecord
from endpoint_doctor.rules import evaluate_snapshot
from endpoint_doctor.runner import load_snapshot_from_file

FIXTURES = Path(__file__).parent / "fixtures"


def test_save_and_query_snapshot(tmp_path: Path):
    db_file = tmp_path / "test.db"
    snap = load_snapshot_from_file(FIXTURES / "linux_sample.json")
    findings = evaluate_snapshot(snap)

    conn = db.connect(db_file)
    try:
        snapshot_id, finding_ids = db.save_snapshot(conn, snap, findings)
        assert snapshot_id == 1
        assert len(finding_ids) == len(findings)

        latest = db.get_latest_snapshots(conn)
        assert len(latest) == 1
        assert latest[0]["hostname"] == "web-01.lab"

        loaded_findings = db.get_findings_for_snapshot(conn, snapshot_id)
        assert len(loaded_findings) == len(findings)

        rem_id = db.log_remediation(
            conn,
            RemediationRecord(
                finding_id=finding_ids[0],
                rule_id="SERVICE_NOT_RUNNING",
                target="cron",
                action="systemctl restart cron",
                mode="dry_run",
                status="planned",
                output="Dry run only",
                executed_at="2026-12-19T12:01:00Z",
            ),
        )
        assert rem_id == 1
        rems = db.get_recent_remediations(conn)
        assert len(rems) == 1
        assert rems[0]["status"] == "planned"
    finally:
        conn.close()
