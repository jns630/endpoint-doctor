"""Tests for the read-only Flask dashboard and JSON API."""

from pathlib import Path

from endpoint_doctor import db
from endpoint_doctor.rules import evaluate_snapshot
from endpoint_doctor.runner import load_snapshot_from_file
from endpoint_doctor.web.app import create_app

FIXTURES = Path(__file__).parent / "fixtures"


def test_dashboard_and_api(tmp_path: Path):
    db_file = tmp_path / "web.db"
    snap = load_snapshot_from_file(FIXTURES / "linux_sample.json")
    conn = db.connect(db_file)
    try:
        db.save_snapshot(conn, snap, evaluate_snapshot(snap))
    finally:
        conn.close()

    app = create_app(db_path=db_file)
    client = app.test_client()

    assert client.get("/healthz").status_code == 200
    assert b"web-01.lab" in client.get("/").data
    assert b"web-01.lab" in client.get("/hosts/web-01.lab").data
    assert client.get("/hosts/does-not-exist").status_code == 404

    api_hosts = client.get("/api/snapshots/latest").get_json()["hosts"]
    assert len(api_hosts) == 1
    assert api_hosts[0]["hostname"] == "web-01.lab"

    api_findings = client.get("/api/findings").get_json()["findings"]
    assert len(api_findings) > 0
