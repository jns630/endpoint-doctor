"""Tests for CLI commands and safe remediation planning."""

from pathlib import Path

from endpoint_doctor.cli import main
from endpoint_doctor.runner import build_remediation_command

FIXTURES = Path(__file__).parent / "fixtures"


def test_build_remediation_command_sanitizes_target():
    cmd = build_remediation_command("SERVICE_NOT_RUNNING", "cron; rm -rf /", "linux")
    assert cmd is not None
    assert cmd[0] == "systemctl"
    assert ";" not in cmd[2]


def test_cli_scan_fix_dry_run_and_history(tmp_path: Path, capsys):
    db_file = tmp_path / "cli.db"
    rc = main(["scan", "--from-file", str(FIXTURES / "windows_sample.json"), "--db", str(db_file)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "APP-WIN-02" in out

    rc_fix = main(["fix", "--dry-run", "--rule", "SERVICE_NOT_RUNNING", "--db", str(db_file)])
    assert rc_fix == 0
    fix_out = capsys.readouterr().out
    assert "PLANNED" in fix_out
    assert "Start-Service" in fix_out

    rc_hist = main(["history", "--db", str(db_file)])
    assert rc_hist == 0
    hist_out = capsys.readouterr().out
    assert "APP-WIN-02" in hist_out
