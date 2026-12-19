"""Unit tests for the rules engine."""

from pathlib import Path

from endpoint_doctor.rules import evaluate_snapshot
from endpoint_doctor.runner import load_snapshot_from_file

FIXTURES = Path(__file__).parent / "fixtures"


def test_evaluate_linux_fixture():
    snap = load_snapshot_from_file(FIXTURES / "linux_sample.json")
    findings = evaluate_snapshot(snap)
    rule_ids = {f.rule_id for f in findings}

    assert "SERVICE_NOT_RUNNING" in rule_ids
    assert "DISK_HIGH_USAGE" in rule_ids
    assert "NETWORK_UNREACHABLE" in rule_ids
    assert "TLS_EXPIRING_SOON" in rule_ids
    assert "EVENT_LOG_CRITICAL" in rule_ids
    assert "EVENT_LOG_ERROR_SPIKE" in rule_ids
    assert "REBOOT_REQUIRED" in rule_ids
    assert "PENDING_UPDATES" in rule_ids


def test_evaluate_windows_fixture():
    snap = load_snapshot_from_file(FIXTURES / "windows_sample.json")
    findings = evaluate_snapshot(snap)
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["SERVICE_NOT_RUNNING"].target == "Spooler"
    assert by_rule["SERVICE_NOT_RUNNING"].remediable is True
    assert by_rule["DISK_HIGH_USAGE"].severity == "critical"
    assert by_rule["TLS_EXPIRING_SOON"].severity == "critical"
    assert by_rule["DRIVER_ERROR"].target == "USB Serial Device (COM4)"
