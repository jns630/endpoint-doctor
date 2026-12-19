"""Collector execution, snapshot loading, and safe allowlisted remediation runner."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from endpoint_doctor.models import RemediationRecord, Snapshot
from endpoint_doctor.rules import REMEDIATION_CATALOG
from endpoint_doctor.tls import check_tls_expiry

COLLECTORS_DIR = Path(__file__).parent / "collectors"


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_snapshot_from_file(path: str | Path) -> Snapshot:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Snapshot.from_dict(data)


def collect_snapshot(
    tls_hosts: list[str] | None = None,
    timeout: int = 45,
) -> Snapshot:
    """Invoke the OS-specific collector script and attach optional Python TLS checks."""
    system = platform.system().lower()
    if system == "windows":
        script = COLLECTORS_DIR / "windows.ps1"
        shell_bin = shutil.which("pwsh") or shutil.which("powershell")
        if not shell_bin:
            raise RuntimeError("Neither pwsh nor powershell was found in PATH")
        cmd = [shell_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    else:
        script = COLLECTORS_DIR / "linux.sh"
        bash_bin = shutil.which("bash")
        if not bash_bin:
            raise RuntimeError("bash was not found in PATH")
        cmd = [bash_bin, str(script)]

    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    snapshot = Snapshot.from_dict(json.loads(completed.stdout))

    if tls_hosts:
        for host_spec in tls_hosts:
            if ":" in host_spec:
                host, port_str = host_spec.rsplit(":", 1)
                port = int(port_str)
            else:
                host, port = host_spec, 443
            snapshot.tls.append(check_tls_expiry(host.strip(), port=port))

    return snapshot


def build_remediation_command(
    rule_id: str,
    target: str,
    os_family: str,
) -> tuple[str, ...] | None:
    """Resolve an allowlisted command tuple for a finding, or None if manual-only."""
    spec = REMEDIATION_CATALOG.get(rule_id)
    if not spec:
        return None
    template = spec.windows_command if os_family == "windows" else spec.linux_command
    if not template:
        return None
    # Restrict target formatting strictly to avoid shell metacharacters.
    safe_target = "".join(ch for ch in target if ch.isalnum() or ch in {"-", "_", "."})
    if not safe_target:
        return None
    return tuple(part.format(target=safe_target) for part in template)


def run_remediations(
    findings: list[dict[str, Any]],
    os_family: str,
    apply: bool = False,
    rule_filter: str | None = None,
    timeout: int = 30,
) -> list[RemediationRecord]:
    """Plan (dry-run) or execute allowlisted fixes for matching findings."""
    records: list[RemediationRecord] = []
    mode = "apply" if apply else "dry_run"

    for item in findings:
        rule_id = str(item["rule_id"])
        if rule_filter and rule_id != rule_filter:
            continue

        target = str(item["target"])
        finding_id = int(item["id"]) if item.get("id") is not None else None
        cmd = build_remediation_command(rule_id, target, os_family)

        if not cmd:
            records.append(
                RemediationRecord(
                    finding_id=finding_id,
                    rule_id=rule_id,
                    target=target,
                    action="manual-review",
                    mode=mode,
                    status="skipped",
                    output="No automatic remediation defined for this rule on this OS.",
                    executed_at=_utc_now_iso(),
                )
            )
            continue

        action_str = " ".join(cmd)
        if not apply:
            records.append(
                RemediationRecord(
                    finding_id=finding_id,
                    rule_id=rule_id,
                    target=target,
                    action=action_str,
                    mode="dry_run",
                    status="planned",
                    output="Dry run only; re-run with --apply to execute.",
                    executed_at=_utc_now_iso(),
                )
            )
            continue

        try:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            status = "ok" if proc.returncode == 0 else "failed"
            output = (proc.stdout + proc.stderr).strip() or f"exit code {proc.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            status = "failed"
            output = str(exc)

        records.append(
            RemediationRecord(
                finding_id=finding_id,
                rule_id=rule_id,
                target=target,
                action=action_str,
                mode="apply",
                status=status,
                output=output,
                executed_at=_utc_now_iso(),
            )
        )

    return records
