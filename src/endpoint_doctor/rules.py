"""Rule engine and allowlisted remediation catalog."""

from __future__ import annotations

from dataclasses import dataclass

from endpoint_doctor.models import Finding, Snapshot


@dataclass(slots=True)
class Thresholds:
    disk_warn_pct: float = 85.0
    disk_critical_pct: float = 95.0
    tls_warn_days: int = 14
    tls_critical_days: int = 3
    event_error_warn: int = 20
    event_critical_warn: int = 1


@dataclass(frozen=True, slots=True)
class RemediationSpec:
    rule_id: str
    description: str
    linux_command: tuple[str, ...] | None = None
    windows_command: tuple[str, ...] | None = None


REMEDIATION_CATALOG: dict[str, RemediationSpec] = {
    "SERVICE_NOT_RUNNING": RemediationSpec(
        rule_id="SERVICE_NOT_RUNNING",
        description="Restart stopped or failed critical service",
        linux_command=("systemctl", "restart", "{target}"),
        windows_command=(
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Service -Name '{target}' -ErrorAction Stop",
        ),
    ),
    "NETWORK_UNREACHABLE": RemediationSpec(
        rule_id="NETWORK_UNREACHABLE",
        description="Flush local DNS resolver cache",
        linux_command=("resolvectl", "flush-caches"),
        windows_command=("ipconfig", "/flushdns"),
    ),
    "DISK_HIGH_USAGE": RemediationSpec(
        rule_id="DISK_HIGH_USAGE",
        description="Inspect and clean temporary cache files on high-usage volume",
        linux_command=None,
        windows_command=None,
    ),
}


def evaluate_snapshot(
    snapshot: Snapshot,
    thresholds: Thresholds | None = None,
) -> list[Finding]:
    """Evaluate a normalized Snapshot and return structured Findings."""
    cfg = thresholds or Thresholds()
    findings: list[Finding] = []

    for svc in snapshot.services:
        if svc.critical and svc.status.lower() not in {"running", "active"}:
            findings.append(
                Finding(
                    rule_id="SERVICE_NOT_RUNNING",
                    severity="critical",
                    target=svc.name,
                    summary=f"Critical service '{svc.name}' is {svc.status}",
                    details={"status": svc.status, "os_family": snapshot.os_family},
                    remediable=True,
                )
            )

    for disk in snapshot.disks:
        if disk.used_pct >= cfg.disk_critical_pct:
            severity = "critical"
        elif disk.used_pct >= cfg.disk_warn_pct:
            severity = "warning"
        else:
            continue
        findings.append(
            Finding(
                rule_id="DISK_HIGH_USAGE",
                severity=severity,
                target=disk.mount,
                summary=(
                    f"Disk '{disk.mount}' is {disk.used_pct:.1f}% full "
                    f"({disk.free_gb:.1f} GB free)"
                ),
                details={
                    "used_pct": disk.used_pct,
                    "total_gb": disk.total_gb,
                    "free_gb": disk.free_gb,
                },
                remediable=False,
            )
        )

    for net in snapshot.network:
        if not net.reachable:
            findings.append(
                Finding(
                    rule_id="NETWORK_UNREACHABLE",
                    severity="critical",
                    target=net.target,
                    summary=f"Network target '{net.target}' is unreachable",
                    details={"error": net.error},
                    remediable=True,
                )
            )

    for tls in snapshot.tls:
        if not tls.ok or tls.days_remaining is None:
            findings.append(
                Finding(
                    rule_id="TLS_CHECK_FAILED",
                    severity="critical",
                    target=f"{tls.host}:{tls.port}",
                    summary=f"TLS check failed for {tls.host}:{tls.port}",
                    details={"error": tls.error},
                    remediable=False,
                )
            )
        elif tls.days_remaining <= cfg.tls_critical_days:
            findings.append(
                Finding(
                    rule_id="TLS_EXPIRING_SOON",
                    severity="critical",
                    target=f"{tls.host}:{tls.port}",
                    summary=f"TLS certificate for {tls.host} expires in {tls.days_remaining} days",
                    details={"days_remaining": tls.days_remaining, "expires_at": tls.expires_at},
                    remediable=False,
                )
            )
        elif tls.days_remaining <= cfg.tls_warn_days:
            findings.append(
                Finding(
                    rule_id="TLS_EXPIRING_SOON",
                    severity="warning",
                    target=f"{tls.host}:{tls.port}",
                    summary=f"TLS certificate for {tls.host} expires in {tls.days_remaining} days",
                    details={"days_remaining": tls.days_remaining, "expires_at": tls.expires_at},
                    remediable=False,
                )
            )

    if snapshot.events.critical_count_24h >= cfg.event_critical_warn:
        findings.append(
            Finding(
                rule_id="EVENT_LOG_CRITICAL",
                severity="critical",
                target="event_log",
                summary=f"{snapshot.events.critical_count_24h} critical log events in last 24h",
                details={
                    "critical_count_24h": snapshot.events.critical_count_24h,
                    "top_sources": snapshot.events.top_sources,
                },
                remediable=False,
            )
        )
    if snapshot.events.error_count_24h >= cfg.event_error_warn:
        findings.append(
            Finding(
                rule_id="EVENT_LOG_ERROR_SPIKE",
                severity="warning",
                target="event_log",
                summary=f"{snapshot.events.error_count_24h} error log events in last 24h",
                details={
                    "error_count_24h": snapshot.events.error_count_24h,
                    "top_sources": snapshot.events.top_sources,
                },
                remediable=False,
            )
        )

    if snapshot.patch_state.reboot_required:
        findings.append(
            Finding(
                rule_id="REBOOT_REQUIRED",
                severity="warning",
                target=snapshot.hostname,
                summary="Endpoint has a pending reboot after updates",
                details={"os_version": snapshot.patch_state.os_version},
                remediable=False,
            )
        )
    if snapshot.patch_state.pending_updates > 0:
        findings.append(
            Finding(
                rule_id="PENDING_UPDATES",
                severity="info",
                target=snapshot.hostname,
                summary=f"{snapshot.patch_state.pending_updates} pending OS updates available",
                details={"pending_updates": snapshot.patch_state.pending_updates},
                remediable=False,
            )
        )
    for drv in snapshot.patch_state.driver_errors:
        findings.append(
            Finding(
                rule_id="DRIVER_ERROR",
                severity="warning",
                target=drv,
                summary=f"Device/driver error reported: {drv}",
                details={"device": drv},
                remediable=False,
            )
        )

    return findings
