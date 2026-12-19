"""Normalized data models for endpoint health snapshots, findings, and fixes."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class ServiceStatus:
    name: str
    status: str  # "running", "stopped", "failed", "unknown"
    critical: bool = True


@dataclass(slots=True)
class DiskStatus:
    mount: str
    used_pct: float
    total_gb: float
    free_gb: float


@dataclass(slots=True)
class NetworkCheck:
    target: str
    reachable: bool
    latency_ms: float | None = None
    error: str | None = None


@dataclass(slots=True)
class TlsStatus:
    host: str
    port: int
    ok: bool
    days_remaining: int | None = None
    expires_at: str | None = None
    error: str | None = None


@dataclass(slots=True)
class EventSummary:
    error_count_24h: int = 0
    critical_count_24h: int = 0
    top_sources: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PatchState:
    pending_updates: int = 0
    reboot_required: bool = False
    driver_errors: list[str] = field(default_factory=list)
    os_version: str = ""
    last_patch_date: str | None = None


@dataclass(slots=True)
class Snapshot:
    hostname: str
    os_family: str  # "linux" or "windows"
    collected_at: str
    services: list[ServiceStatus] = field(default_factory=list)
    disks: list[DiskStatus] = field(default_factory=list)
    network: list[NetworkCheck] = field(default_factory=list)
    tls: list[TlsStatus] = field(default_factory=list)
    events: EventSummary = field(default_factory=EventSummary)
    patch_state: PatchState = field(default_factory=PatchState)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        return cls(
            hostname=str(data.get("hostname", "unknown")),
            os_family=str(data.get("os_family", "unknown")).lower(),
            collected_at=str(data.get("collected_at", "")),
            services=[ServiceStatus(**item) for item in data.get("services", [])],
            disks=[DiskStatus(**item) for item in data.get("disks", [])],
            network=[NetworkCheck(**item) for item in data.get("network", [])],
            tls=[TlsStatus(**item) for item in data.get("tls", [])],
            events=EventSummary(**data.get("events", {})),
            patch_state=PatchState(**data.get("patch_state", {})),
        )


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: str  # "critical", "warning", "info"
    target: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    remediable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RemediationRecord:
    finding_id: int | None
    rule_id: str
    target: str
    action: str
    mode: str  # "dry_run" or "apply"
    status: str  # "planned", "ok", "failed", "skipped"
    output: str
    executed_at: str
