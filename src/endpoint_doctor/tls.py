"""Cross-platform TLS certificate expiry check using Python stdlib."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime

from endpoint_doctor.models import TlsStatus


def check_tls_expiry(host: str, port: int = 443, timeout: float = 5.0) -> TlsStatus:
    """Connect to ``host:port`` and inspect the leaf certificate expiration date."""
    context = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as ssock,
        ):
            cert = ssock.getpeercert()
            not_after = cert.get("notAfter") if cert else None
            if not not_after:
                return TlsStatus(
                    host=host,
                    port=port,
                    ok=False,
                    error="Certificate missing notAfter field",
                )
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
            days_remaining = (expires - datetime.now(UTC)).days
            return TlsStatus(
                host=host,
                port=port,
                ok=days_remaining > 0,
                days_remaining=days_remaining,
                expires_at=expires.isoformat(),
            )
    except (OSError, ssl.SSLError, ValueError) as exc:
        return TlsStatus(host=host, port=port, ok=False, error=str(exc))
