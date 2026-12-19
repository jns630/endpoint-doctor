# Endpoint Doctor (`epdiag`)

Cross-platform endpoint diagnostics and safe self-healing CLI packaged with `uv` + `pyproject.toml`. Thin PowerShell (`windows.ps1`) and Bash (`linux.sh`) collectors emit a normalized JSON health snapshot; Python evaluates rules, checks TLS certificate expiry, logs results and remediation actions to SQLite (WAL mode), and serves a lightweight read-only Flask dashboard.

## Quick Start

```bash
uv sync
uv run epdiag scan --db epdiag.db
uv run epdiag fix --dry-run --db epdiag.db
uv run epdiag serve --db epdiag.db --host 127.0.0.1 --port 5000
```

To test on any OS using the bundled sample snapshot:

```bash
uv run epdiag scan --from-file tests/fixtures/windows_sample.json --db demo.db
uv run epdiag history --db demo.db
```

## Architecture

1. **Collectors** (`src/endpoint_doctor/collectors/`)
   - `linux.sh`: inspects services (`systemctl`), disk (`df -P`), network targets, `journalctl` errors (last 24h), and kernel/pending updates.
   - `windows.ps1`: inspects services (`Get-Service`), volumes (`Get-PSDrive`), TCP reachability, Event Log errors (`Get-WinEvent`, last 24h), hotfixes, pending reboot keys, and failed PnP devices.
2. **TLS Checks** (`src/endpoint_doctor/tls.py`)
   - Cross-platform stdlib `ssl` + `socket` check reporting days until certificate expiration.
3. **Rules Engine** (`src/endpoint_doctor/rules.py`)
   - Evaluates snapshots against configurable thresholds (`disk_warn_pct`, `tls_warn_days`, `event_error_warn`) and emits structured findings with stable `rule_id` codes.
4. **Safe Remediation Runner** (`src/endpoint_doctor/runner.py`)
   - Defaults to `--dry-run`. Only allowlisted actions mapped to known `rule_id` values can run when `--apply` is passed, and every attempt is recorded in SQLite.
5. **SQLite Audit Store** (`src/endpoint_doctor/db.py`)
   - Three normalized tables (`snapshots`, `findings`, `remediations`) using WAL mode.
6. **Flask Dashboard** (`src/endpoint_doctor/web/app.py`)
   - Read-only UI (`/`, `/hosts/<hostname>`) and JSON API (`/api/snapshots/latest`, `/api/findings`, `/api/remediations`, `/healthz`). No remote shell execution over HTTP.

## CLI Reference

| Command | Purpose |
| --- | --- |
| `epdiag scan [--db PATH] [--from-file JSON] [--tls-host HOST] [--json]` | Collect (or load) a snapshot, evaluate rules, and store results |
| `epdiag fix [--db PATH] [--dry-run \| --apply] [--rule RULE_ID]` | Preview or execute allowlisted remediations for the latest snapshot |
| `epdiag history [--db PATH] [--host NAME] [--limit N]` | Show recent snapshots from SQLite |
| `epdiag serve [--db PATH] [--host IP] [--port PORT]` | Start the read-only Flask dashboard |

## Development

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run pytest
uv build
```
