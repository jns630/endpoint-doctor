"""Command-line interface (`epdiag`) for Endpoint Doctor."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from endpoint_doctor import db
from endpoint_doctor.rules import Thresholds, evaluate_snapshot
from endpoint_doctor.runner import collect_snapshot, load_snapshot_from_file, run_remediations


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.from_file:
        snapshot = load_snapshot_from_file(args.from_file)
    else:
        snapshot = collect_snapshot(tls_hosts=args.tls_host)

    thresholds = Thresholds(
        disk_warn_pct=args.disk_warn,
        tls_warn_days=args.tls_warn_days,
    )
    findings = evaluate_snapshot(snapshot, thresholds=thresholds)

    conn = db.connect(args.db)
    try:
        snapshot_id, _ = db.save_snapshot(conn, snapshot, findings)
    finally:
        conn.close()

    if args.json:
        print(
            json.dumps(
                {
                    "snapshot_id": snapshot_id,
                    "snapshot": snapshot.to_dict(),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
        return 0

    print(
        f"Snapshot #{snapshot_id} saved for {snapshot.hostname} "
        f"({snapshot.os_family}) -> {len(findings)} finding(s)"
    )
    for f in findings:
        tag = f"[{f.severity.upper()}]"
        rem = " (auto-fixable)" if f.remediable else ""
        print(f"  {tag:10s} {f.rule_id}: {f.summary}{rem}")
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    conn = db.connect(args.db)
    try:
        snapshot_id = args.snapshot_id or db.get_latest_snapshot_id(conn)
        if snapshot_id is None:
            print("No snapshots found in database. Run 'epdiag scan' first.", file=sys.stderr)
            return 1

        row = conn.execute(
            "SELECT os_family, hostname FROM snapshots WHERE id = ?",
            (snapshot_id,),
        ).fetchone()
        if row is None:
            print(f"Snapshot #{snapshot_id} not found.", file=sys.stderr)
            return 1

        findings = db.get_findings_for_snapshot(conn, snapshot_id)
        records = run_remediations(
            findings,
            os_family=str(row["os_family"]),
            apply=args.apply,
            rule_filter=args.rule,
        )
        for rec in records:
            db.log_remediation(conn, rec)
    finally:
        conn.close()

    mode_label = "APPLY" if args.apply else "DRY-RUN"
    print(f"Remediation ({mode_label}) for snapshot #{snapshot_id} ({row['hostname']}):")
    if not records:
        print("  No matching findings.")
        return 0
    for rec in records:
        print(f"  [{rec.status.upper():7s}] {rec.rule_id} -> {rec.action} | {rec.output}")
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    conn = db.connect(args.db)
    try:
        rows = db.get_snapshot_history(conn, hostname=args.host, limit=args.limit)
    finally:
        conn.close()

    if not rows:
        print("No snapshots recorded.")
        return 0
    for row in rows:
        print(
            f"#{row['id']:<4d} {row['collected_at']}  {row['hostname']} "
            f"({row['os_family']})  findings={row['total_findings']}"
        )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from endpoint_doctor.web.app import create_app

    app = create_app(db_path=args.db)
    app.run(host=args.host, port=args.port, debug=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="epdiag",
        description="Automated Endpoint Diagnostics & Safe Self-Healing Toolkit",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Collect (or load) a health snapshot and flag issues")
    scan.add_argument("--db", default="epdiag.db", help="Path to SQLite database file")
    scan.add_argument("--from-file", help="Load snapshot JSON from a fixture file instead of OS")
    scan.add_argument(
        "--tls-host",
        action="append",
        default=[],
        help="Host[:port] to inspect for TLS certificate expiry (repeatable)",
    )
    scan.add_argument("--disk-warn", type=float, default=85.0, help="Disk warning threshold (%)")
    scan.add_argument("--tls-warn-days", type=int, default=14, help="TLS expiry warning days")
    scan.add_argument("--json", action="store_true", help="Print structured JSON output")
    scan.set_defaults(func=_cmd_scan)

    fix = sub.add_parser("fix", help="Preview (dry-run) or apply allowlisted remediations")
    fix.add_argument("--db", default="epdiag.db", help="Path to SQLite database file")
    fix.add_argument("--snapshot-id", type=int, help="Target snapshot ID (default: latest)")
    fix.add_argument("--rule", help="Only process findings matching this rule_id")
    mode = fix.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview actions without executing")
    mode.add_argument("--apply", action="store_true", help="Execute allowlisted remediations")
    fix.set_defaults(func=_cmd_fix)

    history = sub.add_parser("history", help="List recent snapshots stored in SQLite")
    history.add_argument("--db", default="epdiag.db", help="Path to SQLite database file")
    history.add_argument("--host", help="Filter by hostname")
    history.add_argument("--limit", type=int, default=20, help="Maximum rows to display")
    history.set_defaults(func=_cmd_history)

    serve = sub.add_parser("serve", help="Run the read-only Flask diagnostics dashboard")
    serve.add_argument("--db", default="epdiag.db", help="Path to SQLite database file")
    serve.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=5000, help="Port number (default: 5000)")
    serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
