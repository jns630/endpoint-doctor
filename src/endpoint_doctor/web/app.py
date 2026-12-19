"""Lightweight read-only Flask dashboard and JSON API for Endpoint Doctor."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, abort, jsonify, render_template

from endpoint_doctor import db


def create_app(db_path: str | Path = "epdiag.db") -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = str(db_path)

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok"})

    @app.get("/")
    def dashboard():
        conn = db.connect(app.config["DB_PATH"])
        try:
            hosts = db.get_latest_snapshots(conn)
            findings = db.get_recent_findings(conn, limit=30)
            remediations = db.get_recent_remediations(conn, limit=25)
        finally:
            conn.close()
        return render_template(
            "dashboard.html",
            hosts=hosts,
            findings=findings,
            remediations=remediations,
        )

    @app.get("/hosts/<hostname>")
    def host_detail(hostname: str):
        conn = db.connect(app.config["DB_PATH"])
        try:
            history = db.get_snapshot_history(conn, hostname=hostname, limit=20)
            if not history:
                abort(404, description=f"Host '{hostname}' not found")
            latest_findings = db.get_findings_for_snapshot(conn, int(history[0]["id"]))
        finally:
            conn.close()
        return render_template(
            "host.html",
            hostname=hostname,
            history=history,
            findings=latest_findings,
        )

    @app.get("/api/snapshots/latest")
    def api_latest_snapshots():
        conn = db.connect(app.config["DB_PATH"])
        try:
            hosts = db.get_latest_snapshots(conn)
        finally:
            conn.close()
        return jsonify({"hosts": hosts})

    @app.get("/api/findings")
    def api_findings():
        conn = db.connect(app.config["DB_PATH"])
        try:
            findings = db.get_recent_findings(conn, limit=100)
        finally:
            conn.close()
        return jsonify({"findings": findings})

    @app.get("/api/remediations")
    def api_remediations():
        conn = db.connect(app.config["DB_PATH"])
        try:
            remediations = db.get_recent_remediations(conn, limit=100)
        finally:
            conn.close()
        return jsonify({"remediations": remediations})

    return app
