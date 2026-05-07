#!/usr/bin/env python3
"""
Nmap+ — Rule-Based Intelligent Network Reconnaissance Framework
Main Flask Application Entry Point
"""

import os
import json
import uuid
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, abort

from scanner.nmap_runner import NmapRunner
from scanner.parser import NmapParser
from engine.analyzer import RuleEngine
from reports.generator import ReportGenerator

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "nmap-plus-dev-key-change-in-production")

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
os.makedirs(DATA_DIR, exist_ok=True)
SCANS_FILE = os.path.join(DATA_DIR, "scans.json")

# In-memory job tracking
active_jobs: dict = {}

# ── helpers ──────────────────────────────────────────────────────────────────

def load_scans() -> list:
    if not os.path.exists(SCANS_FILE):
        return []
    try:
        with open(SCANS_FILE, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return []


def save_scan(scan: dict) -> None:
    scans = load_scans()
    scans.insert(0, scan)
    with open(SCANS_FILE, "w") as f:
        json.dump(scans, f, indent=2)


def nmap_available() -> bool:
    import shutil
    return shutil.which("nmap") is not None


def run_scan_job(job_id: str, target: str, scan_type: str, options: dict) -> None:
    """Background thread: execute full pipeline."""
    try:
        runner = NmapRunner()
        is_demo = runner.is_demo

        active_jobs[job_id]["status"] = "scanning"
        active_jobs[job_id]["demo"] = is_demo
        if is_demo:
            active_jobs[job_id]["message"] = f"[DEMO] Simulating {scan_type.upper()} scan of {target}…"
        else:
            active_jobs[job_id]["message"] = "Running Nmap scan…"

        xml_output = runner.run(target, scan_type, options)

        active_jobs[job_id]["status"] = "parsing"
        active_jobs[job_id]["message"] = "Parsing XML output…"

        parser = NmapParser()
        parsed = parser.parse(xml_output)

        active_jobs[job_id]["status"] = "analyzing"
        active_jobs[job_id]["message"] = "Applying rule engine…"

        engine = RuleEngine()
        findings = engine.analyze(parsed)

        scan_record = {
            "id": job_id,
            "target": target,
            "scan_type": scan_type,
            "timestamp": datetime.utcnow().isoformat(),
            "hosts": findings["hosts"],
            "summary": findings["summary"],
            "risk_score": findings["risk_score"],
            "options": options,
            "demo": is_demo,
        }
        save_scan(scan_record)

        active_jobs[job_id]["status"] = "done"
        active_jobs[job_id]["message"] = "Scan complete."
        active_jobs[job_id]["result"] = scan_record

    except Exception as exc:
        active_jobs[job_id]["status"] = "error"
        active_jobs[job_id]["message"] = str(exc)


# ── routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html", nmap_available=nmap_available())


@app.route("/api/nmap-status")
def api_nmap_status():
    avail = nmap_available()
    return jsonify({"available": avail, "demo_mode": not avail})


@app.route("/history")
def history():
    scans = load_scans()
    return render_template("history.html", scans=scans)


@app.route("/report/<scan_id>")
def report_view(scan_id):
    scans = load_scans()
    scan = next((s for s in scans if s["id"] == scan_id), None)
    if not scan:
        abort(404)
    return render_template("report.html", scan=scan)


# ── API ───────────────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(force=True)
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "Target is required."}), 400

    scan_type = data.get("scan_type", "basic")
    options = {
        "service_detection": data.get("service_detection", True),
        "os_detection": data.get("os_detection", False),
        "aggressive": data.get("aggressive", False),
    }

    job_id = str(uuid.uuid4())
    active_jobs[job_id] = {"status": "queued", "message": "Queued…"}

    thread = threading.Thread(
        target=run_scan_job, args=(job_id, target, scan_type, options), daemon=True
    )
    thread.start()

    return jsonify({"job_id": job_id}), 202


@app.route("/api/status/<job_id>")
def api_status(job_id):
    job = active_jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found."}), 404
    return jsonify(job)


@app.route("/api/scans")
def api_scans():
    return jsonify(load_scans())


@app.route("/api/scan/<scan_id>")
def api_scan_detail(scan_id):
    scans = load_scans()
    scan = next((s for s in scans if s["id"] == scan_id), None)
    if not scan:
        return jsonify({"error": "Not found."}), 404
    return jsonify(scan)


@app.route("/api/report/<scan_id>/html")
def api_report_html(scan_id):
    scans = load_scans()
    scan = next((s for s in scans if s["id"] == scan_id), None)
    if not scan:
        abort(404)
    gen = ReportGenerator()
    path = gen.generate_html(scan)
    return send_file(path, as_attachment=True, download_name=f"report_{scan_id[:8]}.html")


@app.route("/api/report/<scan_id>/pdf")
def api_report_pdf(scan_id):
    scans = load_scans()
    scan = next((s for s in scans if s["id"] == scan_id), None)
    if not scan:
        abort(404)
    gen = ReportGenerator()
    try:
        path = gen.generate_pdf(scan)
        return send_file(path, as_attachment=True, download_name=f"report_{scan_id[:8]}.pdf")
    except ImportError:
        return jsonify({"error": "PDF generation requires 'weasyprint'. Install it and retry."}), 501


@app.route("/api/scan/<scan_id>", methods=["DELETE"])
def api_delete_scan(scan_id):
    scans = load_scans()
    scans = [s for s in scans if s["id"] != scan_id]
    with open(SCANS_FILE, "w") as f:
        json.dump(scans, f, indent=2)
    return jsonify({"deleted": scan_id})


# ── entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n  Nmap+ is running →  http://127.0.0.1:5000\n")
    app.run(debug=False, host="0.0.0.0", port=5000)
