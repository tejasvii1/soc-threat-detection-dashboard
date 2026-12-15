import os
import threading
import time
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for
from db import get_connection, get_event_count, get_alert_count, update_alert_status, ALERT_STATUSES, init_db, get_triage_by_alert, clear_recent_data
from mitre import get_technique
from ai_triage import triage_alert, is_enabled as triage_enabled, TriageError

app = Flask(__name__)

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
    "INFO": "#6b7280",
}

# "Open" in the Status filter = alerts still being worked
OPEN_STATUSES = ("NEW", "INVESTIGATING")

# Query params that make up a filtered view. They're carried through status and
# triage updates so the analyst stays on the same view after clicking a button.
FILTER_KEYS = ("q", "severity", "rule", "status", "start_date", "end_date")

# Shown when someone clicks AI Triage on the public demo, which has no API key
TRIAGE_DISABLED_MESSAGE = (
    "it's turned off on this public demo to keep the API key private. "
    "Alerts that already have a saved note still show it."
)

# Simulate Attack button: one run every 2 minutes, so a public visitor
# can't spam the pipeline or flood the Discord channel
SIMULATE_COOLDOWN_SECONDS = 120
_last_simulation = 0.0
_simulation_lock = threading.Lock()

# Simulated attacks are timestamped around "now", while the shipped demo data
# is months old, so anything from the last 12 hours is a previous simulation.
SIMULATION_RESET_HOURS = 12


def current_filters(args):
    return {key: args.get(key) for key in FILTER_KEYS if args.get(key)}


def ensure_demo_data():
    init_db()
    if get_event_count() == 0:
        from generate_logs import main as generate_logs_main
        from ingest import main as ingest_main
        from detect import main as detect_main

        print("Database empty — seeding demo data...")
        generate_logs_main()
        ingest_main()
        detect_main()
        print("Demo data seeded.")


ensure_demo_data()
@app.route("/")
def dashboard():
    search = request.args.get("q", "").strip()
    severity_filter = request.args.get("severity", "").strip()
    rule_filter = request.args.get("rule", "").strip()
    status_filter = request.args.get("status", "").strip()
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()

    alert_query = "SELECT * FROM alerts WHERE 1=1"
    alert_params = []

    if search:
        alert_query += " AND (username LIKE ? OR ip_address LIKE ?)"
        alert_params.extend([f"%{search}%", f"%{search}%"])
    if severity_filter:
        alert_query += " AND severity = ?"
        alert_params.append(severity_filter)
    if rule_filter:
        alert_query += " AND rule_name = ?"
        alert_params.append(rule_filter)
    if status_filter == "OPEN":
        alert_query += " AND status IN (?, ?)"
        alert_params.extend(OPEN_STATUSES)
    elif status_filter in ALERT_STATUSES:
        alert_query += " AND status = ?"
        alert_params.append(status_filter)
    if start_date:
        alert_query += " AND date(triggered_at) >= date(?)"
        alert_params.append(start_date)
    if end_date:
        alert_query += " AND date(triggered_at) <= date(?)"
        alert_params.append(end_date)

    alert_query += " ORDER BY triggered_at DESC"

    event_query = "SELECT * FROM events WHERE 1=1"
    event_params = []
    if search:
        event_query += " AND (username LIKE ? OR ip_address LIKE ?)"
        event_params.extend([f"%{search}%", f"%{search}%"])
    event_query += " ORDER BY timestamp DESC LIMIT 50"

    with get_connection() as conn:
        alerts = conn.execute(alert_query, alert_params).fetchall()
        recent_events = conn.execute(event_query, event_params).fetchall()
        high_count = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'").fetchone()[0]
        critical_count = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'CRITICAL'").fetchone()[0]
        rule_names = [r[0] for r in conn.execute("SELECT DISTINCT rule_name FROM alerts").fetchall()]

    metrics = {
        "total_events": get_event_count(),
        "total_alerts": get_alert_count(),
        "high_count": high_count,
        "critical_count": critical_count,
    }

    triage_by_alert = get_triage_by_alert()
    alerts_with_mitre = []
    for alert in alerts:
        alert_dict = dict(alert)
        technique = get_technique(alert_dict.get("mitre_technique_id"))
        alert_dict["mitre_url"] = technique["url"] if technique else None
        alert_dict["triage"] = triage_by_alert.get(alert_dict["id"])
        alerts_with_mitre.append(alert_dict)

    return render_template(
        "dashboard.html",
        metrics=metrics,
        alerts=alerts_with_mitre,
        events=recent_events,
        severity_colors=SEVERITY_COLORS,
        alert_statuses=ALERT_STATUSES,
        rule_names=rule_names,
        triage_enabled=triage_enabled(),
        triage_error=request.args.get("triage_error", ""),
        # the alert whose note should start open (the one just triaged)
        triaged_id=request.args.get("triaged", type=int),
        sim_status=request.args.get("sim", ""),
        filter_args=current_filters(request.args),
        filters={
            "q": search,
            "severity": severity_filter,
            "rule": rule_filter,
            "status": status_filter,
            "start_date": start_date,
            "end_date": end_date,
        },
    )
@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_status(alert_id):
    # the new status comes from the form body; the current view's filters
    # come from the query string so we can send the analyst back to them
    new_status = request.form.get("status")
    try:
        update_alert_status(alert_id, new_status)
    except ValueError:
        pass
    return redirect(url_for("dashboard", _anchor=f"alert-{alert_id}", **current_filters(request.args)))
@app.route("/alerts/<int:alert_id>/triage", methods=["POST"])
def run_triage(alert_id):
    filters = current_filters(request.args)
    anchor = f"alert-{alert_id}"
    # a saved note is reused; the model is only called once per alert
    if alert_id in get_triage_by_alert():
        return redirect(url_for("dashboard", triaged=alert_id, _anchor=anchor, **filters))
    if not triage_enabled():
        return redirect(url_for("dashboard", triage_error=TRIAGE_DISABLED_MESSAGE, _anchor=anchor, **filters))
    try:
        triage_alert(alert_id)
    except TriageError as e:
        return redirect(url_for("dashboard", triage_error=str(e), _anchor=anchor, **filters))
    return redirect(url_for("dashboard", triaged=alert_id, _anchor=anchor, **filters))
@app.route("/simulate", methods=["POST"])
def simulate_attack():
    global _last_simulation
    with _simulation_lock:
        if time.time() - _last_simulation < SIMULATE_COOLDOWN_SECONDS:
            return redirect(url_for("dashboard", sim="cooldown"))
        _last_simulation = time.time()

        from generate_logs import main as generate_logs_main
        from ingest import main as ingest_main
        from detect import main as detect_main

        # Each run replaces the previous simulated attack. Stacking attacks on the
        # same timeline makes the detector (correctly) treat them as one incident,
        # so a second click would produce almost no new alerts.
        cutoff = (datetime.now() - timedelta(hours=SIMULATION_RESET_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        clear_recent_data(cutoff)

        generate_logs_main()
        ingest_main()
        detect_main()

    return redirect(url_for("dashboard", sim="ok"))
if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1", port=5000, host="0.0.0.0")