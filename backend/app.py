from flask import Flask, render_template, jsonify
from contextlib import closing
import json
import os
import threading
import sqlite3
import uuid
from pathlib import Path

if __package__:
    from .evidence_redaction import safe_command, safe_event_text, valid_evidence_reference
else:
    from evidence_redaction import safe_command, safe_event_text, valid_evidence_reference

app = Flask(__name__)
investigation_lock = threading.Lock()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def load_attacks():
    """Load normalized honeypot events from persistent SQLite storage."""

    database_file = os.path.join(
        os.path.dirname(BASE_DIR),
        "data",
        "honeyhive.db"
    )

    with closing(sqlite3.connect(Path(database_file).resolve().as_uri() + "?mode=ro",
                                 uri=True, timeout=2)) as connection:
        rows = connection.execute("""
            SELECT source_event_id, timestamp, session_id, source_ip, service, event_type, risk_level,
                   CASE WHEN length(CAST(event_json AS BLOB)) <= 32768 THEN event_json END
            FROM honeypot_events
            ORDER BY timestamp ASC, source_event_id ASC
        """).fetchall()

    events = []
    for identifier, timestamp, session, source, service, kind, risk, raw in rows:
        try:
            recorded = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            recorded = None
        event = recorded if isinstance(recorded, dict) else {}
        event.update(source_event_id=identifier, timestamp=timestamp, session_id=session or event.get("session_id"),
                     source_ip=source, service=service, event_type=kind, risk_level=risk)
        events.append(event)
    return events

def get_value(event, *keys, default="-"):
    for key in keys:
        value = event.get(key)
        if value not in [None, ""]:
            return value
    return default

def safe_command_display(event):
    """Prevent login credentials from appearing in dashboard messages."""
    event_type = str(
        get_value(event, "event_type", default="")
    ).lower()

    if event_type in ("cowrie.login.success", "cowrie.login.failed"):
        return (
            "SSH login succeeded — credentials hidden"
            if event_type == "cowrie.login.success"
            else "SSH login failed — credentials hidden"
        )

    if event_type == "cowrie.command.input":
        return safe_command(get_value(event, "command", "input", "message"), event) or "-"
    return event_type or "-"

def detect_risk(event):
    existing_risk = event.get("risk_level") or event.get("risk") or event.get("severity")
    if existing_risk:
        return str(existing_risk)

    eventid = str(event.get("eventid", "")).lower()
    message = str(event.get("message", "")).lower()

    if "login.success" in eventid or "succeeded" in message:
        return "High"

    if "login.failed" in eventid or "failed" in message:
        return "Medium"

    if "command" in eventid:
        return "High"

    return "Low"


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/attacks")
def api_attacks():
    try:
        events = load_attacks()
    except (OSError, sqlite3.Error):
        return evidence_unavailable("Event evidence")

    rows = []
    summary = {
        "total": len(events),
        "high": 0,
        "medium": 0,
        "low": 0,
        "ssh": 0,
        "web": 0,
        "database": 0,
        "unknown": 0
    }

    visible_start = max(0, len(events) - 200)
    for index, event in enumerate(events):
        service = str(get_value(event, "service", default="unknown")).lower()
        risk = detect_risk(event)

        if service in ("ssh", "web", "database"):
            summary[service] += 1
        else:
            summary["unknown"] += 1

        if risk.lower() == "high":
            summary["high"] += 1
        elif risk.lower() == "medium":
            summary["medium"] += 1
        else:
            summary["low"] += 1

        if index < visible_start:
            continue
        rows.append({
            "timestamp": get_value(event, "timestamp", "time"),
            "src_ip": get_value(event, "source_ip"),
            "service": service,
            "eventid": get_value(event, "event_type"),
            "username": safe_event_text(get_value(event, "username", "user"), event, limit=128),
            "password": "[REDACTED]",
            "source_event_id": event.get("source_event_id") if valid_evidence_reference(event.get("source_event_id")) else None,
            "session_id": event.get("session_id") if valid_evidence_reference(event.get("session_id")) else None,
            "command": safe_command_display(event),
            "risk": risk
        })

    rows.reverse()

    return jsonify({
        "summary": summary,
        "events": rows
    })


@app.route("/api/ai-report", methods=["POST"])
def api_ai_report():
    if __package__:
        from .legacy_report import legacy_report_response
    else:
        from legacy_report import legacy_report_response
    return legacy_report_response(investigation_lock, app.logger)


@app.route("/api/agent-alerts")
def api_agent_alerts():
    if __package__:
        from .saved_assessments import historical_alerts
    else:
        from saved_assessments import historical_alerts

    actions_file = os.path.join(os.path.dirname(BASE_DIR), "data", "agent_actions.json")
    database_file = os.path.join(os.path.dirname(BASE_DIR), "data", "honeyhive.db")
    try:
        actions = []
        if os.path.exists(actions_file):
            with open(actions_file, "r", encoding="utf-8") as file:
                actions = json.load(file)
        if not isinstance(actions, list):
            raise ValueError("Saved assessments must contain a list.")
        return jsonify(historical_alerts(actions, database_file)), 200, {"Cache-Control": "no-store"}
    except (OSError, ValueError, TypeError, RecursionError):
        app.logger.warning("Unable to load saved assessments")
        return jsonify({"error": "Unable to load saved assessments"}), 503


@app.route("/api/sessions", methods=["GET"])
def api_sessions():
    """Return correlated Cowrie sessions without exposing passwords."""
    try:
        from session_analysis import get_session_analysis

        data = get_session_analysis()

        return jsonify(data)

    except (OSError, ValueError, TypeError, sqlite3.Error):
        app.logger.warning("Unable to load session analysis")
        return jsonify({
            "error": "Unable to load session analysis."
        }), 503


@app.route("/api/verified-report", methods=["GET"])
def api_verified_report():
    if __package__:
        from .event_repository import load_events
        from .saved_assessments import timestamp, utc_now
        from .verified_security_report import generate_verified_report
    else:
        from event_repository import load_events
        from saved_assessments import timestamp, utc_now
        from verified_security_report import generate_verified_report

    try:
        events = load_events()
        evidence_read_at = utc_now()
        report = generate_verified_report(events)
        latest = max(filter(None, (timestamp(event.get("timestamp")) for event in events)), default=None)

        return jsonify({
            "status": "success",
            "source": "verified_sqlite_analysis",
            "event_count": len(events),
            "provenance": {"mode": "deterministic", "model": None, "generated_at": utc_now(),
                           "model_version": None, "model_attempted": False, "response_id": uuid.uuid4().hex,
                           "evidence_at": latest, "evidence_read_at": evidence_read_at,
                           "evidence_snapshot_id": None, "cache_age_seconds": None, "fallback_reason": None},
            "report": report
        })

    except Exception:
        app.logger.exception("Verified report generation failed")

        return jsonify({
            "status": "error",
            "error": "Unable to generate verified report"
        }), 500

@app.route("/api/investigation-details", methods=["GET"])
def api_investigation_details():
    from investigation_details import get_detailed_investigation
    try:
        return jsonify(get_detailed_investigation())
    except Exception:
        app.logger.exception("Detailed evidence read failed")
        return jsonify({"error": "Unable to read detailed evidence"}), 500



@app.route("/api/investigation-timeline", methods=["GET"])
def api_investigation_timeline():
    from flask import request
    from investigation_details import get_investigation_timeline
    try:
        if any(key not in ('service', 'limit', 'offset', 'snapshot') or len(values) != 1
               for key, values in request.args.lists()):
            raise ValueError('Invalid timeline parameters')
        result = get_investigation_timeline(service=request.args.get('service', 'all'),
                                            limit=int(request.args.get('limit', '50')),
                                            offset=int(request.args.get('offset', '0')),
                                            snapshot=request.args.get('snapshot'))
    except (ValueError, OverflowError):
        return jsonify(error='Invalid timeline filters or page.'), 400
    except (OSError, sqlite3.Error):
        return evidence_unavailable('Investigation timeline')
    return jsonify(result), 200, {'Cache-Control': 'no-store'}


@app.route("/api/service-details", methods=["GET"])
def api_service_details():
    from service_details import get_service_details
    try:
        return jsonify(get_service_details())
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return evidence_unavailable("Service evidence")



@app.route("/api/chart-data", methods=["GET"])
def api_chart_data():
    from flask import request
    from chart_data import build_chart_data

    period = request.args.get("period", "all")

    if period not in ("24h", "7d", "30d", "all"):
        return jsonify({"error": "Invalid period"}), 400

    try:
        return jsonify(build_chart_data(period))
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return evidence_unavailable("Chart evidence")



@app.route("/api/source-summary", methods=["GET"])
def api_source_summary():
    from source_summary import get_source_summary
    try:
        return jsonify(get_source_summary())
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return evidence_unavailable("Source evidence")


def evidence_unavailable(label):
    app.logger.warning("%s read failed", label)
    return jsonify({"error": f"{label} is unavailable."}), 503, {"Cache-Control": "no-store"}


@app.route("/api/geoip-lookup", methods=["POST"])
def api_geoip_lookup():
    from flask import request
    if __package__:
        from .geoip_lookup import lookup_ip
    else:
        from geoip_lookup import lookup_ip

    if request.content_length and request.content_length > 2048:
        return jsonify({"error": "Request too large"}), 413
    if not request.is_json:
        return jsonify({"error": "Send a JSON object with an ip field"}), 415

    body = request.get_json(silent=True)
    result = lookup_ip(body.get("ip") if isinstance(body, dict) else None)
    result["mode"] = "local_geoip_lookup"
    result["honeypot_events_modified"] = False

    code = 200
    if result["status"] == "invalid_ip":
        code = 400
    elif result["status"] in (
        "database_unavailable", "database_error", "dependency_unavailable"
    ):
        code = 503
    return jsonify(result), code, {"Cache-Control": "no-store"}



# HoneyHive Database sessions v1
if __package__:
    from .database_sessions import register_database_sessions
else:
    from database_sessions import register_database_sessions
register_database_sessions(app)
# /HoneyHive Database sessions v1

# HoneyHive selected-session investigation chat v1
if __package__:
    from .session_chat_api import register_session_chat
else:
    from session_chat_api import register_session_chat
register_session_chat(app, investigation_lock)
# /HoneyHive selected-session investigation chat v1

# HoneyHive unified overall analysis
if __package__:
    from .unified_overall import register_overall_analysis
else:
    from unified_overall import register_overall_analysis
register_overall_analysis(app, investigation_lock)

if __package__:
    from .operations_health import register_operations_health
else:
    from operations_health import register_operations_health
register_operations_health(app)

if __package__:
    from .hh_admin import register_admin
    from .hh_attempts import register_attempts
else:
    from hh_admin import register_admin
    from hh_attempts import register_attempts

register_admin(app, Path(BASE_DIR).parent)
register_attempts(app, Path(BASE_DIR).parent)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
