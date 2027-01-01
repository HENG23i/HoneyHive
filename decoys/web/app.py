"""HoneyHive's monitored service desk, backed by a synthetic record catalogue."""

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import os
import re
import secrets
import stat
from time import monotonic
import uuid

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash


SESSION_LIFETIME = timedelta(minutes=20)
MAX_SESSIONS = 1024
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.@-]{1,80}")
STATUSES = ("Open", "In progress", "Closed")
RECORDS = {
    "IT-1042": ("VPN access review", "Access", "Open", "Review pending access for the field operations team."),
    "IT-1041": ("Printer queue incident", "Workplace", "Closed", "Cleared the stalled print queue and confirmed normal operation."),
    "IT-1040": ("Endpoint maintenance window", "Maintenance", "In progress", "Schedule workstation updates outside the service window."),
    "IT-1039": ("Shared mailbox permissions", "Access", "Open", "Check team membership before updating shared mailbox permissions."),
    "IT-1038": ("Inventory export review", "Inventory", "Closed", "Reviewed the weekly device inventory export for duplicate entries."),
}


@dataclass
class PortalSession:
    id: str
    expires_at: float
    sequence: int = 0
    query: str = ""
    status: str = ""


def load_credentials(path):
    try:
        if path.stat().st_size > 4096:
            raise ValueError
        credentials = json.loads(path.read_text(encoding="utf-8"))
        username = credentials["username"]
        password_hash = credentials["password_hash"]
        session_key = credentials["session_key"]
        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", session_key):
            raise ValueError
        if not re.fullmatch(r"pbkdf2:sha256:600000\$[A-Za-z0-9]{8,64}\$[0-9a-f]{64}", password_hash):
            raise ValueError
    except (OSError, ValueError, TypeError, KeyError):
        raise RuntimeError("Missing or invalid Web decoy credentials") from None
    return username, password_hash, session_key


def create_app(credentials_file=None, log_dir=None):
    credential_path = Path(credentials_file or os.environ.get("HONEYPOT_CREDENTIALS_FILE", "/run/honeyhive/credentials"))
    username, password_hash, session_key = load_credentials(credential_path)
    log_path = Path(log_dir or os.environ.get("HONEYPOT_LOG_DIR", "./logs")) / "web_events.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=session_key,
        MAX_CONTENT_LENGTH=8192,
        MAX_FORM_MEMORY_SIZE=8192,
        MAX_FORM_PARTS=8,
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
        SESSION_COOKIE_NAME="honeyhive_web_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("HONEYPOT_COOKIE_SECURE") == "1",
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    # The container runs one synchronous worker. Restarting it expires open sessions.
    active_sessions = OrderedDict()

    def record_event(event_type, portal_session, route, *, action=None, record_id=None, attempted_username=None):
        event = {
            "source_event_id": uuid.uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "web",
            "event_type": event_type,
            "source_ip": request.remote_addr,
            "username": username if attempted_username is None else attempted_username,
            "risk_level": "Medium" if event_type == "web.login.failed" else "Low",
            "session_id": portal_session.id,
            "session_event_index": portal_session.sequence + 1,
            "capture_context": "web_functional_decoy",
            "route": route,
        }
        if action:
            event["action"] = action
        if record_id:
            event["record_id"] = record_id
        line = (json.dumps(event, ensure_ascii=True) + "\n").encode("ascii")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            with os.fdopen(os.open(log_path, flags, 0o640), "wb", buffering=0) as log:
                if not stat.S_ISREG(os.fstat(log.fileno()).st_mode) or log.write(line) != len(line):
                    raise OSError("append failed")
        except OSError:
            app.logger.error("Web decoy event log unavailable")
            abort(503)
        portal_session.sequence += 1

    @app.before_request
    def load_session():
        now = monotonic()
        while active_sessions and next(iter(active_sessions.values())).expires_at <= now:
            active_sessions.popitem(last=False)
        g.portal_session = active_sessions.get(session.get("portal_token"))

    @app.after_request
    def restrict_response(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def form_token():
        return session.setdefault("csrf", secrets.token_urlsafe(32))

    def valid_form():
        expected = session.get("csrf")
        return bool(expected and secrets.compare_digest(expected.encode(), request.form.get("csrf_token", "").encode()))

    def go(endpoint):
        return redirect(url_for(endpoint), code=303)

    @app.get("/")
    @app.get("/login")
    def sign_in_page():
        if g.portal_session:
            return go("records")
        return render_template("login.html", csrf=form_token())

    @app.post("/login")
    def sign_in():
        if g.portal_session:
            return go("records")
        now = monotonic()
        portal_session = PortalSession(uuid.uuid4().hex[:12], now + SESSION_LIFETIME.total_seconds())
        supplied_user = request.form.get("username", "")
        supplied_password = request.form.get("password", "")
        if (
            not valid_form() or len(supplied_password) > 200
            or not check_password_hash(password_hash, supplied_password)
            or not secrets.compare_digest(supplied_user.encode(), username.encode())
        ):
            requested_user = re.sub(r"[^A-Za-z0-9_.@-]", "", supplied_user[:80])
            record_event("web.login.failed", portal_session, "/login", attempted_username=requested_user)
            return render_template("login.html", csrf=form_token(), error="Invalid username or password."), 401
        record_event("web.login.accepted", portal_session, "/login")
        if len(active_sessions) >= MAX_SESSIONS:
            active_sessions.popitem(last=False)
        token = secrets.token_urlsafe(32)
        active_sessions[token] = portal_session
        session.clear()
        session.permanent = True
        session["portal_token"] = token
        return go("records")

    @app.get("/records")
    def records():
        portal_session = g.portal_session
        if not portal_session:
            return go("sign_in_page")
        record_event("web.session.page", portal_session, "/records")
        matched = {
            code: record for code, record in RECORDS.items()
            if (not portal_session.status or record[2] == portal_session.status)
            and portal_session.query.casefold() in " ".join((code, *record)).casefold()
        }
        return render_template("records.html", records=matched, statuses=STATUSES, filters=portal_session, csrf=form_token())

    @app.post("/records/search")
    def search_records():
        portal_session = g.portal_session
        if not portal_session:
            return go("sign_in_page")
        if not valid_form():
            abort(400)
        record_event("web.session.action", portal_session, "/records/search", action="search_records")
        status = request.form.get("status", "")
        portal_session.status = status if status in STATUSES else ""
        portal_session.query = request.form.get("query", "")[:80].strip()
        return go("records")

    @app.get("/records/<record_id>")
    def view_record(record_id):
        if not g.portal_session:
            return go("sign_in_page")
        record = RECORDS.get(record_id)
        if not record:
            abort(404)
        record_event("web.session.action", g.portal_session, "/records/<record_id>", action="view_record", record_id=record_id)
        return render_template("record.html", code=record_id, record=record, csrf=form_token())

    @app.get("/reports")
    def reports():
        if not g.portal_session:
            return go("sign_in_page")
        record_event("web.session.page", g.portal_session, "/reports")
        totals = {status: sum(record[2] == status for record in RECORDS.values()) for status in STATUSES}
        return render_template("reports.html", totals=totals, csrf=form_token())

    @app.post("/logout")
    def sign_out():
        if not g.portal_session:
            return go("sign_in_page")
        if not valid_form():
            abort(400)
        try:
            record_event("web.session.closed", g.portal_session, "/logout", action="sign_out")
        finally:
            active_sessions.pop(session["portal_token"], None)
            session.clear()
        return go("sign_in_page")

    return app
