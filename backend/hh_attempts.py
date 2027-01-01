"""On-demand review of repeated observations in the existing SQLite evidence."""
import ipaddress
import json
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import jsonify, request

DEFAULTS = {"window_seconds": 60, "failed_logins": 5, "connection_starts": 10}
PERIODS = {"24h": 1, "7d": 7, "30d": 30, "all": None}
KINDS = {
    ("ssh", "cowrie.login.failed"): "failed_logins",
    ("web", "web.login.failed"): "failed_logins",
    ("database", "database.auth.rejected"): "failed_logins",
    ("ssh", "cowrie.session.connect"): "connection_starts",
    ("database", "database.connection"): "connection_starts",
}


def load_rules(root):
    path = Path(root) / ".dashboard-admin" / "attempts.json"
    if path.is_symlink():
        raise ValueError("Unexpected configuration path")
    if not path.exists():
        return DEFAULTS.copy()
    if not path.is_file() or path.stat().st_size > 4096:
        raise ValueError("Invalid rule configuration")
    overrides = json.loads(path.read_text(encoding="utf8"))
    if not isinstance(overrides, dict) or set(overrides) - set(DEFAULTS):
        raise ValueError("Unknown rule")
    rules = {**DEFAULTS, **overrides}
    for key, value in rules.items():
        lo, hi = (1, 86400) if key == "window_seconds" else (2, 100000)
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError("Invalid threshold")
    return rules


def reference(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.:@-]{1,160}", value):
        if value.lower() not in ("unknown", "none", "null", "-"):
            return value
    return None


def peak(points, span, threshold):
    # Half-open windows avoid counting records exactly one full interval apart.
    points.sort(key=lambda p: (p[0], p[1]))
    first = best_end = best_count = 0
    for end, point in enumerate(points, 1):
        while point[0] - points[first][0] >= span:
            first += 1
        if end - first >= best_count:
            best_count, best_end = end - first, end
    if best_count < threshold:
        return None
    start = best_end - best_count
    return {
        "count": best_count, "threshold": threshold,
        "first_seen": points[start][0].isoformat(), "last_seen": points[best_end-1][0].isoformat(),
        "evidence": [
            {"timestamp": dt.isoformat(), "source_event_id": ref, "session_id": sid, "event_type": kind}
            for dt, ref, sid, kind in points[max(start, best_end-10):best_end]
        ],
    }


def collect(root, period="24h", now=None):
    root = Path(root)
    rules = load_rules(root)
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    lower = now - timedelta(days=PERIODS[period]) if PERIODS[period] else None
    path = root / "data" / "honeyhive.db"
    groups = defaultdict(list)
    excluded = Counter()
    kinds = [key[1] for key in KINDS]
    sql = """SELECT timestamp,source_event_id,session_id,service,source_ip,event_type,
             CASE WHEN length(CAST(event_json AS BLOB))<=65536 THEN event_json END
             FROM honeypot_events WHERE event_type IN (""" + ",".join("?" for _ in kinds) + ")"
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        for stamp, ref, sid, service, source, kind, raw in db.execute(sql, kinds):
            category = KINDS.get((service, kind))
            if not category:
                continue
            try:
                dt = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
                dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
            except (ValueError, OverflowError):
                excluded["invalid_timestamp"] += 1
                continue
            if dt > now or (lower and dt < lower):
                continue
            try:
                meta = json.loads(raw)
                if not isinstance(meta, dict):
                    raise ValueError()
            except (ValueError, TypeError, RecursionError):
                excluded["unreadable_metadata"] += 1
                continue
            if (meta.get("evidence_origin") == "local_demo_preview" or
                    meta.get("capture_context") in ("web_postlogin_simulation", "database_postlogin_simulation")):
                excluded["preview"] += 1
                continue
            if not reference(ref):
                excluded["invalid_reference"] += 1
                continue
            try:
                if not isinstance(source, str) or "%" in source:
                    raise ValueError()
                ip = ipaddress.ip_address(source).compressed
            except ValueError:
                excluded["invalid_address"] += 1
                continue
            # Historical simulated DB rejections must remain distinct from MariaDB decisions.
            origin = ("MariaDB" if meta.get("capture_context") == "database_functional_decoy"
                      else "Other database observations") if service == "database" else ""
            groups[service, ip, category, origin].append((dt, ref, reference(sid), kind))
    findings = []
    span = timedelta(seconds=rules["window_seconds"])
    for (service, ip, category, origin), points in groups.items():
        result = peak(points, span, rules[category])
        if result:
            findings.append(dict(result, service=service, source_ip=ip, category=category, origin=origin))
    findings.sort(key=lambda f: (datetime.fromisoformat(f["last_seen"]), f["count"], f["source_ip"]), reverse=True)
    return dict(period=period, read_at=now.isoformat(), rules=rules, findings=findings[:50],
                total_findings=len(findings), excluded=dict(excluded),
                eligible_records=sum(map(len, groups.values())))


def register_attempts(app, root):
    @app.get("/api/repeated-attempts")
    def repeated_attempts():
        period = request.args.get("period", "24h")
        headers = {"Cache-Control": "no-store"}
        if period not in PERIODS or set(request.args)-{"period"} or len(request.args.getlist("period")) > 1:
            return jsonify(error="Invalid period"), 400, headers
        try:
            return jsonify(collect(root, period)), 200, headers
        except (OSError, sqlite3.Error, ValueError, RecursionError):
            return jsonify(error="Repeated activity unavailable. Check the rule settings and evidence store."), 503, headers
