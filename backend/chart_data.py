"""Read-only SOC charts, all computed from one consistent evidence snapshot."""

import ipaddress
import json
import re
import sqlite3
from bisect import insort
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from decoy_capture import DEMO_ORIGIN, capture_origin, functional_fields

DB = Path(__file__).resolve().parent.parent / "data/honeyhive.db"
MYT = timezone(timedelta(hours=8))
LIMITS = {"24h": 1, "7d": 7, "30d": 30, "all": None}
PERIODS = set(LIMITS)
SERVICES = ("ssh", "web", "database")
AUTH = {
    "ssh": {"cowrie.login.success": "accepted", "cowrie.login.failed": "rejected"},
    "web": {"web.login.accepted": "accepted", "web.login.failed": "rejected"},
    "database": {"database.auth.accepted": "accepted", "database.auth.rejected": "rejected"},
}
MAX_EVENTS = 32
FIELDS = """timestamp, service, risk_level, session_id, source_ip, source_event_id,
            event_type, CASE WHEN service IN ('web','database')
                AND length(CAST(event_json AS BLOB)) <= 65536 THEN event_json END AS metadata"""


def identifier(value):
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:@-]{1,160}", value):
        if value.lower() not in {"-", "unknown", "none", "null", "n/a"}:
            return value
    return None


def address(value):
    try:
        if isinstance(value, str) and "%" not in value:
            ipaddress.ip_address(value)
            return value
    except ValueError:
        pass
    return None


def metadata(row):
    try:
        value = json.loads(row["metadata"] or "{}")
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError, RecursionError):
        return {}


def project(db, point):
    timestamp, _, rowid = point
    row = dict(db.execute(f"SELECT {FIELDS} FROM honeypot_events WHERE rowid = ?",
                          (rowid,)).fetchone())
    ref = row["source_event_id"]
    fields = functional_fields(row, metadata(row))
    detail = " · ".join(fields[k] for k in ("route", "action", "record_id") if k in fields)
    if "observed_table" in fields:
        detail = fields["observed_schema"] + "." + fields["observed_table"]
    return {"timestamp": timestamp.isoformat(), "event_type": identifier(row["event_type"]) or "unknown",
            "source_event_id": identifier(ref), "detail": detail}


def recent(db, groups):
    ordered = sorted(groups.values(), key=lambda g: (g["last_seen"], g["points"][-1]), reverse=True)
    shown = Counter()
    sessions = []
    for group in ordered:
        service = group["service"]
        if shown[service] >= 6:
            continue
        shown[service] += 1
        points = group.pop("points")
        sessions.append(dict(group, first_seen=group["first_seen"].isoformat(),
                             last_seen=group["last_seen"].isoformat(),
                             events=[project(db, point) for point in points],
                             truncated=group["event_count"] > len(points)))
    return sessions


def build_chart_data(period="all"):
    if period not in PERIODS:
        raise ValueError("Invalid chart period")
    now = datetime.now(MYT)
    start = now - timedelta(days=LIMITS[period]) if LIMITS[period] else None
    services, risks, sources = Counter(), Counter(), Counter()
    buckets = defaultdict(Counter)
    labels, groups = {}, {}
    heatmap = [[0] * 12 for _ in range(7)]
    auth = {s: {"accepted": 0, "rejected": 0} for s in SERVICES}
    invalid = demos = 0
    with closing(sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        for row in db.execute(f"SELECT rowid, {FIELDS} FROM honeypot_events"):
            try:
                dt = datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                utc = dt.astimezone(timezone.utc)
                dt = utc.astimezone(MYT)
            except (ValueError, TypeError, OverflowError):
                invalid += 1
                continue
            if start is not None and not start <= dt <= now:
                continue
            service = row["service"]
            services[service] += 1
            risks[str(row["risk_level"]).title()] += 1
            if period == "24h":
                key, label = dt.strftime("%Y-%m-%dT%H"), dt.strftime("%d %b %H:00")
            elif period == "all":
                key, label = dt.strftime("%Y-%m"), dt.strftime("%b %Y")
            else:
                key, label = dt.strftime("%Y-%m-%d"), dt.strftime("%d %b")
            buckets[key][service] += 1
            labels[key] = label
            heatmap[dt.weekday()][dt.hour // 2] += 1
            ip = address(row["source_ip"])
            if ip:
                sources[ip] += 1
            if service not in SERVICES:
                continue
            outcome = AUTH[service].get(row["event_type"])
            if outcome:
                auth[service][outcome] += 1
            raw = metadata(row)
            origin = capture_origin(dict(row), raw) or "captured"
            demos += origin == DEMO_ORIGIN
            sid, ref = identifier(row["session_id"]), row["rowid"]
            # Never join unrelated observations just because both references are missing.
            identity = (service, sid, row["source_ip"], origin, None if sid else ref)
            group = groups.get(identity)
            if group is None:
                group = groups[identity] = dict(service=service, session_id=sid, source_ip=ip,
                                              origin=origin, first_seen=utc, last_seen=utc,
                                              event_count=0, points=[])
            group["event_count"] += 1
            group["first_seen"] = min(utc, group["first_seen"])
            group["last_seen"] = max(utc, group["last_seen"])
            sequence = raw.get("session_event_index")
            insort(group["points"], (utc, sequence if type(sequence) is int else 0, ref))
            # Keep the most recent evidence, without clipping the aggregate span/count.
            if len(group["points"]) > MAX_EVENTS:
                group["points"].pop(0)
        sessions = recent(db, groups)
    keys = sorted(buckets)
    return {
        "period": period, "timezone": "Asia/Kuala_Lumpur",
        "total_events": sum(services.values()),
        "service_counts": {s: services[s] for s in SERVICES},
        "risk_counts": {r: risks[r] for r in ("High", "Medium", "Low")},
        "timeline": [{"label": labels[k], "count": sum(buckets[k].values())} for k in keys],
        "invalid_timestamp_count": invalid,
        "series": [dict(label=labels[k], **{s: buckets[k][s] for s in SERVICES}) for k in keys],
        "heatmap": heatmap, "auth": auth,
        "sources": [{"source_ip": ip, "count": sources[ip]}
                    for ip in sorted(sources, key=lambda ip: (-sources[ip], ip))[:5]],
        "demo_event_count": demos, "session_count": len(groups), "sessions": sessions,
    }
