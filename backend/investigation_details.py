"""Read-only, evidence-grounded multi-service investigations for HoneyHive."""
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import time

from decoy_capture import capture_origin
from evidence_redaction import valid_evidence_reference
from event_repository import DATABASE_FILE, load_events
from unified_analysis import get_unified_findings
from command_detector import classify_command
from database_ai_evidence import collect_database_evidence, render_database_report


TIMELINE_SERVICES = ('all', 'ssh', 'web', 'database')
SQLITE_MAX_INT = 2**63 - 1


def _timeline_event(row):
    event = {key: row[key] for key in ('source_event_id', 'timestamp', 'service', 'session_id', 'event_type')}
    for key in ('source_event_id', 'session_id'):
        if not valid_evidence_reference(event[key]):
            event[key] = None
    for key, maximum in (('timestamp', 64), ('service', 20), ('event_type', 90)):
        event[key] = str(event[key] or '')[:maximum]
    if event['service'] in ('web', 'database'):
        try:
            metadata = json.loads(row['metadata'])
        except (ValueError, TypeError, RecursionError):
            metadata = None
        origin = capture_origin(event, metadata)
        if origin:
            event['evidence_origin'] = origin
    return event


def get_investigation_timeline(*, service='all', limit=50, offset=0, snapshot=None, database_file=None):
    """Browse all stored events in bounded pages, anchored against later inserts."""
    if (service not in TIMELINE_SERVICES or type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset <= SQLITE_MAX_INT):
        raise ValueError('Invalid timeline service or page')
    if snapshot is not None and (not isinstance(snapshot, str) or not re.fullmatch(r'[0-9]{1,19}', snapshot)
                                 or int(snapshot) > SQLITE_MAX_INT):
        raise ValueError('Invalid timeline snapshot')

    path = Path(database_file or DATABASE_FILE).resolve()
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        deadline = time.monotonic() + 3
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        db.execute('BEGIN')
        latest = db.execute('SELECT COALESCE(MAX(rowid), 0) FROM honeypot_events').fetchone()[0]
        anchor = latest if snapshot is None else min(int(snapshot), latest)
        where = 'rowid <= ?'
        parameters = (anchor,)
        if service != 'all':
            where += ' AND service = ?'
            parameters += (service,)
        total = db.execute(f'SELECT COUNT(*) FROM honeypot_events WHERE {where}', parameters).fetchone()[0]
        rows = db.execute(f'''SELECT source_event_id, timestamp, service, session_id, event_type,
            CASE WHEN length(CAST(event_json AS BLOB)) <= 32768 THEN event_json END AS metadata
            FROM honeypot_events WHERE {where}
            ORDER BY julianday(timestamp) DESC, rowid DESC LIMIT ? OFFSET ?''',
            (*parameters, limit, offset)).fetchall() if offset < total else []

    return {'service': service, 'limit': limit, 'offset': offset, 'snapshot': str(anchor), 'total': total,
            'events': [_timeline_event(row) for row in rows], 'has_more': offset + len(rows) < total}


def _time(event):
    value = str(event.get("timestamp") or "")
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=timezone.utc)
        return instant.astimezone(timezone.utc)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def get_detailed_investigation():
    from service_evidence_metrics import summarize_service_evidence

    events = load_events()
    verified = get_unified_findings(events)
    service_metrics = summarize_service_evidence(events)
    demo_event_count = sum(event.get('evidence_origin') == 'local_demo_preview' for event in events)
    ssh_groups = defaultdict(list)
    web = []
    database = []

    for event in events:
        if event.get('evidence_origin') == 'local_demo_preview':
            continue
        service = event.get("service")
        if service == "ssh" and event.get("session_id"):
            ssh_groups[str(event["session_id"])].append(event)
        elif service == "web" and event.get("event_type") == "web.login.failed":
            web.append(event)
        elif service == "database":
            database.append(event)

    sessions = []
    for sid, rows in ssh_groups.items():
        commands = [r for r in rows if r.get("event_type") == "cowrie.command.input"]
        flagged = sum(
            classify_command(str(r.get("command") or ""))["risk_level"] in ("Medium", "High")
            for r in commands
        )
        sessions.append({
            "session_id": sid[:20],
            "session_reference": sid,
            "events": len(rows),
            "simulated_logins": sum(r.get("event_type") == "cowrie.login.success" for r in rows),
            "failed_logins": sum(r.get("event_type") == "cowrie.login.failed" for r in rows),
            "commands": len(commands),
            "rule_flagged_commands": flagged,
        })
    sessions.sort(key=lambda s: (s["rule_flagged_commands"], s["commands"], s["events"]), reverse=True)

    usernames = Counter(str(r.get("username") or "(blank)")[:60] for r in web)
    minutes = Counter((_time(r).strftime("%Y-%m-%d %H:%M UTC"), str(r.get("source_ip") or "")) for r in web)
    source_ips = {str(r.get("source_ip")) for r in web if r.get("source_ip")}

    recent = sorted(events, key=_time, reverse=True)[:10]
    timeline = [{
        "timestamp": str(r.get("timestamp") or "")[:40],
        "service": str(r.get("service") or "unknown")[:20],
        "event_type": str(r.get("event_type") or "unknown")[:60],
        **({'evidence_origin': r['evidence_origin']} if r.get('evidence_origin') else {}),
    } for r in recent]

    result = {
        "verified": verified,
        "service_metrics": service_metrics,
        "ssh_sessions": sessions,
        "web_pattern": {
            "failed_attempts": len(web),
            "successful_decoy_logins": service_metrics['web']['successful_decoy_logins'],
            "attempted_usernames": len(usernames),
            "recorded_source_ips": len(source_ips),
            "highest_same_ip_minute_count": max(minutes.values(), default=0),
            "most_attempted_usernames": usernames.most_common(5),
        },
        "database_investigation": collect_database_evidence(),
        "database_pattern": {
            "connections": sum(r.get("event_type") == "database.connection" for r in database),
            "handshake_responses": sum(r.get("event_type") == "database.handshake.response" for r in database),
            "first_seen": min((str(r.get("timestamp") or "") for r in database), default="none"),
            "last_seen": max((str(r.get("timestamp") or "") for r in database), default="none"),
        },
        "recent_timeline": timeline,
        "limitations": [
            "Counts are observed events, not unique attackers or confirmed compromises.",
            "Docker bridge addresses may aggregate different clients.",
            "A database connection does not establish successful authentication or SQL execution.",
            "Failed Web logins alone do not establish brute force.",
            "SSH honeypot login success is not real Ubuntu host compromise.",
        ],
    }
    if demo_event_count:
        result['demo_event_count'] = demo_event_count
        result['limitations'].append('Stored totals include local demo previews. Web login and Database behavior summaries use the other records.')
    return result


def build_detailed_report():
    from cross_service_report import render_report
    return render_report(get_detailed_investigation())
