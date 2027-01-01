"""Read-only Web session, attempt, and Database connection details."""

from datetime import datetime, timezone

from decoy_capture import FUNCTIONAL_ORIGIN, WEB_OUTCOMES
from evidence_redaction import valid_evidence_reference
from event_repository import load_events


MAX_SERVICE_ITEMS = 100
MAX_WEB_SESSION_EVENTS = 50
UNKNOWN_TIME = datetime.min.replace(tzinfo=timezone.utc)
AUTH_OUTCOMES = {'web.login.accepted': 'simulated_acceptance', 'web.login.failed': 'login_failed'}


def web_row(event):
    row = {
        'attempt_id': event.get('source_event_id', ''),
        'reference_id': event.get('session_id', ''),
        'timestamp': event.get('timestamp', ''),
        'source_ip': event.get('source_ip', ''),
        'username': event.get('username', ''),
        'event_type': event.get('event_type', ''),
        'risk_level': event.get('risk_level', 'Unknown'),
    }
    for key in ('evidence_origin', 'route', 'action', 'record_id'):
        if key in event:
            row[key] = event[key]
    return row


def recorded_time(event):
    value = event.get('timestamp')
    if isinstance(value, str) and len(value) <= 64:
        try:
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except (ValueError, OverflowError):
            pass
    return None


def web_sessions(events):
    groups = {}
    for position, event in enumerate(events):
        session_id = event.get('session_id')
        source = event.get('source_ip') or ''
        origin = event.get('evidence_origin', 'captured')
        if valid_evidence_reference(session_id):
            key = (session_id, source, origin, '', 0)
        else:
            # Observations without a session reference must never merge.
            key = ('', source, origin, event.get('source_event_id') or '', position)
        groups.setdefault(key, []).append((recorded_time(event), event))

    def newest(item):
        key, records = item
        return max((time for time, _ in records if time is not None), default=UNKNOWN_TIME), key

    sessions = []
    for key, records in sorted(groups.items(), key=newest, reverse=True)[:MAX_SERVICE_ITEMS]:
        session_id, source, origin, fallback_id, _ = key
        records.sort(key=lambda item: (item[0] is None, item[0] or UNKNOWN_TIME, item[1].get('source_event_id') or ''))
        timed = [event['timestamp'] for time, event in records if time is not None]
        outcome = next((AUTH_OUTCOMES[event['event_type']] for _, event in reversed(records)
                        if event.get('event_type') in AUTH_OUTCOMES), 'no_login_outcome')
        if outcome == 'simulated_acceptance' and origin == FUNCTIONAL_ORIGIN:
            outcome = 'decoy_login_accepted'
        timeline = [web_row(event) for _, event in records[:MAX_WEB_SESSION_EVENTS]]
        sessions.append({
            'session_id': session_id or None,
            'reference_id': session_id or fallback_id or None,
            'source_ip': source or None,
            'evidence_origin': origin,
            'first_seen': timed[0] if timed else None,
            'last_seen': timed[-1] if timed else None,
            'event_count': len(records),
            'shown_count': len(timeline),
            'timeline_truncated': len(timeline) < len(records),
            'outcome': outcome,
            'events': timeline,
        })
    return sessions, len(groups)


def get_service_details():
    web = load_events(service="web")
    database = load_events(service="database")

    web = sorted(
        web, key=lambda e: str(e.get("timestamp") or ""),
        reverse=True
    )

    web_events = [web_row(event) for event in web[:MAX_SERVICE_ITEMS]]
    attempts = [web_row(event) for event in web
                if not event.get('evidence_origin') or event.get('event_type') in WEB_OUTCOMES][:MAX_SERVICE_ITEMS]
    grouped_web, total_web_sessions = web_sessions(web)

    sessions = {}
    for e in database:
        sid = str(
            e.get("session_id")
            or e.get("source_event_id")
            or "unknown"
        )
        time = str(e.get("timestamp") or "")
        event_type = str(e.get("event_type") or "")

        if sid not in sessions:
            sessions[sid] = {
                "session_id": sid,
                "source_ip": e.get("source_ip", ""),
                "first_seen": time,
                "last_seen": time,
                "events": 0,
                "connections": 0,
                "handshake_responses": 0,
                "event_types": [],
                "risk_level": e.get("risk_level", "Unknown")
            }

        s = sessions[sid]
        s["events"] += 1
        s["first_seen"] = min(s["first_seen"], time)
        s["last_seen"] = max(s["last_seen"], time)

        if event_type == "database.connection":
            s["connections"] += 1
        elif event_type == "database.handshake.response":
            s["handshake_responses"] += 1

        if event_type not in s["event_types"]:
            s["event_types"].append(event_type)

    connections = sorted(
        sessions.values(),
        key=lambda s: s["last_seen"],
        reverse=True
    )

    return {
        "web_attempts": attempts,
        "web_events": web_events,
        "web_sessions": grouped_web,
        "total_web_sessions": total_web_sessions,
        "limit_web_session_events": MAX_WEB_SESSION_EVENTS,
        "database_sessions": connections[:MAX_SERVICE_ITEMS],
        "total_web_events": len(web),
        "total_database_sessions": len(connections),
        "limit_per_service": MAX_SERVICE_ITEMS
    }
