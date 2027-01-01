"""Read-only, bounded Database session evidence for HoneyHive (Python 3.10+)."""
import json
import math
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

if __package__:
    from .decoy_capture import DEMO_ORIGIN, FUNCTIONAL_ORIGIN, functional_fields
    from .demo_sessions import DATABASE_EVENTS
    from .evidence_redaction import safe_event_text
else:
    from decoy_capture import DEMO_ORIGIN, FUNCTIONAL_ORIGIN, functional_fields
    from demo_sessions import DATABASE_EVENTS
    from evidence_redaction import safe_event_text

DATABASE_FILE = Path(__file__).resolve().parent.parent / 'data' / 'honeyhive.db'
MAX_EVENTS = 500
MAX_JSON = 32768
DEMO_CONTEXT = 'database_postlogin_simulation'
EXCLUDE_DEMO = f"""AND CASE WHEN length(event_json) <= {MAX_JSON} AND json_valid(event_json)
    THEN json_extract(event_json, '$.evidence_origin') IS NOT '{DEMO_ORIGIN}'
      OR json_extract(event_json, '$.capture_context') IS NOT '{DEMO_CONTEXT}'
    ELSE 1 END"""
TEXT_FIELDS = (
    'capture_context', 'username', 'username_status', 'requested_database',
    'requested_database_status', 'auth_plugin', 'auth_plugin_status',
    'client_capabilities_hex', 'handshake_format', 'authentication_outcome',
    'reason', 'close_reason',
)
NUMBER_FIELDS = (
    'schema_version', 'source_port', 'session_event_index', 'bytes_received',
    'duration_ms', 'client_capabilities', 'client_max_packet', 'charset_id',
    'connection_attribute_count', 'error_code',
)
SCHEMA = {'source_event_id', 'timestamp', 'session_id', 'source_ip', 'service',
          'event_type', 'risk_level', 'event_json'}
GROUP = "CASE WHEN session_id IS NULL OR session_id = '' THEN source_event_id ELSE session_id END"
HAS_ID = "CASE WHEN session_id IS NULL OR session_id = '' THEN 0 ELSE 1 END"


def scalar(value):
    if isinstance(value, str):
        return ''.join(c for c in value[:512] if c.isprintable())
    return None


def safe_event(row):
    """Project known non-secret fields; never forward arbitrary stored JSON."""
    event = {k: scalar(row[k]) for k in
             ('source_event_id', 'timestamp', 'session_id', 'source_ip', 'event_type', 'risk_level')}
    event['metadata_status'] = 'available'
    try:
        if row['json_size'] > MAX_JSON:
            raise ValueError('oversized')
        raw = json.loads(row['event_json'])
        if not isinstance(raw, dict):
            raise ValueError('not an object')
        for key in ('source_event_id', 'session_id', 'source_ip', 'event_type'):
            if key in raw and raw[key] != row[key]:
                raise ValueError('identity mismatch')
        for key in TEXT_FIELDS:
            if key in raw:
                event[key] = scalar(safe_event_text(raw[key], raw, 512))
        event.update(functional_fields(dict(event, service='database'), raw))
        if raw.get('evidence_origin') == DEMO_ORIGIN and raw.get('capture_context') == DEMO_CONTEXT:
            event['evidence_origin'] = DEMO_ORIGIN
            if event['event_type'] == 'database.command.observed':
                for key, allowed in DATABASE_EVENTS['database.command.observed'].items():
                    value = raw.get(key)
                    if isinstance(value, str) and value in allowed:
                        event[key] = value
        for key in NUMBER_FIELDS:
            value = raw.get(key)
            if type(value) in (int, float) and 0 <= value <= 2**53 and math.isfinite(value):
                event[key] = value
        if type(raw.get('handshake_validated')) is bool:
            event['handshake_validated'] = raw['handshake_validated']
        if isinstance(raw.get('requested_capabilities'), list):
            event['requested_capabilities'] = [scalar(safe_event_text(v, raw, 512)) for v in raw['requested_capabilities'][:64]
                                               if isinstance(v, str)]
    except (ValueError, TypeError, RecursionError):
        event['metadata_status'] = 'unavailable'
    return event


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.timestamp() if parsed.tzinfo else float('inf')
    except (ValueError, TypeError, AttributeError, OverflowError):
        return float('inf')


def summarize(events, count, correlated):
    indexes = [e.get('session_event_index') for e in events]
    indexed = all(type(i) is int and i > 0 for i in indexes) and len(set(indexes)) == len(indexes)
    events.sort(key=(lambda e: e['session_event_index']) if indexed else
                (lambda e: (timestamp(e['timestamp']), e['source_event_id'] or '')))
    kinds = {e['event_type'] for e in events}
    closed = next((e for e in reversed(events) if e['event_type'] == 'database.connection.closed'), {})
    reason = closed.get('close_reason')
    if any(e['event_type'] == 'database.auth.rejected' and e.get('evidence_origin') == FUNCTIONAL_ORIGIN for e in events):
        outcome = 'decoy_login_rejected'
    elif any(e['event_type'] == 'database.auth.accepted' and e.get('evidence_origin') == FUNCTIONAL_ORIGIN for e in events):
        outcome = 'decoy_login_accepted'
    elif any(e.get('server_outcome') == 'connection_failed' for e in events):
        outcome = 'decoy_connection_failed'
    elif 'database.auth.rejected' in kinds:
        outcome = 'simulated_rejection'
    elif any(e['event_type'] == 'database.auth.accepted' and e.get('evidence_origin') == DEMO_ORIGIN for e in events):
        outcome = 'simulated_acceptance'
    elif 'database.handshake.malformed' in kinds:
        outcome = 'malformed_handshake'
    elif 'database.handshake.unsupported' in kinds:
        outcome = 'unsupported_tls' if any(e.get('reason', '').startswith('tls_') for e in events if isinstance(e.get('reason'), str)) else 'unsupported_handshake'
    elif 'database.connection.timeout' in kinds:
        outcome = 'handshake_timeout'
    elif reason == 'client_closed_before_response':
        outcome = 'closed_before_response'
    elif 'database.connection.error' in kinds:
        outcome = 'connection_error'
    elif closed:
        outcome = 'closed'
    else:
        outcome = 'outcome_not_recorded'
    parsed = next((e for e in reversed(events) if e['event_type'] == 'database.handshake.parsed'), {})
    auth = next((e for e in reversed(events) if e.get('evidence_origin') == FUNCTIONAL_ORIGIN
                 and e['event_type'] in ('database.auth.accepted', 'database.auth.rejected')), {})
    result = {
        'outcome': outcome, 'event_count': count, 'timeline': events,
        'timeline_truncated': count > len(events), 'correlated': correlated,
        'order': 'session_event_index' if indexed else 'timestamp_then_event_id',
        'lifecycle_complete': correlated and count == len(events) and 'database.connection' in kinds and
            (bool(closed) or outcome in ('decoy_login_rejected', 'decoy_connection_failed')) and
            indexed and sorted(indexes) == list(range(1, len(indexes) + 1)),
        'username': parsed.get('username') or auth.get('username'), 'requested_database': parsed.get('requested_database'),
        'duration_ms': closed.get('duration_ms'), 'close_reason': reason,
        'metadata_unavailable': sum(e['metadata_status'] != 'available' for e in events),
    }
    origins = {e.get('evidence_origin') for e in events}
    if len(origins) == 1 and None not in origins:
        result['evidence_origin'] = origins.pop()
    return result


def read_sessions(database_file=DATABASE_FILE, limit=25, offset=0, *, include_demo=True):
    if type(limit) is not int or not 1 <= limit <= 100 or type(offset) is not int or not 0 <= offset <= 1000000:
        raise ValueError('Invalid pagination')
    path = Path(database_file).resolve()
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        deadline = time.monotonic() + 3
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        db.execute('BEGIN')  # One consistent read snapshot for page and timelines.
        return read_sessions_in_snapshot(db, limit, offset, include_demo=include_demo)


def read_sessions_in_snapshot(db, limit=25, offset=0, *, include_demo=True):
    """Read the bounded page from an existing read-only SQLite snapshot."""
    columns = {r['name'] for r in db.execute('PRAGMA table_info(honeypot_events)')}
    if not SCHEMA <= columns:
        raise ValueError('Unsupported honeypot_events schema')
    grouping = f"{HAS_ID}, {GROUP}, COALESCE(source_ip, '')"
    condition = "service='database'" if include_demo else f"service='database' {EXCLUDE_DEMO}"
    total = db.execute(f"SELECT COUNT(*) FROM (SELECT 1 FROM honeypot_events WHERE {condition} GROUP BY {grouping})").fetchone()[0]
    groups = db.execute(f"""SELECT {HAS_ID} AS correlated, {GROUP} AS ref,
        COALESCE(source_ip, '') AS source_ip, MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen, COUNT(*) AS event_count
        FROM honeypot_events WHERE {condition} GROUP BY {grouping}
        ORDER BY last_seen DESC, correlated DESC, ref, source_ip LIMIT ? OFFSET ?""", (limit, offset)).fetchall()
    sessions = []
    for group in groups:
        rows = db.execute(f"""SELECT source_event_id, timestamp, session_id, source_ip,
            event_type, risk_level, substr(event_json,1,?) AS event_json,
            length(event_json) AS json_size FROM honeypot_events
            WHERE {condition} AND {HAS_ID}=? AND {GROUP}=? AND COALESCE(source_ip,'')=?
            ORDER BY timestamp, source_event_id LIMIT ?""",
            (MAX_JSON, group['correlated'], group['ref'], group['source_ip'], MAX_EVENTS)).fetchall()
        result = summarize([safe_event(r) for r in rows], group['event_count'], bool(group['correlated']))
        result.update({k: group[k] for k in ('source_ip', 'first_seen', 'last_seen')})
        result['session_id'] = group['ref'] if group['correlated'] else None
        result['reference'] = group['ref']
        sessions.append(result)
    return {'sessions': sessions, 'total_groups': total, 'limit': limit, 'offset': offset,
            'has_more': offset + len(sessions) < total,
            'scope': 'Database records only; groups without a session ID are individual observations.'}


def register_database_sessions(app):
    from flask import jsonify, request

    @app.route('/api/database-sessions', methods=['GET'])
    def honeyhive_database_sessions():
        try:
            if set(request.args) - {'limit', 'offset'} or any(len(request.args.getlist(k)) != 1 for k in request.args):
                raise ValueError()
            limit, offset = int(request.args.get('limit', '25')), int(request.args.get('offset', '0'))
            if not 1 <= limit <= 100 or not 0 <= offset <= 1000000:
                raise ValueError()
        except ValueError:
            return jsonify(error='Use limit 1–100 and offset 0–1000000.'), 400, {'Cache-Control': 'no-store'}
        try:
            data = read_sessions(DATABASE_FILE, limit, offset)
            return jsonify(data), 200, {'Cache-Control': 'no-store'}
        except (OSError, sqlite3.Error, ValueError):
            app.logger.warning('Database session evidence unavailable')
            return jsonify(error='Database session evidence unavailable. Retry after checking the dashboard database.'), 503, {'Cache-Control': 'no-store'}
