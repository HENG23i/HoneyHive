"""Read bounded, sanitized timelines from the standalone localhost demo journals."""

from collections import defaultdict
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat

from flask import jsonify, request

if __package__:
    from .operations_health import direct_local_request
else:
    from operations_health import direct_local_request


DEFAULT_LOG_DIR = Path(__file__).resolve().parents[2] / 'Downloads/decoy-postlogin-update/demo-logs'
JOURNALS = {'web': 'web_events.jsonl', 'database': 'database_events.jsonl'}
CONTEXTS = {'web': 'web_postlogin_simulation', 'database': 'database_postlogin_simulation'}
SESSION_ID = re.compile(r'[0-9a-f]{12}')
EVENT_ID = re.compile(r'[0-9a-f]{32}')
MAX_LOG_BYTES = 10 * 1024 * 1024
MAX_RECORD_BYTES = 4096
MAX_SESSIONS = 50
MAX_EVENTS_PER_SESSION = 100
WEB_EVENTS = {
    'web.login.failed': {},
    'web.login.accepted': {'route': {'/login'}},
    'web.session.page': {'route': {'/demo/overview', '/demo/reports'}},
    'web.session.action': {'route': {'/demo/report-preview'}, 'action': {'report_preview'}},
    'web.session.closed': {'route': {'/demo/logout'}, 'action': {'logout'}},
}
PROTOCOL_REASONS = set('''field_length_exceeds_packet unterminated_field identifier_limit
unterminated_auth_field invalid_length_prefix payload_limit short_capability_header pre_41_protocol
short_41_header reserved_header_layout_not_supported tls_not_implemented tls_flag_without_tls_session
compression_not_implemented attribute_block_limit attribute_block_truncated attribute_count_limit
unrecognized_trailing_bytes unexpected_command_sequence empty_command_packet command_packet_limit
unexpected_command_body truncated_packet unexpected_sequence empty_payload postlogin_deadline'''.split())
CLOSE_REASONS = PROTOCOL_REASONS | set('''client_quit postlogin_command_limit client_closed_after_login
client_closed_before_response simulated_authentication_rejected connection_error handshake_deadline
socket_error'''.split())
SQL_OPERATIONS = set('''ALTER BEGIN CALL COMMIT CREATE DELETE DESCRIBE DROP EXPLAIN GRANT INSERT
REPLACE REVOKE ROLLBACK SELECT SET SHOW START TRUNCATE UPDATE USE WITH OTHER'''.split())
DATABASE_EVENTS = {
    'database.connection': {},
    'database.greeting.sent': {},
    'database.handshake.response': {},
    'database.handshake.parsed': {},
    'database.handshake.malformed': {'reason': PROTOCOL_REASONS},
    'database.handshake.unsupported': {'reason': PROTOCOL_REASONS},
    'database.auth.accepted': {},
    'database.auth.rejected': {},
    'database.command.observed': {
        'command_name': {'query', 'ping', 'quit', 'unsupported'},
        'sql_operation': SQL_OPERATIONS,
        'command_outcome': {'simulated_ok', 'observed_only', 'session_closed', 'unsupported'},
    },
    'database.command.rejected': {'reason': PROTOCOL_REASONS},
    'database.connection.timeout': {},
    'database.connection.error': {},
    'database.connection.closed': {'close_reason': CLOSE_REASONS},
}
EVENTS = {'web': WEB_EVENTS, 'database': DATABASE_EVENTS}


@contextmanager
def open_journal(path):
    """Open a single-link regular file; walk directory FDs without following links on Ubuntu."""
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    before = None
    with ExitStack() as stack:
        if os.open in os.supports_dir_fd:
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory = os.open(path.anchor, dir_flags)
            stack.callback(os.close, directory)
            for part in path.parts[1:-1]:
                directory = os.open(part, dir_flags, dir_fd=directory)
                stack.callback(os.close, directory)
            fd = os.open(path.name, flags | os.O_NOFOLLOW, dir_fd=directory)
        else:
            for parent in reversed(path.parents):
                info = parent.lstat()
                if (not stat.S_ISDIR(info.st_mode) or
                        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise OSError('Unsafe journal directory')
            before = path.lstat()
            if (not stat.S_ISREG(before.st_mode) or
                    getattr(before, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise OSError('Unsafe journal file')
            fd = os.open(path, flags)
        stream = stack.enter_context(os.fdopen(fd, 'rb'))
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                (before is not None and (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino))):
            raise OSError('Unsafe journal file')
        yield stream, info.st_size


def decode_event(line, service):
    row = json.loads(line)
    if not isinstance(row, dict) or row.get('service') != service:
        raise ValueError('Unexpected journal service')
    kind = row.get('event_type')
    session_id = row.get('session_id')
    event_id = row.get('source_event_id')
    context = row.get('capture_context')
    if (not isinstance(kind, str) or kind not in EVENTS[service] or
            not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id) or
            not isinstance(event_id, str) or not EVENT_ID.fullmatch(event_id) or
            (context != CONTEXTS[service] and not (kind == 'web.login.failed' and context is None))):
        raise ValueError('Unexpected journal record')
    recorded_at = row.get('timestamp')
    if not isinstance(recorded_at, str) or not 20 <= len(recorded_at) <= 40:
        raise ValueError('Invalid journal timestamp')
    recorded = datetime.fromisoformat(recorded_at.replace('Z', '+00:00'))
    if recorded.tzinfo is None:
        raise ValueError('Invalid journal timestamp')
    timestamp = recorded.astimezone(timezone.utc)
    event = {'event_type': kind, 'source_event_id': event_id, 'timestamp': timestamp.isoformat()}
    for key, allowed in EVENTS[service][kind].items():
        value = row.get(key)
        if isinstance(value, str) and value in allowed:
            event[key] = value
    sequence = row.get('session_event_index') if service == 'database' else None
    return session_id, timestamp, sequence if type(sequence) is int and 1 <= sequence <= 1000 else None, event


def read_journal(path, service, session_filter, grouped):
    try:
        with open_journal(path) as (file, remaining):
            if remaining > MAX_LOG_BYTES:
                raise ValueError('Journal is larger than expected')
            complete = 0
            while remaining:
                line = file.readline(min(remaining, MAX_RECORD_BYTES + 1))
                remaining -= len(line)
                if not line or len(line) > MAX_RECORD_BYTES:
                    raise ValueError('Journal could not be read')
                if not line.endswith(b'\n'):
                    if remaining or not complete:
                        raise ValueError('Journal could not be read')
                    # A writer can finish appending this final line on the next refresh.
                    return True, True
                session, recorded, sequence, event = decode_event(line, service)
                complete += 1
                if session_filter is None or session_filter == session:
                    grouped[service, session].append((recorded, sequence, event))
    except FileNotFoundError:
        return False, False
    return True, False


def read_demo_sessions(base_dir, service_filter, session_filter):
    services = JOURNALS if service_filter == 'all' else (service_filter,)
    grouped = defaultdict(list)
    opened = truncated = False
    for service in services:
        exists, partial = read_journal(base_dir / service / JOURNALS[service], service, session_filter, grouped)
        opened = opened or exists
        truncated = truncated or partial

    groups = sorted(grouped.items(), key=lambda item: max(row[0] for row in item[1]), reverse=True)
    truncated = truncated or len(groups) > MAX_SESSIONS
    sessions = []
    for (service, session), rows in groups[:MAX_SESSIONS]:
        started_at, last_seen = min(row[0] for row in rows), max(row[0] for row in rows)
        if all(row[1] is not None for row in rows):
            rows.sort(key=lambda row: (row[1], row[0]))
        else:
            rows.sort(key=lambda row: row[0])
        truncated = truncated or len(rows) > MAX_EVENTS_PER_SESSION
        sessions.append({
            'service': service, 'session_id': session, 'event_count': len(rows),
            'started_at': started_at.isoformat(), 'last_seen': last_seen.isoformat(),
            'events': [row[2] for row in rows[-MAX_EVENTS_PER_SESSION:]],
        })
    return {
        'status': 'available' if opened else 'missing',
        'read_at': datetime.now(timezone.utc).isoformat(),
        'truncated': truncated, 'sessions': sessions,
    }


def register_demo_sessions(app, log_dir=None):
    base_dir = Path(os.path.abspath(log_dir or os.environ.get('HONEYHIVE_DEMO_LOG_DIR') or DEFAULT_LOG_DIR))
    headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}

    @app.get('/api/demo-sessions')
    def demo_sessions():
        if not direct_local_request():
            return jsonify(status='unavailable', message='Demo sessions are available on the local dashboard.'), 404, headers
        service = request.args.get('service', 'all')
        session = request.args.get('session')
        if (any(key not in ('service', 'session') or len(values) != 1 for key, values in request.args.lists()) or
                service not in ('all', *JOURNALS) or (session is not None and not SESSION_ID.fullmatch(session))):
            return jsonify(status='unavailable', message='Choose Web or MySQL and enter a valid session ID.'), 400, headers
        try:
            result = read_demo_sessions(base_dir, service, session)
        except (OSError, ValueError, OverflowError, RecursionError):
            return jsonify(status='unavailable', message='Demo logs could not be read.'), 503, headers
        return jsonify(result), 200, headers
