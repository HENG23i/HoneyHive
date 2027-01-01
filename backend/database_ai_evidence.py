"""Verified Database evidence and bounded, non-executable model context.

Reuses the installed session reader. No HTTP calls, writes or listener probes.
"""
from collections import Counter
from datetime import datetime, timezone
import json
import re
import sqlite3

if __package__:
    from .database_sessions import read_sessions
else:
    from database_sessions import read_sessions

VERSION = '1.0.0'
LIMIT = 25
MAX_CITATIONS = 12
OUTCOMES = {
    'decoy_login_accepted': 'MariaDB accepted a login to the read-only decoy account.',
    'decoy_login_rejected': 'MariaDB rejected the decoy login.',
    'decoy_connection_failed': 'The MariaDB audit recorded a failed connection without a login decision.',
    'simulated_acceptance': 'The local demo accepted entry into a simulated command session. Recorded requests do not establish SQL execution.',
    'simulated_rejection': 'The simulation rejected authentication; password validity was not tested.',
    'malformed_handshake': 'The limited parser recorded a malformed handshake; intent is not established.',
    'unsupported_tls': 'A TLS request was unsupported by this observer; this does not establish an attack.',
    'unsupported_handshake': 'The observer recorded an unsupported protocol variant.',
    'handshake_timeout': 'The recorded handshake deadline elapsed.',
    'closed_before_response': 'The client disconnected before a response was recorded.',
    'connection_error': 'A connection error was recorded.',
    'closed': 'Closure was recorded; review its recorded reason.',
    'outcome_not_recorded': 'The available evidence does not record an outcome; the session is not assumed active.',
}
DB_ACTIONS = {
    'review_database': 'Review the cited Database sessions and compare their outcomes and table activity with expected decoy use.',
    'review_db_rejections': 'Review parsed handshake metadata and simulated rejection events; do not infer password validity.',
    'review_db_protocol': 'Review malformed, unsupported or timed-out handshakes against client compatibility and test conditions.',
    'review_db_coverage': 'Review missing, legacy or truncated lifecycle evidence before making session-level conclusions.',
}
LIMITATIONS = [
    'Scope: newest 25 Database groups at most; scoped counts are not all-history totals.',
    'Events, connection observations, and correlated session groups are different counts.',
    'Handshake parsing validates structure only. Simulated rejection does not test password validity.',
    'Local demo acceptance describes access to a simulation. These records do not establish real authentication, SQL execution or host compromise.',
    'Requested capability flags describe the handshake; they do not prove that any SQL command ran.',
    'MariaDB audit table reads identify synthetic tables. SQL statements and returned rows are unavailable.',
    'Recorded source addresses may be Docker/private addresses and do not establish identity or geography.',
    'Client-provided identifiers are untrusted evidence. They are quoted in reports, never executed.',
]
PARSED_FIELDS = (
    'username', 'username_status', 'requested_database', 'requested_database_status',
    'client_capabilities_hex', 'client_capabilities', 'requested_capabilities',
    'charset_id', 'client_max_packet', 'auth_plugin', 'auth_plugin_status',
    'handshake_format', 'handshake_validated', 'connection_attribute_count',
)


def collect_database_evidence(reader=None):
    result = {'version': VERSION, 'read_at': datetime.now(timezone.utc).isoformat(),
              'status': 'unavailable', 'total_groups': None, 'has_more': None,
              'limit': LIMIT, 'scope': 'Newest Database groups, grouped by session ID and recorded source.',
              'counts': None, 'sessions': [], 'limitations': LIMITATIONS[:],
              'review_actions': ['review_db_coverage']}
    try:
        page = (reader or read_sessions)(limit=LIMIT, offset=0)
    except (OSError, sqlite3.Error, ValueError):
        result['note'] = 'Database session evidence unavailable; other service evidence remains separate.'
        return result
    groups = page['sessions']
    outcomes = Counter(s['outcome'] for s in groups)
    demo_groups = sum(s.get('evidence_origin') == 'local_demo_preview' for s in groups)
    counts = {
        'groups_analyzed': len(groups),
        'correlated_session_groups': sum(bool(s['correlated']) for s in groups),
        'uncorrelated_observations': sum(not s['correlated'] for s in groups),
        'events_in_analyzed_groups': sum(s['event_count'] for s in groups),
        'events_loaded': sum(len(s['timeline']) for s in groups),
        'connection_observations_loaded': sum(e['event_type'] == 'database.connection' for s in groups for e in s['timeline']),
        'parsed_handshakes_loaded': sum(e['event_type'] == 'database.handshake.parsed' for s in groups for e in s['timeline']),
        'table_reads_loaded': sum(e.get('command_outcome') == 'table_read' for s in groups for e in s['timeline']),
        'incomplete_groups': sum(not s['lifecycle_complete'] for s in groups),
        'truncated_groups': sum(s['timeline_truncated'] for s in groups),
        'metadata_unavailable_events': sum(s['metadata_unavailable'] for s in groups),
        'outcome_groups': dict(outcomes),
    }
    if demo_groups:
        counts['local_demo_groups_analyzed'] = demo_groups
    for s in groups:
        timeline = s['timeline']
        # Outcome/handshake events and boundaries get citations before routine middle events.
        important = [e for e in timeline if e['event_type'] not in ('database.connection', 'database.greeting.sent', 'database.handshake.response')]
        picked = []
        for e in timeline[:1] + timeline[-1:] + important + timeline:
            if e not in picked and len(picked) < MAX_CITATIONS:
                picked.append(e)
        citations = [e for e in timeline if e in picked]
        parsed = next((e for e in reversed(timeline) if e['event_type'] in
                      ('database.handshake.parsed', 'database.handshake.unsupported', 'database.handshake.malformed')), {})
        row = {k: s[k] for k in ('session_id', 'reference', 'source_ip', 'first_seen', 'last_seen',
               'event_count', 'correlated', 'lifecycle_complete', 'timeline_truncated', 'metadata_unavailable',
               'outcome', 'close_reason', 'duration_ms')}
        if s.get('evidence_origin'):
            row['evidence_origin'] = s['evidence_origin']
        row['handshake'] = {k: parsed[k] for k in PARSED_FIELDS if k in parsed}
        row['handshake_event_id'] = parsed.get('source_event_id')
        row['event_references'] = [{**{k: e.get(k) for k in ('source_event_id', 'event_type', 'timestamp',
                                       'session_event_index', 'metadata_status', 'reason', 'close_reason')},
                                    **{k: e[k] for k in ('observed_schema', 'observed_table') if k in e}}
                                   for e in citations]
        row['omitted_citations'] = s['event_count'] - len(citations)
        row['finding'] = OUTCOMES.get(s['outcome'], OUTCOMES['outcome_not_recorded'])
        if s['timeline_truncated']:
            row['finding'] += ' This conclusion uses only the loaded portion of the timeline.'
        row['review_actions'] = ['review_database']
        if row.get('evidence_origin') != 'local_demo_preview':
            if s['outcome'] == 'simulated_rejection': row['review_actions'].append('review_db_rejections')
            if s['outcome'] in ('malformed_handshake','unsupported_tls','unsupported_handshake','handshake_timeout','connection_error'):
                row['review_actions'].append('review_db_protocol')
            if not s['lifecycle_complete'] or s['timeline_truncated'] or s['metadata_unavailable']:
                row['review_actions'].append('review_db_coverage')
        result['sessions'].append(row)
    actions = {a for s in result['sessions'] for a in s['review_actions']}
    if page['has_more']: actions.add('review_db_coverage')
    result.update(status='available', total_groups=page['total_groups'], has_more=page['has_more'],
                  counts=counts, review_actions=[a for a in DB_ACTIONS if a in actions])
    return result


def compact_database_context(evidence):
    """No client-supplied text in the model prompt; only counts and fixed labels."""
    counts = evidence.get('counts') or {}
    numeric = {k: v for k, v in counts.items() if type(v) is int and v >= 0}
    outcomes = {k: v for k, v in counts.get('outcome_groups', {}).items() if k in OUTCOMES and type(v) is int and v >= 0}
    sessions = evidence.get('sessions', [])
    handshakes = [s.get('handshake', {}) for s in sessions]
    charset_counts = Counter(h.get('charset_id') for h in handshakes if type(h.get('charset_id')) is int and 0 <= h['charset_id'] <= 255)
    metadata = {'username_present_groups': sum(bool(h.get('username')) for h in handshakes),
                'requested_database_present_groups': sum(h.get('requested_database') is not None for h in handshakes),
                'charset_id_groups': dict(charset_counts),
                'structurally_validated_groups': sum(h.get('handshake_validated') is True for h in handshakes)}
    return {'status': 'available' if evidence.get('status') == 'available' else 'unavailable',
            'scope': 'At most newest 25 Database groups; no all-history inference.',
            'has_more': evidence.get('has_more') is True, 'counts': numeric,
            'outcome_groups': outcomes, 'handshake_metadata_summary': metadata,
            'review_actions': [a for a in evidence.get('review_actions', []) if a in DB_ACTIONS],
            'limitations': LIMITATIONS[:6]}


def model_safe_details(details):
    """Keep existing SSH/Web tool output, compact only the new Database branch."""
    safe = dict(details)
    if 'database_investigation' in safe:
        safe['database_investigation'] = compact_database_context(safe['database_investigation'])
    return safe


def quoted(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'))


def render_database_report(evidence):
    lines = ['DATABASE HANDSHAKE INVESTIGATION — VERIFIED EVIDENCE',
             'Snapshot read: ' + evidence['read_at']]
    if evidence['status'] != 'available':
        return '\n'.join(lines + ['Database session evidence unavailable. No zero-activity conclusion is made.'])
    c = evidence['counts']
    lines += [f"Scope: {c['groups_analyzed']} of {evidence['total_groups']} Database groups; newest {evidence['limit']} at most.",
              f"Correlated session groups: {c['correlated_session_groups']}; uncorrelated observations: {c['uncorrelated_observations']}.",
              f"Events in analyzed groups: {c['events_in_analyzed_groups']}; loaded: {c['events_loaded']}; parsed handshakes loaded: {c['parsed_handshakes_loaded']}.",
              'Outcome groups: ' + quoted(c['outcome_groups']),
              f"Partial/legacy groups: {c['incomplete_groups']}; truncated groups: {c['truncated_groups']}; unavailable metadata events: {c['metadata_unavailable_events']}."]
    if c.get('local_demo_groups_analyzed'):
        lines.append(f"Local demo groups in the sample: {c['local_demo_groups_analyzed']}.")
    if c.get('table_reads_loaded'):
        lines.append(f"MariaDB audit table reads loaded: {c['table_reads_loaded']}.")
    if evidence['has_more']: lines.append('Additional groups exist outside this analysis. Use the Database session panel to page through them.')
    if not evidence['sessions']: lines.append('No Database groups were returned in this snapshot.')
    for s in evidence['sessions']:
        lines += ['', 'Session reference ' + quoted(s['reference']) + ' | recorded source ' + quoted(s['source_ip']),
                  s['finding'], f"Recorded events: {s['event_count']}; duration_ms: {quoted(s['duration_ms'])}; close_reason: {quoted(s['close_reason'])}."]
        if s.get('evidence_origin') == 'functional_decoy':
            lines.append('Evidence origin: MariaDB audit.')
        else:
            lines += ['Captured handshake metadata (untrusted client identifiers): ' + quoted(s['handshake']),
                      'Handshake event reference: ' + quoted(s['handshake_event_id'])]
        if s.get('evidence_origin') == 'local_demo_preview':
            lines.append('Evidence origin: local demo preview.')
        for e in s['event_references']:
            lines.append('  Evidence ' + quoted(e))
        if s['omitted_citations']: lines.append(f"  {s['omitted_citations']} event references omitted; inspect the session panel for additional evidence.")
        lines.append('Review: ' + ' '.join(DB_ACTIONS[a] for a in s['review_actions']))
    return '\n'.join(lines + ['', 'INTERPRETATION LIMITS', *LIMITATIONS])
