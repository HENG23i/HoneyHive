"""One read-only HoneyHive report with optional, bounded local interpretation."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import sqlite3
import time
from uuid import uuid4

import requests
from flask import jsonify, request

if __package__:
    from .decoy_capture import DEMO_ORIGIN, FUNCTIONAL_ORIGIN
    from .cross_service_report import OUTCOME_LABELS
    from .database_ai_evidence import OUTCOMES, collect_database_evidence
    from .database_sessions import read_sessions_in_snapshot, timestamp
    from .dashboard_origin import rejected_origin
    from .evidence_redaction import valid_evidence_reference
    from .safe_ai_report import ACTIONS, MODEL, OLLAMA_URL
    from .session_chat_evidence import DATABASE_FILE, MAX_JSON, SELECT, connection, project
    from .unified_analysis import get_unified_findings
else:
    from decoy_capture import DEMO_ORIGIN, FUNCTIONAL_ORIGIN
    from cross_service_report import OUTCOME_LABELS
    from database_ai_evidence import OUTCOMES, collect_database_evidence
    from database_sessions import read_sessions_in_snapshot, timestamp
    from dashboard_origin import rejected_origin
    from evidence_redaction import valid_evidence_reference
    from safe_ai_report import ACTIONS, MODEL, OLLAMA_URL
    from session_chat_evidence import DATABASE_FILE, MAX_JSON, SELECT, connection, project
    from unified_analysis import get_unified_findings

SERVICES = ('ssh', 'web', 'database')
PRIORITIES = {'high': 0, 'medium': 1, 'low': 2}
LIMITATIONS = [
    'Simulated SSH login acceptance shows entry into the decoy. Command inputs do not establish successful execution, effects or host compromise.',
    'Web login failures and short bursts alone do not establish brute force or attacker intent.',
    'Database handshakes describe protocol activity. Simulated rejections do not validate passwords, and these records do not establish SQL execution.',
    'Web and MariaDB login successes show access to synthetic decoy data. MariaDB table audit records do not include SQL statements or returned rows.',
    'Private, proxy and Docker addresses may represent multiple clients. Address overlap does not establish identity or coordination.',
    'Review priorities guide what to examine first. They are not confirmed attack severity.',
    'Citations show selected records. The evidence panels provide the original records and broader navigation.',
]
CATALOGUE = {
    'review_ssh': ('Investigation actions', 'Review simulated SSH sessions'),
    'review_web': ('Investigation actions', 'Check whether Web activity matches your test'),
    'review_database': ('Investigation actions', 'Check whether Database activity matches your test'),
    'review_db_rejections': ('Investigation actions', 'Review simulated Database rejections'),
    'review_db_protocol': ('Investigation actions', 'Check Database protocol compatibility'),
    'review_db_coverage': ('Investigation actions', 'Check Database evidence coverage'),
    'verify_ingress': ('Investigation actions', 'Verify shared source attribution'),
    'isolate_management': ('Preventive hardening', 'Verify separation from management services'),
    'corroborate_host': ('Incident response', 'Corroborate before escalating'),
}
ACTION_TEXT = {
    **ACTIONS,
    'verify_ingress': 'Compare cited timestamps with trusted ingress logs and authorized tests before attributing the activity or blocking an address.',
    'isolate_management': 'Verify the decoy is isolated from real management SSH and restrict that service to trusted administration clients.',
    'corroborate_host': 'If independent host or egress logs corroborate impact, preserve those records and follow the incident response procedure.',
}
ACTION_REASONS = {
    'review_ssh': 'The SSH evidence records simulated authentication or command activity that can be checked in session context.',
    'review_web': 'Web timing and repeated username values can support further review when matched to the ingress records.',
    'review_database': 'Compare Database connections, authentication, and audited table reads with expected decoy activity.',
    'review_db_rejections': 'The sampled Database groups include simulated rejections and related handshake records.',
    'review_db_protocol': 'The sampled Database groups include a protocol error, unsupported variant or timeout.',
    'review_db_coverage': 'Partial, truncated or out-of-scope Database lifecycles limit the available conclusions.',
    'verify_ingress': 'The same recorded source value appears across services and could represent shared infrastructure.',
    'isolate_management': 'SSH authentication records show the decoy accepted or rejected a login. Management access should be checked separately.',
    'corroborate_host': 'One or more recorded SSH inputs matched a command review rule. Impact needs independent evidence.',
}


def recorded_order(event):
    return timestamp(event['timestamp']), event['source_event_id'] or ''


def address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def preview_row(row):
    raw = row['event_json']
    service = row['service']
    if service not in ('web', 'database') or not isinstance(raw, str) or DEMO_ORIGIN not in raw:
        return False
    try:
        metadata = json.loads(raw)
    except (ValueError, RecursionError):
        return False
    return (isinstance(metadata, dict) and metadata.get('evidence_origin') == DEMO_ORIGIN and
            metadata.get('capture_context') == f'{service}_postlogin_simulation')


def collect(database_file, detailed, logger, cached_snapshot=None, expected_snapshot=None, *, snapshot_index=None):
    """Read a bounded metadata projection and any session page in one transaction."""
    fingerprint = hashlib.sha256()
    events = []
    with connection(database_file) as db:
        for row in db.execute(f'SELECT {SELECT} FROM honeypot_events ORDER BY source_event_id', (MAX_JSON,)):
            encoded = json.dumps(tuple(row), ensure_ascii=True, separators=(',', ':')).encode()
            fingerprint.update(encoded)
            if snapshot_index is not None:
                snapshot_index[row['source_event_id']] = hashlib.sha256(encoded).digest()
            if row['service'] in ('web', 'database') or detailed and row['service'] == 'ssh':
                event = project(row)
                event['risk_level'] = row['risk_level']
            else:
                event = {key: row[key] for key in ('source_event_id', 'timestamp', 'session_id',
                                                  'source_ip', 'service', 'event_type', 'risk_level')}
            if preview_row(row):
                event['evidence_origin'] = DEMO_ORIGIN
            events.append(event)
        snapshot = fingerprint.hexdigest()
        database = None
        if snapshot == cached_snapshot or (expected_snapshot and snapshot != expected_snapshot):
            return snapshot, events, database
        if detailed and any(event['service'] == 'database' and event.get('evidence_origin') != DEMO_ORIGIN
                            for event in events):
            def read_page(**page):
                return read_sessions_in_snapshot(db, include_demo=False, **page)

            try:
                database = collect_database_evidence(reader=read_page)
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RecursionError) as error:
                logger.warning('Overall analysis Database detail failed (%s)', type(error).__name__)
                database = {'status': 'unavailable'}

    events.sort(key=recorded_order)
    return snapshot, events, database


def cite(event):
    service = event['service']
    identifier = event['source_event_id']
    session = event.get('session_id') if service != 'web' else None
    reference = session or identifier
    source = event.get('source_ip') or ''
    citation = {'id': identifier, 'timestamp': event['timestamp'], 'event_type': event['event_type'],
                'service': service, 'source_ip': source, 'reference': reference,
                'kind': 'session' if session else 'event'}
    for key in ('command', 'username', 'requested_database', 'command_category', 'command_risk',
                'route', 'action', 'record_id', 'observed_schema', 'observed_table'):
        if event.get(key) is not None:
            citation[key] = event[key]
    return citation


def samples(events, limit=8):
    unique = {e['source_event_id']: e for e in events if e.get('source_event_id')}
    return [cite(e) for e in sorted(list(unique.values())[:limit], key=recorded_order)]


def finding(identifier, service, title, description, priority, interpretation, actions, events, signals=None):
    return {'id': identifier, 'service': service, 'title': title, 'description': description,
            'priority': priority, 'interpretation': interpretation, 'action': ACTION_TEXT[actions[0]],
            'actions': actions, 'evidence': samples(events), 'signals': signals or {}}


def evidence_scope(event, *, session=False):
    """Use the recorded identity for navigation, including a Web session group."""
    reference = event.get('session_id') if session else event.get('reference') or event.get('source_event_id')
    source = event.get('source_ip') or ''
    if not valid_evidence_reference(reference) or not isinstance(source, str) or len(source) > 512:
        return None
    return {'service': event['service'], 'kind': 'session' if session else event.get('kind', 'event'),
            'reference': reference, 'source_ip': source}


def report_scope(events, reviewed):
    dated = sorted((event for event in reviewed if math.isfinite(timestamp(event['timestamp']))),
                   key=recorded_order)
    return {'records_in_scope': len(reviewed), 'demo_events_excluded': len(events) - len(reviewed),
            'total_stored_events': len(events), 'first_recorded_at': dated[0]['timestamp'] if dated else None,
            'latest_recorded_at': dated[-1]['timestamp'] if dated else None}


def functional_sessions(events):
    groups = defaultdict(list)
    for event in events:
        if event.get('evidence_origin') == FUNCTIONAL_ORIGIN and evidence_scope(event, session=True) is not None:
            groups[(event['service'], event['session_id'], event.get('source_ip') or '', FUNCTIONAL_ORIGIN)].append(event)
    return groups.values()


def session_sequence(events):
    indexes = [event.get('session_event_index') for event in events]
    if all(type(index) is int and index > 0 for index in indexes) and len(set(indexes)) == len(indexes):
        return sorted(events, key=lambda event: event['session_event_index']), True
    dates = [timestamp(event['timestamp']) for event in events]
    reliable = all(math.isfinite(value) for value in dates) and len(set(dates)) == len(dates)
    return sorted(events, key=recorded_order), reliable


def story_finding(identifier, service, title, story, interpretation, action, events, highlights,
                  label, limit, signals, scope_events):
    result = finding(identifier, service, title, story, 'low', interpretation, (action,), highlights + events, signals)
    included = {event['id'] for event in result['evidence']}
    result['evidence'] = [cite(event) for event in events if event['source_event_id'] in included]
    result.update(story=story, next_step='Check whether this matches your test.',
                  evidence_scope=evidence_scope(events[0], session=True), evidence_label=label,
                  evidence_limit=limit, requires_review=True, evidence_origin=FUNCTIONAL_ORIGIN,
                  evidence_total_events=len(events), evidence_known_events=len(events),
                  evidence_loaded_events=len(result['evidence']), evidence_scope_complete=True,
                  evidence_metadata_unavailable_events=0)
    result['evidence_is_sample'] = len(result['evidence']) < len(events)
    if result['evidence_is_sample']:
        result['evidence_limit'] += f" Showing {len(result['evidence'])} of {len(events)} session records."
    scope = result['evidence_scope']
    unavailable = sum(event.get('metadata_status') == 'unavailable' and event.get('evidence_origin') is None
                      and event['service'] == scope['service'] and event.get('session_id') == scope['reference']
                      and (event.get('source_ip') or '') == scope['source_ip'] for event in scope_events)
    if unavailable:
        result.update(evidence_total_events=None, evidence_scope_complete=False, evidence_is_sample=True,
                      evidence_metadata_unavailable_events=unavailable)
        label = 'record' if unavailable == 1 else 'records'
        result['evidence_limit'] += (f' Metadata is unavailable for {unavailable} additional {label} with this '
                                     'session ID and recorded source. Their capture origin could not be verified. '
                                     'The complete functional session total is unavailable.')
    return result


def web_session_story(events):
    candidates = [group for group in functional_sessions(events) if any(
        row.get('action') in ('search_records', 'view_record') for row in group)]
    if not candidates:
        return None
    selected = max(candidates, key=lambda group: max(recorded_order(row) for row in group))
    sequence, ordered = session_sequence(selected)
    stages = {}
    for event in sequence:
        kind = event['event_type']
        label = {'web.login.accepted': 'signed in', 'web.session.closed': 'signed out'}.get(kind)
        if event.get('action') == 'search_records':
            label = 'searched'
        elif event.get('action') == 'view_record':
            label = 'opened a synthetic record'
        if label:
            stages.setdefault(label, event)
    story = (' → '.join(stages) if ordered else 'Recorded steps include ' + ', '.join(stages)) + '.'
    story = story[0].upper() + story[1:]
    limit = 'The website serves synthetic records. The recorded source may be a forwarding or Docker address.'
    if 'signed in' not in stages:
        limit += ' The login event is absent from this recorded session.'
    if not ordered:
        limit += ' Step order is unavailable because timestamps or sequence indexes are incomplete or tied.'
    label = 'Open session with a synthetic record view' if 'opened a synthetic record' in stages else 'Open session with a recorded search'
    return story_finding('web-session-activity', 'web', 'Web session activity', story,
                         'The Web evidence records authenticated decoy actions that can be compared with authorized activity.',
                         'review_web', sequence, list(stages.values()), label, limit,
                         {'recorded_searches': sum(row.get('action') == 'search_records' for row in sequence),
                          'record_views': sum(row.get('action') == 'view_record' for row in sequence)}, events)


def database_session_story(events):
    candidates = [group for group in functional_sessions(events) if any(
        row.get('command_outcome') == 'table_read' for row in group)]
    if not candidates:
        return None
    selected = max(candidates, key=lambda group: max(recorded_order(row) for row in group))
    sequence, ordered = session_sequence(selected)
    reads = [row for row in sequence if row.get('command_outcome') == 'table_read']
    accepted = next((row for row in sequence if row['event_type'] == 'database.auth.accepted'), None)
    closed = next((row for row in reversed(sequence) if row['event_type'] == 'database.connection.closed'), None)
    stages = []
    read_run = 0
    for event in sequence:
        if event.get('command_outcome') == 'table_read':
            read_run += 1
            continue
        if event['event_type'] in ('database.auth.accepted', 'database.connection.closed'):
            if read_run:
                stages.append(f"{read_run} table {'read' if read_run == 1 else 'reads'} recorded")
                read_run = 0
            stages.append('signed in' if event['event_type'] == 'database.auth.accepted' else 'disconnected')
    if read_run:
        stages.append(f"{read_run} table {'read' if read_run == 1 else 'reads'} recorded")
    story = (' → '.join(stages) if ordered else 'Recorded activity includes ' + ', '.join(stages)) + '.'
    story = story[0].upper() + story[1:]
    limit = 'The audit identifies tables read. SQL statements and returned rows were not captured.'
    if not accepted:
        limit += ' The recorded sequence has no authentication outcome.'
    if not ordered:
        limit += ' The recorded order is unavailable for some events.'
    highlights = ([accepted] if accepted else []) + reads[:6] + ([closed] if closed else [])
    number = {1: 'one', 2: 'two', 3: 'three'}.get(len(reads), str(len(reads)))
    label = f"Open session with {number} table {'read' if len(reads) == 1 else 'reads'}"
    return story_finding('database-session-activity', 'database', 'Database table access', story,
                         'The MariaDB audit records access to synthetic tables that can be compared with authorized activity.',
                         'review_database', sequence, highlights, label, limit, {'table_reads': len(reads)}, events)


def clarify_findings(findings, by_service):
    """Keep aggregate evidence available while highlighting a specific reason to check."""
    for item in findings:
        scope = evidence_scope(item['evidence'][0]) if item['evidence'] else None
        review = item['priority'] in ('high', 'medium')
        item.update(story=item['description'], next_step='', evidence_scope=scope,
                    evidence_label='Open supporting evidence', evidence_limit='', requires_review=review)
        if item['id'] == 'ssh-command-review':
            item['evidence_limit'] = 'Command inputs show requests. Their execution and effects need session output or host evidence.'
            if review:
                item['next_step'] = 'Compare the flagged command with the matching session output.'
                item['evidence_label'] = 'Open session with a flagged command'
                first = next((event for event in item['evidence'] if event.get('command_risk') in ('High', 'Medium')), None)
                if first:
                    item['evidence_scope'] = evidence_scope(first)
        elif item['id'] == 'web-failures':
            item['evidence_limit'] = 'Failed logins and timing concentration alone do not establish brute force.'
            if review:
                item['next_step'] = 'Compare the recorded login burst with your authorized test times.'
                item['evidence_label'] = 'Open recorded login burst'
        elif item['service'] == 'database':
            item['evidence_limit'] = 'Protocol records describe captured observations. Outcome and statement coverage vary by session.'
    for story in (web_session_story(by_service['web']), database_session_story(by_service['database'])):
        if story:
            findings.append(story)


def summarize(events, by_service):
    verified = get_unified_findings(events)
    counts = verified['service_counts']
    ssh = verified['ssh_findings']
    web = verified['web_findings']
    db = verified['database_findings']
    ssh_types = Counter(e['event_type'] for e in by_service['ssh'])
    db_types = Counter(e['event_type'] for e in by_service['database'])
    db_functional = Counter(e['event_type'] for e in by_service['database']
                            if e.get('evidence_origin') == FUNCTIONAL_ORIGIN)
    dated = [event['timestamp'] for event in events if math.isfinite(timestamp(event['timestamp']))]
    return {'total_events': len(events), 'first_seen': dated[0] if dated else None,
            'last_seen': dated[-1] if dated else None, 'stored_risk_counts': verified['stored_risk_counts'],
            'other_events': len(events) - sum(counts[service] for service in SERVICES),
            'services': {
                'ssh': {'events': counts['ssh'], 'connections': ssh_types['cowrie.session.connect'],
                        'simulated_logins': ssh['successful_honeypot_logins'],
                        'failed_logins': ssh['failed_honeypot_logins'],
                        'commands': ssh['captured_shell_commands'],
                        'sessions': len({(e['session_id'], e['source_ip'] or '') for e in by_service['ssh']
                                         if e['session_id']})},
                'web': {'events': counts['web'], 'failed_logins': web['failed_login_attempts'],
                        'successful_decoy_logins': sum(e.get('evidence_origin') == FUNCTIONAL_ORIGIN
                                                       and e['event_type'] == 'web.login.accepted'
                                                       for e in by_service['web']),
                        'usernames': web['distinct_attempted_usernames'],
                        'source_ips': web['distinct_recorded_source_ips']},
                'database': {'events': counts['database'], 'connections': db['connections'],
                             'handshake_responses': db['handshake_responses'],
                             'parsed_handshakes': db_types['database.handshake.parsed'],
                             'simulated_rejections': db_types['database.auth.rejected'] - db_functional['database.auth.rejected'],
                             'successful_decoy_logins': db_functional['database.auth.accepted'],
                             'rejected_decoy_logins': db_functional['database.auth.rejected'],
                             'table_reads': sum(e.get('command_outcome') == 'table_read' for e in by_service['database'])},
            }}


def ssh_findings(events, stats, detailed):
    auth = [e for e in events if e['event_type'] in ('cowrie.login.success', 'cowrie.login.failed')]
    commands = [e for e in events if e['event_type'] == 'cowrie.command.input']
    description = (f"{stats['simulated_logins']} simulated login acceptances, {stats['failed_logins']} failed logins "
                   f"and {stats['commands']} command inputs were recorded across SSH activity. "
                   f"{stats['sessions']} session groups have a recorded ID.")
    findings = [finding('ssh-activity', 'ssh', 'SSH authentication and inputs', description, 'low',
                        'These records describe authentication outcomes and shell activity inside the decoy. '
                        'The session sequence can distinguish an authentication attempt from subsequent shell input.',
                        ('review_ssh', 'isolate_management') if auth else ('review_ssh',),
                        auth[-3:] + commands[-3:] or events[-3:])]
    if not detailed or not commands:
        return findings

    flagged = [e for e in commands if e.get('command_risk') in ('Medium', 'High')]
    unclassified = sum(e.get('command_category') == 'Unclassified' for e in commands)
    withheld = sum(e.get('command_withheld', False) for e in commands)
    missing = sum(not e.get('command') for e in commands)
    routine = sum(e.get('command_category') == 'Routine Command' for e in commands)
    grouped = defaultdict(list)
    for event in events:
        if event['session_id']:
            grouped[(event['session_id'], event['source_ip'] or '')].append(event)
    ranked = sorted(reversed(flagged), key=lambda e: e['command_risk'] != 'High')
    important = ranked[:3] or commands[-3:]
    selected = important[0] if flagged else important[-1]
    related = grouped.get((selected['session_id'], selected['source_ip'] or ''), []) if selected['session_id'] else []
    sequence = [e for e in related if e['event_type'] in (
        'cowrie.login.success', 'cowrie.login.failed', 'cowrie.command.input', 'cowrie.session.closed')]
    sample = (important + [e for e in sequence if e['event_type'] != 'cowrie.command.input'][-3:] +
              [e for e in sequence if e['event_type'] == 'cowrie.command.input'][-3:])
    classification = (f'{len(flagged)} command inputs matched medium or high review rules. '
                      f'{routine} matched the routine list, {unclassified} were unclassified, '
                      f'{withheld} had text withheld and {missing} had no available text.')
    if flagged:
        interpretation = 'The heuristic matches identify captured requests worth comparing with session output and host logs.'
    elif routine:
        interpretation = ('The reviewed inputs include routine shell requests and no medium or high rule matches. '
                          'Intent and effects remain unresolved.')
    else:
        interpretation = ('No medium or high rule matches were available. The captured records give limited '
                          'information about the purpose of the input.')
    findings.append(finding('ssh-command-review', 'ssh', 'Recorded SSH command behaviour', classification,
                            'high' if any(e.get('command_risk') == 'High' for e in flagged)
                            else 'medium' if flagged else 'low',
                            interpretation,
                            ('review_ssh', 'corroborate_host') if flagged else ('review_ssh',), sample,
                            {'flagged_inputs': len(flagged), 'routine_inputs': routine,
                             'unclassified_inputs': unclassified, 'unavailable_inputs': missing + withheld}))
    return findings


def web_finding(events, stats, detailed):
    failures = [e for e in events if e['event_type'] == 'web.login.failed']
    accepted = [e for e in events if e.get('evidence_origin') == FUNCTIONAL_ORIGIN and
                e['event_type'] == 'web.login.accepted']
    description = (f"{stats['failed_logins']} failed logins, {stats['usernames']} recorded username values "
                   f"and {stats['source_ips']} recorded source addresses.")
    evidence = accepted[-2:] + failures[-6:] or events[-6:]
    priority = 'low'
    interpretation = 'The recorded authentication outcomes provide a starting point for reviewing login timing.'
    if stats['successful_decoy_logins']:
        description += f" {stats['successful_decoy_logins']} successful decoy logins were recorded."
    signals = {}
    if detailed and failures:
        by_minute = defaultdict(list)
        for event in failures:
            instant = timestamp(event['timestamp'])
            source = address(event['source_ip'])
            if source and math.isfinite(instant):
                by_minute[(source, int(instant // 60))].append(event)
        if by_minute:
            burst = max(by_minute.values(), key=len)
            signals['max_attempts_from_one_address_in_utc_minute'] = len(burst)
            description += f' The largest observed burst was {len(burst)} in one UTC minute from one recorded address.'
            evidence = burst[:4] + evidence
            if len(burst) >= 5:
                priority = 'medium'
                interpretation = 'The observed timing concentration warrants review for repeated login attempts. Automation remains unverified.'
        else:
            description += ' No failed record had both a usable timestamp and source for a minute-burst comparison.'
        names = Counter(e['username'] for e in failures if e.get('username'))
        repeated = [name for name, count in names.most_common(2) if count > 1]
        signals['repeated_username_values'] = sum(count > 1 for count in names.values())
        if repeated:
            examples = [f'{json.dumps(name, ensure_ascii=True)} ({names[name]})' for name in repeated]
            description += ' Repeated username values include ' + ', '.join(examples) + '.'
            repeats = [event for name in repeated
                       for event in [e for e in failures if e.get('username') == name][:2]]
            evidence = evidence[:4] + repeats + evidence[4:]
    return finding('web-failures', 'web', 'Web authentication pattern', description, priority,
                   interpretation,
                   ('review_web',), evidence, signals)


def database_findings(events, stats, database):
    observations = [e for e in events if e['event_type'] in (
        'database.connection', 'database.handshake.response', 'database.handshake.parsed', 'database.auth.rejected')]
    audited = [e for e in events if e.get('evidence_origin') == FUNCTIONAL_ORIGIN and
               (e['event_type'] in ('database.auth.accepted', 'database.auth.rejected') or
                e.get('command_outcome') == 'table_read')]
    description = (f"{stats['connections']} connection records, {stats['handshake_responses']} handshake responses, "
                   f"{stats['parsed_handshakes']} parsed handshakes and {stats['simulated_rejections']} simulated rejections.")
    if audited:
        description += (f" MariaDB audit recorded {stats['successful_decoy_logins']} successful decoy logins, "
                        f"{stats['rejected_decoy_logins']} rejected decoy logins and {stats['table_reads']} table reads.")
    evidence = audited[-4:] + observations[-8:] or events[-4:]
    actions = ['review_database']
    interpretation = 'Use the connection and protocol sequence to distinguish an observed handshake from an unrecorded outcome.'
    coverage = []
    protocol = []
    signals = {}
    if database and database['status'] == 'available':
        counts = database['counts']
        description += (f" Detailed review loaded {counts['groups_analyzed']} of {database['total_groups']} groups, "
                        f"including {counts['parsed_handshakes_loaded']} parsed handshakes.")
        outcomes = counts['outcome_groups']
        signals = {'groups_reviewed': counts['groups_analyzed'],
                   'parsed_handshakes_in_sample': counts['parsed_handshakes_loaded'],
                   'group_outcomes': {key: count for key, count in outcomes.items() if key in OUTCOMES}}
        outcomes_summary = [f'{outcomes[key]} {label}' for key, label in OUTCOME_LABELS.items() if outcomes.get(key)]
        if outcomes_summary:
            description += ' Sampled group outcomes include ' + ', '.join(outcomes_summary) + '.'
        if audited:
            interpretation = 'Use MariaDB audit sequences to distinguish rejected authentication, authenticated access, and reads of synthetic tables.'
        elif outcomes.get('simulated_rejection'):
            interpretation = 'The sample includes clients reaching the simulated authentication rejection stage. The recorded sequence supports protocol interaction only.'
        event_index = {event['source_event_id']: event for event in events}
        evidence = []
        pairs = []
        for group in database['sessions']:
            references = [event_index[row['source_event_id']] for row in group['event_references']
                          if row['source_event_id'] in event_index]
            parsed_id = group['handshake_event_id']
            parsed = next((e for e in references if e['source_event_id'] == parsed_id), None)
            if parsed:
                parsed.update({key: group['handshake'][key] for key in ('username', 'requested_database')
                               if key in group['handshake']})
                evidence.append(parsed)
            paired = [e for e in references if e['event_type'] in ('database.connection', 'database.auth.rejected')]
            if parsed or group['outcome'] == 'simulated_rejection':
                pairs.extend(paired[-2:])
            if 'review_db_protocol' in group['review_actions'] and references:
                protocol.extend([e for e in references if e['event_type'] in (
                    'database.handshake.unsupported', 'database.handshake.malformed',
                    'database.connection.timeout', 'database.connection.error')] or references[-1:])
            if 'review_db_coverage' in group['review_actions'] and references:
                coverage.append(references[-1])
        evidence = audited[-4:] + evidence[:3] + pairs[:3] + evidence[3:] + observations[-8:]
        actions.extend(code for code in database['review_actions'] if code in ACTIONS and
                       code not in ('review_database', 'review_db_protocol', 'review_db_coverage'))
    findings = [finding('database-protocol', 'database', 'Database protocol observations', description, 'low',
                        interpretation, actions, evidence, signals)]
    if database and database['status'] == 'available' and protocol:
        findings.append(finding('database-compatibility', 'database', 'Database protocol exceptions',
                                'The sample includes a malformed or unsupported handshake, a timeout or a connection error.',
                                'low', 'Compare the recorded protocol result with the client’s expected handshake.',
                                ('review_db_protocol',), protocol))
    if database and database['status'] == 'available' and 'review_db_coverage' in database['review_actions']:
        counts = database['counts']
        description = (f"{counts['incomplete_groups']} partial groups, {counts['truncated_groups']} truncated groups "
                       f"and {counts['metadata_unavailable_events']} records with unavailable metadata in the reviewed sample.")
        if database['has_more']:
            description += ' Older groups remain outside the newest 25-group sample.'
        findings.append(finding('database-coverage', 'database', 'Database lifecycle coverage', description, 'low',
                                'Gaps in lifecycle evidence limit the conclusions available for some sessions.',
                                ('review_db_coverage',),
                                coverage or evidence[:2],
                                {key: counts[key] for key in ('incomplete_groups', 'truncated_groups',
                                                              'metadata_unavailable_events')}))
    return findings


def cross_service_finding(events):
    sources = defaultdict(lambda: defaultdict(list))
    for event in events:
        source = address(event['source_ip'])
        if source and event['service'] in SERVICES:
            sources[source][event['service']].append(event)
    overlaps = [services for services in sources.values() if len(services) > 1]
    if not overlaps:
        return None
    strongest = max(overlaps, key=lambda groups: (len(groups), sum(map(len, groups.values()))))
    examples = [row for group in strongest.values() for row in group[-2:]]
    return finding('source-overlap', 'cross-service', 'Recorded addresses shared across services',
                   f'{len(overlaps)} recorded address values appear in more than one service. '
                   'The cited examples show activity under one shared recorded address.',
                   'low', 'The overlap supports comparing the cited service records. Shared network infrastructure can produce the same pattern.',
                   ('verify_ingress',), examples, {'addresses_seen_in_multiple_services': len(overlaps)})


def recommendations(findings):
    result = {}
    for item in findings:
        for code in item.pop('actions'):
            kind, title = CATALOGUE[code]
            action = result.setdefault(code, {'id': code, 'kind': kind, 'title': title,
                                             'reason': ACTION_TEXT[code], 'priority': item['priority'],
                                             'why': ACTION_REASONS[code], 'finding_ids': []})
            action['finding_ids'].append(item['id'])
    return sorted(result.values(), key=lambda action: PRIORITIES[action['priority']])


def report_for(snapshot, events, database, detailed):
    reviewed = [event for event in events if event.get('evidence_origin') != DEMO_ORIGIN]
    by_service = {service: [event for event in reviewed if event['service'] == service] for service in SERVICES}
    reviewed_summary = summarize(reviewed, by_service)
    stats = reviewed_summary['services']
    demo_count = len(events) - len(reviewed)
    summary = reviewed_summary
    if demo_count:
        all_services = {service: [event for event in events if event['service'] == service] for service in SERVICES}
        summary = summarize(events, all_services)
        summary['demo_event_count'] = demo_count
        summary['services'] = {service: dict(stats[service], events=len(all_services[service]),
                                            demo_events=len(all_services[service]) - len(by_service[service]))
                               for service in SERVICES}
    findings = []
    if by_service['ssh']:
        findings.extend(ssh_findings(by_service['ssh'], stats['ssh'], detailed))
    if by_service['web']:
        findings.append(web_finding(by_service['web'], stats['web'], detailed))
    if by_service['database']:
        findings.extend(database_findings(by_service['database'], stats['database'], database))
    if detailed and (overlap := cross_service_finding(reviewed)):
        findings.append(overlap)
    clarify_findings(findings, by_service)
    findings.sort(key=lambda item: PRIORITIES[item['priority']])

    detail_status = 'completed' if detailed else 'ready'
    detail_message = ('Detailed evidence reviewed. Citations show selected examples.' if detailed
                      else 'Run Overall Analysis to review session, timing and protocol patterns.')
    limitations = LIMITATIONS[:]
    if demo_count:
        limitations.append(f'Stored event totals include {demo_count} local demo preview events. '
                           'Findings, service behavior metrics and recommendations use the other records.')
    if database and database['status'] != 'available':
        detail_status = 'unavailable'
        detail_message = 'Database session detail could not be read. Verified totals and available SSH and Web findings remain visible.'
        limitations.append('Database group outcomes are unavailable for this run.')
    elif database:
        group_scope = 'newest 25 non-demo groups' if demo_count else 'newest 25 groups'
        limitations.append(f'Database lifecycle outcomes describe at most the {group_scope}. Event totals cover the full snapshot.')
    unavailable_times = sum(not math.isfinite(timestamp(e['timestamp'])) for e in events)
    if unavailable_times:
        limitations.append(f'{unavailable_times} records lacked a usable timestamp for chronological comparisons.')
    unavailable_metadata = sum(e.get('metadata_status') == 'unavailable' for e in events)
    if unavailable_metadata:
        limitations.append(f'{unavailable_metadata} records had unreadable metadata in the reviewed scope.')

    return {'snapshot_id': snapshot, 'read_at': datetime.now(timezone.utc).isoformat(), 'cached': False,
            'summary': summary, 'scope': report_scope(events, reviewed),
            'findings': findings, 'recommendations': recommendations(findings),
            'detail': {'status': detail_status, 'message': detail_message,
                       'metadata_unavailable_events': unavailable_metadata,
                       'timestamps_unavailable_events': unavailable_times},
            'analysis': {'status': 'ready', 'message': 'Verified evidence is ready.', 'interpretations': []},
            'limitations': limitations}


def model_timeout():
    try:
        return max(1, min(90, int(os.getenv('HONEYHIVE_OVERALL_AI_TIMEOUT', '90'))))
    except ValueError:
        return 90


def model_choice(report, logger, timeout=None, *, diagnostics=None):
    """Let the model choose an evidence-backed review emphasis from a closed set."""
    started = time.monotonic()
    choices = {item['id']: item for item in report['findings'] if item['evidence']}
    if not choices:
        return {'status': 'not_needed', 'message': 'No cited findings needed AI interpretation.', 'interpretations': []}
    if os.getenv('HONEYHIVE_OVERALL_AI_ENABLED', '1') == '0':
        return unavailable('AI interpretation is disabled.', 'disabled')
    if report['detail']['status'] == 'unavailable':
        return unavailable('AI interpretation was skipped because detailed evidence was unavailable.', 'evidence_unavailable')

    # No stored strings, identifiers, command text or user names go into this request.
    action_by_finding = {}
    for action in report['recommendations']:
        for identifier in action['finding_ids']:
            action_by_finding.setdefault(identifier, action)
    service_context = {}
    for service, values in report['summary']['services'].items():
        service_context[service] = {key: value for key, value in values.items() if key != 'demo_events'}
        service_context[service]['events'] -= values.get('demo_events', 0)
    context = {
        'services': service_context,
        # The model selects a focus; full verified prose is attached only after selection.
        # Repeating explanations and action text increases local-model prefill work.
        'choices': {key: {'priority': item['priority'], 'title': item['title'], 'signals': item['signals']}
                    for key, item in choices.items()},
    }
    prompt = json.dumps(context, separators=(',', ':'))
    configured_timeout = model_timeout()
    read_timeout = min(configured_timeout, timeout) if timeout is not None else configured_timeout
    request_body = {
        'model': MODEL, 'stream': False, 'keep_alive': '5m',
        'options': {'temperature': 0, 'num_ctx': 2048, 'num_predict': 48, 'num_gpu': 0},
        'format': {'type': 'object', 'properties': {'choice': {'type': 'string', 'enum': list(choices)}},
                   'required': ['choice'], 'additionalProperties': False},
        'messages': [
            {'role': 'system', 'content': 'Choose the most relevant review focus from these verified options. Return only the JSON choice.'},
            {'role': 'user', 'content': prompt},
        ],
    }
    timing = {
        'prompt_build_ms': round((time.monotonic() - started) * 1000, 3),
        'prompt_bytes': sum(len(message['content'].encode('utf-8')) for message in request_body['messages']),
        'connect_timeout_seconds': 5,
        'read_timeout_seconds': read_timeout,
    }
    reason = 'invalid_response'
    response_started = None
    transport_started = time.monotonic()
    try:
        response = requests.post(OLLAMA_URL, timeout=(5, read_timeout), json=request_body)
        response_started = time.monotonic()
        response.raise_for_status()
        raw = response.json()
        if isinstance(raw, dict):
            for source, name in (('prompt_eval_count', 'prompt_tokens'), ('eval_count', 'response_tokens'),
                                 ('total_duration', 'ollama_total_ms'), ('load_duration', 'ollama_model_load_ms'),
                                 ('prompt_eval_duration', 'ollama_prompt_eval_ms'),
                                 ('eval_duration', 'ollama_generation_ms')):
                value = raw.get(source)
                if type(value) is int and 0 <= value <= 2 ** 63 - 1:
                    timing[name] = round(value / 1_000_000, 3) if name.endswith('_ms') else value
            if raw.get('done_reason') == 'length':
                reason = 'truncated'
            else:
                message = raw.get('message')
                content = message.get('content') if isinstance(message, dict) and not message.get('tool_calls') else None
                if raw.get('done') is True and isinstance(content, str) and len(content) <= 256:
                    selected = json.loads(content)
                    if isinstance(selected, dict) and set(selected) == {'choice'} and isinstance(selected['choice'], str):
                        item = choices.get(selected['choice'])
                        if item:
                            reason = 'completed'
                            action = action_by_finding[item['id']]
                            return {'status': 'completed', 'model': MODEL, 'model_attempted': True,
                                    'message': 'AI selected a review focus from verified findings.',
                                    'interpretations': [{'finding_id': item['id'], 'title': item['title'],
                                                         'text': item['interpretation'],
                                                         'recommendation_id': action['id'],
                                                         'action_context': action['why']}]}
    except requests.Timeout as error:
        reason = 'timeout'
        if isinstance(error, requests.ConnectTimeout):
            timing['timeout_phase'] = 'connect'
        elif isinstance(error, requests.ReadTimeout):
            timing['timeout_phase'] = 'read'
    except requests.ConnectionError:
        reason = 'connection_failed'
    except requests.HTTPError:
        reason = 'http_error'
    except (ValueError, TypeError, RecursionError):
        reason = 'invalid_response'
    except requests.RequestException:
        reason = 'transport_error'
    finally:
        finished = time.monotonic()
        transport_finished = response_started if response_started is not None else finished
        timing['transport_ms'] = round((transport_finished - transport_started) * 1000, 3)
        if response_started is not None:
            timing['response_parse_ms'] = round((finished - response_started) * 1000, 3)
        if 'ollama_total_ms' in timing:
            timing['transport_overhead_estimate_ms'] = round(max(0, timing['transport_ms'] - timing['ollama_total_ms']), 3)
        timing['model_outcome'] = reason
        if diagnostics is None:
            log = logger.warning if reason != 'completed' else logger.info
            log('Overall analysis Ollama model=%s diagnostic %s', MODEL,
                json.dumps(timing, sort_keys=True, separators=(',', ':')))
        else:
            diagnostics.update(timing)
    return unavailable({'timeout': 'The local AI timed out.',
                        'connection_failed': 'The local AI could not be reached.',
                        'truncated': 'The local AI response was incomplete.'}.get(
                            reason, 'The local AI did not return a usable interpretation.'), reason, True)


def unavailable(message, fallback_reason=None, model_attempted=False):
    return {'status': 'unavailable', 'message': message + ' Verified evidence remains available.', 'interpretations': [],
            'model': MODEL, 'model_attempted': model_attempted, 'fallback_reason': fallback_reason or 'unavailable'}


def analysis_provenance(report, analysis):
    status = analysis['status']
    mode = {'completed': 'live_ollama', 'unavailable': 'local_fallback'}.get(status, 'deterministic')
    return {'mode': mode, 'model': analysis.get('model'), 'model_version': analysis.get('model_version'),
            'model_attempted': analysis.get('model_attempted', False), 'response_id': uuid4().hex,
            'generated_at': datetime.now(timezone.utc).isoformat(), 'evidence_at': report['summary']['last_seen'],
            'evidence_read_at': report['read_at'], 'evidence_snapshot_id': report['snapshot_id'],
            'cache_age_seconds': None, 'fallback_reason': analysis.get('fallback_reason')}


def report_coverage(snapshot, events, current_index, read_at, assessed_report=None, assessed_index=None):
    latest = max((event for event in events if math.isfinite(timestamp(event['timestamp']))),
                 key=recorded_order, default=None)
    coverage = {'status': 'awaiting_analysis', 'snapshot_id': snapshot, 'read_at': read_at,
                'current_events': len(events), 'current_evidence_at': latest['timestamp'] if latest else None,
                'assessed_events': None, 'latest_assessed_event_at': None,
                'unassessed_events': None, 'newer_unassessed_events': None}
    if assessed_report is None:
        return coverage
    assessed = assessed_report['summary']
    changed = snapshot != assessed_report['snapshot_id']
    unassessed = [event for event in events
                  if assessed_index.get(event['source_event_id']) != current_index[event['source_event_id']]] if changed else []
    boundary = timestamp(assessed['last_seen'])
    coverage.update(status='stale' if changed else 'current', assessed_events=assessed['total_events'],
                    latest_assessed_event_at=assessed['last_seen'], unassessed_events=len(unassessed),
                    newer_unassessed_events=sum(timestamp(event['timestamp']) > boundary for event in unassessed)
                    if math.isfinite(boundary) else None)
    return coverage


def register_overall_analysis(app, investigation_lock, database_file=DATABASE_FILE):
    cache = None
    logger = app.logger.getChild('overall_analysis')
    logger.setLevel(logging.INFO)

    @app.route('/api/overall-analysis', methods=['GET', 'POST'])
    def overall_analysis():
        if request.method != 'POST':
            return respond()
        reason = rejected_origin(request)
        if reason:
            return error(reason, 403)
        if request.content_length and request.content_length > 2048:
            return error('Request too large.', 413)
        if not request.is_json:
            return error('Send analysis options as JSON.', 415)
        raw = request.stream.read(2049)
        if len(raw) > 2048:
            return error('Request too large.', 413)
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            return error('Send valid analysis options.', 400)
        if (not isinstance(body, dict) or set(body) - {'snapshot_id', 'detailed', 'force'} or
                any(type(body.get(key, False)) is not bool for key in ('detailed', 'force')) or
                ('snapshot_id' in body and (not isinstance(body['snapshot_id'], str) or
                                            not re.fullmatch(r'[0-9a-f]{64}', body['snapshot_id'])))):
            return error('Send valid analysis options.', 400)
        if not investigation_lock.acquire(blocking=False):
            return error('Another AI investigation is running. The verified report remains available.', 409)
        try:
            return respond(run=True, detailed=body.get('detailed', True), force=body.get('force', False),
                           expected_snapshot=body.get('snapshot_id'))
        finally:
            investigation_lock.release()

    def error(message, code):
        return jsonify({'error': message}), code, {'Cache-Control': 'no-store'}

    def respond(run=False, detailed=False, force=False, expected_snapshot=None):
        nonlocal cache
        existing = cache
        eligible = existing and not force and (
            not run or ((existing[1] or not detailed) and existing[2]['analysis']['status'] != 'unavailable'))
        index = {}
        try:
            snapshot, events, database = collect(database_file, detailed, logger,
                                                  existing[0] if eligible else None, expected_snapshot,
                                                  snapshot_index=index)
        except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError) as failure:
            logger.warning('Overall analysis evidence unavailable (%s)', type(failure).__name__)
            return error('Verified evidence could not be read. Refresh to retry.', 503)
        if expected_snapshot and expected_snapshot != snapshot:
            return error('Evidence changed since the report loaded. Select Refresh Evidence and run analysis again.', 409)
        if eligible and (existing[0] == snapshot or not run and existing[1]):
            previous = existing[2]
            provenance = previous['provenance']
            read_at = datetime.now(timezone.utc)
            age = max(0, int((read_at - datetime.fromisoformat(provenance['generated_at'])).total_seconds()))
            cached = {**provenance, 'mode': 'cached', 'original_mode': provenance['mode'], 'cache_age_seconds': age}
            coverage = report_coverage(snapshot, events, index, read_at.isoformat(),
                                       previous if existing[1] else None, existing[3])
            return jsonify(dict(previous, snapshot_id=snapshot, read_at=read_at.isoformat(), cached=True,
                                provenance=cached, coverage=coverage)), 200, {'Cache-Control': 'no-store'}
        try:
            report = report_for(snapshot, events, database, detailed)
        except (ValueError, TypeError, KeyError, RuntimeError) as failure:
            if not detailed:
                return error('Verified evidence could not be summarized. Refresh to retry.', 503)
            logger.warning('Overall analysis detail failed (%s)', type(failure).__name__)
            report = report_for(snapshot, events, None, False)
            report['detail'] = {'status': 'unavailable', 'message':
                                'The detailed review could not be completed. Verified totals remain available.'}
            report['limitations'].append('The deeper review did not complete for this snapshot.')
        if run:
            report['analysis'] = model_choice(report, logger)
        report['provenance'] = analysis_provenance(report, report['analysis'])
        report['coverage'] = report_coverage(snapshot, events, index, report['read_at'],
                                             report if run and detailed else None, index)
        if run:
            preserve = existing and existing[0] == snapshot and (
                (existing[1] and not detailed) or
                (existing[2]['detail']['status'] == 'completed' and report['detail']['status'] == 'unavailable') or
                (existing[2]['analysis']['status'] == 'completed' and report['analysis']['status'] == 'unavailable'
                 and (existing[1] or not detailed)))
            if not preserve:
                cache = snapshot, detailed, report, index
        return jsonify(report), 200, {'Cache-Control': 'no-store'}
