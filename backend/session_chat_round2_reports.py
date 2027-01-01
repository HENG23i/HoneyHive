"""Evidence-driven session recommendations and recent Database protocol activity."""
from datetime import datetime, timezone
from math import isfinite

if __package__:
    from .database_sessions import timestamp
    from .session_chat_evidence import KIND, MAX_JSON, REF, SELECT, assessment, connection
    from .session_chat_source import MAX_HOURS, SERVICE_NAMES, _criteria, _item, _project_examples, canonical_address
else:
    from database_sessions import timestamp
    from session_chat_evidence import KIND, MAX_JSON, REF, SELECT, assessment, connection
    from session_chat_source import MAX_HOURS, SERVICE_NAMES, _criteria, _item, _project_examples, canonical_address


MAX_RECOMMENDATIONS = 6
PREVENTION = 'Preventive hardening'
RESPONSE = 'Incident response'
DATABASE_LABELS = {
    'database.connection': 'Database connection opened',
    'database.greeting.sent': 'Simulated MySQL greeting sent',
    'database.handshake.response': 'Client handshake response recorded',
    'database.handshake.parsed': 'Client handshake parsed',
    'database.handshake.malformed': 'Malformed handshake recorded',
    'database.handshake.unsupported': 'Unsupported handshake recorded',
    'database.auth.rejected': 'Simulated authentication rejected',
}


def _of_type(events, *types):
    return [event for event in events if event['event_type'] in types]


def _ssh_actions(events):
    connections = _of_type(events, 'cowrie.session.connect')
    accepted = _of_type(events, 'cowrie.login.success')
    failed = _of_type(events, 'cowrie.login.failed')
    commands = _of_type(events, 'cowrie.command.input')
    flagged = [event for event in commands if event.get('command_risk') in ('High', 'Critical')]
    closures = _of_type(events, 'cowrie.session.closed', 'cowrie.log.closed')
    actions = []
    if accepted:
        actions.append((PREVENTION, _item(
            'Verify that management SSH and Cowrie are separate and that Cowrie cannot reach production systems. '
            'Evidence: Cowrie accepted a simulated login, so containment is the relevant preventive control.', accepted)))
    if commands:
        reason = ('The command rules flagged the cited inputs for review.' if flagged else
                  'The cited records show shell input and any recorded closure. Use session output to verify effects.')
        actions.append((RESPONSE, _item(
            'Preserve the Cowrie transcript and check its output and outbound connection logs at the recorded times. '
            f'Evidence: {reason}', flagged or commands[:4] + closures[-1:])))
    if connections:
        actions.append((RESPONSE, _item(
            'Match the recorded source and connection time to authorized tests and trusted ingress logs before escalating. '
            'Evidence: the connection record provides a source and time for that comparison.', connections)))
    if failed:
        actions.append((PREVENTION, _item(
            'Track repeated failed logins by recorded source and time before setting an alert threshold. '
            'Evidence: these failed logins are a starting point for establishing the lab baseline.', failed)))
    return actions


def _other_service_actions(events, service):
    if service == 'web':
        failed = _of_type(events, 'web.login.failed')
        if not failed:
            return []
        return [(RESPONSE, _item('Correlate the attempted username and timestamp with trusted ingress and test records. '
                                 'Evidence: the cited Web attempt recorded a failed login.', failed)),
                (PREVENTION, _item('Track repeated failures by recorded source and username before setting an alert threshold. '
                                   'Evidence: the cited failure can be compared with other attempts over time.', failed))]
    connections = _of_type(events, 'database.connection')
    handshakes = [event for event in events if event['event_type'] in DATABASE_LABELS
                  and event['event_type'].startswith('database.handshake.')]
    rejections = _of_type(events, 'database.auth.rejected')
    actions = []
    if connections:
        actions.append((PREVENTION, _item('Verify that only the intended networks can reach the database decoy and that production '
                                         'databases are isolated. Evidence: the cited record shows a connection reached the decoy.', connections)))
    if handshakes:
        actions.append((RESPONSE, _item('Compare the handshake times and available client details with approved MySQL tests and ingress logs. '
                                       'Evidence: the cited handshake records describe what the observer received.', handshakes)))
    if rejections:
        actions.append((RESPONSE, _item('Check actual database audit logs if you suspect unauthorized access. '
                                       'Evidence: the cited event records a rejection by the simulation.', rejections)))
    return actions


def session_security_recommendations(evidence, count=3, select=False):
    """Prioritize distinct actions that are supported by the exact selection."""
    if type(count) is not int or not 1 <= count <= MAX_RECOMMENDATIONS:
        raise ValueError(f'Choose between 1 and {MAX_RECOMMENDATIONS} recommendations.')
    scope = evidence['scope']
    events = evidence['events']
    service = scope['service']
    actions = _ssh_actions(events) if service == 'ssh' else _other_service_actions(events, service)
    grouped = {}
    for group, item in actions[:count]:
        grouped.setdefault(group, []).append(item)
    returned = min(len(actions), count)
    kind = 'session' if scope['kind'] == 'session' else 'attempt' if service == 'web' else 'observation'
    summary = (f"{SERVICE_NAMES[service]} {kind} {scope['reference']} · {evidence['total_events']} stored events. "
               f"{returned} evidence-backed {'action' if returned == 1 else 'actions'} from this selection.")
    notes = []
    if returned < count:
        notes.append(f'The loaded evidence supports {returned} of the {count} requested actions.')
    if evidence.get('truncated') or evidence.get('metadata_unavailable'):
        notes.append('The recommendations use the available portion of this selection.')
    report = {'context': scope, 'evidence': evidence, 'ai_status': 'evidence_based', 'label': 'Evidence-based recommendations',
              'answer': _item(summary), 'sections': [{'title': title, 'items': items} for title, items in grouped.items()],
              'note': ' '.join(notes)}
    if select:
        report['selected_session'] = {'evidence': evidence, 'assessment': assessment(evidence)}
    return report


def _database_time(value):
    instant = timestamp(value)
    return instant if isfinite(instant) else None


def _utc(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace('+00:00', 'Z') if value is not None else None


def _database_event_item(event):
    kind = event['event_type']
    label = DATABASE_LABELS.get(kind, kind)
    if kind == 'database.handshake.parsed':
        for key, title in (('username', 'recorded username'), ('requested_database', 'requested database'), ('auth_plugin', 'client plugin')):
            if event.get(key):
                label += f" · {title} {event[key]!r}"
    if event.get('source_ip'):
        label += f" · recorded source {event['source_ip']}"
    return _item(f"{event.get('timestamp') or 'Time unavailable'} · {label}\nEvent ID {event['source_event_id']}", [event])


def latest_database_activity(database_file, limit=12, hours=None, source_ip=None):
    """Read recent Database connection and negotiation observations without prior scope."""
    if type(limit) is not int or not 1 <= limit <= 24:
        raise ValueError('Choose between 1 and 24 recent Database records.')
    if hours is not None and (type(hours) is not int or not 1 <= hours <= MAX_HOURS):
        raise ValueError(f'Choose a time window between 1 and {MAX_HOURS:,} hours.')
    if source_ip is not None:
        source_ip = canonical_address(source_ip)
        if source_ip is None:
            raise ValueError('Enter a single IPv4 or IPv6 address.')
    context = {'kind': 'source' if source_ip else 'system', 'hours': hours, 'service': 'database'}
    if source_ip:
        context['source_ip'] = source_ip
    where, params = _criteria(source_ip, hours, 'database')
    where += " AND (event_type IN ('database.connection', 'database.greeting.sent', 'database.auth.rejected') OR event_type LIKE 'database.handshake.%')"
    with connection(database_file) as db:
        db.create_function('hh_chat_ip', 1, canonical_address, deterministic=True)
        db.create_function('hh_database_time', 1, _database_time, deterministic=True)
        coverage = db.execute(f'''SELECT COUNT(*) AS total,
            MIN(hh_database_time(timestamp)) AS first, MAX(hh_database_time(timestamp)) AS last
            FROM honeypot_events WHERE {where}''', params).fetchone()
        def recent(extra_condition, row_limit):
            return db.execute(f'''SELECT {SELECT}, {KIND} AS selection_kind, {REF} AS selection_reference,
                hh_database_time(timestamp) AS sort_time FROM honeypot_events
                WHERE {where} AND source_event_id IS NOT NULL AND source_event_id != '' {extra_condition}
                ORDER BY sort_time DESC, source_event_id DESC LIMIT ?''', (MAX_JSON, *params, row_limit)).fetchall()

        rows = recent('', limit)
        if limit >= 2 and rows:
            # Preserve one example of each requested activity type before filling with the latest rows.
            connection_row = next((row for row in rows if row['event_type'] == 'database.connection'), None)
            handshake_row = next((row for row in rows if row['event_type'].startswith('database.handshake.')), None)
            examples = ([connection_row] if connection_row else recent("AND event_type = 'database.connection'", 1))
            examples += ([handshake_row] if handshake_row else recent("AND event_type LIKE 'database.handshake.%'", 1))
            rows = list({row['source_event_id']: row for row in examples + rows}.values())[:limit]

    events = _project_examples(rows)
    total = coverage['total']
    evidence = {'scope': context, 'events': events, 'total_events': total, 'loaded_events': len(events),
                'first_seen': _utc(coverage['first']), 'last_seen': _utc(coverage['last']), 'truncated': len(events) < total,
                'metadata_unavailable': sum(event['metadata_status'] != 'available' for event in events)}
    scope_text = f' for recorded address {source_ip}' if source_ip else ''
    scope_text += f' in the last {hours:,} hours' if hours else ' in the available logs'
    answer = (f'Showing {len(events):,} of {total:,} stored Database connection, handshake and simulated authentication records{scope_text}.'
              if total else f'No stored Database connection, handshake or simulated authentication records matched{scope_text}.')
    note = ('The observer records protocol activity and simulated outcomes. Handshakes and rejection events cannot establish '
            'successful authentication, password validity, SQL execution or data access.')
    if len(events) < total and limit >= 2:
        note += ' The sample includes the latest recorded connection and handshake when available.'
    return {'context': context, 'evidence': evidence, 'ai_status': 'evidence_based', 'answer': _item(answer),
            'sections': [{'title': 'Latest Database connection and handshake activity',
                          'items': [_database_event_item(event) for event in events]}] if events else [], 'note': note}
