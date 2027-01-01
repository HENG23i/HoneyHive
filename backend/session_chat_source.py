"""Read-only HoneyHive activity summaries with examples from the selected scope."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

if __package__:
    from .evidence_redaction import valid_evidence_reference
    from .session_chat_evidence import KIND, MAX_JSON, REF, SELECT, connection, project
else:
    from evidence_redaction import valid_evidence_reference
    from session_chat_evidence import KIND, MAX_JSON, REF, SELECT, connection, project


MAX_HOURS = 365 * 24
MAX_EXAMPLES = 24
SERVICE_NAMES = {'ssh': 'SSH', 'web': 'Web', 'database': 'Database'}
FOCUSES = {'overview', 'brute', 'commands', 'usernames', 'outcome', 'timeline', 'intent', 'next'}
COMMAND = 'cowrie.command.input'
LOGIN_FAILURE = {
    'ssh': 'cowrie.login.failed',
    'web': 'web.login.failed',
    'database': 'database.auth.rejected',
}
METRICS = {
    'ssh_connections': 'cowrie.session.connect',
    'ssh_failed': LOGIN_FAILURE['ssh'],
    'ssh_accepted': 'cowrie.login.success',
    'ssh_commands': COMMAND,
    'web_failed': LOGIN_FAILURE['web'],
    'database_connections': 'database.connection',
    'database_parsed': 'database.handshake.parsed',
    'database_rejected': LOGIN_FAILURE['database'],
}
EVENT_LABELS = {
    'cowrie.session.connect': 'SSH connection opened',
    'cowrie.session.closed': 'SSH connection closed',
    'cowrie.login.success': 'Simulated SSH login accepted',
    'cowrie.login.failed': 'SSH login failed',
    COMMAND: 'SSH command input captured',
    'web.login.failed': 'Web login failed',
    'database.connection': 'Database connection opened',
    'database.handshake.parsed': 'Database handshake parsed',
    'database.auth.rejected': 'Database login rejected by simulation',
    'database.connection.closed': 'Database connection closed',
}
USERNAME_EVENTS = ('cowrie.login.failed', 'cowrie.login.success', 'web.login.failed', 'database.handshake.parsed')
OUTCOME_EVENTS = (*LOGIN_FAILURE.values(), 'cowrie.login.success', 'database.connection.closed')
INSPECTION_INPUTS = {'pwd', 'whoami', 'id', 'ls', 'ls -a', 'ls -l', 'uname', 'uname -a'}
COUNTS = ', '.join(f"COUNT(CASE WHEN event_type = '{event_type}' THEN 1 END) AS {name}"
                   for name, event_type in METRICS.items())
EXAMPLE_COLUMNS = f'{SELECT}, {KIND} AS selection_kind, {REF} AS selection_reference, julianday(timestamp) AS sort_time'
EXAMPLE_ORDER = 'julianday(timestamp) DESC, source_event_id DESC'
BUCKET = "CAST(strftime('%s', timestamp) AS INTEGER) / 300"


def canonical_address(value):
    """Return the normalized literal, or None for missing or invalid input."""
    if not isinstance(value, str) or len(value) > 64 or '%' in value:
        return None
    try:
        return ip_address(value.strip()).compressed
    except ValueError:
        return None


def _criteria(source_ip, hours, service):
    conditions = ["service IN ('ssh','web','database')"]
    params = []
    if source_ip is not None:
        # IPv6 logs can use equivalent expanded, compressed, or uppercase spellings.
        conditions.append('hh_chat_ip(source_ip) = ?' if ':' in source_ip else 'source_ip = ?')
        params.append(source_ip)
    if service is not None:
        conditions.append('service = ?')
        params.append(service)
    if hours is not None:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=hours)
        conditions.append('julianday(timestamp) BETWEEN julianday(?) AND julianday(?)')
        params.extend((start.isoformat(), end.isoformat()))
    return ' AND '.join(conditions), tuple(params)


def _counts(db, where, params):
    rows = db.execute(f"""
        SELECT service, COUNT(*) AS total, {COUNTS},
               COUNT(*) - COUNT(julianday(timestamp)) AS undated,
               strftime('%Y-%m-%dT%H:%M:%fZ', MIN(julianday(timestamp))) AS first_seen,
               strftime('%Y-%m-%dT%H:%M:%fZ', MAX(julianday(timestamp))) AS last_seen
        FROM honeypot_events WHERE {where} GROUP BY service
    """, params)
    return {row['service']: dict(row) for row in rows}


def _recent(db, where, params, limit):
    return db.execute(f"""
        SELECT {EXAMPLE_COLUMNS} FROM honeypot_events
        WHERE {where} AND source_event_id IS NOT NULL AND source_event_id != ''
        ORDER BY {EXAMPLE_ORDER} LIMIT ?
    """, (MAX_JSON, *params, limit)).fetchall()


def _balanced_examples(db, where, params):
    tracked = ','.join(f"'{event_type}'" for event_type in METRICS.values())
    # Keep recent examples for the different services and relevant event types.
    # Rank references only so large stored JSON is read solely for returned rows.
    return db.execute(f"""
        WITH ranked AS (
            SELECT source_event_id, julianday(timestamp) AS seen,
                   ROW_NUMBER() OVER (
                       PARTITION BY service, CASE WHEN event_type IN ({tracked}) THEN event_type ELSE '' END
                       ORDER BY {EXAMPLE_ORDER}
                   ) AS place
            FROM honeypot_events WHERE {where} AND source_event_id IS NOT NULL AND source_event_id != ''
        ), examples AS (
            SELECT source_event_id FROM ranked ORDER BY place, seen DESC, source_event_id DESC LIMIT ?
        )
        SELECT {EXAMPLE_COLUMNS} FROM honeypot_events
        WHERE source_event_id IN (SELECT source_event_id FROM examples)
    """, (*params, MAX_EXAMPLES, MAX_JSON)).fetchall()


def _with_types(where, params, types):
    values = ','.join('?' for _ in types)
    return f'{where} AND event_type IN ({values})', (*params, *types)


def _failure_condition(where):
    choices = ' OR '.join(f"(service = '{service}' AND event_type = '{event_type}')"
                          for service, event_type in LOGIN_FAILURE.items())
    return f'{where} AND ({choices})'


def _burst_examples(db, where, params):
    failures = _failure_condition(where)
    bursts = db.execute(f"""
        WITH windows AS (
            SELECT service, hh_chat_ip(source_ip) AS address, {BUCKET} AS bucket, COUNT(*) AS total
            FROM honeypot_events
            WHERE {failures} AND julianday(timestamp) IS NOT NULL AND hh_chat_ip(source_ip) IS NOT NULL
            GROUP BY service, address, bucket
        ), ranked AS (
            SELECT *, ROW_NUMBER() OVER (PARTITION BY service ORDER BY total DESC, bucket DESC, address) AS place
            FROM windows
        )
        SELECT *, strftime('%Y-%m-%dT%H:%M:%SZ', bucket * 300, 'unixepoch') AS started
        FROM ranked WHERE place = 1
    """, params).fetchall()
    examples = {}
    peaks = []
    for burst in bursts:
        service = burst['service']
        rows = _recent(db, f'{failures} AND service = ? AND hh_chat_ip(source_ip) = ? AND {BUCKET} = ?',
                       (*params, service, burst['address'], burst['bucket']), 3)
        examples.update((row['source_event_id'], row) for row in rows)
        peaks.append(dict(burst, refs=[row['source_event_id'] for row in rows]))
    for row in _recent(db, failures, params, MAX_EXAMPLES):
        if len(examples) >= MAX_EXAMPLES:
            break
        examples.setdefault(row['source_event_id'], row)
    return list(examples.values()), peaks


def _project_examples(rows):
    rows = sorted(rows, key=lambda row: (row['sort_time'] is None, row['sort_time'] or 0, row['source_event_id']))
    events = []
    for row in rows:
        event = project(row)
        event['citation'] = f'E{len(events) + 1}'
        ref = row['selection_reference']
        address = row['source_ip'] or ''
        if valid_evidence_reference(ref) and (not address or canonical_address(address) is not None):
            event['selection'] = dict(service=row['service'], kind=row['selection_kind'], reference=ref, source_ip=address)
        events.append(event)
    return events


def _item(text, events=()):
    return {'text': text, 'citations': [event['citation'] for event in events][:6]}


def _quantity(count, singular, plural=None):
    return f'{count:,} {singular if count == 1 else plural or singular + "s"}'


def _service_sections(counts, events, service):
    sections = []
    for name, label in SERVICE_NAMES.items():
        if service is not None and name != service:
            continue
        count = counts.get(name)
        if count is None:
            sections.append({'title': label, 'items': [_item('No matching events.')]})
            continue
        if name == 'ssh':
            descriptions = [_quantity(count['ssh_connections'], 'connection record'),
                            _quantity(count['ssh_failed'], 'failed login record'),
                            _quantity(count['ssh_accepted'], 'simulated login acceptance'),
                            _quantity(count['ssh_commands'], 'captured command input')]
        elif name == 'web':
            descriptions = [_quantity(count['web_failed'], 'failed Web login record')]
        else:
            descriptions = [_quantity(count['database_connections'], 'connection record'),
                            _quantity(count['database_parsed'], 'parsed handshake'),
                            _quantity(count['database_rejected'], 'simulated login rejection')]
        service_events = [event for event in events if event['service'] == name]
        relevant = {event['event_type']: event for event in service_events if event['event_type'] in METRICS.values()}
        text = f"{_quantity(count['total'], 'event')} recorded, including {', '.join(descriptions)}."
        sections.append({'title': label, 'items': [_item(text, relevant.values() if relevant else service_events)]})
    return sections


def _examples(events, service, *kinds):
    return [event for event in events if event['service'] == service and event['event_type'] in kinds]


def _intent_details(counts, events, source_ip):
    items = []
    for service, metric in (('ssh', 'ssh_failed'), ('web', 'web_failed')):
        failures = counts.get(service, {}).get(metric, 0)
        if failures:
            label = SERVICE_NAMES[service]
            text = f'HoneyHive recorded {_quantity(failures, f"failed {label} login")}, showing attempted authentication.'
            if failures > 1 and source_ip is not None:
                text += ' Multiple failures from this address could reflect credential checking, authorized testing or a client configuration problem.'
            items.append(_item(text, _examples(events, service, LOGIN_FAILURE[service])))

    commands = counts.get('ssh', {}).get('ssh_commands', 0)
    if commands:
        inputs = _examples(events, 'ssh', COMMAND)
        inspection = [event for event in inputs if event.get('command', '').strip() in INSPECTION_INPUTS
                      or event.get('command_category') in ('System Enumeration', 'Account Enumeration')]
        if inspection:
            text = 'Some sampled SSH command inputs are consistent with inspecting the simulated account or environment. Their effects and the operator’s purpose are uncertain.'
        else:
            text = 'Captured SSH command input shows interaction with the simulated environment. The records do not establish what the operator intended or what the input accomplished.'
        items.append(_item(text, inspection or inputs))
    elif counts.get('ssh', {}).get('ssh_accepted', 0):
        items.append(_item('A simulated SSH login acceptance shows the client reached the honeypot environment. Its purpose remains uncertain.',
                           _examples(events, 'ssh', 'cowrie.login.success')))

    database = counts.get('database', {})
    if database.get('database_parsed', 0):
        items.append(_item('A parsed Database handshake shows that a client tried to negotiate a connection. This could reflect routine probing or testing, and provides no evidence of SQL execution.',
                           _examples(events, 'database', 'database.handshake.parsed')))
    if not items:
        return _item('The records establish contact or activity, with too little evidence to infer a purpose.', events), []
    answer = _item('The recorded activity supports the possibilities below. An individual identity or motive cannot be established from it.')
    return answer, [{'title': 'What the activity could mean', 'items': items}]


def _next_details(counts, events, source_ip):
    items = []
    if source_ip is not None:
        items.append(_item('Match the event times and recorded address against trusted host, firewall or reverse-proxy logs before identifying a client.', events[:2]))
    ssh = counts.get('ssh', {})
    if ssh.get('ssh_accepted') or ssh.get('ssh_commands'):
        items.append(_item('Open the matching SSH sessions. Compare the simulated login and command input with authorized tests, then check Cowrie output and network logs to confirm the session stayed inside the honeypot.',
                           _examples(events, 'ssh', 'cowrie.login.success', COMMAND)))
    for service, metric in (('ssh', 'ssh_failed'), ('web', 'web_failed')):
        if counts.get(service, {}).get(metric):
            label = SERVICE_NAMES[service]
            items.append(_item(f'Compare failed {label} login timestamps and recorded accounts with trusted ingress logs and known tests. Look for repeated failures in a short interval.',
                               _examples(events, service, LOGIN_FAILURE[service])))
    if counts.get('database', {}).get('database_connections') or counts.get('database', {}).get('database_parsed'):
        items.append(_item('Review the recorded Database handshakes and connection times. Confirm the observer is reachable only where intended and isolated from production databases.',
                           _examples(events, 'database', 'database.connection', 'database.handshake.parsed', LOGIN_FAILURE['database'])))
    if not items:
        items.append(_item('Compare the recorded timeline with known test activity and review ingress logs for the matching service and time.', events))
    return _item('Start by validating the recorded activity, then check the affected services.'), [{'title': 'What to check next', 'items': items}]


def _detail_sections(focus, events, counts, bursts, source_ip):
    if focus == 'commands':
        total = counts.get('ssh', {}).get('ssh_commands', 0)
        details = [_item(event.get('command') or 'Command text unavailable in this record.', [event])
                   for event in events if event['event_type'] == COMMAND]
        text = f"{_quantity(total, 'captured SSH command input')} in this scope."
        if details:
            text += f' Showing {len(details):,} recent records. Captured inputs alone do not establish execution or effects.'
        return _item(text), [{'title': 'Recorded command inputs', 'items': details}] if details else []
    if focus == 'usernames':
        seen = set()
        details = []
        for event in events:
            username = event.get('username')
            key = (event['service'], username)
            if username and key not in seen:
                seen.add(key)
                details.append(_item(f"{SERVICE_NAMES[event['service']]} recorded username {username!r}.", [event]))
        text = 'These usernames appear in the sampled login and handshake records.' if details else 'No username was available in the sampled login and handshake records.'
        return _item(text), [{'title': 'Sampled usernames', 'items': details}] if details else []
    if focus == 'timeline':
        details = [_item(f"{event.get('timestamp') or 'Time unavailable'} · {EVENT_LABELS.get(event['event_type'], event['event_type'] or 'Event type unavailable')}", [event])
                   for event in events]
        return _item(f"Showing {_quantity(len(details), 'recent record')} in order by recorded time."), [{'title': 'Recent timeline', 'items': details}] if details else []
    if focus == 'brute':
        items = []
        events_by_id = {event['source_event_id']: event for event in events}
        for burst in bursts:
            label = 'simulated Database rejection' if burst['service'] == 'database' else f"{SERVICE_NAMES[burst['service']]} login failure"
            examples = [events_by_id[ref] for ref in burst['refs'] if ref in events_by_id]
            text = (f"{_quantity(burst['total'], label)} for recorded address {burst['address']} in its busiest "
                    f"five-minute interval, starting {burst['started']}.")
            items.append(_item(text, examples))
        text = ('These are the busiest recorded login failure or simulated rejection intervals by service. '
                'Repeated attempts warrant review but do not establish intent or an individual client.' if items else
                'No login failure or simulated rejection had both a usable time and recorded IP in this scope.')
        return _item(text), [{'title': 'Busiest five-minute intervals', 'items': items}] if items else []
    if focus == 'outcome':
        return _item('The recorded outcomes below distinguish simulated SSH access, failed Web logins and simulated Database rejections. The evidence does not establish access to a real host or execution of SQL.'), []
    if focus == 'intent':
        return _intent_details(counts, events, source_ip)
    if focus == 'next':
        return _next_details(counts, events, source_ip)
    return None, []


def activity_reply(database_file, source_ip=None, hours=None, focus='overview', service=None, exclude=None):
    """Return exact scoped counts and bounded evidence from one SQLite read snapshot."""
    if source_ip is not None:
        source_ip = canonical_address(source_ip)
        if source_ip is None:
            raise ValueError('Enter a single IPv4 or IPv6 address.')
    if hours is not None and (type(hours) is not int or not 1 <= hours <= MAX_HOURS):
        raise ValueError(f'Choose a time window between 1 and {MAX_HOURS:,} hours.')
    if not isinstance(focus, str) or focus not in FOCUSES:
        raise ValueError('Choose a supported activity view.')
    if service is not None and (not isinstance(service, str) or service not in SERVICE_NAMES):
        raise ValueError('Choose SSH, Web, or Database.')

    context = {'kind': 'source' if source_ip is not None else 'system', 'hours': hours}
    if source_ip is not None:
        context['source_ip'] = source_ip
    if service is not None:
        context['service'] = service
    where, params = _criteria(source_ip, hours, service)
    if exclude is not None:
        where += f" AND NOT (service = ? AND {KIND} = ? AND COALESCE({REF}, '') = ? AND COALESCE(source_ip, '') = ?)"
        params += (exclude['service'], exclude['kind'], exclude['reference'], exclude['source_ip'])
    bursts = []
    with connection(database_file) as db:
        db.create_function('hh_chat_ip', 1, canonical_address, deterministic=True)
        counts = _counts(db, where, params)
        if not counts:
            rows = []
        elif focus in ('overview', 'intent', 'next'):
            rows = _balanced_examples(db, where, params)
        elif focus == 'brute':
            rows, bursts = _burst_examples(db, where, params)
        else:
            if focus in ('commands', 'usernames', 'outcome'):
                types = {'commands': (COMMAND,), 'usernames': USERNAME_EVENTS, 'outcome': OUTCOME_EVENTS}[focus]
                where, params = _with_types(where, params, types)
                if focus == 'commands':
                    where += " AND service = 'ssh'"
            rows = _recent(db, where, params, MAX_EXAMPLES)

    events = _project_examples(rows)
    total = sum(entry['total'] for entry in counts.values())
    first_seen = min((entry['first_seen'] for entry in counts.values() if entry['first_seen']), default=None)
    last_seen = max((entry['last_seen'] for entry in counts.values() if entry['last_seen']), default=None)
    evidence = dict(scope=context, events=events, total_events=total, loaded_events=len(events),
                    first_seen=first_seen, last_seen=last_seen, truncated=len(events) < total,
                    metadata_unavailable=sum(event['metadata_status'] != 'available' for event in events))
    period = f'in the last {_quantity(hours, "hour")}' if hours is not None else 'in the available logs'
    scope = f'for recorded address {source_ip}' if source_ip is not None else 'across the honeypot'
    service_label = f'{SERVICE_NAMES[service]} ' if service else ''
    answer, sections = _detail_sections(focus, events, counts, bursts, source_ip)
    if not total:
        answer = _item(f'No {service_label}events matched {scope} {period}.')
        sections = []
        if focus == 'next':
            checks = ['Compare the time and address with trusted host, firewall or reverse-proxy logs.'] if source_ip else []
            if hours:
                checks.append('Try a wider time window.')
            if service:
                checks.append('Check across SSH, Web and Database.')
            checks.append('Confirm the honeypot and importer were running during the period and review log retention.')
            sections = [{'title': 'What to check next', 'items': [_item(check) for check in checks]}]
    else:
        scope_text = f"HoneyHive recorded {_quantity(total, service_label + 'event')} {scope} {period}."
        if focus == 'overview' and first_seen:
            start = first_seen[:19].replace('T', ' ')
            end = last_seen[:19].replace('T', ' ')
            if start == end:
                scope_text += f' Recorded time {start} UTC.'
            else:
                scope_text += f' First seen {start} UTC. Last seen {end} UTC.'
        if answer:
            answer['text'] = f"{scope_text} {answer['text']}"
        else:
            answer = _item(scope_text)
        if focus in ('overview', 'brute', 'outcome'):
            sections = _service_sections(counts, events, service) + sections
    notes = []
    if source_ip is not None:
        notes.append('A recorded address can belong to a proxy, container or shared network.')
    if events and len(events) < total:
        notes.append('Counts cover all matching stored events. The evidence drawer shows selected examples.')
    if any(entry['undated'] for entry in counts.values()):
        notes.append('Some matching events have unusable timestamps and are counted without a time.')
    return dict(context=context, ai_status='evidence_based', answer=answer, sections=sections,
                evidence=evidence, note=' '.join(notes))
