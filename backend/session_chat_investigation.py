"""Evidence views for questions that need several facts from one log snapshot."""
if __package__:
    from .session_chat_source import (
        COMMAND, INSPECTION_INPUTS, KIND, LOGIN_FAILURE, MAX_EXAMPLES, MAX_HOURS,
        REF, SERVICE_NAMES, _balanced_examples, _burst_examples, _counts, _criteria,
        _examples, _item, _project_examples, _recent, _service_sections, canonical_address,
        connection,
    )
else:
    from session_chat_source import (
        COMMAND, INSPECTION_INPUTS, KIND, LOGIN_FAILURE, MAX_EXAMPLES, MAX_HOURS,
        REF, SERVICE_NAMES, _balanced_examples, _burst_examples, _counts, _criteria,
        _examples, _item, _project_examples, _recent, _service_sections, canonical_address,
        connection,
    )


SERVICE_BY_VIEW = {'ssh_metrics': 'ssh', 'ssh_priorities': 'ssh', 'web_brute': 'web',
                   'database_outcome': 'database', 'cross_service': None}
MAX_GROUPS = 8
MAX_OVERLAPS = 6


def _section(title, items):
    return {'title': title, 'items': items}


def _scope_description(context):
    source = context.get('source_ip')
    hours = context['hours']
    place = f'for recorded address {source}' if source else 'across the honeypot'
    period = f'in the last {hours:,} hours' if hours else 'in the available logs'
    return f'{place} {period}'


def _merge_rows(preferred, ordinary):
    rows = {row['source_event_id']: row for row in preferred}
    for row in ordinary:
        if len(rows) >= MAX_EXAMPLES:
            break
        rows.setdefault(row['source_event_id'], row)
    return list(rows.values())


def _groups(db, where, params):
    """Count groups and select one usable event reference for each displayed group."""
    result = db.execute(f"""
        WITH ranked AS (
            SELECT service, {KIND} AS kind, {REF} AS reference, COALESCE(source_ip, '') AS address,
                   source_event_id, julianday(timestamp) AS seen,
                   COUNT(*) OVER (PARTITION BY service, {KIND}, {REF}, COALESCE(source_ip, '')) AS events,
                   MAX(julianday(timestamp)) OVER (PARTITION BY service, {KIND}, {REF}, COALESCE(source_ip, '')) AS latest,
                   ROW_NUMBER() OVER (
                       PARTITION BY service, {KIND}, {REF}, COALESCE(source_ip, '')
                       ORDER BY (source_event_id IS NULL OR source_event_id = ''), julianday(timestamp) DESC, source_event_id DESC
                   ) AS place
            FROM honeypot_events WHERE {where}
        )
        SELECT service, kind, reference, source_event_id, events,
               strftime('%Y-%m-%dT%H:%M:%fZ', latest) AS last_seen,
               COUNT(*) OVER () AS total_groups
        FROM ranked WHERE place = 1 AND reference IS NOT NULL AND reference != ''
        ORDER BY latest DESC, service, reference, address LIMIT ?
    """, (*params, MAX_GROUPS)).fetchall()
    refs = [row['source_event_id'] for row in result if row['source_event_id']]
    if not refs:
        return result, []
    markers = ','.join('?' for _ in refs)
    return result, _recent(db, f'source_event_id IN ({markers})', refs, MAX_GROUPS)


def _overlaps(db, where, params):
    """Group exact normalized addresses observed on multiple honeypot services."""
    overlaps = db.execute(f"""
        WITH sources AS (
            SELECT hh_chat_ip(source_ip) AS address, service, COUNT(*) AS events,
                   MAX(julianday(timestamp)) AS latest
            FROM honeypot_events WHERE {where} AND hh_chat_ip(source_ip) IS NOT NULL
            GROUP BY address, service
        ), multiple AS (
            SELECT address, COUNT(*) AS services, SUM(events) AS events, MAX(latest) AS latest
            FROM sources GROUP BY address HAVING COUNT(*) > 1
        ), ranked AS (
            SELECT *, COUNT(*) OVER () AS total_addresses FROM multiple
            ORDER BY services DESC, events DESC, latest DESC, address LIMIT ?
        )
        SELECT sources.address, sources.service, sources.events,
               strftime('%Y-%m-%dT%H:%M:%fZ', sources.latest) AS last_seen,
               ranked.total_addresses
        FROM ranked JOIN sources USING(address)
        ORDER BY ranked.services DESC, ranked.events DESC, ranked.latest DESC, ranked.address, sources.service
    """, (*params, MAX_OVERLAPS)).fetchall()
    rows = []
    for overlap in overlaps:
        rows.extend(_recent(db, f'{where} AND hh_chat_ip(source_ip) = ? AND service = ?',
                            (*params, overlap['address'], overlap['service']), 1))
    return overlaps, rows


def _ssh_answer(view, context, counts, events):
    ssh = counts.get('ssh', {})
    total = ssh.get('total', 0)
    accepted = ssh.get('ssh_accepted', 0)
    failed = ssh.get('ssh_failed', 0)
    commands = ssh.get('ssh_commands', 0)
    key_events = _examples(events, 'ssh', 'cowrie.login.success', LOGIN_FAILURE['ssh'], COMMAND)
    text = (f'HoneyHive recorded {total:,} SSH events {_scope_description(context)}, including '
            f'{accepted:,} simulated successful logins, {failed:,} failed login attempts, and '
            f'{commands:,} captured shell command inputs.')
    if view == 'ssh_metrics':
        note = 'These counts are event records. Simulated access and captured inputs do not establish host compromise.'
        return _item(text, key_events), [], note

    priorities = []
    if accepted:
        priorities.append(_item(
            f'Check separation between Cowrie and management SSH first. Cowrie recorded {accepted:,} simulated successful logins. '
            'Confirm the decoy is isolated and compare its sessions with any separate management SSH logs.',
            _examples(events, 'ssh', 'cowrie.login.success'),
        ))
    if commands:
        priorities.append(_item(
            f'Review the {commands:,} captured command inputs against authorized tests. Use the session output and egress logs '
            'to verify which actions took effect and whether the decoy stayed inside its intended network.',
            _examples(events, 'ssh', COMMAND),
        ))
    if failed:
        priorities.append(_item(
            f'Check when the {failed:,} failed login records occurred and whether the recorded sources recur. Use the timing and '
            'test history to set an alert threshold suitable for this lab.',
            _examples(events, 'ssh', LOGIN_FAILURE['ssh']),
        ))
    if not priorities:
        priorities.append(_item('Confirm that SSH telemetry and ingestion are available before prioritizing changes from these records.'))
    return _item(text, key_events), [_section('What to prioritize and why', priorities)], ''


def _web_answer(context, counts, events, bursts):
    failed = counts.get('web', {}).get('web_failed', 0)
    attempts = _examples(events, 'web', LOGIN_FAILURE['web'])
    sections = []
    peak_refs = set()
    if bursts:
        peak = bursts[0]
        peak_refs = set(peak['refs'])
        peak_events = [event for event in attempts if event['source_event_id'] in peak_refs]
        text = (f"{peak['total']:,} Web login failures for recorded address {peak['address']} in the busiest fixed "
                f"five-minute interval, starting {peak['started']}.")
        sections.append(_section('Busiest five-minute interval', [_item(text, peak_events)] + _web_attempts(peak_events)))
    other = [event for event in attempts if event['source_event_id'] not in peak_refs]
    if other:
        sections.append(_section('Other recorded examples', _web_attempts(other[-5:])))
    text = (f'HoneyHive recorded {failed:,} failed Web login attempts {_scope_description(context)}. '
            'The timing and usernames below show the recorded pattern. This evidence alone is insufficient '
            'to establish a brute-force attack or identify who submitted the attempts.')
    note = ('The interval is a fixed UTC bucket for one recorded address. Attempts can straddle buckets. '
            'The busiest interval shows up to three example attempts. '
            'Compare the timestamps and attempted usernames with trusted ingress logs and known tests.')
    return _item(text), sections, note


def _web_attempts(events):
    items = []
    for event in events:
        timestamp = event.get('timestamp') or 'Time unavailable'
        username = event.get('username')
        user = f'username {username!r}' if username else 'username unavailable'
        address = canonical_address(event.get('source_ip')) or 'unavailable'
        items.append(_item(f'{timestamp} · {user} · recorded source {address}', [event]))
    return items


def _database_answer(context, counts, events):
    total = counts.get('database', {}).get('total', 0)
    if not total:
        text = f'No Database events matched {_scope_description(context)}.'
    else:
        text = f'HoneyHive recorded {total:,} Database events {_scope_description(context)}.'
    text += (' The available Database observer records do not establish successful authentication, SQL execution, '
             'or data theft. They cannot identify an attacker or any information taken.')
    evidence = _examples(events, 'database', 'database.handshake.parsed', 'database.auth.rejected')
    sections = _service_sections(counts, events, 'database') if total else []
    sections.append(_section('What could establish access', [_item(
        'For a real database, verify authentication, query and audit logs and relevant network records. '
        'A handshake or simulated rejection describes the decoy connection and its recorded outcome.',
        evidence,
    )]))
    return _item(text, evidence), sections, ''


def _cross_answer(context, counts, events, overlaps):
    sections = _service_sections(counts, events, None)
    if overlaps:
        per_address = {}
        for row in overlaps:
            per_address.setdefault(row['address'], []).append(row)
        items = []
        for address, services in per_address.items():
            parts = [f"{SERVICE_NAMES[row['service']]} {row['events']:,} events "
                     f"(latest {row['last_seen'] or 'time unavailable'})" for row in services]
            cited = [event for event in events if canonical_address(event.get('source_ip')) == address]
            # Cite one example per service before taking additional examples.
            by_service = {event['service']: event for event in cited}
            items.append(_item(f"{address} appears on {len(services)} services. " + '. '.join(parts) + '.',
                               by_service.values()))
        total = overlaps[0]['total_addresses']
        addresses = 'address' if total == 1 else 'addresses'
        text = f'{total:,} recorded source {addresses} appeared on more than one service {_scope_description(context)}.'
        sections.append(_section(f'Overlapping sources (showing {len(items):,} of {total:,})', items))
    else:
        text = f'No usable recorded source address appeared on more than one service {_scope_description(context)}.'
    note = ('Source overlap is a correlation lead. A shared address may represent a host, proxy or several clients. '
            'Compare event times and trusted ingress logs before attributing the activity to the same person or incident.')
    return _item(text), sections, note


def _source_answer(context, counts, events, groups, bursts):
    sections = _service_sections(counts, events, context.get('service'))
    total = sum(row['total'] for row in counts.values())
    text = f'HoneyHive recorded {total:,} events {_scope_description(context)}.'
    by_ref = {event['source_event_id']: event for event in events}
    if groups:
        text += f" These include {groups[0]['total_groups']:,} address-linked sessions, attempts or individual records."
        items = []
        for group in groups:
            row = by_ref.get(group['source_event_id'])
            if group['kind'] == 'session':
                label = 'session'
            elif group['service'] == 'web':
                label = 'attempt'
            else:
                label = 'record'
            reference = str(group['reference'])[:80]
            items.append(_item(f"{SERVICE_NAMES[group['service']]} {label} {reference!r} · "
                               f"{group['events']:,} events · latest {group['last_seen'] or 'time unavailable'}",
                               [row] if row else []))
        sections.append(_section('Recent sessions and attempts', items))
    patterns = []
    if len(counts) > 1:
        names = ', '.join(SERVICE_NAMES[service] for service in counts)
        patterns.append(_item(f'This recorded address appears on multiple services ({names}). Compare the timing before treating the records as related.',
                              {event['service']: event for event in events}.values()))
    for burst in bursts:
        label = SERVICE_NAMES[burst['service']]
        total_in_window = burst['total']
        examples = [by_ref[ref] for ref in burst['refs'] if ref in by_ref]
        if total_in_window > 1:
            patterns.append(_item(f"{label} had {total_in_window:,} failures or simulated rejections in its busiest fixed five-minute interval, "
                                  f"starting {burst['started']}. Compare with authorized tests and trusted ingress logs.", examples))
    inputs = _examples(events, 'ssh', COMMAND)
    inspection = [event for event in inputs if event.get('command', '').strip() in INSPECTION_INPUTS]
    flagged = [event for event in inputs if event.get('command_risk') in ('High', 'Critical')]
    if inspection:
        patterns.append(_item('Some sampled SSH inputs are consistent with checking the simulated account or environment. '
                              'Review the associated Cowrie session output to assess what happened.', inspection))
    if flagged:
        patterns.append(_item('The command rules flagged high-risk patterns in the cited inputs. Review these sessions and '
                              'compare the inputs with authorized tests and available network logs.', flagged))
    if not patterns and total:
        patterns.append(_item('The sampled records do not establish a specific suspicious pattern. Review their timing and compare them with known tests.'))
    if patterns:
        sections.append(_section('Patterns to review', patterns))
    note = 'A recorded address can belong to shared infrastructure. Sampled events and source overlap do not establish intent or a single client.'
    return _item(text), sections, note


def activity_investigation(database_file, view, filters=None):
    """Return an evidence report, with exact counts and bounded drill-down links."""
    if not isinstance(view, str) or (view not in SERVICE_BY_VIEW and view != 'source_investigation'):
        raise ValueError('Choose a supported investigation view.')
    filters = filters or {}
    source_ip = filters.get('source_ip')
    if source_ip is not None:
        source_ip = canonical_address(source_ip)
        if source_ip is None:
            raise ValueError('Enter a single IPv4 or IPv6 address.')
    if view == 'source_investigation' and source_ip is None:
        raise ValueError('Choose a recorded source address to investigate.')
    hours = filters.get('hours')
    if hours is not None and (type(hours) is not int or not 1 <= hours <= MAX_HOURS):
        raise ValueError(f'Choose a time window between 1 and {MAX_HOURS:,} hours.')
    service = SERVICE_BY_VIEW.get(view, filters.get('service'))
    if service is not None and (not isinstance(service, str) or service not in SERVICE_NAMES):
        raise ValueError('Choose SSH, Web, or Database.')

    context = {'kind': 'source' if source_ip else 'system', 'hours': hours}
    if source_ip:
        context['source_ip'] = source_ip
    if service:
        context['service'] = service
    where, params = _criteria(source_ip, hours, service)
    bursts, overlaps, groups = [], [], []
    with connection(database_file) as db:
        db.create_function('hh_chat_ip', 1, canonical_address, deterministic=True)
        counts = _counts(db, where, params)
        rows = _balanced_examples(db, where, params) if counts else []
        if view == 'web_brute' and counts:
            rows, bursts = _burst_examples(db, where, params)
        elif view == 'cross_service' and len(counts) > 1:
            overlaps, preferred = _overlaps(db, where, params)
            rows = _merge_rows(preferred, rows)
        elif view == 'source_investigation' and counts:
            groups, group_rows = _groups(db, where, params)
            burst_rows, bursts = _burst_examples(db, where, params)
            peak_ids = {ref for burst in bursts for ref in burst['refs']}
            preferred = group_rows + [row for row in burst_rows if row['source_event_id'] in peak_ids]
            rows = _merge_rows(preferred, rows)

    events = _project_examples(rows)
    total = sum(row['total'] for row in counts.values())
    evidence = {
        'scope': context, 'events': events, 'total_events': total, 'loaded_events': len(events),
        'first_seen': min((row['first_seen'] for row in counts.values() if row['first_seen']), default=None),
        'last_seen': max((row['last_seen'] for row in counts.values() if row['last_seen']), default=None),
        'truncated': len(events) < total,
        'metadata_unavailable': sum(event['metadata_status'] != 'available' for event in events),
    }
    if view in ('ssh_metrics', 'ssh_priorities'):
        answer, sections, note = _ssh_answer(view, context, counts, events)
    elif view == 'web_brute':
        answer, sections, note = _web_answer(context, counts, events, bursts)
    elif view == 'database_outcome':
        answer, sections, note = _database_answer(context, counts, events)
    elif view == 'cross_service':
        answer, sections, note = _cross_answer(context, counts, events, overlaps)
    else:
        answer, sections, note = _source_answer(context, counts, events, groups, bursts)
    if evidence['truncated']:
        note += ' Counts cover all matching events. Evidence links open selected records.'
    return {'context': context, 'ai_status': 'evidence_based', 'answer': answer,
            'sections': sections, 'evidence': evidence, 'note': note.strip()}
