"""Resolve stored session references and explain evidence without an AI model."""
import re

if __package__:
    from .decoy_capture import DATABASE_TABLES, FUNCTIONAL_ORIGIN
    from .session_chat_evidence import KIND, REF, assessment, connection
    from .session_chat_source import EVENT_LABELS, _criteria, canonical_address
else:
    from decoy_capture import DATABASE_TABLES, FUNCTIONAL_ORIGIN
    from session_chat_evidence import KIND, REF, assessment, connection
    from session_chat_source import EVENT_LABELS, _criteria, canonical_address


REFERENCE = re.compile(r'''\b(?:session|attempt|event)(?:\s+(?P<marker>id|reference)\b)?
    (?:\s*(?P<separator>[:\#=])\s*|\s+)
    (?:(?P<quote>[`'\"])(?P<quoted>[^\r\n]{1,512}?)(?P=quote)|(?P<bare>[\w-]+))''', re.I | re.X)
STORED_ID = r'(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32}|[a-fA-F0-9]{12}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})'
ID_TOKEN = re.compile(rf'(?<![\w-]){STORED_ID}(?![\w-])')
NATURAL_REFERENCE_REQUEST = re.compile(r'\b(?:analy[sz]e|investigate|review|open|inspect|summari[sz]e|timeline|chronological)\b', re.I)
LEGACY_REFERENCE = re.compile(r'\b(?:analy[sz]e|investigate|review|open|inspect|show|compare)\s+(?:the\s+)?'
                              r'(?:ssh|cowrie|web|database|mysql)\s+(?:session|attempt|event)\s+([\w-]{1,128})(?![\w-])', re.I)
ADDITIONAL_SESSION = re.compile(r'\b(?:and|or)\s+(?:the\s+)?(?:session|attempt)\s+[\w-]+\s*[.?!]?\s*$', re.I)
COMPARISON = re.compile(r'\b(?:compare(?:\s+(?:it|this session))?\s+(?:with|against|to)|versus|vs\.?|'
                        r'(?:as well as|and (?:show|include|summari[sz]e))(?=\s+(?:(?:all|other|overall|wider)\s+'
                        r'(?:(?:ssh|web|database|honeypot)\s+)?(?:activity|events|records|sessions)|'
                        r'system[ -]wide|(?:activity|events|records) (?:from|for|across))\b))\s+', re.I)
NAMED_COMPARISON = re.compile(r'\bcompare\b(?P<primary>[^?!\n]+?)\s+(?:with|against|to)\s+(?P<wider>.+)', re.I)
LATEST = re.compile(r'\b(?:latest|most recent|newest)\s+(?:(?:ssh|cowrie|web|database|mysql)\s+)?(?:session|attempt)\b', re.I)
REPORT = re.compile(r'\b(?:analy[sz]e|investigate|assess|review|suspicious|behaviou?r|chronological|evidence supports|which session|session (?:id|reference))\b', re.I)
REFERENCE_QUERY = re.compile(r'\b(?:which|what)\s+(?:(?:ssh|cowrie|web|database|mysql)\s+)?(?:session|attempt)\b|\bsession (?:id|reference)\b', re.I)
ROUTINE = {'whoami': 'reports the current account', 'pwd': 'reports the working directory',
           'ls': 'lists directory contents', 'exit': 'requests that the shell close',
           'id': 'reports user and group IDs', 'uname': 'reports system information'}


def named_references(question):
    """Accept explicit syntax and known ID shapes. Ordinary prose is never a reference."""
    references = []
    for match in REFERENCE.finditer(question):
        reference = match['quoted'] if match['quoted'] is not None else match['bare']
        explicit = match['quote'] or match['marker'] or match['separator']
        if explicit or ID_TOKEN.fullmatch(reference):
            if reference not in references:
                references.append(reference)
    if NATURAL_REFERENCE_REQUEST.search(question):
        for match in ID_TOKEN.finditer(question):
            # Explicitly quoted legacy references may themselves contain an ID-shaped segment.
            if not any(match.group() in reference for reference in references):
                references.append(match.group())
    return references


def find_selection(database_file, service=None, reference=None, address=None, hours=None):
    """Return up to two exact matches, or one most recent session/attempt."""
    where, params = _criteria(address, hours, service)
    if reference is not None:
        where += f' AND {REF} = ?'
        params += (reference,)
    elif service != 'web':
        where += f" AND ({KIND} = 'session' OR service = 'web')"
    with connection(database_file) as db:
        db.create_function('hh_chat_ip', 1, canonical_address, deterministic=True)
        rows = db.execute(f"SELECT service, {KIND} AS kind, {REF} AS reference, COALESCE(source_ip,'') AS source_ip "
                          f"FROM honeypot_events WHERE {where} AND hh_valid_reference({REF}) "
                          f"GROUP BY service, {KIND}, {REF}, COALESCE(source_ip,'') "
                          "ORDER BY MAX(julianday(timestamp)) DESC, service, reference, source_ip LIMIT ?",
                          (*params, 2 if reference is not None else 1)).fetchall()
    return [dict(row) for row in rows]


def _observed_table(row):
    """Use the allowlisted audit identifiers already exposed by the safe projection."""
    if (row.get('service') == 'database' and row.get('metadata_status') == 'available'
            and row.get('event_type') == 'database.command.observed'
            and row.get('evidence_origin') == FUNCTIONAL_ORIGIN
            and row.get('command_name') == row.get('command_outcome') == 'table_read'
            and row.get('observed_schema') == 'operations'
            and row.get('observed_table') in DATABASE_TABLES):
        return row['observed_schema'] + '.' + row['observed_table']
    return None


def database_table_report(evidence):
    """Describe only observed table reads, separating event and distinct-table counts."""
    events = evidence['events']
    observations = [row for row in events if row.get('event_type') == 'database.command.observed']
    reads = [row for row in observations if _observed_table(row)]
    names = list(dict.fromkeys(_observed_table(row) for row in reads))
    missing = [row for row in observations if not _observed_table(row)]
    items = []
    if reads:
        text = (f"The loaded evidence records {len(reads)} table read {'event' if len(reads) == 1 else 'events'} "
                f"across {len(names)} distinct {'table' if len(names) == 1 else 'tables'}: " + ', '.join(names) + '.')
        # Keep a citation for every named table even when there are many repeated reads.
        chosen = {next(row['citation'] for row in reads if _observed_table(row) == name) for name in names}
        for row in reads:
            if len(chosen) >= 8:
                break
            chosen.add(row['citation'])
        citations = [row['citation'] for row in reads if row['citation'] in chosen]
        for name in names:
            matching = [row for row in reads if _observed_table(row) == name]
            shown = matching[:8]
            detail = (f"{name} · {len(matching)} table read {'event' if len(matching) == 1 else 'events'} in the loaded evidence.\n" +
                      '\n'.join(f"{row.get('timestamp') or 'Time unavailable'} · Event ID {row['source_event_id']}" for row in shown))
            if len(matching) > len(shown):
                detail += '\nAdditional read records for this table are available in the evidence drawer.'
            items.append({'text': detail, 'citations': [row['citation'] for row in shown]})
    elif missing:
        text = 'Audited table identifiers are unavailable in the loaded command observations; no accessed table name can be established.'
        citations = [row['citation'] for row in missing[:8]]
    else:
        text = 'The loaded evidence contains no audited table read events; table access outside these records is unknown.'
        citations = []
    if missing:
        items.append({'text': 'Table activity metadata or identifiers are unavailable for '
                      f"{len(missing)} loaded command {'observation' if len(missing) == 1 else 'observations'}. "
                      'These records cannot establish an additional table name.',
                      'citations': [row['citation'] for row in missing[:8]]})
    if not items:
        items.append({'text': text, 'citations': citations})
    if evidence.get('metadata_unavailable'):
        items.append({'text': 'Some loaded event metadata is unavailable; additional table activity cannot be ruled out.', 'citations': []})
    if evidence.get('truncated'):
        text += ' Only the loaded portion is covered; additional records may identify more table reads or tables.'
        items.append({'text': 'Additional stored events were not loaded. These counts and names cover only the loaded evidence.', 'citations': []})
    items.append({'text': 'Table-read records identify synthetic tables. They do not establish SQL statement text, returned rows or the outcome of an attempted write.', 'citations': []})
    return {'text': text, 'citations': citations}, {'title': 'Audited table access', 'items': items}


def session_report(evidence, select=False, commands_only=False):
    scope = evidence['scope']
    facts = assessment(evidence)
    events = evidence['events']
    def item(text, row=None):
        return {'text': text, 'citations': [row['citation']] if row else []}

    def section(title, items):
        return {'title': title, 'items': items}

    command_rows = [row for row in events if row['event_type'] == 'cowrie.command.input']
    command_items = []
    routine = []
    for row in command_rows[:24]:
        if row.get('command_withheld'):
            command_items.append(item('The recorded input was withheld because it may contain credentials.', row))
            continue
        command = row.get('command')
        category = row.get('command_category', 'No classification recorded')
        risk = row.get('command_risk')
        if not command:
            command_items.append(item('Command text was unavailable.', row))
        elif command in ROUTINE:
            command_items.append(item(f'{command} — {ROUTINE[command]}.', row))
            routine.append(row)
        elif risk in ('High', 'Critical', 'Medium'):
            command_items.append(item(f'Rule flagged this recorded input for review: {category} ({risk}). Open the evidence to inspect it.', row))
        else:
            command_items.append(item(f'Captured input: {category}. Open the evidence to review the recorded text.', row))
    if routine:
        command_items.append({'text': 'These inputs are consistent with basic shell inspection or ending a session. Authorized testing is one possible explanation.',
                              'citations': [row['citation'] for row in routine[:8]]})
    if command_rows and not any(row.get('command_risk') in ('High', 'Critical', 'Medium') for row in command_rows):
        command_items.append(item('The command rules did not flag a medium or higher risk input among the loaded events.'))
    elif not command_rows and scope['service'] == 'ssh':
        command_items.append(item('The loaded events contain no captured SSH command inputs.'))
    timeline = []
    for row in events[:24]:
        event_type = row['event_type']
        label = EVENT_LABELS.get(event_type, event_type) or 'Event type unavailable'
        if row.get('username') and ('login.' in (event_type or '') or event_type == 'database.handshake.parsed'):
            label += f" · recorded username {row['username']!r}"
        if event_type == 'cowrie.command.input' and row.get('command') in ROUTINE:
            label += f" · {row['command']}"
        table = _observed_table(row) if scope['service'] == 'database' else None
        if table:
            label += f" · audited table read {table}"
        timeline.append(item(f"{row.get('timestamp') or 'Time unavailable'} · {label}\nEvent ID {row['source_event_id']}", row))
    sections = [section('Recorded outcome', [facts['success']])]
    if command_items:
        sections.append(section('Command observations', command_items))
    else:
        sections.append(section('What the evidence indicates', [facts['intent']]))
    sections += [section('Chronological evidence', timeline), section('What to check next', facts['next_checks'])]
    limits = [item(text) for text in facts['limitations']]
    if len(events) > 24:
        limits.append(item('The chat shows the first 24 loaded records. Open the evidence drawer for the full loaded timeline.'))
    if len(command_rows) > 24:
        limits.append(item('The chat shows the first 24 command observations. Additional captured inputs are available in the evidence drawer.'))
    sections.append(section('Evidence limits', limits))
    service = {'ssh': 'SSH', 'web': 'Web', 'database': 'Database'}[scope['service']]
    kind = 'session' if scope['kind'] == 'session' else 'attempt' if scope['service'] == 'web' else 'observation'
    answer = dict(facts['what_happened'])
    answer['text'] = f"{service} {kind} {scope['reference']} · {evidence['total_events']} stored events. " + answer['text']
    report = {'context': scope, 'ai_status': 'evidence_based', 'label': 'From stored evidence',
              'answer': answer, 'sections': sections, 'evidence': evidence}
    if select:
        report['selected_session'] = {'evidence': evidence, 'assessment': facts}
    if commands_only:
        report['answer'] = {'text': f"{service} {kind} {scope['reference']} · {evidence['total_events']} stored events. "
                                    f"{len(command_rows)} captured SSH command inputs in the loaded evidence.",
                            'citations': [row['citation'] for row in command_rows[:8]]}
        report['sections'] = [section('Command observations', command_items), section('Evidence limits', limits)]
    return report
