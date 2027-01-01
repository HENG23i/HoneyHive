"""Compose read-only evidence responses for one explicitly resolved selection."""
import re

if __package__:
    from .session_chat_evidence import assessment
    from .session_chat_round2_reports import MAX_RECOMMENDATIONS, session_security_recommendations
    from .session_chat_session_report import REFERENCE_QUERY, ROUTINE, database_table_report, session_report
    from .session_chat_source import SERVICE_NAMES
else:
    from session_chat_evidence import assessment
    from session_chat_round2_reports import MAX_RECOMMENDATIONS, session_security_recommendations
    from session_chat_session_report import REFERENCE_QUERY, ROUTINE, database_table_report, session_report
    from session_chat_source import SERVICE_NAMES


INTENT_PATTERNS = {
    'evidence_retrieval': r'\b(?:analy[sz]e|investigat(?:e|ion)|summari[sz]e|overview|show|what happened|walk me through)\b',
    'timeline': r'\b(?:timeline|chronolog\w*|event sequence|sequence of events|order of events|what happened next)\b',
    'behaviour_analysis': r'\b(?:behaviou?r|intent|what .{1,28} trying to do|what do .{1,24} inputs? (?:mean|indicate)|'
                          r'what (?:does|do) .{1,50} (?:mean|indicate|suggest))\b',
    'risk_assessment': r'\b(?:risk|suspicious|malicious|harmful|(?:real |host )?compromise|how serious)\b',
    'recommendations': r'\b(?:recommend\w*|security (?:actions|measures|improvements)|preventive (?:steps|actions)|how .{0,24} harden)\b',
    'comparison': r'\b(?:compar(?:e|ison)|versus|vs\.?|other (?:ssh |web |database )?activity)\b',
    'limitations': r'\b(?:limitations?|uncertain\w*|what (?:evidence|information|data) (?:is|are) missing|what (?:can.t|cannot) (?:we |you )?(?:tell|conclude))\b',
    'change_evidence': r'\b(?:what (?:additional|other|new|further) (?:evidence|records?|logs?|information)|'
                       r'(?:change|revis\w*) (?:your|the|this|that) (?:assessment|conclusion|finding))\b',
    'follow_up_explanation': r'\b(?:why (?:did|do|would) you|your (?:previous|earlier) (?:finding|conclusion|assessment)|'
                             r'(?:which|what) evidence(?: records?)? (?:supports?|justif(?:y|ies)) (?:it|that|this|your)|'
                             r'(?:why|how) (?:did )?(?:you )?(?:reach|come to) (?:that|this|your))\b',
    'commands': r'\b(?:commands?|shell inputs?)\b',
    'database_tables': r'\b(?:which|what|list|show|display|count|how many|give me)\b[^.!?;]{0,90}\btables?\b',
    'outcome': r'\b(?:recorded outcome|did (?:it|they|the login|the attempt) (?:succeed|work)|success(?:ful)?|login outcome|authenticated)\b',
}
PATTERNS = {name: re.compile(pattern, re.I) for name, pattern in INTENT_PATTERNS.items()}
DETAILED = re.compile(r'\b(?:detailed|full|complete|comprehensive)\s+(?:session\s+)?(?:analysis|investigation|report|review)\b', re.I)
COUNT_WORDS = {word: number for number, word in enumerate('one two three four five six seven eight nine ten'.split(), 1)}
ACTION_COUNT = re.compile(r'\b([0-9]{1,4}|one|two|three|four|five|six|seven|eight|nine|ten)\s+'
                          r'(?:(?:most|relevant|important|security|preventive|top|priority|evidence[ -]based)\s+)*'
                          r'(?:actions?|recommendations?|checks?|measures?|steps?|improvements?)\b', re.I)
FLAGGED_RISKS = {'High', 'Critical', 'Medium'}


def parse_intents(question):
    """Recognize independent requests. Scope lookup stays with the API."""
    intents = {name for name, pattern in PATTERNS.items() if pattern.search(question)}
    if REFERENCE_QUERY.search(question):
        intents.add('reference')
    if re.fullmatch(r'\s*why[?!. ]*', question, re.I):
        intents.add('follow_up_explanation')
    if 'database_tables' in intents and re.search(r'(?:\band\s+why|[?!.]\s*why)\s*[?!. ]*$', question, re.I):
        intents.add('behaviour_analysis')
    if DETAILED.search(question):
        intents.update(('evidence_retrieval', 'timeline', 'behaviour_analysis', 'risk_assessment', 'limitations'))
    if re.search(r'\bsummari[sz]e (?:the |these |its )?events\b', question, re.I):
        intents.add('timeline')
    return intents


def _item(text, rows=()):
    return {'text': text, 'citations': list(dict.fromkeys(row['citation'] for row in rows))[:8]}


def _rows(evidence, *kinds):
    return [event for event in evidence['events'] if event['event_type'] in kinds]


def _section(title, items):
    return {'title': title, 'items': items}


def _ssh_behaviour(evidence, facts):
    commands = _rows(evidence, 'cowrie.command.input')
    routine = [row for row in commands if row.get('command') in ROUTINE]
    if not routine:
        return facts['intent']
    meanings = [f"{command} {ROUTINE[command]}." for command in dict.fromkeys(row['command'] for row in routine)]
    text = ('Recorded inputs: ' + ' '.join(meanings) + ' Those inputs fit basic shell inspection or '
            'session closure. A lab test is one possible explanation. The inputs alone leave their effects and the client’s purpose unknown.')
    return _item(text, routine)


def _risk(evidence, facts):
    if evidence['scope']['service'] != 'ssh':
        return [facts['success'], facts['intent']]
    commands = _rows(evidence, 'cowrie.command.input')
    flagged = [row for row in commands if row.get('command_risk') in FLAGGED_RISKS]
    if flagged:
        return [facts['success'], _item(
            'Command rules flagged these recorded inputs. Check the session transcript and network telemetry to verify their effects before assigning an incident severity.', flagged)]
    routine = [row for row in commands if row.get('command') in ROUTINE]
    if commands and len(routine) == len(commands):
        return [facts['success'], _item('The recorded shell inputs match routine inspection or closure. Their effects and the operator’s purpose remain unverified.', routine)]
    return [facts['success'], _item('The available inputs leave the session’s risk uncertain. Unclassified or withheld inputs warrant evidence review.', commands)] if commands else [facts['success']]


def _change_evidence(evidence):
    service = evidence['scope']['service']
    any_row = evidence['events'][:1]
    if service == 'ssh':
        login = _rows(evidence, 'cowrie.login.success', 'cowrie.login.failed')
        commands = _rows(evidence, 'cowrie.command.input')
        connection = _rows(evidence, 'cowrie.session.connect')
        items = []
        if commands:
            items.append(_item('Cowrie session output at these command times could confirm the result of the captured input inside the decoy. Unexpected output or related outbound traffic would warrant further investigation.', commands))
        items.append(_item('A matching authorized test would explain the connection. Trusted ingress records could help verify the original source if the recorded address is shared.', connection or any_row))
        items.append(_item('An independently verified login on management SSH or matching host audit activity would change the scope of the investigation. The observed login belongs to the simulation.' if login else
                           'Management SSH, host audit and egress logs at the recorded times could reveal activity beyond the decoy.', login or any_row))
        return items
    if service == 'web':
        return [_item('Trusted proxy and application logs could verify the original client and outcome. Repeated failures over time could support a password-guessing hypothesis. A matching authorized test could explain this attempt.', any_row),
                _item('A verified application authentication success or protected resource access at the matching time would change the assessment of impact.', any_row)]
    handshake = _rows(evidence, 'database.handshake.parsed', 'database.handshake.response', 'database.auth.rejected')
    return [_item('Observer lifecycle records and trusted ingress logs could clarify whether the connection completed the handshake and where it came from.', handshake or any_row),
            _item('Independent authentication or query audit records from the affected database would be needed to establish access or SQL execution.', handshake or any_row)]


def _recommendations(evidence, question):
    match = ACTION_COUNT.search(question)
    count = 3
    if match:
        value = match[1].lower()
        count = COUNT_WORDS[value] if value in COUNT_WORDS else int(value)
    if not 1 <= count <= MAX_RECOMMENDATIONS:
        return [], f'Ask for between 1 and {MAX_RECOMMENDATIONS} session-specific actions.'
    report = session_security_recommendations(evidence, count=count)
    if not report['sections']:
        return [_section('Recommendations', [_item(report['answer']['text'])])], report['note']
    return report['sections'], report['note']


def compose_session_report(evidence, question, intents, select=False):
    """Keep requested sections together while citing one verified evidence snapshot."""
    base = session_report(evidence, select=select)
    requested = intents - {'reference', 'evidence_retrieval', 'comparison', 'follow_up_explanation'}
    if evidence['scope']['service'] != 'database':
        requested.discard('database_tables')
    if not requested:
        return base
    facts = None
    if requested.intersection({'behaviour_analysis', 'risk_assessment'}):
        facts = base['selected_session']['assessment'] if select else assessment(evidence)
    original = {section['title']: section for section in base['sections']}
    sections = []
    table_answer = None
    if 'database_tables' in requested:
        table_answer, table_section = database_table_report(evidence)
        sections.append(table_section)
    if 'outcome' in requested:
        sections.append(original['Recorded outcome'])
    if 'commands' in requested:
        sections.append(original.get('Command observations') or
                        _section('Command observations', [_item('This selection contains no captured SSH command evidence.')]))
    if 'timeline' in requested:
        sections.append(original['Chronological evidence'])
    if 'behaviour_analysis' in requested:
        behaviour = _ssh_behaviour(evidence, facts) if evidence['scope']['service'] == 'ssh' else facts['intent']
        sections.append(_section('Behaviour analysis', [behaviour]))
    if 'risk_assessment' in requested:
        sections.append(_section('Risk assessment', _risk(evidence, facts)))
    if 'recommendations' in requested:
        recommendations, note = _recommendations(evidence, question)
        sections.extend(recommendations)
        if note:
            base['note'] = note
    if 'limitations' in requested:
        sections.append(original['Evidence limits'])
    if 'change_evidence' in requested:
        sections.append(_section('What would change the assessment', _change_evidence(evidence)))
    if {'evidence_retrieval', 'timeline', 'risk_assessment'} <= intents and 'recommendations' not in requested:
        sections.append(original['What to check next'])

    scope = evidence['scope']
    service = scope['service']
    kind = 'session' if scope['kind'] == 'session' else 'attempt' if service == 'web' else 'observation'
    total = evidence['total_events']
    heading = f"{SERVICE_NAMES[service]} {kind} {scope['reference']} · {total} stored {'event' if total == 1 else 'events'}."
    answer = _item(heading)
    if table_answer is not None:
        answer = {'text': heading + ' ' + table_answer['text'], 'citations': table_answer['citations']}
    if requested == {'commands'} and scope['service'] == 'ssh':
        commands = _rows(evidence, 'cowrie.command.input')
        answer = _item(f'{heading} {len(commands)} captured SSH command inputs in the loaded evidence.', commands)
        if evidence['truncated'] or len(commands) > 24:
            sections.append(original['Evidence limits'])
    base.update(answer=answer, sections=sections)
    return base
