"""Same-origin questions about sessions, source addresses and honeypot activity."""
from datetime import datetime, timezone
import json
import re
import sqlite3
from secrets import token_urlsafe
from uuid import uuid4
if __package__:
    from .dashboard_origin import rejected_origin, secure_origin
    from .evidence_redaction import valid_evidence_reference
    from .session_chat_evidence import list_scopes,read_evidence,assessment,DATABASE_FILE,validate_scope
    from .session_chat_answer import (answer_question, blocking_checks, conversational_request, evidence_answer, hardening_reply,
                                      guidance_reply, interpret_verified_report, is_general_guidance, record_request,
                                      requested_service, source_advice, validate_dialog)
    from .session_chat_auto_intent import analysis_view, wants_analysis, wants_recommendations
    from .session_chat_source import activity_reply, canonical_address, MAX_HOURS, SERVICE_NAMES
    from .session_chat_investigation import activity_investigation
    from .session_chat_session_report import ADDITIONAL_SESSION, COMPARISON, LATEST, LEGACY_REFERENCE, NAMED_COMPARISON, REPORT, REFERENCE_QUERY, find_selection, named_references, session_report
    from .session_chat_round2_reports import latest_database_activity
    from .session_chat_intents import compose_session_report, parse_intents
    from .session_chat_memory import COOKIE_NAME, ChatMemory, explain_finding, next_state, valid_token
else:
    from dashboard_origin import rejected_origin, secure_origin
    from evidence_redaction import valid_evidence_reference
    from session_chat_evidence import list_scopes,read_evidence,assessment,DATABASE_FILE,validate_scope
    from session_chat_answer import (answer_question, blocking_checks, conversational_request, evidence_answer, hardening_reply,
                                     guidance_reply, interpret_verified_report, is_general_guidance, record_request,
                                     requested_service, source_advice, validate_dialog)
    from session_chat_auto_intent import analysis_view, wants_analysis, wants_recommendations
    from session_chat_source import activity_reply, canonical_address, MAX_HOURS, SERVICE_NAMES
    from session_chat_investigation import activity_investigation
    from session_chat_session_report import ADDITIONAL_SESSION, COMPARISON, LATEST, LEGACY_REFERENCE, NAMED_COMPARISON, REPORT, REFERENCE_QUERY, find_selection, named_references, session_report
    from session_chat_round2_reports import latest_database_activity
    from session_chat_intents import compose_session_report, parse_intents
    from session_chat_memory import COOKIE_NAME, ChatMemory, explain_finding, next_state, valid_token


IP_TOKEN = re.compile(r'(?<![\w.:%])[a-f\d:.]*[:.][a-f\d:.]+(?![\w.:%])', re.I)
SOURCE_QUESTION = re.compile(r'\b(?:(?:this|that|same|current|selected|the) (?:ip(?: address)?|source(?: ip| address)?|address)|(?:source|client) ip)\b', re.I)
GLOBAL_SCOPE = re.compile(r'\b(?:system[ -]?wide|overall|all (?:honeypot )?(?:activity|sources|services)|whole honeypot|every source)\b', re.I)
PERIOD = re.compile(r'\b(?:last|past|previous)\s+(?:(\d+)\s+)?(hours?|days?|weeks?)\b', re.I)
PERIOD_RESET = re.compile(r'\b(?:all time|entire history|ever)\b', re.I)
SERVICE_ONLY = re.compile(r'^(?:(?:what|how) about\s+|show\s+)?(?:only\s+)?(?:the\s+)?(?:ssh|cowrie|web|mysql|database)(?:\s+only)?[?.! ]*$', re.I)
OTHER_ACTIVITY = re.compile(r'\b(?:other|rest|remaining|excluding (?:this|the) session)\b', re.I)
RESET_SCOPE = re.compile(r'^\s*(?:ignore|set aside|drop|forget)\s+(?:the\s+)?(?:previous|prior|earlier)\b[^.!?;\n]*?(?:[.!?;]\s*|,\s*|\band\s+)(?=\S)', re.I)
ONLY_SERVICE = re.compile(r'\b(?:only|switch to|focus on)\s+(?:the\s+)?(ssh|cowrie|web|database|mysql)\b', re.I)
DB_LATEST = re.compile(r'\b(?:latest|recent|newest|most recent)\b', re.I)
DB_ACTIVITY = re.compile(r'\b(?:connections?|handshakes?|protocol)\b', re.I)
ALL_SERVICE_NAMES = (r'\b(?:ssh|cowrie)\b', r'\bweb\b', r'\b(?:database|mysql)\b')
OLLAMA_OPT_IN = re.compile(r'^\s*(?:please\s+)?use (?:local )?ollama to\s+', re.I)


def session_response(evidence, question, select=False):
    intents = parse_intents(question)
    if wants_recommendations(question):
        intents.add('recommendations')
    if wants_analysis(question, evidence['scope']):
        intents.update(('behaviour_analysis', 'risk_assessment', 'limitations'))
        if evidence['scope']['service'] == 'ssh':
            intents.add('commands')
    return compose_session_report(evidence, question, intents, select=select)


def explicitly_all_services(question):
    return (all(re.search(pattern, question, re.I) for pattern in ALL_SERVICE_NAMES) or
            bool(re.search(r'\ball (?:three )?(?:honeypot )?services\b', question, re.I)))


class StaleSelection(Exception):
    """The currently open evidence changed since the client read it."""


def validate_reference_selection(value):
    if not isinstance(value, dict) or set(value) not in ({'service', 'reference'}, {'service', 'reference', 'source_ip'}):
        raise ValueError('Invalid stored session reference.')
    service, reference = value['service'], value['reference']
    if not isinstance(service, str) or service not in SERVICE_NAMES or not valid_evidence_reference(reference):
        raise ValueError('Invalid stored session reference.')
    address = canonical_address(value.get('source_ip'))
    if 'source_ip' in value and address is None:
        raise ValueError('Invalid stored source address.')
    return service, reference, address


def add_comparison(report, question, database_file):
    scope = report['context']
    addresses, malformed = addresses_in_question(question)
    if len(addresses) > 1 or malformed or named_references(question):
        report['note'] = 'For the wider comparison, specify one recorded IP or activity across the honeypot.'
        return report
    address = next(iter(addresses), None)
    if not address and SOURCE_QUESTION.search(question):
        address = canonical_address(scope.get('source_ip'))
        if not address:
            report['note'] = 'This selection has no usable source IP for a same-address comparison.'
            return report
    exclude = scope if OTHER_ACTIVITY.search(question) else None
    comparison = activity_reply(database_file, source_ip=address, hours=activity_period(question),
                                service=requested_service(question), exclude=exclude)
    scope_note = ('The comparison excludes the selected records.' if exclude else
                  'The wider totals include any selected-session records that match the comparison filters.')
    if not exclude and (address and address != canonical_address(scope.get('source_ip')) or
                        comparison['context'].get('service') not in (None, scope['service'])):
        scope_note = ''
    comparison['note'] = ' '.join(filter(None, (scope_note, comparison.get('note'))))
    report['comparison'] = comparison
    return report


def investigation_view(question, service, addresses):
    """Choose an evidence report for requests needing more than one fact."""
    q = question.casefold()
    if addresses and re.search(r'\b(?:investigate|associated sessions|suspicious patterns|across services)\b', q):
        return 'source_investigation'
    if re.search(r'\b(?:across|cross[ -]service|related|correlat\w*)\b', q) and (
        len(re.findall(r'\b(?:ssh|web|database)\b', q)) >= 2 or re.search(r'\b(?:services|honeypots)\b', q)
    ):
        return 'cross_service'
    if service == 'database' and re.search(
        r'\b(?:sql commands?|sql execution|execut\w* sql|stole|stolen|theft|exfiltrat\w*|data loss|'
        r'successful(?:ly)? (?:access\w*|authenticat\w*|log\w*)|access(?:ed)? (?:the |my )?database)\b', q
    ):
        return 'database_outcome'
    if service == 'web' and re.search(r'\b(?:brute[ -]?force|credential stuffing|password guessing|repeated failures)\b', q):
        return 'web_brute'
    if service == 'ssh':
        if re.search(r'\b(?:recorded ssh|ssh (?:activity|evidence|logs))\b', q) and re.search(
            r'\b(?:prioriti[sz]\w*|improvements?|recommend\w*)\b', q
        ):
            return 'ssh_priorities'
        if re.search(r'\b(?:how many|count|totals?)\b', q) and sum(bool(re.search(pattern, q)) for pattern in (
            r'\bevents?\b', r'\b(?:simulated|successful|accept\w*)\b', r'\b(?:failed|failures)\b', r'\bcommands?\b'
        )) >= 2:
            return 'ssh_metrics'
        if re.search(r'\b(?:how many|count|total)\b[^.!?;]{0,30}\bssh events\b', q) and not re.search(
            r'\b(?:this|that|selected) session\b', q
        ):
            return 'ssh_metrics'
    return None


def evidence_investigation(database_file, scope, fingerprint, question, selection_reference=None, previous=None):
    divider = COMPARISON.search(question)
    primary = question[:divider.start()] if divider else question
    wider = question[divider.end():] if divider else None
    if not divider:
        named_comparison = NAMED_COMPARISON.search(question)
        if named_comparison and named_references('compare ' + named_comparison['primary']):
            primary, wider = 'compare ' + named_comparison['primary'], named_comparison['wider']
    selected = scope if scope and scope['kind'] in ('session', 'event') else None
    references = named_references(primary)
    if len(references) > 1 or (references and ADDITIONAL_SESSION.search(primary)):
        return guidance_reply('Analyze one session reference at a time. A wider activity comparison can be included separately.')
    reference = references[0] if references else None
    latest = LATEST.search(primary)
    if not (reference or latest or selected or selection_reference):
        primary, wider = question, None
    only = ONLY_SERVICE.search(primary)
    service = requested_service(only[1]) if only else requested_service(primary)
    addresses, malformed = addresses_in_question(primary)
    explicit_address = next(iter(addresses), None) if len(addresses) == 1 and not malformed else None
    if selection_reference:
        service, reference, explicit_address = selection_reference
    intents = parse_intents(question)
    table_scope = (service == 'database' or (not service and
                   (scope is None or (scope or {}).get('service') == 'database')))
    if 'database_tables' in intents and table_scope and not (reference or latest or selection_reference):
        broader_sessions = re.search(r'\b(?:(?:all|every|other|multiple)\s+(?:(?:recorded|database|mysql)\s+){0,2}sessions?'
                                     r'|across\s+(?:(?:database|mysql)\s+)?sessions)\b', primary, re.I)
        unbound_source = SOURCE_QUESTION.search(primary) and not re.search(
            r'\b(?:this|that|selected|current|the)\s+(?:database\s+)?session\b', primary, re.I)
        if (broader_sessions or unbound_source or GLOBAL_SCOPE.search(primary) or addresses or malformed
                or not selected or selected['service'] != 'database'):
            return guidance_reply('Choose one Database session or provide its exact stored reference. '
                                  'Audited table-name lookup covers one session at a time.')
    if (not (reference or latest or wider) and explicitly_all_services(primary)
            and (intents & {'comparison', 'evidence_retrieval', 'timeline'} or GLOBAL_SCOPE.search(primary))):
        if len(addresses) > 1 or malformed:
            return guidance_reply('Specify one recorded IP or compare all stored sources.')
        address = explicit_address
        if not address and SOURCE_QUESTION.search(primary):
            address = canonical_address((scope or {}).get('source_ip'))
            if not address:
                return guidance_reply('Enter the recorded source IP to compare across all services.')
        return activity_investigation(database_file, 'cross_service',
                                      {'source_ip': address, 'hours': activity_period(primary), 'service': None})
    if not reference and service == 'database' and DB_LATEST.search(primary) and DB_ACTIVITY.search(primary):
        if len(addresses) > 1 or malformed:
            return guidance_reply('Enter one valid source address for the Database activity lookup.')
        address = explicit_address
        if not address and SOURCE_QUESTION.search(primary):
            address = canonical_address((scope or {}).get('source_ip'))
            if not address:
                return guidance_reply('Enter a recorded source IP for the Database activity lookup.')
        return latest_database_activity(database_file, hours=activity_period(primary), source_ip=address)
    if not reference and not latest and service and not malformed and len(addresses) <= 1:
        legacy = LEGACY_REFERENCE.search(primary)
        if legacy:
            # Legacy human-readable IDs require an exact stored match before taking over routing.
            candidate = legacy[1]
            if find_selection(database_file, service, candidate, explicit_address, activity_period(primary)):
                reference = candidate
    selected_reference = REFERENCE_QUERY.search(primary)
    if (reference or latest) and (len(addresses) > 1 or malformed):
        return guidance_reply('Use one valid recorded source address to narrow the session lookup.')
    if reference or latest:
        if reference:
            address = explicit_address
            hours = activity_period(primary)
        else:
            address = explicit_address or (scope or {}).get('source_ip')
            service = service or (scope or {}).get('service')
            hours = activity_period(primary, (scope or {}).get('hours'))
        matches = find_selection(database_file, service, reference, address, hours)
        if not matches:
            subject = f'reference {reference}' if reference else 'session or attempt in the requested scope'
            return guidance_reply(f'No stored evidence matched {subject}. Check the reference or use Choose a session.')
        if len(matches) > 1:
            return guidance_reply('This reference matches more than one stored selection. Add its service and recorded source IP, or choose a session.')
        evidence = read_evidence(matches[0], database_file)
        if matches[0] == selected and evidence['fingerprint'] != fingerprint:
            raise StaleSelection()
        report = session_response(evidence, question, select=True)
        return add_comparison(report, wider, database_file) if wider and 'evidence' in report else report

    if selected and (wider or selected_reference) and (not service or service == selected['service']) and not explicit_address:
        evidence = read_evidence(selected, database_file)
        if evidence['fingerprint'] != fingerprint:
            raise StaleSelection()
        report = session_response(evidence, question)
        return add_comparison(report, wider, database_file) if wider and 'evidence' in report else report

    view = investigation_view(question, service, addresses)
    if view:
        if len(addresses) > 1 or malformed:
            return guidance_reply('Enter a single valid source address or ask across all stored activity.')
        previous = scope or {}
        address = explicit_address
        if not address and SOURCE_QUESTION.search(question):
            address = canonical_address(previous.get('source_ip'))
            if not address:
                return guidance_reply('Enter the source IP address to investigate, or choose a session with a recorded address.')
        hours = activity_period(question, previous.get('hours') if address == previous.get('source_ip') else None)
        return activity_investigation(database_file, view, {'source_ip': address, 'hours': hours, 'service': service})

    matching_scope = not explicit_address and (not service or service == (scope or {}).get('service'))
    explain_requested = 'follow_up_explanation' in intents and matching_scope and not wider and not GLOBAL_SCOPE.search(question)
    if explain_requested:
        if previous and previous['scope'] == scope:
            explanation = explain_finding(previous)
            if explanation:
                combined = intents - {'follow_up_explanation', 'evidence_retrieval', 'reference'}
                if selected and combined:
                    evidence = read_evidence(selected, database_file)
                    if evidence['fingerprint'] != fingerprint:
                        raise StaleSelection()
                    if evidence['fingerprint'] == explanation['evidence'].get('fingerprint'):
                        report = session_response(evidence, question)
                        report['sections'] = explanation['sections'] + report['sections']
                        return report
                return explanation
        if not selected:
            return guidance_reply('There is no evidence-backed finding in this chat yet. Ask about a recorded session or source first.')
    session_intents = {'timeline', 'behaviour_analysis', 'risk_assessment', 'recommendations', 'limitations', 'change_evidence', 'follow_up_explanation'}
    if selected and selected['service'] == 'database':
        session_intents.add('database_tables')
    same_session_question = (REPORT.search(question) or intents & session_intents or
                             wants_analysis(question, selected) or wants_recommendations(question) or
                             ('commands' in intents and re.search(r'\b(?:those|that session|this session|this ssh session)\b', question, re.I)))
    if selected and same_session_question and matching_scope and not GLOBAL_SCOPE.search(question):
        evidence = read_evidence(selected, database_file)
        if evidence['fingerprint'] != fingerprint:
            raise StaleSelection()
        if 'follow_up_explanation' in intents and not (intents - {'follow_up_explanation', 'evidence_retrieval'}):
            report = compose_session_report(evidence, question, {'behaviour_analysis', 'risk_assessment'})
            report['note'] = 'The previous finding is unavailable. This explanation uses the currently selected records.'
            return report
        return session_response(evidence, question)
    if not selected and selected_reference:
        return guidance_reply('The current view covers activity records. To revisit an earlier session, open its evidence link or enter its recorded reference.')
    return None


def scoped_analysis_report(database_file, scope, question):
    """Find the evidence for interpretive prompts that have no dedicated lookup yet."""
    addresses, malformed = addresses_in_question(question)
    if len(addresses) > 1 or malformed:
        return guidance_reply('Specify one recorded source address for this investigation.')
    service = requested_service(question)
    if not scope and re.search(r'\b(?:this|that|selected) (?:ssh |web |database )?(?:session|attempt)\b', question, re.I):
        return guidance_reply('Choose the recorded session or include its reference so I can review the right events.')
    if scope and scope['kind'] in ('session', 'event') and not addresses and (not service or service == scope['service']):
        return None
    view = analysis_view(question, service or (scope or {}).get('service'))
    if view == 'cross_service':
        service = None
    elif not service:
        service = (scope or {}).get('service')
    if not (view or scope or addresses or service):
        return None
    address = next(iter(addresses), None)
    if not address and scope and scope['kind'] == 'source' and view != 'cross_service':
        address = scope.get('source_ip')
    if not address and SOURCE_QUESTION.search(question):
        address = canonical_address((scope or {}).get('source_ip'))
        if not address:
            return guidance_reply('Choose a recorded source address for this investigation.')
    period = (scope or {}).get('hours') if not addresses and view != 'cross_service' else None
    filters = {'source_ip': address, 'hours': activity_period(question, period), 'service': service}
    if view == 'database_recent' or (service == 'database' and DB_ACTIVITY.search(question)):
        return latest_database_activity(database_file, hours=filters['hours'], source_ip=address)
    if view:
        return activity_investigation(database_file, view, filters)
    focus = 'next' if wants_recommendations(question) else 'intent'
    report = activity_reply(database_file, focus=focus, **filters)
    if address and source_advice(question, []) == 'block':
        report['sections'] = [blocking_checks(), *report['sections']]
    return report


def addresses_in_question(question):
    addresses = set()
    malformed = False
    for match in IP_TOKEN.finditer(question):
        candidate = match.group().rstrip('.')
        if candidate.count('.') != 3 and candidate.count(':') < 3 and '::' not in candidate:
            continue
        address = canonical_address(candidate)
        if address and question[match.end():match.end()+1] != '/':
            addresses.add(address)
        else:
            malformed = True
    return addresses, malformed


def activity_period(question, previous=None):
    if PERIOD_RESET.search(question):
        return None
    match = PERIOD.search(question)
    if not match:
        return previous
    unit = match.group(2).lower().rstrip('s')
    hours = int(match.group(1) or '1') * {'hour': 1, 'day': 24, 'week': 168}[unit]
    if not 1 <= hours <= MAX_HOURS:
        raise ValueError('Choose a time range between one hour and 365 days.')
    return hours


def validate_chat_scope(scope, fingerprint):
    if scope is None and fingerprint is None:
        return None
    if isinstance(scope, dict) and scope.get('kind') in ('system', 'source') and fingerprint is None:
        is_source = scope['kind'] == 'source'
        required = {'kind', 'hours'} | ({'source_ip'} if is_source else set())
        if set(scope) not in (required, required | {'service'}):
            raise ValueError('Invalid activity context.')
        hours = scope['hours']
        if hours is not None and (type(hours) is not int or not 1 <= hours <= MAX_HOURS):
            raise ValueError('Invalid activity time range.')
        result = {'kind': scope['kind'], 'hours': hours}
        if 'service' in scope:
            if not isinstance(scope['service'], str) or scope['service'] not in SERVICE_NAMES:
                raise ValueError('Invalid activity service.')
            result['service'] = scope['service']
        if is_source:
            address = canonical_address(scope['source_ip'])
            if address is None:
                raise ValueError('Invalid source address.')
            result['source_ip'] = address
        return result
    if not isinstance(fingerprint, str) or len(fingerprint) != 64:
        raise ValueError('Invalid session fingerprint.')
    return validate_scope(scope)


def activity_selection(scope, question, history):
    """Return (view, filters), or a validation hint; a missing view means converse."""
    focus = record_request(question, history)
    conversation = conversational_request(question)
    addresses, malformed = addresses_in_question(question)
    literal = bool(addresses and canonical_address(question.strip(' ?!`[]')))
    lookup = not conversation and (focus is not None or literal or
        bool(re.search(r'\b(?:look up|search (?:for|activity)|activity (?:for|from|of)|what (?:did|has)|'
                       r'what .{1,90} (?:does|did) (?:in|on))\b', question, re.I)))
    explicit_source = len(addresses) == 1 and not malformed and not is_general_guidance(question, history)
    address = next(iter(addresses), None) if lookup or explicit_source else None
    if lookup and len(addresses) > 1:
        return None, None, 'I found more than one IP address. Ask about one address at a time.'
    if lookup and (malformed or (not address and re.search(r'[a-f\d:]{2,}%[\w-]+', question, re.I))):
        return None, None, 'Enter a single IPv4 or IPv6 address without a subnet or interface suffix.'

    is_activity = scope is not None and scope['kind'] in ('source', 'system')
    previous = scope if is_activity else {}
    source_question = bool(SOURCE_QUESTION.search(question))
    all_activity = not conversation and not source_question and not address and bool(GLOBAL_SCOPE.search(question))
    period_change = not conversation and bool(PERIOD.search(question) or PERIOD_RESET.search(question))
    filter_change = not conversation and bool(SERVICE_ONLY.fullmatch(question))
    if not address and not all_activity:
        address = previous.get('source_ip')
        if source_question and scope and not is_activity:
            address = canonical_address(scope.get('source_ip'))
    if source_question and lookup and not address:
        return None, None, 'Enter the source IP address to look up, or choose a session with a recorded address.'

    same_address = address == previous.get('source_ip') and not all_activity
    hours = activity_period(question, previous.get('hours') if same_address else None) if not conversation else previous.get('hours')
    explicit_service = requested_service(question)
    service_switch = bool(scope and not is_activity and explicit_service and explicit_service != scope['service'] and lookup)
    service = ((explicit_service if lookup or filter_change else None)
               or (previous.get('service') if same_address else None))
    if not focus and (literal or (lookup and address and addresses) or all_activity or period_change or filter_change):
        focus = 'overview'
    pivot = bool(address and (lookup or source_question or explicit_source)) or all_activity or period_change or filter_change or service_switch
    if scope is not None and not is_activity and not pivot:
        return focus, None, None
    if focus or is_activity or address:
        return focus, {'source_ip': address, 'hours': hours, 'service': service}, None
    return None, None, None


def mark_evidence_read(data):
    """Record when evidence was ready, before waiting for the model."""
    evidence = data.get('evidence')
    if evidence is not None and 'read_at' not in evidence:
        evidence['read_at'] = datetime.now(timezone.utc).isoformat()
    if data.get('comparison'):
        mark_evidence_read(data['comparison'])


def describe_chat_reply(data):
    mark_evidence_read(data)
    evidence = data.get('evidence') or {}
    status = data.get('ai_status')
    mode = {'completed': 'live_ollama', 'evidence_based': 'deterministic'}.get(status, 'local_fallback')
    data['provenance'] = {
        'mode': mode,
        'model': data.get('model') if mode != 'deterministic' else None,
        'model_version': None,
        'model_attempted': data.get('ai_attempted', False),
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'evidence_at': evidence.get('last_seen'),
        'evidence_read_at': evidence.get('read_at'),
        # Scope fingerprint, including the loaded evidence. Aggregate views have no fingerprint.
        'evidence_snapshot_id': evidence.get('fingerprint'),
        'response_id': uuid4().hex,
        'cache_age_seconds': None,
        'fallback_reason': (data.get('fallback_reason') or status or 'unavailable') if mode == 'local_fallback' else None,
    }
    limits = list((data.get('assessment') or {}).get('limitations', ()))
    for section in data.get('sections', ()):
        if 'limitation' in section['title'].lower():
            limits.extend(item['text'] for item in section['items'])
    if evidence and not limits:
        if evidence['scope']['kind'] in ('session', 'event'):
            limits.extend(assessment(evidence)['limitations'])
        else:
            limits.append('Recorded source addresses may be shared. Events alone do not establish who controlled a client or whether a real host was compromised.')
    if evidence and evidence.get('truncated'):
        limits.append('Citations and the evidence drawer show a subset of the matching records.')
    data['evidence_limitations'] = list(dict.fromkeys(limits))
    if data.get('comparison'):
        describe_chat_reply(data['comparison'])


def register_session_chat(app, investigation_lock, database_file=DATABASE_FILE):
    from flask import jsonify,make_response,request
    memory = ChatMemory()
    def response(body,status=200):return jsonify(body),status,{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}
    def unique_args(allowed):
        if set(request.args)-set(allowed) or any(len(request.args.getlist(k))!=1 for k in request.args):raise ValueError()
        return dict(request.args)
    def read_failure(error):
        if isinstance(error,LookupError):return response({'error':'Selected evidence was not found.'},404)
        if isinstance(error,(ValueError,TypeError)):return response({'error':'Invalid selection or request.'},400)
        interrupted = getattr(error, 'sqlite_errorcode', None) == getattr(sqlite3, 'SQLITE_INTERRUPT', 9) or str(error) == 'interrupted'
        if isinstance(error, sqlite3.OperationalError) and interrupted:
            return response({'error':'The evidence query reached its time limit. Try a specific IP, service or shorter time range.'},503)
        return response({'error':'HoneyHive evidence is unavailable. Check the existing database and retry.'},503)

    @app.route('/api/session-chat/sessions',methods=['GET'])
    def hh_chat_sessions():
        try:
            args=unique_args(('service','limit','offset','search'))
            data=list_scopes(args.get('service'),int(args.get('limit','20')),int(args.get('offset','0')),args.get('search',''),database_file)
            return response(data)
        except (ValueError,TypeError,LookupError,OSError,sqlite3.Error) as error:return read_failure(error)

    @app.route('/api/session-chat/evidence',methods=['GET'])
    def hh_chat_evidence():
        try:
            e=read_evidence(unique_args(('service','kind','reference','source_ip')),database_file)
            return response(dict(evidence=e,assessment=assessment(e)))
        except (ValueError,TypeError,LookupError,OSError,sqlite3.Error) as error:return read_failure(error)

    @app.route('/api/session-chat/reference',methods=['GET'])
    def hh_chat_reference():
        try:
            args=unique_args(('service','reference','source_ip'))
            service, reference, address=validate_reference_selection(args)
            matches=find_selection(database_file,service,reference,address)
            if not matches:
                raise LookupError('Selected evidence was not found.')
            if len(matches)>1:
                return response({'error':'This reference matches multiple stored selections. Choose the session with its recorded source.'},409)
            evidence=read_evidence(matches[0],database_file)
            return response(dict(evidence=evidence,assessment=assessment(evidence)))
        except (ValueError,TypeError,LookupError,OSError,sqlite3.Error) as error:return read_failure(error)

    @app.route('/api/session-chat/ask',methods=['POST'])
    def hh_chat_ask():
        if request.headers.get('X-HoneyHive-Chat') != '1':
            return response({'error': 'Open session chat from this dashboard.'}, 403)
        reason = rejected_origin(request)
        if reason:
            return response({'error': reason}, 403)
        if request.content_length and request.content_length>16000:return response({'error':'Request too large.'},413)
        if not request.is_json:return response({'error':'Send JSON.'},415)
        raw=request.stream.read(16001)
        if len(raw)>16000:return response({'error':'Request too large.'},413)
        try:
            body=json.loads(raw)
            required = {'scope', 'fingerprint', 'question', 'history'}
            if not isinstance(body, dict) or not required <= set(body) <= required | {'fallback_only', 'selection_reference', 'chat_state'}:
                raise ValueError()
            fallback_only = body.get('fallback_only', False)
            if type(fallback_only) is not bool:
                raise ValueError()
            scope=validate_chat_scope(body['scope'],body['fingerprint'])
            fingerprint = body['fingerprint']
            use_memory = 'chat_state' in body
            key = body.get('chat_state')
            if key is not None and not valid_token(key):
                raise ValueError()
            owner = request.cookies.get(COOKIE_NAME)
            previous = memory.read(owner, key) if use_memory else None
            if scope is None and previous:
                scope, fingerprint = previous['scope'], previous['fingerprint']
            question,history=validate_dialog(body['question'],body['history'])
            ai_opt_in = OLLAMA_OPT_IN.match(question)
            if ai_opt_in:
                question = question[ai_opt_in.end():].strip()
            reset = RESET_SCOPE.match(question)
            if reset:
                scope, fingerprint, previous, history = None, None, None, []
                question = question[reset.end():].strip()
            selection_reference = validate_reference_selection(body['selection_reference']) if 'selection_reference' in body else None
        except (ValueError,TypeError,KeyError,RecursionError):
            return response({'error':'Invalid chat request. Keep the question under 600 characters.'},400)

        def reply(data, verified=None):
            describe_chat_reply(data)
            if not use_memory:
                return response(data)
            state = next_state(data if verified is None else verified, previous)
            data['chat_state'] = None
            if state is None:
                return response(data)
            browser_owner = owner if valid_token(owner) else token_urlsafe(32)
            data['chat_state'] = memory.save(browser_owner, state)
            result = make_response(response(data))
            if browser_owner != owner:
                result.set_cookie(COOKIE_NAME, browser_owner, httponly=True, samesite='Strict',
                                  secure=secure_origin(request), path='/api/session-chat')
            return result

        def verified_reply(report, force_analysis=False):
            evidence = report.get('evidence')
            if not evidence:
                return reply(report)
            result = {**report, 'label': 'Verified Evidence'}
            if report.get('retain_finding') or not (force_analysis or wants_analysis(question, evidence['scope'])):
                return reply(result)
            if not evidence['events']:
                result.update(ai_status='fallback', ai_attempted=False, fallback_reason='no_supporting_records',
                              note=' '.join(filter(None, (report.get('note'),
                                  'AI interpretation is unavailable because no supporting records were loaded.'))))
                return reply(result, verified=report)
            mark_evidence_read(report)
            model_reply = interpret_verified_report(question, report, investigation_lock, fallback_only=fallback_only)
            result.update({key: value for key, value in model_reply.items() if key not in ('item', 'note')})
            result['note'] = ' '.join(filter(None, (report.get('note'), model_reply.get('note'))))
            if model_reply['ai_status'] == 'completed':
                result['sections'] = report['sections'] + [{'title': 'AI Analysis', 'items': [model_reply['item']]}]
            return reply(result, verified=report)

        try:
            report = evidence_investigation(database_file, scope, fingerprint, question, selection_reference, previous)
            if ai_opt_in:
                if report is None and scope and scope.get('service') == 'ssh' and scope['kind'] == 'session':
                    evidence = read_evidence(scope, database_file)
                    if evidence['fingerprint'] != fingerprint:
                        raise StaleSelection()
                    report = session_response(evidence, question)
                if report is None:
                    return reply(guidance_reply('Choose an SSH session or include its stored reference for an Ollama interpretation.'))
                return verified_reply(report, force_analysis=True)
            if report is not None:
                if selection_reference:
                    return reply(report)
                return verified_reply(report)
            if not selection_reference and (wants_analysis(question, scope) or wants_recommendations(question)):
                contextual = scoped_analysis_report(database_file, scope, question)
                if contextual is not None:
                    return verified_reply(contextual)
            try:
                focus, filters, hint = activity_selection(scope, question, history)
            except ValueError as error:
                return response({'error':str(error)},400)
            if hint:
                return reply(guidance_reply(hint))
            general_scope = scope is None or (scope['kind'] == 'system' and not scope.get('service') and not scope.get('hours'))
            if general_scope and wants_recommendations(question) and not history and not focus and not (filters and filters.get('source_ip')):
                guidance = hardening_reply(question) or hardening_reply('How can I improve the security of my honeypot?')
                guidance['label'] = 'Security Recommendations'
                return reply(guidance)
            if not focus and general_scope and not (filters and filters.get('source_ip')) and is_general_guidance(question, history):
                return reply(answer_question(question, history, scope, investigation_lock, fallback_only=fallback_only))
            if filters is not None:
                advice = source_advice(question, history) if not focus and filters['source_ip'] else None
                report = activity_reply(database_file, focus=focus or ('next' if advice else 'overview'), **filters)
                if focus:
                    return verified_reply(report)
                if advice == 'block':
                    report['sections'] = [blocking_checks(), *report['sections']]
                return verified_reply(report, force_analysis=not advice and not wants_recommendations(question))
            if scope is not None:
                evidence = read_evidence(scope, database_file)
                if evidence['fingerprint'] != fingerprint:
                    return response({'error':'Evidence changed. Refresh this selection before continuing.','code':'stale'},409)
                facts = assessment(evidence)
                if focus:
                    grounded = evidence_answer(evidence, question, history, facts)
                    if grounded is not None:
                        return reply(grounded)
                return verified_reply(session_response(evidence, question), force_analysis=not focus)
            return reply(answer_question(question, history, None, investigation_lock, fallback_only=fallback_only))
        except StaleSelection:
            return response({'error':'Evidence changed. Refresh this selection before continuing.','code':'stale'},409)
        except (ValueError,TypeError,LookupError,OSError,sqlite3.Error) as error:return read_failure(error)
        except Exception as error:
            app.logger.warning('Session chat request failed (%s)', type(error).__name__)
            return response({'error': 'The dashboard could not complete the chat request (HTTP 500).',
                             'code': 'chat_internal'}, 500)
