"""Bounded read-only session evidence and conservative cited assessments."""
from collections import Counter
from contextlib import contextmanager, closing
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import time

if __package__:
    from .decoy_capture import DATABASE_TABLES, DEMO_ORIGIN, FUNCTIONAL_ORIGIN, functional_fields
    from .database_sessions import safe_event as database_event, summarize, timestamp
    from .command_detector import classify_command
    from .demo_sessions import WEB_EVENTS
    from .evidence_redaction import COMMAND_WITHHELD, safe_command, safe_event_text, valid_evidence_reference
else:
    from decoy_capture import DATABASE_TABLES, DEMO_ORIGIN, FUNCTIONAL_ORIGIN, functional_fields
    from database_sessions import safe_event as database_event, summarize, timestamp
    from command_detector import classify_command
    from demo_sessions import WEB_EVENTS
    from evidence_redaction import COMMAND_WITHHELD, safe_command, safe_event_text, valid_evidence_reference

DATABASE_FILE = Path(__file__).resolve().parent.parent/'data/honeyhive.db'
MAX_EVENTS = 200
MAX_JSON = 32768
SERVICES = {'ssh', 'web', 'database'}
WEB_DEMO_FACTS = {
    'web.login.failed': 'The demo login was refused.',
    'web.login.accepted': 'The demo login was accepted.',
    'web.session.page': 'A page visit in the demo workspace was recorded.',
    'web.session.action': 'The sample report was previewed in the demo workspace.',
    'web.session.closed': 'The demo workspace recorded sign-out.',
}
WEB_FUNCTIONAL_FACTS = {
    'web.login.failed': 'The Web decoy rejected this login.',
    'web.login.accepted': 'The Web decoy accepted this login and created a session.',
    'web.session.page': 'The Web decoy recorded a page visit.',
    'web.session.action': 'The Web decoy recorded an authenticated action.',
    'web.session.closed': 'The Web decoy recorded a sign-out.',
}
REF = "CASE WHEN service='web' OR session_id IS NULL OR session_id='' THEN source_event_id ELSE session_id END"
KIND = "CASE WHEN service='web' OR session_id IS NULL OR session_id='' THEN 'event' ELSE 'session' END"
SELECT = 'source_event_id,timestamp,session_id,source_ip,service,event_type,risk_level,substr(event_json,1,?) AS event_json,length(CAST(event_json AS BLOB)) AS json_size'


def validate_scope(scope):
    if not isinstance(scope,dict) or set(scope) != {'service','reference','source_ip','kind'}:
        raise ValueError('Select one session or attempt.')
    if scope['service'] not in SERVICES or scope['kind'] not in ('event','session'):
        raise ValueError('Invalid service or grouping.')
    for key in ('reference','source_ip'):
        if not isinstance(scope[key],str) or len(scope[key])>512:
            raise ValueError('Invalid selection identifier.')
    if not valid_evidence_reference(scope['reference']):
        raise ValueError('Invalid selection identifier.')
    if scope['service']=='web' and scope['kind']!='event':
        raise ValueError('Web evidence is selected by individual attempt.')
    return dict(scope)


@contextmanager
def connection(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        deadline=time.monotonic()+3
        db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        db.create_function('hh_valid_reference', 1, valid_evidence_reference, deterministic=True)
        db.execute('BEGIN')
        yield db


def list_scopes(service, limit=20, offset=0, search='', database_file=DATABASE_FILE):
    if service not in SERVICES or type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or not 0<=offset<=1000000:
        raise ValueError('Invalid service or pagination.')
    if not isinstance(search,str) or len(search)>128: raise ValueError('Search is too long.')
    where=f"service=? AND hh_valid_reference({REF}) AND (instr({REF},?)>0 OR instr(COALESCE(source_ip,''),?)>0)"
    grouping=f"{KIND},{REF},COALESCE(source_ip,'')"
    args=(service,search,search)
    with connection(database_file) as db:
        total=db.execute(f'SELECT COUNT(*) FROM (SELECT 1 FROM honeypot_events WHERE {where} GROUP BY {grouping})',args).fetchone()[0]
        rows=db.execute(f"SELECT {KIND} AS kind,{REF} AS reference,COALESCE(source_ip,'') AS source_ip,"
                        f"MIN(timestamp) AS first_seen,MAX(timestamp) AS last_seen,COUNT(*) AS event_count "
                        f"FROM honeypot_events WHERE {where} GROUP BY {grouping} "
                        'ORDER BY last_seen DESC,kind,reference,source_ip LIMIT ? OFFSET ?',args+(limit,offset)).fetchall()
    return dict(sessions=[dict(row,service=service) for row in rows],total=total,limit=limit,
                offset=offset,has_more=offset+len(rows)<total)


def project(row):
    result={k:row[k] for k in ('source_event_id','timestamp','session_id','source_ip','service','event_type')}
    result['metadata_status']='available'
    try:
        if row['json_size']>MAX_JSON: raise ValueError()
        raw=json.loads(row['event_json'])
        if not isinstance(raw,dict): raise ValueError()
        for key in ('source_event_id','timestamp','session_id','source_ip','service','event_type'):
            if key in raw and raw[key]!=row[key]: raise ValueError()
        if row['service']=='database':
            return dict(database_event(row),service='database')
        # Never forward passwords, free-form messages, cookies, environment or arbitrary JSON.
        if isinstance(raw.get('username'),str): result['username']=safe_event_text(raw['username'],raw,128)
        if row['service']=='ssh' and row['event_type']=='cowrie.command.input':
            command=raw.get('command')
            if not isinstance(command,str):
                result['command_status']='not_recorded'
            else:
                display=safe_command(command,raw)
                secret=display==COMMAND_WITHHELD
                result['command_withheld']=secret
                result['command']=display
                result['command_shortened']=len(command)>1000
                classification={'category':'Withheld','risk_level':'Unknown'} if secret else classify_command(display)
                result['command_category']=classification['category']
                result['command_risk']=classification['risk_level']
        if row['service']=='web':
            # Attribution metadata may explain Docker routing; never invent browser correlation.
            for key in ('capture_context','client_ip_source','ingress'):
                if isinstance(raw.get(key),str): result[key]=safe_event_text(raw[key],raw,128)
            result.update(functional_fields(result, raw))
            if (raw.get('evidence_origin') == DEMO_ORIGIN and raw.get('capture_context') == 'web_postlogin_simulation'
                    and row['event_type'] in WEB_EVENTS):
                result['evidence_origin'] = DEMO_ORIGIN
                for key, allowed in WEB_EVENTS[row['event_type']].items():
                    value = raw.get(key)
                    if isinstance(value, str) and value in allowed:
                        result[key] = value
            if type(raw.get('original_client_verified')) is bool:
                result['original_client_verified']=raw['original_client_verified']
    except (ValueError,TypeError,RecursionError):
        result['metadata_status']='unavailable'
    return result


def read_evidence(scope, database_file=DATABASE_FILE):
    scope=validate_scope(scope)
    where=f"service=? AND {KIND}=? AND {REF}=? AND COALESCE(source_ip,'')=?"
    args=(scope['service'],scope['kind'],scope['reference'],scope['source_ip'])
    with connection(database_file) as db:
        def recorded_time(value):
            parsed = timestamp(value)
            return parsed if math.isfinite(parsed) else None

        db.create_function('hh_recorded_time', 1, recorded_time, deterministic=True)
        total = db.execute(f'SELECT COUNT(*) FROM honeypot_events WHERE {where}', args).fetchone()[0]
        if not total: raise LookupError('Selected evidence was not found.')
        rows=db.execute(f'SELECT {SELECT} FROM honeypot_events WHERE {where} '
                        'ORDER BY hh_recorded_time(timestamp) IS NULL, hh_recorded_time(timestamp), source_event_id LIMIT ?',
                        (MAX_JSON,)+args+(MAX_EVENTS,)).fetchall()
        first_seen = rows[0]['timestamp'] if recorded_time(rows[0]['timestamp']) is not None else None
        if total > len(rows) and first_seen:
            last_seen = db.execute(f'SELECT timestamp FROM honeypot_events WHERE {where} '
                                   'ORDER BY hh_recorded_time(timestamp) DESC, source_event_id DESC LIMIT 1', args).fetchone()[0]
        else:
            last_seen = next((row['timestamp'] for row in reversed(rows) if recorded_time(row['timestamp']) is not None), None)
    events=[project(row) for row in rows]
    if any(not isinstance(e['source_event_id'],str) or not e['source_event_id'] for e in events):
        raise ValueError('Evidence has no usable event reference.')
    database=None
    if scope['service']=='database':
        database=summarize(list(events),total,scope['kind']=='session')
        database={k:v for k,v in database.items() if k!='timeline'}
    for i,e in enumerate(events,1): e['citation']='E'+str(i)
    result=dict(scope=scope,events=events,total_events=total,loaded_events=len(events),
                first_seen=first_seen,last_seen=last_seen,truncated=total>len(events),
                metadata_unavailable=sum(e['metadata_status']!='available' for e in events),database=database)
    result['fingerprint']=hashlib.sha256(json.dumps(result,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()
    return result


def assessment(evidence):
    events=evidence['events']; service=evidence['scope']['service']
    counts=Counter(e['event_type'] for e in events)
    table_reads = [e for e in events if e.get('service') == 'database'
                   and e['event_type'] == 'database.command.observed'
                   and e.get('metadata_status') == 'available' and e.get('evidence_origin') == FUNCTIONAL_ORIGIN
                   and e.get('command_name') == e.get('command_outcome') == 'table_read'
                   and e.get('observed_schema') == 'operations' and e.get('observed_table') in DATABASE_TABLES]
    tables = {}
    for event in table_reads:
        tables.setdefault(f"{event['observed_schema']}.{event['observed_table']}", event)
    table_refs = [event['citation'] for event in tables.values()]
    table_fact = (f"The loaded audit evidence records {len(table_reads)} table read events across "
                  f"{len(tables)} distinct {'table' if len(tables) == 1 else 'tables'}: {', '.join(tables)}.")
    def refs(*kinds): return [e['citation'] for e in events if not kinds or e['event_type'] in kinds][:8]
    def item(message, citations=None): return dict(text=message,citations=citations if citations is not None else refs())
    limits=['Possible intent is an interpretation, not proof of who operated the client or why.',
            'Recorded source addresses may be Docker/private addresses and may represent multiple clients.']
    incomplete=evidence['truncated'] or evidence['metadata_unavailable']
    if evidence['truncated']: limits.append(f"Only the earliest {len(events)} of {evidence['total_events']} events are loaded; later outcomes may be missing.")
    if evidence['metadata_unavailable']: limits.append(f"Metadata unavailable for {evidence['metadata_unavailable']} loaded events.")
    if evidence['scope']['kind']=='event': limits.append('This is one recorded observation/attempt, not an established multi-event session.')
    if service=='ssh':
        good=counts['cowrie.login.success']; bad=counts['cowrie.login.failed']; commands=counts['cowrie.command.input']
        happened=item(f'Loaded evidence records {good} simulated successful SSH logins, {bad} failed logins and {commands} command inputs. The timeline below shows their recorded order.')
        if good:
            success=item('Access to the simulated SSH environment was recorded. This does not establish real host compromise. Captured command inputs show requests, not successful execution or their effects.',refs('cowrie.login.success','cowrie.command.input'))
        elif bad:
            success=item('Failed SSH login was recorded; no successful login is present in the loaded evidence. Missing later events could change this assessment.',refs('cowrie.login.failed'))
        else:
            success=item('The loaded SSH evidence does not establish a successful login or real host compromise.')
        categories=list(dict.fromkeys(e.get('command_category') for e in events if e.get('command_category')))
        if categories:
            intent=item('Command-rule observations: '+', '.join(categories)+'. These suggest behavior to review; recorded input alone cannot establish motive or command success.',refs('cowrie.command.input'))
        else:
            intent=item('The client interacted with the SSH service; intent beyond the recorded connection/login activity is not established.')
        checks=[item('Review the command sequence and any available Cowrie session output before claiming a command worked.',refs('cowrie.command.input') or refs()),
                item('Compare this session time and reference with your authorized tests. Confirm expected honeypot isolation before treating simulated access as a host incident.')]
    elif service=='web' and events and events[0].get('evidence_origin') == FUNCTIONAL_ORIGIN:
        first = events[0]
        route = first.get('route')
        happened = item(WEB_FUNCTIONAL_FACTS[first['event_type']] + (f' Recorded route: {route}.' if route else ''))
        intent = item('The recorded request shows the client interaction. Motive requires additional evidence.')
        if counts['web.login.failed']:
            success = item('The decoy refused authentication for this attempt.')
        elif counts['web.login.accepted']:
            success = item('The account authenticated to the Web decoy.')
        else:
            success = item('This event was recorded in an authenticated Web decoy session.')
        checks = [item('Open the matching session in Web Login evidence to review its sequence and compare the activity with authorized use.')]
        limits.append('The Web decoy serves synthetic records. Access applies to the decoy account.')
    elif service=='web' and events and all(e.get('evidence_origin') == DEMO_ORIGIN for e in events):
        first = events[0]
        happened = item(WEB_DEMO_FACTS.get(first['event_type'], 'An event from the demo workspace was recorded.'))
        intent = item('This event came from a local preview. Review the recorded action and its session for context.')
        if counts['web.login.failed']:
            success = item('This request did not enter the simulated Web workspace.', refs('web.login.failed'))
        elif counts['web.login.accepted']:
            success = item('The local preview accepted entry into its simulated Web workspace.', refs('web.login.accepted'))
        else:
            success = item('The selected record shows activity within the simulated Web workspace.')
        checks = [item('Use the session ID in the Web evidence table to review related events.')]
        limits.append('This is local demo preview evidence.')
    elif service=='web':
        failed=counts['web.login.failed']
        happened=item('This selection is one stored Web login attempt. '+('A login failure was recorded.' if failed else 'Review the recorded event type below.'))
        intent=item('The client submitted a Web login attempt. One attempt does not establish credential guessing, brute force, or malicious intent.')
        success=item('The selected login attempt was recorded as failed. It provides no evidence of successful authentication or a wider browser session.' if failed else 'The selected Web event does not establish successful authentication.')
        checks=[item('Compare the attempted username and timestamp with authorized test records.'),
                item('Inspect other Web attempts and trusted ingress logs before concluding there was a repeated attack or attributing an original client.')]
    elif evidence['database'].get('evidence_origin') == FUNCTIONAL_ORIGIN:
        reads = sum(e.get('command_outcome') == 'table_read' for e in events)
        outcome = evidence['database']['outcome']
        happened = item(f"MariaDB audit recorded {counts['database.connection']} connection observations and {reads} table read events.")
        if table_reads:
            happened = item(f"MariaDB audit recorded {counts['database.connection']} connection observations. " + table_fact,
                            table_refs + [ref for ref in refs('database.connection') if ref not in table_refs][:8-len(table_refs)])
        if outcome == 'decoy_login_accepted':
            success = item('The account authenticated to the read-only MariaDB decoy.',
                           refs('database.auth.accepted'))
        elif outcome == 'decoy_login_rejected':
            success = item('MariaDB rejected this decoy login.', refs('database.auth.rejected'))
        else:
            success = item('The loaded MariaDB audit records do not establish authentication.')
        intent = item('Qualified table identifiers are unavailable in the loaded audit evidence; table access beyond these records is unknown.',
                      refs('database.command.observed') or refs())
        checks = [item('Compare the login and audited table activity with the expected use of the decoy account.')]
        limits.append('MariaDB table audit evidence contains table identifiers. Statement text and returned rows were not collected.')
        if not evidence['database']['lifecycle_complete']:
            limits.append('The full Database audit sequence is unavailable.')
    elif evidence['database']['outcome'] == 'simulated_acceptance':
        queries = [e for e in events if e.get('command_name') == 'query' and e['event_type'] == 'database.command.observed']
        operations = ', '.join(sorted({e['sql_operation'] for e in queries if e.get('sql_operation')}))
        detail = f' Recorded operation categories: {operations}.' if operations else ''
        query_label = 'query request' if len(queries) == 1 else 'query requests'
        happened = item(f'The local preview recorded simulated acceptance and {len(queries)} {query_label}.' + detail,
                        refs('database.auth.accepted', 'database.command.observed'))
        success = item('The demo accepted entry into a simulated MySQL session and did not execute SQL.',
                       refs('database.auth.accepted', 'database.command.observed'))
        intent = item('The query category describes the recorded request. The statement text and effects were not collected.',
                      refs('database.command.observed') or refs())
        checks = [item('Review the ordered command requests and recorded closure for this demo session.')]
        limits.append('This is local demo preview evidence.')
        if not evidence['database']['lifecycle_complete']:
            limits.append('Database lifecycle is partial/legacy or lacks a complete indexed sequence.')
    else:
        db=evidence['database'];outcome=db['outcome']
        happened=item(f"The loaded Database lifecycle contains {counts['database.connection']} connection observations, {counts['database.handshake.parsed']} parsed handshakes and {counts['database.auth.rejected']} simulated rejections.")
        success=item('Authentication was rejected by the simulation; password validity was not tested. No successful authentication or SQL execution is established.' if outcome=='simulated_rejection' else
                     'The client closed before a response was recorded; authentication or SQL execution is not established.' if outcome=='closed_before_response' else
                     'No authentication outcome was recorded; the session is not assumed active. No SQL execution is established.' if outcome=='outcome_not_recorded' else
                     'Recorded outcome: '+outcome.replace('_',' ')+'. This does not establish successful authentication, password validity or SQL execution.',
                     refs('database.auth.rejected','database.connection.closed','database.handshake.unsupported','database.handshake.malformed') or refs())
        intent=item('A parsed client response indicates an attempt to negotiate a MySQL login. Requested usernames, databases and capabilities describe client input; they do not establish malicious intent or SQL activity.' if counts['database.handshake.parsed'] else
                    'The client contacted the Database observer. Available handshake evidence is insufficient to determine a more specific intention.',refs('database.handshake.parsed') or refs())
        checks=[item('Compare the selected handshake username, requested database and time with your authorized MySQL tests.',refs('database.handshake.parsed') or refs()),
                item('Review the close reason, unsupported/malformed markers and client compatibility. Treat missing lifecycle events as unknown outcomes.')]
        if not db['lifecycle_complete']: limits.append('Database lifecycle is partial/legacy or lacks a complete indexed sequence.')
    if table_reads:
        if evidence['database'].get('evidence_origin') != FUNCTIONAL_ORIGIN:
            happened['text'] += ' ' + table_fact
            happened['citations'] = table_refs + [ref for ref in happened['citations'] if ref not in table_refs][:8-len(table_refs)]
        intent = item('The loaded audit evidence identifies reads of synthetic tables ' + ', '.join(tables) +
                      '. Statement text and returned rows were not collected; motive is not established.', table_refs)
    if incomplete: success['text']+=' Evidence is incomplete; conclusions apply only to the available portion.'
    return dict(what_happened=happened,intent=intent,success=success,next_checks=checks,limitations=limits)
