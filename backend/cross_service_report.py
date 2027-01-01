"""Concise verified reports; detailed evidence remains in the existing panels."""
from collections import defaultdict
import json

if __package__:
    from .database_ai_evidence import compact_database_context, DB_ACTIONS
else:
    from database_ai_evidence import compact_database_context, DB_ACTIONS

OUTCOME_LABELS = {
    'decoy_login_accepted': 'successful decoy logins',
    'decoy_login_rejected': 'rejected decoy logins',
    'decoy_connection_failed': 'failed decoy connections',
    'simulated_acceptance': 'simulated demo acceptances',
    'simulated_rejection': 'simulated rejections',
    'closed_before_response': 'closed before response',
    'outcome_not_recorded': 'outcomes not recorded',
    'malformed_handshake': 'malformed handshakes',
    'unsupported_tls': 'unsupported TLS requests',
    'unsupported_handshake': 'unsupported handshakes',
    'handshake_timeout': 'handshake timeouts',
    'connection_error': 'connection errors',
    'closed': 'other recorded closures',
}


def quote(value, limit=80):
    """Bound and quote client text, including control characters and newlines."""
    text = str(value) if value is not None else ''
    if len(text) > limit:
        text = text[:limit] + '... [shortened]'
    return json.dumps(text, ensure_ascii=True)


def compact_service_context(data):
    """Fixed numeric facts for all three services, without client instructions."""
    base = data['verified']
    ssh = base['ssh_findings']
    web = data['web_pattern']
    return {
        'service_event_counts': base['service_counts'],
        **({'local_demo_event_count': data['demo_event_count']} if data.get('demo_event_count') else {}),
        'ssh': {
            'successful_simulated_logins': ssh['successful_honeypot_logins'],
            'failed_logins': ssh['failed_honeypot_logins'],
            'captured_commands': ssh['captured_shell_commands'],
            'sessions_with_ids': len(data['ssh_sessions']),
            'rule_flagged_commands_in_sessions': sum(s['rule_flagged_commands'] for s in data['ssh_sessions']),
        },
        'web': {key: web[key] for key in ('failed_attempts', 'attempted_usernames',
                'recorded_source_ips', 'highest_same_ip_minute_count')},
        'database_handshake_evidence': compact_database_context(data['database_investigation']),
    }


def database_summary(evidence):
    if evidence['status'] != 'available':
        return ['Session evidence unavailable; this does not mean zero activity.']
    c = evidence['counts']
    lines = [f"Scope: {c['groups_analyzed']} of {evidence['total_groups']} Database groups (newest {evidence['limit']} at most); "
             f"{c['events_in_analyzed_groups']} events, {c['parsed_handshakes_loaded']} parsed handshakes loaded."]
    if c.get('table_reads_loaded'):
        lines.append(f"MariaDB audit: {c['table_reads_loaded']} table read events in the loaded groups.")
    if not c['groups_analyzed']:
        return lines + ['No Database groups in this snapshot.']
    if c.get('local_demo_groups_analyzed'):
        lines.append(f"Local demo groups in this sample: {c['local_demo_groups_analyzed']}.")
    outcomes = c['outcome_groups']
    labels = [f'{outcomes[key]} {label}' for key, label in OUTCOME_LABELS.items() if outcomes.get(key)]
    other = sum(n for key, n in outcomes.items() if key not in OUTCOME_LABELS)
    if other:
        labels.append(f'{other} other outcomes')
    lines.append('Observed outcomes: ' + '; '.join(labels) + '.')
    if c['uncorrelated_observations']:
        lines.append(f"{c['uncorrelated_observations']} groups are uncorrelated observations, not identified sessions.")

    # Summarize identical displayed identifiers/outcomes, not identical clients or events.
    # All original groups and full metadata remain available through the existing API.
    combinations = defaultdict(list)
    for row in evidence['sessions']:
        h = row['handshake']
        if not h:
            continue
        key = (row['outcome'], h.get('username'), h.get('username_status'),
               h.get('requested_database'), h.get('requested_database_status'))
        combinations[key].append(row)
    for key, rows in list(combinations.items())[:2]:
        outcome, username, user_status, database, database_status = key
        name = quote(username) if username is not None else 'not recorded'
        db = quote(database) if database is not None else (
            'not requested' if database_status == 'not_requested' else 'not recorded')
        sample = rows[0]
        lines.append(f"Identifier example ({len(rows)} groups, {OUTCOME_LABELS.get(outcome, 'other outcome')}): "
                     f"username {name}; database {db}. Session {quote(sample['reference'])}; "
                     f"handshake event {quote(sample['handshake_event_id'])}.")
    if len(combinations) > 2:
        lines.append(f'{len(combinations)-2} further identifier/outcome combinations are available in the Database evidence panel.')
    if c['incomplete_groups'] or c['truncated_groups'] or c['metadata_unavailable_events']:
        lines.append(f"Coverage: {c['incomplete_groups']} partial/legacy groups; {c['truncated_groups']} truncated groups; "
                     f"{c['metadata_unavailable_events']} events with unavailable metadata. Unknown outcomes are not assumed active.")
    if evidence['has_more']:
        lines.append('Additional groups exist outside this sample; these outcomes are not all-history totals.')
    return lines


def database_review(evidence, selected):
    eligible = set(evidence['review_actions'])
    specific = ('review_db_protocol', 'review_db_rejections', 'review_db_coverage', 'review_database')
    code = next((c for c in specific if c in eligible and c in selected), None)
    code = code or next((c for c in specific if c in eligible), None)
    if code is None:
        return 'No session review needed for this empty snapshot.'
    action = DB_ACTIONS[code]
    if 'review_db_coverage' in eligible and code != 'review_db_coverage':
        action += ' Keep missing or partial lifecycle records separate.'
    return action


def render_report(data, selected=()):
    """One section and one review action per service; no raw event appendix."""
    base = data['verified']
    counts = base['service_counts']
    ssh = base['ssh_findings']
    web = data['web_pattern']
    db = data['database_investigation']
    sessions = data['ssh_sessions']
    flagged = sum(s['rule_flagged_commands'] for s in sessions)
    lines = ['HONEYHIVE CROSS-SERVICE INVESTIGATION',
             f"Stored event totals - SSH: {counts['ssh']} | Web: {counts['web']} | Database: {counts['database']}",
             'Facts are calculated from recorded evidence. Examples below are limited; full records remain in the evidence panels.',
             '', 'SSH',
             f"{ssh['successful_honeypot_logins']} simulated successful logins; {ssh['failed_honeypot_logins']} failed logins; "
             f"{ssh['captured_shell_commands']} captured commands.",
             f"{len(sessions)} sessions with recorded IDs; {flagged} rule-flagged commands in those sessions."]
    if data.get('demo_event_count'):
        lines.insert(2, f"Stored event totals include {data['demo_event_count']} local demo preview events. "
                        'Web login patterns exclude demo previews.')
    examples = [s for s in sessions if s['commands'] or s['failed_logins']][:2]
    if examples:
        lines.append('Session examples: ' + '; '.join(
            f"{quote(s['session_id'])} ({s['commands']} commands, {s['rule_flagged_commands']} rule-flagged)" for s in examples) + '.')
    lines.append('- SSH: ' + ('Review flagged command sequences in SSH Sessions and confirm which activity came from authorized tests.'
                              if flagged else 'Review captured SSH sessions and commands against authorized test activity.'
                              if counts['ssh'] else 'No SSH events in the stored evidence.'))
    lines += ['', 'WEB',
              f"{web['failed_attempts']} failed login attempts; {web['attempted_usernames']} recorded username values; "
              f"{web['recorded_source_ips']} recorded source IPs.",
              f"Largest observed burst: {web['highest_same_ip_minute_count']} from one recorded IP in one UTC minute."]
    if web['most_attempted_usernames']:
        lines.append('Top username examples: ' + '; '.join(
            f'{quote(name)} ({count})' for name, count in web['most_attempted_usernames'][:2]) + '.')
    if web.get('successful_decoy_logins'):
        lines.append(f"{web['successful_decoy_logins']} successful Web decoy logins were recorded.")
    lines.append('- Web: ' + ('Review login timing and repeated usernames in Web Login Attempts; verify test provenance.'
                              if web['failed_attempts'] else 'No failed Web login events were recorded in this read.'))
    lines += ['', 'DATABASE', *database_summary(db), '- Database: ' + database_review(db, selected),
              '', 'INTERPRETATION AND EVIDENCE',
              'Events and session groups are different counts. Simulated logins/rejections do not prove host compromise or password validity.',
              'Failed Web logins alone do not prove brute force. Handshakes and capability flags do not prove SQL execution. Docker IPs may aggregate clients.',
              'Expand SSH Sessions, Web Login Attempts, or Database in the investigation explorer for full evidence. Database session pagination remains available under Service evidence.',
              'Database evidence read: ' + quote(db['read_at'])]
    return '\n'.join(lines)
