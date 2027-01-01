"""Summarize the stored evidence shown by both service views."""

from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address

from decoy_capture import DEMO_ORIGIN, FUNCTIONAL_ORIGIN


def source_address(event):
    value = event.get('source_ip')
    if isinstance(value, str):
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    return None


def utc_minute(event):
    value = event.get('timestamp')
    if isinstance(value, str) and len(value) <= 64:
        try:
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).replace(second=0, microsecond=0)
        except (ValueError, OverflowError):
            pass
    return None


def recorded_sources(events):
    return len({address for event in events if (address := source_address(event)) is not None})


def web_metrics(events):
    captured = [event for event in events if event.get('evidence_origin') != DEMO_ORIGIN
                and event.get('event_type') == 'web.login.failed']
    names = Counter(event['username'] for event in captured
                    if isinstance(event.get('username'), str) and event['username'].strip())
    peaks = Counter((address, minute) for event in captured
                    if (address := source_address(event)) is not None and (minute := utc_minute(event)) is not None)
    return {
        'stored_events': len(events),
        'failed_logins': len(captured),
        'simulated_successes': sum(event.get('evidence_origin') == DEMO_ORIGIN
                                   and event.get('event_type') == 'web.login.accepted' for event in events),
        'successful_decoy_logins': sum(event.get('evidence_origin') == FUNCTIONAL_ORIGIN
                                       and event.get('event_type') == 'web.login.accepted' for event in events),
        'attempted_usernames': len(names),
        'recorded_source_ips': recorded_sources(captured),
        'highest_same_ip_minute_count': max(peaks.values(), default=0),
        'most_attempted_usernames': sorted(names.items(), key=lambda item: (-item[1], item[0]))[:5],
    }


def summarize_service_evidence(events):
    """Compute source and behavior counts from the same normalized event snapshot."""
    services = {'ssh': [], 'web': [], 'database': []}
    for event in events:
        service = event.get('service')
        if service in services:
            services[service].append(event)

    ssh, database = services['ssh'], services['database']
    ssh_kinds = Counter(event.get('event_type') for event in ssh)
    db_kinds = Counter(event.get('event_type') for event in database)
    return {
        'ssh': {
            'stored_events': len(ssh),
            'sessions': len({event['session_id'] for event in ssh if event.get('session_id')}),
            'simulated_successes': ssh_kinds['cowrie.login.success'],
            'failed_logins': ssh_kinds['cowrie.login.failed'],
            'command_inputs': ssh_kinds['cowrie.command.input'],
            'recorded_source_ips': recorded_sources(ssh),
        },
        'web': web_metrics(services['web']),
        'database': {
            'stored_events': len(database),
            'connections': db_kinds['database.connection'],
            'handshake_responses': db_kinds['database.handshake.response'],
            'simulated_successes': sum(event.get('evidence_origin') == DEMO_ORIGIN
                                       and event.get('event_type') == 'database.auth.accepted' for event in database),
            'successful_decoy_logins': sum(event.get('evidence_origin') == FUNCTIONAL_ORIGIN
                                           and event.get('event_type') == 'database.auth.accepted' for event in database),
            'rejections': db_kinds['database.auth.rejected'],
            'observed_commands': db_kinds['database.command.observed'],
            'observed_table_reads': sum(event.get('command_outcome') == 'table_read' for event in database),
            'recorded_source_ips': recorded_sources(database),
        },
    }
