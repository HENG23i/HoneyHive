
"""HoneyHive unified, read-only honeypot analysis."""

from collections import Counter
if __package__:
    from .event_repository import load_events
else:
    from event_repository import load_events


def get_unified_findings(events=None):
    """Analyze SSH, Web and Database events from SQLite."""

    if events is None:
        events = load_events()

    service_counts = Counter()
    event_counts = Counter()
    stored_risk_counts = Counter()
    service_event_counts = Counter()

    for event in events:
        service = str(event.get("service") or "unknown")
        event_type = str(event.get("event_type") or "unknown")
        risk = str(event.get("risk_level") or "Unknown")

        service_counts[service] += 1
        event_counts[event_type] += 1
        stored_risk_counts[risk] += 1
        service_event_counts[service, event_type] += 1

    ssh = {
        "total_events": service_counts["ssh"],
        "successful_honeypot_logins":
            service_event_counts["ssh", "cowrie.login.success"],
        "failed_honeypot_logins":
            service_event_counts["ssh", "cowrie.login.failed"],
        "captured_shell_commands":
            service_event_counts["ssh", "cowrie.command.input"],
    }

    web_events = [
        event for event in events
        if event.get("service") == "web"
        and event.get("event_type") == "web.login.failed"
    ]

    web = {
        "total_events": service_counts["web"],
        "failed_login_attempts": len(web_events),
        "distinct_recorded_source_ips": len({
            str(e.get("source_ip"))
            for e in web_events
            if e.get("source_ip")
        }),
        "distinct_attempted_usernames": len({
            str(e.get("username"))
            for e in web_events
            if e.get("username")
        }),
    }

    database = {
        "total_events": service_counts["database"],
        "connections":
            service_event_counts["database", "database.connection"],
        "handshake_responses":
            service_event_counts["database", "database.handshake.response"],
    }

    return {
        "total_events": len(events),
        "service_counts": {
            "ssh": service_counts["ssh"],
            "web": service_counts["web"],
            "database": service_counts["database"],
        },
        "event_type_counts": dict(event_counts),
        "stored_risk_counts": dict(stored_risk_counts),
        "ssh_findings": ssh,
        "web_findings": web,
        "database_findings": database,
        "limitations": [
            "A honeypot connection alone does not prove an attack.",
            "Honeypot SSH login success is not real host compromise.",
            "Database connection events do not prove SQL execution.",
            "Web login failure counts do not by themselves prove brute force.",
            "Docker bridge IPs may not identify the original client.",
            "Stored risk levels are classifications, not proof.",
        ],
    }


if __name__ == "__main__":
    import json
    print(json.dumps(get_unified_findings(), indent=2))
