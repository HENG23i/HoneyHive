
"""HoneyHive evidence-based security report."""

if __package__:
    from .event_repository import load_events
    from .unified_analysis import get_unified_findings
else:
    from event_repository import load_events
    from unified_analysis import get_unified_findings


def generate_verified_report(events=None):
    rows = load_events() if events is None else list(events)
    reviewed = [event for event in rows if event.get('evidence_origin') != 'local_demo_preview']
    findings = get_unified_findings(reviewed)
    totals = get_unified_findings(rows)['service_counts'] if len(rows) != len(reviewed) else findings['service_counts']

    ssh = findings["ssh_findings"]
    web = findings["web_findings"]
    database = findings["database_findings"]

    report = (
        "=== VERIFIED HONEYHIVE SECURITY REPORT ===\n\n"

        "SSH HONEYPOT\n"
        f"Total events: {totals['ssh']}\n"
        f"Successful simulated logins: "
        f"{ssh['successful_honeypot_logins']}\n"
        f"Failed login attempts: "
        f"{ssh['failed_honeypot_logins']}\n"
        f"Captured shell commands: "
        f"{ssh['captured_shell_commands']}\n"
        "Successful honeypot logins do not imply real host compromise.\n\n"

        "WEB LOGIN HONEYPOT\n"
        f"Total events: {totals['web']}\n"
        f"Failed login attempts: {web['failed_login_attempts']}\n"
        f"Distinct recorded source IPs: "
        f"{web['distinct_recorded_source_ips']}\n"
        "Source IPs may reflect Docker networking.\n\n"

        "DATABASE HONEYPOT\n"
        f"Total events: {totals['database']}\n"
        f"Connections: {database['connections']}\n"
        f"Handshake responses: {database['handshake_responses']}\n"
        "Database connections do not prove SQL execution or compromise.\n\n"

        "ASSESSMENT LIMITATIONS\n"
        "Event counts alone do not prove brute force, "
        "malicious intent or successful exploitation.\n"
    )
    if len(rows) != len(reviewed):
        report += (f"Stored totals include {len(rows) - len(reviewed)} local demo preview events. "
                   "Service behavior counts use the other records.\n")

    return report


if __name__ == "__main__":
    print(generate_verified_report())

