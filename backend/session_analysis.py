import json
from pathlib import Path

"""HoneyHive read-only Cowrie SSH session correlation."""

from collections import defaultdict

if __package__:
    from .event_repository import load_events
    from .command_detector import classify_command
else:
    from event_repository import load_events
    from command_detector import classify_command

DATABASE_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "honeyhive.db"
)


def load_sqlite_events():
    """Read HoneyHive events from SQLite without modifying the database."""
    return load_events("ssh", database_file=DATABASE_FILE)

def get_session_analysis():
    """Group normalized Cowrie events by session ID."""

    events = load_sqlite_events()
    grouped = defaultdict(list)

    for event in events:
        session_id = event.get("session_id")
        if session_id:
            grouped[str(session_id)].append(event)

    sessions = []

    for session_id, records in grouped.items():
        records.sort(key=lambda e: str(e.get("timestamp", "")))

        successful_logins = 0
        failed_logins = 0
        commands = []
        source_ips = set()

        for event in records:
            event_type = event.get("event_type", "")
            source_ip = event.get("source_ip")

            if source_ip:
                source_ips.add(str(source_ip))

            if event_type == "cowrie.login.success":
                successful_logins += 1

            elif event_type == "cowrie.login.failed":
                failed_logins += 1

            elif event_type == "cowrie.command.input":
                command = str(event.get("command", ""))
                classification = classify_command(command)

                commands.append({
                    "command": command[:300],
                    "category": classification["category"],
                    "risk_level": classification["risk_level"],
                    "confidence": classification["confidence"],
                    "investigation_status": classification[
                        "investigation_status"
                    ],
                    "matched_rules": classification["matched_rules"],
                })

        # Session priority is separate from command severity.
        if successful_logins:
            priority = "High"
        elif failed_logins:
            priority = "Medium"
        else:
            priority = "Low"

        # Escalate when a suspicious command is observed.
        if any(
            command["risk_level"] == "High"
            for command in commands
        ):
            priority = "High"
        elif any(
            command["risk_level"] in ("Medium", "Undetermined")
            for command in commands
        ) and priority == "Low":
            priority = "Medium"

        sessions.append({
            "session_id": session_id,
            "first_seen": records[0].get("timestamp", ""),
            "last_seen": records[-1].get("timestamp", ""),
            "source_ips": sorted(source_ips),
            "event_count": len(records),
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "captured_command_count": len(commands),
            "commands": commands,
            "session_investigation_priority": priority,
        })

    sessions.sort(key=lambda s: s["first_seen"], reverse=True)

    return {
        "total_sessions": len(sessions),
        "sessions": sessions,
        "note": (
            "High investigation priority is not proof of host "
            "compromise. Cowrie authentication and commands occur "
            "inside a simulated honeypot environment."
        ),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(get_session_analysis(), indent=2))

