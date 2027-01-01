import json
from pathlib import Path
from datetime import datetime

BASE_DIR = Path.home() / "HoneyHive"

# Correct Cowrie log path based on your current setup
COWRIE_LOG = BASE_DIR / "logs" / "cowrie-var" / "log" / "cowrie" / "cowrie.json"

OUTPUT_FILE = BASE_DIR / "data" / "attacks.json"


def calculate_risk(event):
    eventid = event.get("eventid", "")
    command = event.get("input", "") or ""

    suspicious_words = [
        "wget", "curl", "chmod", "bash", "sh ",
        "python", "perl", "nc ", "ncat", "rm -rf"
    ]

    if any(word in command.lower() for word in suspicious_words):
        return "High"

    if "login.success" in eventid:
        return "High"

    if "login.failed" in eventid:
        return "Medium"

    if "connection" in eventid:
        return "Low"

    return "Low"


def normalize_event(event):
    return {
	"session_id": event.get("session", ""),
        "timestamp": event.get("timestamp", datetime.now().isoformat()),
        "source_ip": event.get("src_ip", "unknown"),
        "service": "ssh",
        "event_type": event.get("eventid", "unknown"),
        "username": event.get("username", ""),
        "password": event.get("password", ""),
        "command": event.get("input", ""),
        "message": event.get("message", ""),
        "risk_level": calculate_risk(event)
    }


def main():
    attacks = []

    if not COWRIE_LOG.exists():
        print(f"Log file not found: {COWRIE_LOG}")
        return

    with open(COWRIE_LOG, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            try:
                event = json.loads(line)
                attacks.append(normalize_event(event))
            except json.JSONDecodeError:
                continue

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as output:
        json.dump(attacks, output, indent=4)

    print(f"Created: {OUTPUT_FILE}")
    print(f"Total events parsed: {len(attacks)}")


if __name__ == "__main__":
    main()
