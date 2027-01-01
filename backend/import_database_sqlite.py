
"""Import HoneyHive Database Honeypot events into SQLite."""

import json
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_FILE = BASE_DIR / "data" / "honeyhive.db"
DATABASE_LOG = BASE_DIR / "logs" / "database" / "database_events.jsonl"


def import_database_events():
    if not DATABASE_LOG.is_file():
        print("Database Honeypot log not found.")
        return

    valid = 0
    inserted = 0

    with sqlite3.connect(DATABASE_FILE, timeout=15) as db:
        with DATABASE_LOG.open(encoding="utf-8") as log:
            for line in log:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if not isinstance(event, dict):
                    continue

                if event.get("service") != "database":
                    continue

                source_id = event.get("source_event_id")

                if not isinstance(source_id, str) or not source_id:
                    continue

                valid += 1

                cursor = db.execute("""
                    INSERT OR IGNORE INTO honeypot_events (
                        source_event_id,
                        timestamp,
                        session_id,
                        source_ip,
                        service,
                        event_type,
                        risk_level,
                        event_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    source_id,
                    event.get("timestamp", ""),
                    event.get("session_id", ""),
                    event.get("source_ip", ""),
                    "database",
                    event.get("event_type", ""),
                    event.get("risk_level", "Low"),
                    json.dumps(event, ensure_ascii=False),
                ))

                inserted += cursor.rowcount

        counts = dict(db.execute("""
            SELECT service, COUNT(*)
            FROM honeypot_events
            GROUP BY service
        """).fetchall())

    print("=== HoneyHive Database Event Import ===")
    print("Valid database log records:", valid)
    print("Newly inserted:", inserted)
    print("SSH events:", counts.get("ssh", 0))
    print("Web events:", counts.get("web", 0))
    print("Database events:", counts.get("database", 0))
    print("Total events:", sum(counts.values()))


if __name__ == "__main__":
    import_database_events()
