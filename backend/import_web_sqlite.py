
"""HoneyHive Web Login Honeypot SQLite importer."""

import json
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

WEB_LOG = BASE_DIR / "logs" / "web" / "web_events.jsonl"
DATABASE_FILE = BASE_DIR / "data" / "honeyhive.db"


def import_web_events():
    """Import web honeypot events without duplicates."""

    if not WEB_LOG.exists():
        print("Web log not found:", WEB_LOG)
        return

    inserted = 0
    processed = 0

    with sqlite3.connect(DATABASE_FILE, timeout=15) as db:
        with WEB_LOG.open(
            "r",
            encoding="utf-8",
            errors="replace"
        ) as log:
            for line in log:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if not isinstance(event, dict):
                    continue

                if event.get("service") != "web":
                    continue

                source_id = event.get("source_event_id")

                if not isinstance(source_id, str) or not source_id:
                    continue

                processed += 1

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
                    "web",
                    event.get("event_type", ""),
                    event.get("risk_level", "Medium"),
                    json.dumps(event, ensure_ascii=False),
                ))

                inserted += cursor.rowcount

        counts = dict(db.execute("""
            SELECT service, COUNT(*)
            FROM honeypot_events
            GROUP BY service
        """).fetchall())

    print("=== HoneyHive Web SQLite Import ===")
    print("Valid web records:", processed)
    print("Newly inserted:", inserted)
    print("SSH events:", counts.get("ssh", 0))
    print("Web events:", counts.get("web", 0))


if __name__ == "__main__":
    import_web_events()


