
"""HoneyHive automatic SQLite ingestion for Cowrie logs."""

import time
import sqlite3
import json

from pathlib import Path

from parse_cowrie_history import collect_history

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_FILE = BASE_DIR / "data" / "honeyhive.db"

CHECK_INTERVAL = 5


def import_events():
    """Import unique Cowrie events into SQLite."""

    events, file_counts = collect_history()

    with sqlite3.connect(DATABASE_FILE, timeout=10) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS honeypot_events (
                source_event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                session_id TEXT,
                source_ip TEXT,
                service TEXT,
                event_type TEXT,
                risk_level TEXT,
                event_json TEXT NOT NULL
            )
        """)

        inserted = 0

        for event in events:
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
                event["source_event_id"],
                event.get("timestamp", ""),
                event.get("session_id", ""),
                event.get("source_ip", ""),
                event.get("service", ""),
                event.get("event_type", ""),
                event.get("risk_level", ""),
                json.dumps(event, ensure_ascii=False),
            ))

            inserted += cursor.rowcount

        total = db.execute(
            "SELECT COUNT(*) FROM honeypot_events"
        ).fetchone()[0]

    return inserted, total, len(file_counts)


def main():
    print("HoneyHive SQLite log monitor started.", flush=True)
    print("Checking Cowrie logs every 5 seconds.", flush=True)

    try:
        while True:
            try:
                inserted, total, files = import_events()

                if inserted:
                    print(
                        f"Added {inserted} new events. "
                        f"Database total: {total}. "
                        f"Log files: {files}.",
                        flush=True,
                    )

            except (OSError, sqlite3.Error, ValueError, KeyError) as error:
                print(
                    "Ingestion error:",
                    type(error).__name__,
                    str(error),
                    flush=True,
                )

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\nHoneyHive SQLite monitor stopped.")


if __name__ == "__main__":
    main()
