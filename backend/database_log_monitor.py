
"""HoneyHive automatic Database Honeypot SQLite monitor."""

import time
import sqlite3
from pathlib import Path

from import_database_sqlite import import_database_events

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_LOG = BASE_DIR / "logs" / "database" / "database_events.jsonl"

CHECK_INTERVAL = 5


def main():
    print("HoneyHive Database Log Monitor started.", flush=True)
    print("Checking database logs every 5 seconds.", flush=True)

    last_signature = None

    try:
        while True:
            try:
                if DATABASE_LOG.is_file():
                    stat = DATABASE_LOG.stat()

                    signature = (
                        stat.st_ino,
                        stat.st_size,
                        stat.st_mtime_ns
                    )

                    if signature != last_signature:
                        import_database_events()
                        last_signature = signature

                        print(
                            "Database events synchronized.",
                            flush=True
                        )

                else:
                    print(
                        "Waiting for database honeypot log...",
                        flush=True
                    )

            except (OSError, ValueError, sqlite3.Error) as error:
                print(
                    "Database monitor error:",
                    type(error).__name__,
                    str(error),
                    flush=True
                )

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\nDatabase Log Monitor stopped.")


if __name__ == "__main__":
    main()
