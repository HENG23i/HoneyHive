
"""HoneyHive automatic Web Login SQLite ingestion."""

import time
from pathlib import Path

from import_web_sqlite import import_web_events

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_LOG = BASE_DIR / "logs" / "web" / "web_events.jsonl"

CHECK_INTERVAL = 5


def main():
    print("HoneyHive Web Log Monitor started.", flush=True)
    print("Checking web events every 5 seconds.", flush=True)

    last_signature = None

    try:
        while True:
            try:
                if WEB_LOG.is_file():
                    stat = WEB_LOG.stat()

                    signature = (
                        stat.st_ino,
                        stat.st_size,
                        stat.st_mtime_ns,
                    )

                    if signature != last_signature:
                        import_web_events()
                        last_signature = signature

                        print(
                            "Web events synchronized.",
                            flush=True
                        )
                else:
                    print(
                        "Waiting for web honeypot log...",
                        flush=True
                    )

            except (OSError, ValueError) as error:
                print(
                    "Web monitor error:",
                    type(error).__name__,
                    str(error),
                    flush=True
                )

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\nWeb Log Monitor stopped.")


if __name__ == "__main__":
    main()

