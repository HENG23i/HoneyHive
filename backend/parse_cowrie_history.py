
"""HoneyHive: recover current and rotated Cowrie JSON logs."""

import json
import hashlib
from pathlib import Path

from parse_cowrie import normalize_event

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs" / "cowrie-var" / "log" / "cowrie"
OUTPUT_FILE = BASE_DIR / "data" / "attacks_history.json"


def event_fingerprint(event):
    """Identify identical raw log records across files."""
    encoded = json.dumps(
        event,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def collect_history():
    """Read active and rotated Cowrie JSON files."""

    unique_events = {}
    file_counts = {}

    for path in sorted(LOG_DIR.glob("cowrie.json*")):
        if not path.is_file():
            continue

        # This first version supports uncompressed JSON lines.
        if path.suffix == ".gz":
            continue

        count = 0

        with path.open(
            "r", encoding="utf-8", errors="replace"
        ) as file:
            for line in file:
                try:
                    raw_event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if not isinstance(raw_event, dict):
                    continue

                count += 1
                fingerprint = event_fingerprint(raw_event)

                if fingerprint not in unique_events:
                    normalized = normalize_event(raw_event)

                    # Preserve original normalized fields.
                    # Add stable source identity separately.
                    normalized["source_event_id"] = fingerprint

                    unique_events[fingerprint] = normalized

        file_counts[path.name] = count

    events = sorted(
        unique_events.values(),
        key=lambda event: (
            str(event.get("timestamp", "")),
            str(event.get("source_event_id", "")),
        ),
    )

    return events, file_counts


def main():
    events, file_counts = collect_history()

    OUTPUT_FILE.parent.mkdir(
        parents=True, exist_ok=True
    )

    temporary_file = OUTPUT_FILE.with_suffix(".json.tmp")

    temporary_file.write_text(
        json.dumps(events, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    temporary_file.replace(OUTPUT_FILE)

    print("=== HoneyHive Historical Log Recovery ===")

    for filename, count in file_counts.items():
        print(f"{filename}: {count} records")

    print("Total parsed records:", sum(file_counts.values()))
    print("Unique recovered records:", len(events))
    print("Output:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
