
"""Shared, read-only HoneyHive SQLite event repository."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

if __package__:
    from .decoy_capture import DEMO_ORIGIN, capture_origin, functional_fields
    from .evidence_redaction import safe_command, safe_event_text, valid_evidence_reference
else:
    from decoy_capture import DEMO_ORIGIN, capture_origin, functional_fields
    from evidence_redaction import safe_command, safe_event_text, valid_evidence_reference

DATABASE_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "honeyhive.db"
)


def load_events(service=None, *, database_file=None):
    """Return a safe normalized projection from persistent SQLite storage."""
    database = DATABASE_FILE if database_file is None else Path(database_file).resolve()

    if not database.is_file():
        raise FileNotFoundError("HoneyHive evidence database not found.")

    query = """
        SELECT source_event_id, timestamp, session_id, source_ip, service, event_type, risk_level,
               CASE WHEN LENGTH(CAST(event_json AS BLOB)) <= 32768 THEN event_json ELSE NULL END AS event_json
        FROM honeypot_events
    """

    parameters = ()

    if service is not None:
        query += " WHERE service = ?"
        parameters = (service,)

    query += " ORDER BY timestamp ASC, source_event_id ASC"

    # Open the database read-only.
    with closing(sqlite3.connect(
        database.as_uri() + "?mode=ro",
        uri=True,
        timeout=2,
    )) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    events = []

    for row in rows:
        event = dict(row)
        raw_json = event.pop("event_json")
        for name in ("source_event_id", "session_id"):
            if not valid_evidence_reference(event[name]):
                event[name] = None
        try:
            metadata = json.loads(raw_json)
        except (ValueError, TypeError, RecursionError):
            metadata = {}
        if isinstance(metadata, dict):
            if isinstance(metadata.get("username"), str):
                event["username"] = safe_event_text(metadata["username"], metadata, 128)
            if event["service"] == "ssh" and event["event_type"] == "cowrie.command.input":
                event["command"] = safe_command(metadata.get("command"), metadata, 1000) or ""
            event.update(functional_fields(event, metadata))
            if capture_origin(event, metadata) == DEMO_ORIGIN:
                event['evidence_origin'] = DEMO_ORIGIN
                if event['service'] == 'web':
                    if metadata.get('route') in ('/login', '/demo/overview', '/demo/reports', '/demo/report-preview', '/demo/logout'):
                        event['route'] = metadata['route']
                    if metadata.get('action') in ('report_preview', 'logout'):
                        event['action'] = metadata['action']
        events.append(event)

    return events


if __name__ == "__main__":
    events = load_events()
    print("Database events:", len(events))
    print("SSH events:", len(load_events("ssh")))
    print("Unique SSH sessions:", len({
        event.get("session_id")
        for event in load_events("ssh")
        if event.get("session_id")
    }))
