"""Project MariaDB connection and table audit records into HoneyHive evidence."""

import argparse
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time


AUDIT_FILENAME = "audit.csv"
MAX_AUDIT_LINE = 4096
SCHEMA = "operations"
ACCOUNT = "reader"
TABLES = frozenset({"departments", "equipment", "service_tickets"})
AUTH_REJECTION_CODES = frozenset({1045, 1698})
UNSIGNED = re.compile(r"[0-9]{1,10}")
QUERY_ID = re.compile(r"[0-9]{1,20}")
SERVER_HOST = re.compile(r"[A-Za-z0-9_.-]{1,128}")
AUDIT_FILE = re.compile(r"audit\.csv(?:\.([0-9]{1,3}))?")

STATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS offsets (
    file_id TEXT PRIMARY KEY, offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
    server_host TEXT NOT NULL, thread_id INTEGER NOT NULL, source_ip TEXT NOT NULL,
    session_id TEXT NOT NULL, event_index INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    PRIMARY KEY (server_host, thread_id, source_ip)
);
"""


def audit_paths(directory):
    files = []
    for item in directory.iterdir():
        match = AUDIT_FILE.fullmatch(item.name)
        if match:
            files.append((int(match[1] or 0), item))
    return [path for _, path in sorted(files, reverse=True)]


def parse_record(line):
    # MariaDB 11.4 writes these event fields unquoted. Ignore malformed records.
    fields = line.rstrip(b"\r\n").decode("utf-8", errors="replace").split(",")
    if len(fields) != 10:
        return None
    stamp, server, account, address, thread, query, kind, schema, table, status = fields
    if not all((SERVER_HOST.fullmatch(server), UNSIGNED.fullmatch(thread), QUERY_ID.fullmatch(query))):
        return None
    if kind not in {"CONNECT", "FAILED_CONNECT", "READ", "DISCONNECT"} or "%" in address:
        return None
    try:
        source = ipaddress.ip_address(address).compressed
        timestamp = datetime.strptime(stamp, "%Y%m%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if kind == "READ":
        if account != ACCOUNT or schema != SCHEMA or table not in TABLES or status != "":
            return None
        return timestamp, (server, int(thread), source), kind, True, schema, table, None

    if query != "0" or table or not UNSIGNED.fullmatch(status):
        return None
    status = int(status)
    if (
        status > 65535
        or kind == "FAILED_CONNECT" and status == 0
        or kind != "FAILED_CONNECT" and account != ACCOUNT
        or kind == "CONNECT" and status != 0
    ):
        return None
    return (timestamp, (server, int(thread), source), kind, account == ACCOUNT,
            SCHEMA if schema == SCHEMA else "", "", status)


def event(record, record_id, session, index, kind, **metadata):
    timestamp, connection, _, known_account, _, _, _ = record
    identifier = hashlib.sha256(f"{record_id}:{kind}".encode("ascii")).hexdigest()[:32]
    result = {
        "source_event_id": identifier,
        "timestamp": timestamp.isoformat(),
        "session_id": session,
        "session_event_index": index,
        "source_ip": connection[2],
        "service": "database",
        "event_type": f"database.{kind}",
        "risk_level": "Low",
        "capture_context": "database_functional_decoy",
        **metadata,
    }
    if known_account:
        result["username"] = ACCOUNT
    return result


def session_for(record_id):
    return hashlib.sha256(f"{record_id}:session".encode("ascii")).hexdigest()[:12]


def project_record(db, record, record_id, now):
    _, connection, kind, known_account, schema, table, status = record
    if kind in {"CONNECT", "FAILED_CONNECT"}:
        session = session_for(record_id)
        outcome = "connection_failed" if kind == "FAILED_CONNECT" else "authenticated"
        context = {"server_outcome": outcome, "audit_status": status}
        if schema:
            context["requested_database"] = schema
        result = [event(record, record_id, session, 1, "connection", **context)]
        if kind == "CONNECT":
            result.append(event(record, record_id, session, 2, "auth.accepted", **context))
        else:
            db.execute("""DELETE FROM connections
                          WHERE server_host=? AND thread_id=? AND source_ip=?""", connection)
            if status in AUTH_REJECTION_CODES:
                result.append(event(record, record_id, session, 2, "auth.rejected", **context))
        if known_account:
            db.execute("INSERT OR REPLACE INTO connections VALUES (?, ?, ?, ?, ?, ?)",
                       (*connection, session, len(result), now))
        return result

    active = db.execute("""SELECT session_id, event_index FROM connections
                           WHERE server_host=? AND thread_id=? AND source_ip=?""", connection).fetchone()
    # The opener can fall outside retained audit history. Keep the later
    # observation on its own evidence record without inferring an outcome.
    session, previous = active or (session_for(record_id), 0)
    index = previous + 1
    if kind == "DISCONNECT":
        db.execute("""DELETE FROM connections
                      WHERE server_host=? AND thread_id=? AND source_ip=?""", connection)
        return [event(record, record_id, session, index, "connection.closed",
                      close_reason="server_audit_disconnect", audit_status=status)]
    db.execute("INSERT OR REPLACE INTO connections VALUES (?, ?, ?, ?, ?, ?)",
               (*connection, session, index, now))
    return [event(record, record_id, session, index, "command.observed",
                  command_name="table_read", command_outcome="table_read",
                  observed_schema=schema, observed_table=table)]


def open_file(path, flags, mode=0o600):
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, mode)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("Expected a regular file")
    return fd


def open_audit(path):
    return os.fdopen(open_file(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)), "rb")


@contextmanager
def audit_snapshot(directory):
    paths = audit_paths(directory)
    with ExitStack() as resources:
        try:
            files = [resources.enter_context(open_audit(path)) for path in paths]
            stable = paths == audit_paths(directory) and all(
                path.stat().st_ino == os.fstat(file.fileno()).st_ino
                for path, file in zip(paths, files)
            )
        except FileNotFoundError:
            stable = False
        # Retry the next poll if rename rotation overlapped collection of the
        # file handles. Once opened, the current file stays last in this pass.
        yield files if stable else ()


class EvidenceWriter:
    def __init__(self, path):
        self.path = path
        self.fd = None

    def __enter__(self):
        return self

    def write(self, rows):
        if not rows:
            return
        if self.fd is None:
            self.fd = open_file(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND
                                | getattr(os, "O_NONBLOCK", 0))
            if os.fstat(self.fd).st_size:
                os.lseek(self.fd, -1, os.SEEK_END)
                if os.read(self.fd, 1) != b"\n":
                    os.write(self.fd, b"\n")
        for row in rows:
            line = json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
            if os.write(self.fd, line) != len(line):
                raise OSError("Incomplete evidence write")

    def sync(self):
        if self.fd is not None:
            os.fsync(self.fd)

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)


def scan_file(db, log, output, now):
    first = log.readline(MAX_AUDIT_LINE + 1)
    if not first.endswith(b"\n") and len(first) <= MAX_AUDIT_LINE:
        return None
    inode = os.fstat(log.fileno()).st_ino
    fingerprint = hashlib.sha256(first).hexdigest()
    file_id = f"{inode}:{fingerprint}"
    saved = db.execute("SELECT offset FROM offsets WHERE file_id=?", (file_id,)).fetchone()
    offset = saved[0] if saved else 0
    log.seek(offset)
    while True:
        line = log.readline(MAX_AUDIT_LINE + 1)
        # A partial write is retried on the next scan. Skip oversize lines in chunks.
        if len(line) > MAX_AUDIT_LINE:
            while line and not line.endswith(b"\n"):
                line = log.readline(MAX_AUDIT_LINE + 1)
        elif line.endswith(b"\n"):
            record = parse_record(line)
            if record is not None:
                output.write(project_record(db, record, f"{file_id}:{offset}", now))
        if not line.endswith(b"\n"):
            break
        offset = log.tell()
    db.execute("INSERT OR REPLACE INTO offsets VALUES (?, ?)", (file_id, offset))
    return file_id


def scan_once(audit_dir, state_dir, evidence_dir):
    state_path = state_dir / "database-audit-offsets.sqlite3"
    output_path = evidence_dir / "database_events.jsonl"
    now = int(time.time())
    with (
        closing(sqlite3.connect(state_path)) as db,
        EvidenceWriter(output_path) as output,
        audit_snapshot(audit_dir) as files,
    ):
        db.executescript(STATE_SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        live_ids = set()
        for log in files:
            identity = scan_file(db, log, output, now)
            if identity is not None:
                live_ids.add(identity)
        # Retain remembered offsets for now-missing files briefly in case a
        # rotation overlapped this scan. At most the most recent 32 are useful.
        slots = [key for key, in db.execute("SELECT file_id FROM offsets ORDER BY rowid DESC")]
        db.executemany("DELETE FROM offsets WHERE file_id=?",
                       [(key,) for key in slots[32:] if key not in live_ids])
        db.execute("DELETE FROM connections WHERE last_seen < ?", (now - 86400,))
        # A crash between fsync and commit may repeat complete rows. The
        # HoneyHive importer deduplicates their stable source_event_id values.
        output.sync()
        db.commit()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-dir", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    failed = False
    while True:
        try:
            scan_once(args.audit_dir, args.state_dir, args.evidence_dir)
            if failed:
                print("MariaDB audit bridge recovered.", file=sys.stderr, flush=True)
            failed = False
        except (OSError, sqlite3.Error) as exc:
            if not failed:
                print(f"MariaDB audit bridge paused ({type(exc).__name__}).", file=sys.stderr, flush=True)
            failed = True
        if args.once:
            return int(failed)
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
