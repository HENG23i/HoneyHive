#!/usr/bin/env python3
"""Create private local runtime state for a fresh HoneyHive installation."""

import argparse
from contextlib import closing
from getpass import getpass
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"Expected a directory owned only by the installation user at {path}.")


def private_file(path, content):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(content)


def initialize_state():
    from hh_admin import account_at, make_account
    from hh_attempts import DEFAULTS

    os.umask(0o077)
    admin = ROOT / ".dashboard-admin"
    private_directory(admin)
    account = admin / "account.json"
    if account.exists() or account.is_symlink():
        if account_at(account) is None:
            raise ValueError("Existing dashboard account cannot be read safely.")
    else:
        if not sys.stdin.isatty():
            raise ValueError("Create the dashboard account in an interactive Ubuntu terminal.")
        username = input("New dashboard administrator username: ").strip()
        password = getpass("New dashboard password (at least 12 characters): ")
        if password != getpass("Repeat dashboard password: "):
            raise ValueError("The passwords differ.")
        private_file(account, json.dumps(make_account(username, password)) + "\n")

    rules = admin / "attempts.json"
    if not rules.exists():
        private_file(rules, json.dumps(DEFAULTS, indent=2) + "\n")
    token = admin / "operations-token"
    if not token.exists():
        private_file(token, secrets.token_urlsafe(32) + "\n")

    data = ROOT / "data"
    private_directory(data)
    db = data / "honeyhive.db"
    with closing(sqlite3.connect(":memory:")) as empty:
        empty.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
        wanted = empty.execute("PRAGMA table_info(honeypot_events)").fetchall()
        if not wanted:
            raise ValueError("The package has no evidence table definition.")
        if db.exists() or db.is_symlink():
            info = db.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("The existing evidence database must be a private regular file.")
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as current:
                if current.execute("PRAGMA table_info(honeypot_events)").fetchall() != wanted:
                    raise ValueError("The existing evidence schema differs. Use a fresh directory.")
        else:
            with closing(sqlite3.connect(db)) as fresh:
                empty.backup(fresh)
    print("Application storage and local authentication are ready.")


def run_dashboard():
    token_path = ROOT / ".dashboard-admin/operations-token"
    info = token_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("The operations token must be a private regular file.")
    os.environ["HONEYHIVE_OPERATIONS_TOKEN"] = token_path.read_text(encoding="utf-8").strip()
    from operations_health import CONTAINERS

    CONTAINERS["ssh"] = "honey_ssh"
    from app import app

    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["initialize", "dashboard"])
    args = parser.parse_args()
    try:
        if args.action == "initialize":
            initialize_state()
        else:
            run_dashboard()
    except (OSError, ValueError, sqlite3.Error) as error:
        sys.exit(str(error))
