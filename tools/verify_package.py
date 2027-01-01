#!/usr/bin/env python3
"""Check a HoneyHive submission directory or ZIP without running its code."""

import argparse
import ast
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
from zipfile import BadZipFile, ZipFile


ROOT_FILES = {"README.md", "install.sh", "requirements.txt", "schema.sql", "SOURCE_SHA256SUMS"}
CODE_DIRS = {"backend", "decoys", "tools", "tests", "docs"}
REQUIRED = {
    "README.md", "install.sh", "requirements.txt", "schema.sql",
    "backend/app.py", "backend/templates/dashboard.html",
    "decoys/compose.yaml", "decoys/start.sh", "decoys/web/Dockerfile",
    "decoys/database/Dockerfile", "decoys/database/Dockerfile.bridge",
    "tools/initialize.py", "tools/verify_package.py",
}
TEXT_SUFFIXES = {
    ".cfg", ".cnf", ".conf", ".css", ".html", ".ini", ".js", ".json",
    ".md", ".mjs", ".py", ".sh", ".sql", ".svg", ".toml", ".txt", ".yaml", ".yml",
}
ASSET_SUFFIXES = {".gif", ".ico", ".jpeg", ".jpg", ".png", ".webp", ".woff", ".woff2"}
BLOCKED_PARTS = {
    ".dashboard-admin", ".functional-decoys", ".git", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".upgrade_backups", ".venv", "__pycache__", "audit-state", "backup",
    "backups", "cache", "credentials", "data", "log", "logs", "node_modules", "secrets", "venv",
    "admin.json", "agent_actions.json", "attacks.json", "attacks_history.json", "cowrie.json",
    "database_events.json", "events.json", "web_events.json",
}
BLOCKED_EXTENSIONS = {
    ".bak", ".db", ".gz", ".har", ".jsonl", ".key", ".log", ".old", ".p12", ".pem",
    ".pfx", ".pyc", ".sqlite", ".sqlite3", ".tar", ".tmp", ".vdi", ".vmdk", ".zip",
}
BLOCKED_NAME = re.compile(
    r"(?:\.env(?:\.|$)|(?:^|[-_.])(?:backup|credentials?|passwd|passwords?|secrets?|token)(?:[-_.]|$)"
    r"|\.before_|^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.|$)|\.(?:db|sqlite3?)-(?:shm|wal)$)",
    re.IGNORECASE,
)
WINDOWS_DEVICE = re.compile(r"(?:aux|com[1-9]|con|lpt[1-9]|nul|prn)(?:\.|$)", re.IGNORECASE)
SECRET_SIGNATURES = (
    re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    re.compile(rb"\b(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{30,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b"),
)


def check_relative(name):
    components = name.split("/")
    for part in components:
        if (part in {"", ".", ".."} or part.rstrip(". ") != part or WINDOWS_DEVICE.match(part)
                or re.search(r'[<>:"\\|?*\x00-\x1f\x7f]', part)):
            raise ValueError("non-portable or unsafe member path")
    return PurePosixPath(name)


def classify(name, is_directory):
    path = check_relative(name)
    if any(part.startswith(".") or part.casefold() in BLOCKED_PARTS or BLOCKED_NAME.search(part)
           for part in path.parts):
        raise ValueError(f"excluded file or directory: {name}")
    if len(path.parts) == 1:
        if is_directory and name in CODE_DIRS:
            return
        if not is_directory and (name in ROOT_FILES or re.fullmatch(r"LICENSE(?:\.[a-z]+)?", name)):
            return
    elif path.parts[0] in CODE_DIRS:
        if is_directory:
            return
        if path.suffix.lower() in BLOCKED_EXTENSIONS:
            raise ValueError(f"excluded file format: {name}")
        if path.suffix.lower() in TEXT_SUFFIXES | ASSET_SUFFIXES:
            return
        if re.fullmatch(r"(?:Dockerfile(?:\.[a-z]+)?|LICENSE(?:\.[a-z]+)?)", path.name):
            return
    raise ValueError(f"unexpected package path: {name}")


def is_text(name):
    path = PurePosixPath(name)
    return (path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(("Dockerfile", "LICENSE"))
            or name == "SOURCE_SHA256SUMS")


def shell_check(data, name, bash):
    if b"\r" in data or data.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"shell script requires LF newlines and no UTF-8 BOM: {name}")
    if bash:
        result = subprocess.run([bash, "-n"], input=data, capture_output=True, check=False)
        if result.returncode:
            raise ValueError(f"shell syntax failure: {name}")


def validate_file(name, data, bash):
    if not is_text(name):
        return
    if any(pattern.search(data) for pattern in SECRET_SIGNATURES):
        raise ValueError(f"credential signature in source file: {name}")
    if b"\x00" in data:
        raise ValueError(f"unexpected binary content in source file: {name}")
    if name.endswith(".py"):
        try:
            ast.parse(data, filename=name, feature_version=(3, 10))
        except SyntaxError as exc:
            raise ValueError(f"Python 3.10 syntax failure: {name}, line {exc.lineno}") from None
    elif name.endswith(".json"):
        try:
            json.loads(data)
        except (ValueError, UnicodeError):
            raise ValueError(f"invalid JSON file: {name}") from None
    elif name.endswith(".sh"):
        shell_check(data, name, bash)
    elif PurePosixPath(name).name.startswith("Dockerfile") and b"\r" in data:
        raise ValueError(f"Dockerfile requires LF newlines: {name}")


def add_member(members, name, is_directory):
    classify(name, is_directory)
    folded = name.casefold()
    if folded in members:
        raise ValueError(f"duplicate package member: {name}")
    members[folded] = (name, is_directory)


def inspect_members(members, read_member):
    files = {name for name, is_dir in members.values() if not is_dir}
    missing = sorted(REQUIRED - files)
    if missing:
        raise ValueError("missing required project files: " + ", ".join(missing))
    implied_parents = {}
    for name, _ in members.values():
        parts = PurePosixPath(name).parts
        for index in range(1, len(parts)):
            prefix = "/".join(parts[:index])
            parent = members.get(prefix.casefold())
            prior = implied_parents.setdefault(prefix.casefold(), prefix)
            if (parent is not None and parent != (prefix, True)) or prior != prefix:
                raise ValueError(f"conflicting parent directory: {name}")
    bash = shutil.which("bash") if sys.platform != "win32" else None
    for name in sorted(files):
        validate_file(name, read_member(name), bash)
    return len(files), bool(bash)


def safe_local_kind(path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("symbolic links and junctions are excluded")
    if stat.S_ISDIR(info.st_mode):
        return True
    if stat.S_ISREG(info.st_mode):
        return False
    raise ValueError("special filesystem entries are excluded")


def scan_directory(root):
    if not safe_local_kind(root):
        raise ValueError("expected the unzipped package directory")
    members = {}
    pending = [root]
    while pending:
        directory = pending.pop()
        for path in directory.iterdir():
            is_directory = safe_local_kind(path)
            name = path.relative_to(root).as_posix()
            add_member(members, name, is_directory)
            if is_directory:
                pending.append(path)
    return inspect_members(members, lambda name: (root / name).read_bytes())


def scan_zip(path):
    members = {}
    archived_files = {}
    with ZipFile(path) as archive:
        root_seen = False
        for entry in archive.infolist():
            name = entry.orig_filename
            is_directory = entry.is_dir()
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if mode not in {0, stat.S_IFDIR if is_directory else stat.S_IFREG}:
                raise ValueError("ZIP contains a link or special filesystem entry")
            if entry.flag_bits & 1:
                raise ValueError("ZIP contains an encrypted entry")
            if is_directory and entry.file_size:
                raise ValueError("ZIP folder entry contains data")
            if name == "HoneyHive/":
                if root_seen:
                    raise ValueError("duplicate ZIP root directory")
                root_seen = True
                continue
            if not name.startswith("HoneyHive/"):
                raise ValueError("each ZIP entry must be under the HoneyHive directory")
            relative_name = name.removeprefix("HoneyHive/")
            if is_directory:
                relative_name = relative_name[:-1]
            add_member(members, relative_name, is_directory)
            if not is_directory:
                archived_files[relative_name] = entry
        return inspect_members(members, lambda name: archive.read(archived_files[name]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, nargs="?", default=Path(__file__).parent.parent,
                        help="package directory or a ZIP rooted at HoneyHive/")
    args = parser.parse_args()
    try:
        if safe_local_kind(args.path):
            files, shell = scan_directory(args.path)
        else:
            files, shell = scan_zip(args.path)
    except (BadZipFile, OSError, RuntimeError, ValueError) as exc:
        print(f"Package verification failed. {exc}", file=sys.stderr)
        return 1
    print(f"Package verified. {files} files passed offline structure and source checks.")
    if not shell:
        print("Shell files passed line-ending checks. Run this verifier on Ubuntu for Bash syntax checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
