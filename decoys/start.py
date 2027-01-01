"""Start the package's decoys on an isolated Ubuntu VM."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STATE = ROOT / ".functional-decoys"
PROJECT = "honeyhive-submission-" + hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:16]
OWNER_LABEL = "org.honeyhive.submission-root"
DOCKER_SOCKET = Path("/var/run/docker.sock")
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")


class SetupError(Exception):
    pass


def call(arguments, env, *, capture=False):
    command = DOCKER
    if not os.access(DOCKER_SOCKET, os.R_OK | os.W_OK):
        settings = [f"{key}={env[key]}" for key in ("HH_ROOT", "HH_UID", "HH_GID")]
        command = ("sudo", "-n", "--", "env", *settings, *DOCKER)
    try:
        return subprocess.run(
            [*command, *arguments], env=env, check=True, text=True,
            stdout=subprocess.PIPE if capture else None,
        ).stdout
    except FileNotFoundError as exc:
        raise SetupError("Install Docker Engine and Docker Compose v2 inside Ubuntu first.") from exc
    except subprocess.CalledProcessError as exc:
        step = " ".join(arguments[:2])
        raise SetupError(f"Docker {step} failed. Check the Docker output above.") from exc


def check_resources(env):
    lists = {
        "container": ("ls", "--all", "--format", "{{.Names}}"),
        "network": ("ls", "--format", "{{.Name}}"),
        "volume": ("ls", "--quiet"),
    }
    names = {
        "container": {"honey_ssh", "honey_web", "honey_db", "honeyhive_database_audit"},
        "network": {f"{PROJECT}_{name}" for name in ("ssh", "web", "database")},
        "volume": {f"{PROJECT}_{name}" for name in ("data", "audit")},
    }
    for kind, options in lists.items():
        existing = call((kind, *options), env, capture=True).splitlines()
        for name in names[kind].intersection(existing):
            label_field = "{{json .Config.Labels}}" if kind == "container" else "{{json .Labels}}"
            labels = json.loads(call((kind, "inspect", "--format", label_field, name), env, capture=True))
            if not labels or labels.get(OWNER_LABEL) != str(ROOT) or labels.get("com.docker.compose.project") != PROJECT:
                raise SetupError(f"The Docker {kind} {name} belongs to another deployment. Leave it running and use a fresh Ubuntu VM.")


def directory(path, mode, *, tolerate_read_permissions=False):
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        pass
    else:
        path.chmod(mode)
    actual = path.lstat()
    if not stat.S_ISDIR(actual.st_mode) or actual.st_uid != os.getuid():
        raise SetupError(f"Expected a regular, user-owned directory at {path}.")
    actual_mode = stat.S_IMODE(actual.st_mode)
    if tolerate_read_permissions:
        actual_mode &= ~0o055
    if actual_mode != mode:
        raise SetupError(f"Unexpected directory permissions on {path}. Expected {mode:o}.")
    if mode & 0o2000 and actual.st_gid != os.getgid():
        raise SetupError(f"The Cowrie log directory must use your primary group at {path}.")


def read_private_file(path, *, mode=0o600):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode:
            raise SetupError(f"Unexpected owner or permissions on {path}. Expected {mode:o}.")
        if mode == 0o640 and info.st_gid != os.getgid():
            raise SetupError(f"The Cowrie file must use your primary group at {path}.")
        return stream.read()


def write_once(path, content, *, mode=0o600):
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return read_private_file(path, mode=mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    return content


@contextmanager
def deployment_lock(marker, action):
    from fcntl import LOCK_EX, LOCK_NB, flock

    if action == "start":
        try:
            STATE.mkdir(mode=0o700)
        except FileExistsError:
            pass
    if not STATE.is_dir():
        raise SetupError("This submission has no decoy runtime yet. Run bash decoys/start.sh first.")
    state_info = STATE.lstat()
    if not stat.S_ISDIR(state_info.st_mode) or state_info.st_uid != os.getuid() or stat.S_IMODE(state_info.st_mode) != 0o700:
        raise SetupError(f"Expected a private, user-owned directory at {STATE}.")
    if action == "start" and not any(STATE.iterdir()):
        write_once(marker, str(ROOT) + "\n")
    if not marker.is_file() or read_private_file(marker) != str(ROOT) + "\n":
        raise SetupError("The existing decoy state belongs to another installation. Use a fresh project copy.")
    lock_path = STATE / "submission.lock"
    with os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lock:
        try:
            flock(lock, LOCK_EX | LOCK_NB)
        except BlockingIOError as exc:
            raise SetupError("Another decoy command is already running for this copy.") from exc
        yield


def prepare():
    logs = ROOT / "logs"
    directory(logs, 0o700, tolerate_read_permissions=True)
    for name in ("web", "database"):
        directory(logs / name, 0o700, tolerate_read_permissions=True)
        journal = logs / name / f"{name}_events.jsonl"
        if journal.is_symlink() or (journal.exists() and not journal.is_file()):
            raise SetupError(f"Expected a regular journal at {journal}.")
    cowrie = logs / "cowrie-var"
    for name in (".", "log", "log/cowrie", "lib", "lib/cowrie", "lib/cowrie/tty", "lib/cowrie/downloads", "run"):
        directory(cowrie / name, 0o2770)
    cowrie_log = cowrie / "log/cowrie/cowrie.json"
    if cowrie_log.is_symlink() or (cowrie_log.exists() and not cowrie_log.is_file()):
        raise SetupError(f"Expected a regular journal at {cowrie_log}.")

    directory(STATE / "audit-state", 0o700)
    ssh_settings = STATE / "cowrie-etc"
    directory(ssh_settings, 0o2770)
    ssh_password = write_once(STATE / "ssh-password", secrets.token_urlsafe(24) + "\n").strip()
    write_once(ssh_settings / "userdb.txt", f"root:x:{ssh_password}\n", mode=0o640)
    write_once(ssh_settings / "cowrie.cfg", (HERE / "cowrie.cfg").read_text(encoding="utf-8"), mode=0o640)

    web_password = write_once(STATE / "web-password", secrets.token_urlsafe(24) + "\n").strip()
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", web_password.encode(), salt.encode(), 600_000).hex()
    web_credentials = {
        "username": "portal_reader",
        "password_hash": f"pbkdf2:sha256:600000${salt}${digest}",
        "session_key": secrets.token_urlsafe(48),
    }
    write_once(STATE / "web-credentials.json", json.dumps(web_credentials) + "\n")
    for name in ("database-password", "database-root-password"):
        write_once(STATE / name, secrets.token_urlsafe(24) + "\n")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "status", "stop"), nargs="?", default="start")
    action = parser.parse_args().action
    if not sys.platform.startswith("linux") or os.getuid() == 0 or os.getgid() == 0:
        raise SetupError("Run this on Ubuntu as the regular account that owns this project, with access to the system Docker daemon.")
    if not (ROOT / "backend").is_dir():
        raise SetupError("Keep the decoys directory beside the backend directory in the submission package.")
    if not DOCKER_SOCKET.is_socket():
        raise SetupError("Start the system Docker service inside Ubuntu before starting the decoys.")
    if not os.access(DOCKER_SOCKET, os.R_OK | os.W_OK):
        print("Using sudo for Docker commands. Run sudo -v first if your session needs authentication.", flush=True)
    os.umask(0o077)
    env = {**os.environ, "HH_ROOT": str(ROOT), "HH_UID": str(os.getuid()), "HH_GID": str(os.getgid())}
    env.pop("DOCKER_CONTEXT", None)
    env.pop("DOCKER_HOST", None)
    compose = (
        "compose", "--env-file", "/dev/null", "--project-name", PROJECT,
        "--file", str(HERE / "compose.yaml"),
    )
    call(("compose", "version"), env, capture=True)
    check_resources(env)
    with deployment_lock(STATE / "submission-root", action):
        check_resources(env)
        if action == "start":
            call((*compose, "config", "--quiet"), env)
            prepare()
            call((*compose, "up", "--detach", "--build", "--wait", "--wait-timeout", "180"), env)
            print("Decoys are ready on 127.0.0.1. SSH 2222, Web 8081, MariaDB 3306.")
            print(f"Generated lab credentials are stored under {STATE}.")
        if action == "stop":
            call((*compose, "stop"), env)
        call((*compose, "ps", "--all"), env)


if __name__ == "__main__":
    try:
        run()
    except (OSError, SetupError, ValueError) as error:
        sys.exit(f"Decoy setup: {error}")
    except KeyboardInterrupt:
        sys.exit("Decoy setup interrupted. Run the start command again to resume.")
