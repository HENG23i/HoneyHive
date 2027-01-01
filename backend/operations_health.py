"""Read-only health checks for the local HoneyHive operator."""

from contextlib import closing
from datetime import datetime, timezone
from hmac import compare_digest
from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
from urllib.parse import urlsplit

from flask import jsonify, request

ROOT = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r'[A-Za-z0-9_-]{32,128}')
COLLECTORS = {
    'ssh': ('sqlite_log_monitor.py', 'logs/cowrie-var/log/cowrie/cowrie.json',
            r'^Added [1-9][0-9]* new events\. Database total: [0-9]+\. Log files: [0-9]+\.$'),
    'web': ('web_log_monitor.py', 'logs/web/web_events.jsonl', r'^Web events synchronized\.$'),
    'database': ('database_log_monitor.py', 'logs/database/database_events.jsonl',
                 r'^Database events synchronized\.$'),
}
CONTAINERS = {'ssh': 'cowrie', 'web': 'honey_web', 'database': 'honey_db'}
CONTAINER_STATES = {'created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead'}


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def run_probe(command, timeout):
    """Run a fixed local diagnostic, with no inherited remote Docker/DBus configuration."""
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, encoding='utf-8', errors='replace',
                                timeout=timeout, check=False,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'SYSTEMD_COLORS': '0'})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def database_health(path, now):
    cutoff = time.monotonic() + 0.7
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=0.35)) as db:
            db.set_progress_handler(lambda: time.monotonic() >= cutoff, 1000)
            columns = {column[1] for column in db.execute('PRAGMA table_info(honeypot_events)')}
            captured_only = ''
            if 'event_json' in columns:
                captured_only = """
                    AND CASE WHEN service IN ('web', 'database')
                                  AND length(CAST(event_json AS BLOB)) <= 32768
                                  AND json_valid(event_json)
                             THEN NOT (json_extract(event_json, '$.evidence_origin') IS 'local_demo_preview'
                                       AND json_extract(event_json, '$.capture_context')
                                           IS (service || '_postlogin_simulation'))
                             ELSE 1 END
                """
            # Legacy event tables without metadata cannot contain tagged preview imports.
            rows = db.execute(
                "SELECT service, strftime('%Y-%m-%dT%H:%M:%fZ', MAX(julianday(timestamp))) "
                "FROM honeypot_events WHERE service IN ('ssh', 'web', 'database') "
                + captured_only + " GROUP BY service"
            ).fetchall()
    except (OSError, sqlite3.Error):
        return {'status': 'unavailable', 'services': {}}
    dates = dict(rows)
    services = {}
    for service in COLLECTORS:
        newest = parse_time(dates.get(service))
        services[service] = {
            'newest_event_at': iso(newest) if newest else None,
            'event_age_seconds': int((now - newest).total_seconds()) if newest else None,
        }
    return {'status': 'readable', 'services': services}


def ingestion_health(path, newest_stored):
    """Compare newest stored and capture event times from a bounded current-log sample."""
    latest = None
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(descriptor, 'rb') as source:
            info = os.fstat(source.fileno())
            if stat.S_ISREG(info.st_mode):
                start = max(0, info.st_size - 65_536)
                source.seek(start)
                content = source.read(65_536)
                lines = content.split(b'\n')
                for line in lines[1 if start else 0:-1][-100:]:
                    try:
                        event = json.loads(line)
                        timestamp = parse_time(event.get('timestamp')) if isinstance(event, dict) else None
                    except (UnicodeError, ValueError, RecursionError):
                        continue
                    if timestamp and (latest is None or timestamp > latest):
                        latest = timestamp
    except OSError:
        pass
    stored = parse_time(newest_stored)
    return {
        'newest_capture_at': iso(latest) if latest else None,
        'lag_seconds': max(0, int((latest - stored).total_seconds())) if stored and latest else None,
    }


def unit_name(service):
    return f'honeyhive-monitor@{COLLECTORS[service][0]}.service'


def collector_states():
    output = run_probe(['/usr/bin/systemctl', 'show', '--no-pager', '--property=Id,LoadState,ActiveState,SubState',
                        *(unit_name(service) for service in COLLECTORS)], 1.3)
    states = {}
    if output is not None:
        for item in output.strip().split('\n\n'):
            fields = dict(line.split('=', 1) for line in item.splitlines() if '=' in line)
            states[fields.get('Id')] = fields
    result = {}
    for service in COLLECTORS:
        fields = states.get(unit_name(service), {})
        state = fields.get('ActiveState')
        status = 'not found' if fields.get('LoadState') == 'not-found' else (
            state if state in {'active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance'}
            else 'unavailable'
        )
        result[service] = 'running' if status == 'active' and fields.get('SubState') == 'running' else status
    return result


def last_success(service):
    pattern = COLLECTORS[service][2]
    output = run_probe(['/usr/bin/journalctl', '--unit', unit_name(service),
                        '--no-pager', '--quiet', '--lines=1', '--grep', pattern,
                        '--output=json', '--output-fields=MESSAGE,__REALTIME_TIMESTAMP'], 0.9)
    for line in reversed((output or '').splitlines()):
        try:
            item = json.loads(line)
            if re.fullmatch(pattern, item['MESSAGE']):
                return iso(datetime.fromtimestamp(int(item['__REALTIME_TIMESTAMP']) / 1_000_000, timezone.utc))
        except (KeyError, TypeError, ValueError, OverflowError, OSError, RecursionError):
            continue
    return None


def container_health():
    names = {service: os.environ.get(f'HONEYHIVE_{service.upper()}_CONTAINER', default)
             for service, default in CONTAINERS.items()}
    names = {service: name for service, name in names.items() if re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name)}
    filters = [piece for name in names.values() for piece in ('--filter', f'name=^/{re.escape(name)}$')]
    states = {service: 'unavailable' for service in CONTAINERS}
    if not filters:
        return {'status': 'unavailable', 'services': states}
    output = run_probe(['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock',
                        'container', 'ls', '--all', '--format', '{{.Names}}\t{{.State}}', *filters], 1.1)
    if output is None:
        return {'status': 'unavailable', 'services': states}
    observed = dict(line.split('\t', 1) for line in output.splitlines() if '\t' in line)
    for service, name in names.items():
        state = observed.get(name, 'not found')
        states[service] = state if state in CONTAINER_STATES or state == 'not found' else 'unavailable'
    return {'status': 'available', 'services': states}


def ollama_health():
    try:
        with closing(HTTPConnection('127.0.0.1', 11434, timeout=0.8)) as connection:
            connection.request('GET', '/api/version')
            response = connection.getresponse()
            if response.status != 200:
                return {'status': 'unavailable'}
            version = json.loads(response.read(512)).get('version')
    except (AttributeError, HTTPException, OSError, ValueError, RecursionError):
        return {'status': 'unavailable'}
    return ({'status': 'reachable', 'version': version}
            if isinstance(version, str) and re.fullmatch('[a-zA-Z0-9.+-]{1,40}', version)
            else {'status': 'unavailable'})


def cpu_ticks(path):
    with path.open() as source:
        row = source.readline(512).split()
    if len(row) < 6 or row[0] != 'cpu':
        raise ValueError('Unknown procfs format')
    ticks = list(map(int, row[1:9]))
    return sum(ticks), sum(ticks[3:5])


def resource_health(proc=Path('/proc')):
    resources = {'cpu_percent': None, 'ram_used_mib': None, 'ram_total_mib': None}
    try:
        first, idle_first = cpu_ticks(proc / 'stat')
        time.sleep(0.12)
        last, idle_last = cpu_ticks(proc / 'stat')
        if last > first and 0 <= idle_last - idle_first <= last - first:
            resources['cpu_percent'] = round(100 * (1 - (idle_last - idle_first) / (last - first)), 1)
    except (OSError, ValueError):
        pass
    try:
        with (proc / 'meminfo').open() as source:
            fields = dict(line.split(':', 1) for line in source.read(8192).splitlines() if ':' in line)
        total, available = (int(fields[key].split()[0]) for key in ('MemTotal', 'MemAvailable'))
        if 0 <= available <= total and total > 0:
            resources['ram_used_mib'] = round((total - available) / 1024)
            resources['ram_total_mib'] = round(total / 1024)
    except (OSError, KeyError, ValueError, IndexError):
        pass
    return resources


def sample_health():
    now = datetime.now(timezone.utc)
    database = database_health(ROOT / 'data/honeyhive.db', now)
    states = collector_states()
    collectors = {}
    for service, (_, source, _) in COLLECTORS.items():
        evidence = database['services'].get(service, {})
        collectors[service] = {'state': states[service], 'last_success_at': last_success(service),
                               **evidence, **ingestion_health(ROOT / source, evidence.get('newest_event_at'))}
    return {'checked_at': iso(now), 'ollama': ollama_health(), 'containers': container_health(),
            'resources': resource_health(), 'database': database['status'], 'collectors': collectors}


def direct_local_request():
    try:
        hostname = urlsplit(request.host_url).hostname
        peer = ip_address(request.remote_addr)
        host_local = hostname == 'localhost' or ip_address(hostname).is_loopback
    except ValueError:
        return False
    browser_origin = request.headers.get('Origin')
    return (peer.is_loopback and host_local
            and request.headers.get('Sec-Fetch-Site') not in ('same-site', 'cross-site')
            and (browser_origin is None or browser_origin == request.host_url.rstrip('/'))
            and not any(header.lower() in ('forwarded', 'via', 'x-real-ip')
                        or header.lower().startswith(('x-forwarded-', 'ngrok-')) for header in request.headers.keys()))


def configured_token():
    credentials = os.environ.get('CREDENTIALS_DIRECTORY')
    if credentials:
        try:
            with (Path(credentials) / 'operations-token').open(encoding='ascii') as source:
                return source.read(130).strip()
        except (OSError, UnicodeError):
            pass
    return os.environ.get('HONEYHIVE_OPERATIONS_TOKEN', '')


def register_operations_health(app):
    @app.get('/api/operations-health')
    def operations_health():
        headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
        if not direct_local_request():
            return jsonify(error='Operational telemetry is available on the local dashboard.'), 404, headers
        token = configured_token()
        if not TOKEN.fullmatch(token):
            return jsonify(error='Local operational telemetry has not been configured.'), 503, headers
        supplied = request.headers.get('X-HoneyHive-Operations-Token', '')
        if not TOKEN.fullmatch(supplied) or not compare_digest(token, supplied):
            return jsonify(error='Enter the local operations token.'), 403, headers
        return jsonify(sample_health()), 200, headers
