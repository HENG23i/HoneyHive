"""Single-process HoneyHive dashboard administration. Sessions live only in RAM."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time
from collections import deque

from flask import jsonify, redirect, render_template_string, request
from werkzeug.security import check_password_hash, generate_password_hash

if __package__:
    from .dashboard_origin import parse_origin, public_origin, rejected_origin, secure_origin
else:
    from dashboard_origin import parse_origin, public_origin, rejected_origin, secure_origin

IDLE = 1800
LIFETIME = 28800
WINDOW = 60
LIMIT = 8
COOKIE = 'hh_admin_session'
FORM = 'hh_admin_form'
USER = re.compile(r'[A-Za-z0-9._-]{1,64}')
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')


def make_account(username, password):
    if not USER.fullmatch(username):
        raise ValueError('Use 1–64 letters A–Z, digits, dots, underscores or hyphens for the username.')
    if not 12 <= len(password) <= 256 or not password.strip():
        raise ValueError('Use a nonblank password of 12–256 characters.')
    return dict(username=username, password_hash=generate_password_hash(
        password, method='pbkdf2:sha256:600000', salt_length=24))


def account_at(path):
    try:
        for item in (path.parent, path):
            st = item.lstat()
            if item.is_symlink() or (os.name == 'posix' and
                                     (st.st_uid != os.geteuid() or st.st_mode & 0o077)):
                return None
        if not path.is_file() or path.stat().st_size > 4096:
            return None
        data = json.loads(path.read_text(encoding='utf-8'))
        if USER.fullmatch(data['username']) and re.fullmatch(
                r'pbkdf2:sha256:600000\$[A-Za-z0-9]{24}\$[0-9a-f]{64}', data['password_hash']):
            return data
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HoneyHive · {{ title }}</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;
background:#0b111c;color:#eff4fc;font:1.125rem/1.55 system-ui;padding:1rem}
main{width:min(28rem,100%);padding:clamp(1rem,5vw,2.25rem);background:#142032;
border:1px solid #40516a;border-radius:16px;min-width:0;overflow-wrap:anywhere}
strong{color:#ffc05b;font-size:1.45rem}h1{font-size:1.7rem;margin:.7rem 0}
p{color:#c0ccdc}label{display:block;margin-top:1rem}input,button{display:block;width:100%;
font:inherit;padding:.68rem;border-radius:8px;border:1px solid #607390}
input{background:#0b1421;color:white;margin:.35rem 0}input[type=hidden]{display:none}
button{margin:1.45rem 0 .7rem;background:#ffc05b;color:#17130c;font-weight:700;cursor:pointer}
a{color:#a6d4ff}[role=alert]{color:#ffb1a7}:focus-visible{outline:3px solid #88caff;outline-offset:3px}
</style></head><body><main><strong>HoneyHive</strong><h1>{{ title }}</h1>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
<form method="post" action="{{ '/logout' if logout else '/login' }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
{% if logout %}<p>This ends your administrator session in this browser.</p>
{% else %}<p>Use your dashboard administrator account.</p>
<label>Username<input name="username" autocomplete="username" maxlength="64" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label>
{% endif %}<button>{{ 'Sign out' if logout else 'Sign in' }}</button></form>
{% if logout %}<a href="/">Stay signed in</a>{% endif %}</main></body></html>"""


def register_admin(app, root):
    path = Path(root) / '.dashboard-admin' / 'account.json'
    sessions, attempts = {}, deque()
    lock = threading.Lock()

    def local():
        origin = parse_origin(request.host_url)
        if not origin:
            return False
        if origin[1] in ('localhost', 'localhost.'):
            return True
        try:
            return ipaddress.ip_address(origin[1]).is_loopback
        except ValueError:
            return False

    def secure():
        return (secure_origin(request) or not local() or
                request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower() == 'https')

    def session_key():
        value = request.cookies.get(COOKIE, '')
        return hashlib.sha256(value.encode()).digest() if TOKEN.fullmatch(value) else None

    def denied(message, code):
        return jsonify(error=message), code

    @app.before_request
    def protect():
        host, public = parse_origin(request.host_url), public_origin()
        if not local() and not (host and public and host[1] == public[1]):
            return denied('Use the configured dashboard address.', 403)
        forwarded = request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
        if forwarded == 'http' and (not local() or request.headers.get('X-Forwarded-Host')):
            return denied('Use HTTPS for the public dashboard.', 403)
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            origin = parse_origin(request.headers.get('Origin'))
            if not origin or rejected_origin(request) or (not local() and origin != public):
                return denied('Open the dashboard again and retry.', 403)
        account = account_at(path)
        if not account:
            return denied('Dashboard administrator settings unavailable.', 503)
        now = time.monotonic()
        with lock:
            for key, item in list(sessions.items()):
                if (now - item['start'] >= LIFETIME or now - item['last'] >= IDLE
                        or item['account'] != account):
                    del sessions[key]
            current = sessions.get(session_key())
            if current and request.path != '/api/admin-session':
                current['last'] = now
        if request.endpoint == 'hh_login':
            return None
        if not current:
            if request.path in ('/', '/logout'):
                return redirect('/login', 303)
            return denied('Sign in to the HoneyHive dashboard.', 401)
        request.environ['hh.logout_token'] = current['csrf']

    @app.route('/api/admin-session')
    def hh_session_status():
        return jsonify(authenticated=True)

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'private, no-store'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        if request.endpoint in ('hh_login', 'hh_logout'):
            response.headers['Content-Security-Policy'] = (
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                "base-uri 'none'; frame-ancestors 'none'")
            response.headers['Referrer-Policy'] = 'same-origin'
        return response

    def form_ok(expected):
        if (request.mimetype != 'application/x-www-form-urlencoded'
                or not request.content_length or request.content_length > 8192):
            return False
        token = request.form.get('csrf', '')
        return bool(TOKEN.fullmatch(token) and TOKEN.fullmatch(expected) and hmac.compare_digest(token, expected))

    def login_page(message='', code=200):
        token = secrets.token_urlsafe(32)
        response = app.make_response((render_template_string(
            PAGE, title='Administrator sign-in', logout=False, error=message, csrf=token), code))
        response.set_cookie(FORM, token, max_age=900, httponly=True, secure=secure(), samesite='Strict')
        return response

    @app.route('/login', methods=['GET', 'POST'])
    def hh_login():
        if request.method != 'POST':
            return login_page()
        if not form_ok(request.cookies.get(FORM, '')):
            return login_page('This form expired. Please sign in again.', 403)
        account = account_at(path)
        if not account:
            return denied('Dashboard administrator settings unavailable.', 503)
        with lock:
            now = time.monotonic()
            while attempts and now - attempts[0] >= WINDOW:
                attempts.popleft()
            if len(attempts) >= LIMIT:
                response = login_page('Too many attempts. Wait one minute and retry.', 429)
                response.headers['Retry-After'] = str(WINDOW)
                return response
            attempts.append(now)
        username, password = request.form.get('username', ''), request.form.get('password', '')
        valid = len(password) <= 256 and check_password_hash(account['password_hash'], password)
        if not valid or not hmac.compare_digest(username.encode(), account['username'].encode()):
            return login_page('Invalid username or password.', 401)
        token = secrets.token_urlsafe(32)
        with lock:
            sessions.pop(session_key(), None)
            if len(sessions) >= 64:
                del sessions[min(sessions, key=lambda k: sessions[k]['last'])]
            now = time.monotonic()
            sessions[hashlib.sha256(token.encode()).digest()] = dict(
                start=now, last=now, csrf=secrets.token_urlsafe(32), account=account)
        response = redirect('/', 303)
        response.delete_cookie(FORM)
        response.set_cookie(COOKIE, token, max_age=LIFETIME, httponly=True,
                            secure=secure(), samesite='Strict')
        return response

    @app.route('/logout', methods=['GET', 'POST'])
    def hh_logout():
        token = request.environ['hh.logout_token']
        if request.method != 'POST':
            return render_template_string(PAGE, title='Sign out?', logout=True, error='', csrf=token)
        if not form_ok(token):
            return denied('Reopen the sign-out page.', 403)
        with lock:
            sessions.pop(session_key(), None)
        response = redirect('/login', 303)
        response.delete_cookie(COOKIE)
        return response
