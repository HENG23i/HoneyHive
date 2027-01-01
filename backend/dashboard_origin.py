"""Validate browser origins at the HoneyHive dashboard boundary."""

import ipaddress
import os
import re
from urllib.parse import urlsplit


PUBLIC_ORIGIN_ENV = 'HONEYHIVE_DASHBOARD_ORIGIN'
_HOSTNAME = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                       r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?', re.ASCII)
_LAN_NETWORKS = tuple(ipaddress.ip_network(prefix) for prefix in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', 'fc00::/7', 'fe80::/10',
))


def parse_origin(value):
    """Return a normalized HTTP(S) origin, or None for an invalid one."""
    if not value or any(c.isspace() or c in '\\,?#' or not c.isascii() or not c.isprintable() for c in value):
        return None
    try:
        origin = urlsplit(value)
        host, port = origin.hostname, origin.port
    except ValueError:
        return None
    if (origin.scheme not in ('http', 'https') or not host or origin.path not in ('', '/')
            or origin.username is not None or origin.password is not None):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.fullmatch(host):
            return None
        authority = host
    else:
        if '%' in host:
            return None
        authority = f'[{host}]' if address.version == 6 else host
        host = str(address)
    if port == 0 or origin.netloc.lower() != authority + (f':{port}' if port is not None else ''):
        return None
    return origin.scheme, host, port if port is not None else (443 if origin.scheme == 'https' else 80)


def public_origin():
    origin = parse_origin(os.environ.get(PUBLIC_ORIGIN_ENV))
    return origin if origin and origin[0] == 'https' else None


def local_origin(request):
    origin = parse_origin(request.host_url)
    if not origin:
        return None
    if origin[1] in ('localhost', 'localhost.'):
        return origin
    try:
        address = ipaddress.ip_address(origin[1])
    except ValueError:
        return None
    if address.is_loopback or any(address in network for network in _LAN_NETWORKS):
        return origin
    return None


def rejected_origin(request):
    """Return a safe reason when a POST may not use this dashboard origin."""
    if request.headers.get('Sec-Fetch-Site') in ('same-site', 'cross-site'):
        return 'Cross-origin requests are not accepted.'
    direct = local_origin(request)
    value = request.headers.get('Origin')
    if value is None:
        # Existing direct local API clients need no browser headers.
        return None if direct else 'Cross-origin requests are not accepted.'
    origin = parse_origin(value)
    if not origin:
        return 'Invalid origin.'
    if origin == direct or origin == public_origin():
        return None
    return 'Cross-origin requests are not accepted.'


def secure_origin(request):
    """Keep cookies secure on configured public HTTPS even after TLS termination."""
    public = public_origin()
    return request.is_secure or (public is not None and parse_origin(request.headers.get('Origin')) == public)
