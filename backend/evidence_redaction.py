"""Bound credential-bearing evidence before it crosses a display or model boundary."""

import re


REDACTED_TEXT = '[credential-bearing text withheld]'
COMMAND_WITHHELD = '[credential-bearing command withheld]'

_REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:~@-]{0,511}', re.ASCII)
_SECRET_FIELDS = {
    'password', 'passwd', 'pwd', 'passphrase', 'passwordhash',
    'authresponse', 'authenticationresponse', 'authdata',
    'token', 'accesstoken', 'refreshtoken', 'authorization', 'bearertoken',
    'apikey', 'secret', 'clientsecret', 'privatekey', 'cookie', 'setcookie',
}
_CREDENTIAL_TEXT = re.compile(
    r'(?:password|passwd|passphrase|secret|token|api[_-]?key|authorization|'
    r'cookie|private[_ -]?key|mysql_pwd|pgpassword)\s*["\']?\s*[:=]|'
    r'\bsshpass\b|\bBEGIN [A-Z ]*PRIVATE KEY\b|'
    r'(?:^|[^\w-])--?(?:pass(?:word|phrase)?|token|api[_-]?key|secret)(?:\s|=|$)|'
    r'(?:^|\s)-p(?:\s+|[^\s])|'
    r'\b(?:bearer|basic)\s+[A-Za-z0-9_./+\-=]{6,}|'
    r'\b[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@|'
    r'(?:^|\s)(?:-u\s*|--user(?:\s+|=))[^\s:]+:[^\s]+',
    re.IGNORECASE,
)


def valid_evidence_reference(value):
    """Check whether a recorded reference can be used for exact navigation."""
    return isinstance(value, str) and _REFERENCE.fullmatch(value) is not None


def recorded_credentials(evidence):
    """Read recognized credential fields without copying unrelated payload data."""
    if not isinstance(evidence, dict):
        return ()
    return tuple(
        item for key, item in evidence.items()
        if isinstance(key, str) and re.sub(r'[^a-z0-9]', '', key.lower()) in _SECRET_FIELDS
        and isinstance(item, str) and item and item not in ('[REDACTED]', '[redacted]')
    )


def carries_credentials(value, evidence):
    if _CREDENTIAL_TEXT.search(value):
        return True
    return any(key == value or (len(key) >= 4 and key in value)
               for key in recorded_credentials(evidence))


def safe_event_text(value, evidence, limit=1000):
    """Keep ordinary input as plain text and withhold likely credential-bearing values."""
    if not isinstance(value, str):
        return None
    if carries_credentials(value, evidence):
        return REDACTED_TEXT
    return value[:limit]


def safe_command(value, evidence, limit=1000):
    result = safe_event_text(value, evidence, limit)
    return COMMAND_WITHHELD if result == REDACTED_TEXT else result
