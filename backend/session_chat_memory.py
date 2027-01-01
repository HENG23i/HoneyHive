"""Short-lived, browser-bound chat state. No transcripts are written to disk."""
from collections import OrderedDict
import re
from secrets import token_urlsafe
from threading import Lock
from time import monotonic


COOKIE_NAME = 'hh_chat_owner'
IDLE_SECONDS = 30 * 60
MAX_SNAPSHOTS = 256
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')


def valid_token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


class ChatMemory:
    def __init__(self):
        self.entries = OrderedDict()
        self.lock = Lock()

    def read(self, owner, key):
        if not valid_token(owner) or not valid_token(key):
            return None
        with self.lock:
            entry = self.entries.get(key)
            if entry is None or entry[0] != owner or entry[1] <= monotonic():
                return None
            return entry[2]

    def save(self, owner, state):
        key = token_urlsafe(32)
        with self.lock:
            now = monotonic()
            while self.entries and (len(self.entries) >= MAX_SNAPSHOTS or next(iter(self.entries.values()))[1] <= now):
                self.entries.popitem(last=False)
            self.entries[key] = (owner, now + IDLE_SECONDS, state)
        return key


def _stored_finding(reply, snapshot):
    """Keep bounded, evidence-backed text and the exact cited event rows."""
    by_ref = {row['citation']: row for row in snapshot['events']}
    answer = reply.get('answer', {})
    supports = [item for section in reply.get('sections', []) for item in section['items'] if item.get('citations')]
    supports = [item for item in supports if item['text'] != answer.get('text')][:4]

    def project(item):
        return {'text': item.get('text', '')[:1400], 'citations': [ref for ref in item.get('citations', [])[:8] if ref in by_ref]}

    answer = project(answer)
    supports = [project(item) for item in supports]
    refs = set(answer['citations']) | {ref for item in supports for ref in item['citations']}
    if not refs or not answer['text']:
        return None
    events = [row for row in snapshot['events'] if row['citation'] in refs]
    evidence = {**snapshot, 'events': events, 'loaded_events': len(events),
                'truncated': len(events) < snapshot['total_events'],
                'metadata_unavailable': sum(row.get('metadata_status') != 'available' for row in events)}
    return {'answer': answer, 'supports': supports, 'evidence': evidence}


def next_state(reply, previous):
    if reply.get('retain_finding'):
        return previous
    snapshot = reply.get('evidence')
    if not snapshot:
        return previous
    scope = snapshot['scope']
    fingerprint = snapshot.get('fingerprint')
    finding = previous.get('finding') if previous and scope == previous['scope'] and fingerprint == previous['fingerprint'] else None
    if reply.get('ai_status') == 'evidence_based':
        finding = _stored_finding(reply, snapshot)
    elif reply.get('ai_status') != 'completed':
        # A fallback contains recorded facts, but keep the previous verified finding when available.
        finding = finding or _stored_finding(reply, snapshot)
    return {'scope': scope, 'fingerprint': fingerprint, 'finding': finding}


def explain_finding(state):
    finding = state.get('finding') if state else None
    if not finding:
        return None
    rows = finding['evidence']['events']
    support = finding['supports']
    if not support:
        support = [{'text': f"{row['event_type'] or 'Event type unavailable'} · {row.get('timestamp') or 'Time unavailable'}\nEvent ID {row['source_event_id']}",
                    'citations': [row['citation']]} for row in rows[:8]]
    return {
        'context': state['scope'], 'evidence': finding['evidence'], 'ai_status': 'evidence_based',
        'label': 'From the previous finding', 'retain_finding': True,
        'answer': {'text': 'Here is the last evidence-backed finding and the records behind it.', 'citations': []},
        'sections': [{'title': 'Previous finding', 'items': [finding['answer']]},
                     {'title': 'Supporting evidence', 'items': support}],
        'note': 'These citations refer to the evidence used for that finding.',
    }
