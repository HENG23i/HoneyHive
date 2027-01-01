"""Reviewed decisions and read-only display of the historical alert archive."""

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import ipaddress
import re
import sqlite3
import time


REVIEW_ACTIONS = {
    'inspect_session': 'Review the event and related Cowrie session logs.',
    'preserve_records': 'Preserve relevant logs for investigation.',
    'compare_tests': 'Compare the recorded timing with authorized tests and trusted ingress logs.',
}
RISK_LEVELS = {'Low', 'Medium', 'High'}
KNOWN_SOURCES = {'ollama', 'local_fallback'}
NORMAL_MODEL = re.compile(r'[A-Za-z0-9_.:/-]{1,100}')
NORMAL_TYPE = re.compile(r'[a-zA-Z0-9_.-]{1,96}')


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        date = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return date.astimezone(timezone.utc).isoformat() if date.tzinfo else None
    except (ValueError, OverflowError):
        return None


def validate_model_decision(decision, risk, model):
    if risk not in RISK_LEVELS or not isinstance(decision, dict) or set(decision) != {'actions'}:
        raise ValueError('Model must select reviewed alert actions.')
    actions = decision['actions']
    if (not isinstance(actions, list) or not 1 <= len(actions) <= 3 or
            not all(isinstance(value, str) and value in REVIEW_ACTIONS for value in actions) or
            len(actions) != len(set(actions))):
        raise ValueError('Model selected unsupported review actions.')
    return {
        'risk_level': risk, 'ai_suggested_risk': risk,
        'summary': 'Local evidence rules assigned the review priority. Ollama selected reviewed checks.',
        'recommended_actions': [REVIEW_ACTIONS[value] for value in actions],
        'recommend_block_ip': False, 'admin_approval_required': True,
        'decision_source': 'ollama', 'model': model, 'validation': 'reviewed_catalogue',
    }


def recorded_address(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return None


def project_alert(alert):
    decision = alert.get('decision')
    decision = decision if isinstance(decision, dict) else {}
    source = decision.get('decision_source')
    if not isinstance(source, str) or source not in KNOWN_SOURCES:
        source = 'unknown'
    risk = alert.get('local_risk') or decision.get('risk_level')
    if not isinstance(risk, str) or risk not in RISK_LEVELS:
        risk = 'Unknown'
    model = decision.get('model')
    model = model if isinstance(model, str) and NORMAL_MODEL.fullmatch(model) else None
    recorded = decision.get('recommended_actions')
    recorded = recorded if isinstance(recorded, list) else []
    reviewed = list(dict.fromkeys(value for value in recorded
                                  if isinstance(value, str) and value in REVIEW_ACTIONS.values()))
    withheld_count = sum(not isinstance(value, str) or value not in REVIEW_ACTIONS.values() for value in recorded)
    evidence_time = timestamp(alert.get('event_timestamp'))
    generation = timestamp(alert.get('created_at'))
    event_type = alert.get('event_type')
    event_id = alert.get('event_id')
    if source == 'local_fallback':
        summary = 'Saved local fallback assessment. The model did not produce a usable decision.'
    elif source == 'ollama' and decision.get('validation') == 'reviewed_catalogue':
        summary = 'Saved model selection from the reviewed action catalogue.'
    else:
        summary = 'Archived assessment. Unreviewed model narrative is withheld.'
    return {
        'event_id': event_id if isinstance(event_id, str) and NORMAL_TYPE.fullmatch(event_id) else None,
        'timestamp': evidence_time, 'source_ip': recorded_address(alert.get('source_ip')),
        'event_type': event_type if isinstance(event_type, str) and NORMAL_TYPE.fullmatch(event_type) else None,
        'risk_level': risk, 'summary': summary, 'recommended_actions': reviewed,
        'withheld_action_count': withheld_count, 'decision_source': source,
        'provenance': {'mode': 'historical', 'original_mode': {'ollama': 'live_ollama',
                       'local_fallback': 'local_fallback'}.get(source), 'model': model, 'model_version': None,
                       'generated_at': generation, 'evidence_at': evidence_time, 'evidence_read_at': None,
                       'evidence_snapshot_id': None, 'response_id': None, 'cache_age_seconds': None,
                       'model_attempted': True if source == 'ollama' else None,
                       'fallback_reason': 'Model unavailable or output invalid at archived run.'
                       if source == 'local_fallback' else None},
    }


def coverage_stats(database, last_event, last_saved):
    stats = {'latest_saved_event_at': last_event, 'latest_saved_at': last_saved, 'read_at': None,
             'latest_evidence_at': None, 'events_after_latest_saved': None}
    try:
        uri = Path(database).resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute('PRAGMA query_only=ON')
            cutoff = time.monotonic() + 1
            db.set_progress_handler(lambda: int(time.monotonic() >= cutoff), 1000)
            db.execute('BEGIN')
            row = db.execute('SELECT timestamp FROM honeypot_events WHERE julianday(timestamp) IS NOT NULL '
                             'ORDER BY julianday(timestamp) DESC LIMIT 1').fetchone()
            if row:
                stats['latest_evidence_at'] = timestamp(row[0])
            if last_event:
                stats['events_after_latest_saved'] = db.execute(
                    'SELECT count(*) FROM honeypot_events WHERE julianday(timestamp) > julianday(?)',
                    (last_event,),
                ).fetchone()[0]
            stats['read_at'] = utc_now()
    except (OSError, sqlite3.Error):
        pass
    return stats


def historical_alerts(actions, database):
    alerts = [project_alert(row) for row in actions
              if isinstance(row, dict) and row.get('action_type') == 'alert_created']
    latest_evidence = max((row['timestamp'] for row in alerts if row['timestamp']), default=None)
    latest_saved = max((row['provenance']['generated_at'] for row in alerts if row['provenance']['generated_at']),
                       default=None)
    coverage = coverage_stats(database, latest_evidence, latest_saved)
    coverage['distinct_assessed_event_ids'] = len({row['event_id'] for row in alerts if row['event_id']})
    return {'total_alerts': len(alerts), 'alerts': alerts[-100:][::-1], 'coverage': coverage}
