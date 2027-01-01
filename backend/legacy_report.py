"""Legacy text report backed by the same verified evidence as Overall Analysis."""

import json
import logging
import sqlite3
from time import monotonic

from flask import jsonify, request

if __package__:
    from .dashboard_origin import rejected_origin
    from .unified_overall import DATABASE_FILE, analysis_provenance, collect, model_choice, report_for, unavailable
else:
    from dashboard_origin import rejected_origin
    from unified_overall import DATABASE_FILE, analysis_provenance, collect, model_choice, report_for, unavailable


def render_legacy(report, analysis, provenance):
    summary = report['summary']
    services = summary['services']
    lines = [
        'HoneyHive AI Security Report', '',
        f"{summary['total_events']} stored events",
        f"SSH {services['ssh']['events']} | Web Login {services['web']['events']} | Database {services['database']['events']}",
        '', 'Verified findings',
    ]
    lines.extend(f"{item['title']}: {item['description']}" for item in report['findings'])
    lines.extend(['', 'AI interpretation' if analysis['status'] == 'completed' else 'AI status', analysis['message']])
    lines.extend(f"{item['title']}: {item['text']}" for item in analysis['interpretations'])
    lines.extend(['', 'Security recommendations'])
    lines.extend(f"{item['title']}: {item['reason']}" for item in report['recommendations'])
    lines.extend(['', 'Evidence limitations', *report['limitations']])
    labels = {'live_ollama': 'Live Ollama', 'deterministic': 'Deterministic — no model request made',
              'local_fallback': 'Local fallback'}
    lines.extend(['', 'Provenance: ' + labels[provenance['mode']],
                  'Generated: ' + provenance['generated_at'],
                  'Latest evidence: ' + (provenance['evidence_at'] or 'Unknown'),
                  'Evidence read: ' + provenance['evidence_read_at'],
                  'Analysis ID: ' + provenance['response_id']])
    if provenance['model']:
        lines.append('Model: ' + provenance['model'])
    if provenance['model_version']:
        lines.append('Model version: ' + provenance['model_version'])
    if provenance['fallback_reason']:
        lines.append('Fallback reason: ' + provenance['fallback_reason'].replace('_', ' '))
    return '\n'.join(lines)


def legacy_report_response(investigation_lock, logger, database_file=DATABASE_FILE):
    if rejected_origin(request):
        return jsonify({'report': 'Use the HoneyHive dashboard to generate a report.'}), 403

    started = monotonic()
    logger = logger.getChild('legacy_report')
    logger.setLevel(logging.INFO)
    try:
        snapshot, events, database = collect(database_file, True, logger)
        built_from = monotonic()
        report = report_for(snapshot, events, database, True)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RecursionError) as error:
        logger.warning('Legacy report evidence unavailable type=%s duration_ms=%.3f',
                       type(error).__name__, (monotonic() - started) * 1000)
        return jsonify({'report': 'Verified evidence could not be read. Try again in the dashboard.'}), 503

    diagnostics = {'evidence_load_ms': round((built_from - started) * 1000, 3),
                   'report_build_ms': round((monotonic() - built_from) * 1000, 3)}
    if investigation_lock.acquire(blocking=False):
        try:
            analysis = model_choice(report, logger, timeout=20, diagnostics=diagnostics)
        finally:
            investigation_lock.release()
    else:
        analysis = unavailable('AI interpretation is unavailable while another AI investigation is running.', 'busy')
    provenance = analysis_provenance(report, analysis)
    rendered = render_legacy(report, analysis, provenance)
    diagnostics.update(response_id=provenance['response_id'], mode=provenance['mode'],
                       model=provenance['model'], model_attempted=provenance['model_attempted'],
                       fallback_reason=provenance['fallback_reason'], duration_ms=round((monotonic() - started) * 1000, 3))
    log = logger.warning if provenance['fallback_reason'] and provenance['model_attempted'] else logger.info
    log('Legacy report diagnostic %s', json.dumps(diagnostics, sort_keys=True, separators=(',', ':')))
    return jsonify({'report': rendered, 'ai_status': analysis['status'], 'provenance': provenance}), 200, {
        'Cache-Control': 'no-store',
    }
