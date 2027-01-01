"""Read-only projection of activity from the functional decoy collectors."""
FUNCTIONAL_ORIGIN = 'functional_decoy'
DEMO_ORIGIN = 'local_demo_preview'
WEB_OUTCOMES = {'web.login.accepted', 'web.login.failed'}
WEB_ACTIVITY = {
    'web.login.accepted': {('/login', None)},
    'web.login.failed': {('/login', None)},
    'web.session.page': {('/records', None), ('/reports', None)},
    'web.session.action': {('/records/search', 'search_records'), ('/records/<record_id>', 'view_record')},
    'web.session.closed': {('/logout', 'sign_out')},
}
WEB_RECORDS = ('IT-1042', 'IT-1041', 'IT-1040', 'IT-1039', 'IT-1038')
DATABASE_ACTIVITY = {
    'database.connection', 'database.auth.accepted', 'database.auth.rejected',
    'database.command.observed', 'database.connection.closed',
}
DATABASE_TABLES = ('departments', 'equipment', 'service_tickets')


def capture_origin(event, metadata):
    """Use collector context and event identity to distinguish live and historical evidence."""
    service = event['service']
    if service not in ('web', 'database') or not isinstance(metadata, dict):
        return None
    context = metadata.get('capture_context')
    if context == f'{service}_postlogin_simulation' and metadata.get('evidence_origin') == DEMO_ORIGIN:
        return DEMO_ORIGIN
    if context != f'{service}_functional_decoy':
        return None
    if any(key in metadata and metadata[key] != event[key] for key in
           ('source_event_id', 'session_id', 'source_ip', 'service', 'event_type') if key in event):
        return None
    allowed = WEB_ACTIVITY if service == 'web' else DATABASE_ACTIVITY
    return FUNCTIONAL_ORIGIN if event['event_type'] in allowed else None


def functional_fields(event, metadata):
    """Expose fixed routes or table audit metadata without arbitrary input."""
    if capture_origin(event, metadata) != FUNCTIONAL_ORIGIN:
        return {}
    result = {'evidence_origin': FUNCTIONAL_ORIGIN}
    if event['service'] == 'web':
        route, action = (metadata.get(key) for key in ('route', 'action'))
        if isinstance(route, str) and (action is None or isinstance(action, str)):
            if (route, action) in WEB_ACTIVITY[event['event_type']]:
                result['route'] = route
                if action:
                    result['action'] = action
                if action == 'view_record' and metadata.get('record_id') in WEB_RECORDS:
                    result['record_id'] = metadata['record_id']
    elif event['event_type'] == 'database.connection' and metadata.get('server_outcome') == 'connection_failed':
        result['server_outcome'] = 'connection_failed'
        status = metadata.get('audit_status')
        if type(status) is int and 0 < status < 65536:
            result['audit_status'] = status
    elif event['event_type'] == 'database.command.observed':
        table = metadata.get('observed_table')
        if (metadata.get('command_name') == metadata.get('command_outcome') == 'table_read'
                and metadata.get('observed_schema') == 'operations'
                and table in DATABASE_TABLES):
            result.update(command_name='table_read', command_outcome='table_read',
                          observed_schema='operations', observed_table=table)
    return result
