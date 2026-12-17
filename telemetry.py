"""Authenticated Windows Security batches. Keep raw event XML off the server."""
from datetime import datetime
import re
import time

from flask import abort, make_response

from workspace import audit
from detection import normalize, store_event


def enrollment(data):
    host, digest = data.get('hostname'), data.get('digest')
    if (set(data) != {'hostname', 'digest'} or not isinstance(host, str)
            or not re.fullmatch('[A-Z0-9][A-Z0-9-]{0,62}', host)
            or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
        abort(400)
    return host, digest


def rotate(conn, data):
    host, digest = enrollment(data)
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if conn.execute('SELECT 1 FROM collectors WHERE digest=?', (digest,)).fetchone():
            abort(409)
        if not conn.execute("""UPDATE collectors SET digest=?,seen=NULL,health='pending'
                WHERE hostname=?""", (digest, host)).rowcount:
            abort(404)
        audit(conn, 0, 'Collector credential rotated · ' + host)
    return {'hostname': host}


def register(conn, data):
    host, digest = enrollment(data)
    with conn:
        if not conn.execute('INSERT INTO collectors(hostname,digest) VALUES(?,?) ON CONFLICT DO NOTHING',
                            (host, digest)).rowcount:
            abort(409)
        audit(conn, 0, "Collector registered")
    return {'hostname': host}, 201


def invalid(field):
    # Only caller-defined field names are safe to return.
    abort(make_response({'error': 'Bad Request', 'field': field}, 400))


def integer(data, field, low, high):
    value = data[field]
    if type(value) is not int or not low <= value <= high:
        invalid(field)
    return value


def parse(row, now):
    fields = {'event_id', 'record_id', 'occurred', 'logon_type', 'account', 'ip'}
    if isinstance(row, dict) and row.get('event_id') == 4688:
        fields.add('process_class')
    if not isinstance(row, dict) or set(row) != fields:
        invalid('events')
    eid = integer(row, 'event_id', 4104, 4688)
    if eid not in (4104, 4624, 4625, 4648, 4688):
        invalid('event_id')
    if eid == 4688 and row['process_class'] not in ('process', 'powershell'):
        invalid('process_class')
    integer(row, 'record_id', 1, 2**63 - 1)
    integer(row, 'logon_type', 0, 255)
    for field, pattern in [('account', 'u-[a-f0-9]{32}'), ('ip', 'fd00(:[a-f0-9]{4}){7}'),
                           ('occurred', r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')]:
        if not isinstance(row[field], str) or not re.fullmatch(pattern, row[field]):
            invalid(field)
    try:
        occurred = int(datetime.fromisoformat(row['occurred']).timestamp())
    except ValueError:
        invalid('occurred')
    if not 0 < occurred <= now + 60:
        invalid('occurred')
    event = normalize(dict(kind='success' if eid == 4624 else 'failure',
                           simulated=False, ip=row['ip'], account=row['account']))
    if eid in (4104, 4648, 4688):
        kind = {4104:'script_block', 4648:'explicit', 4688:row.get('process_class')}[eid]
        event = (False, kind, *event[2:])
    return occurred, event


def receive(conn, host, data, digest):
    if set(data) != {'hostname', 'events', 'health', 'build'}:
        invalid('batch')
    if data['hostname'] != host:
        invalid('hostname')
    rows, health = data['events'], data['health']
    if not isinstance(rows, list) or len(rows) > 16:
        invalid('events')
    if health not in ('ok', 'read_error', 'gap') or (health == 'read_error' and rows):
        invalid('health')
    build = integer(data, 'build', 1, 999999)
    now = int(time.time())
    accepted = 0
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        # Reject requests authenticated before a rotation or restore.
        if not conn.execute('SELECT 1 FROM collectors WHERE hostname=? AND digest=?',
                            (host, digest)).fetchone():
            abort(401)
        for row in rows:
            ts, event = parse(row, now)
            identity = host, row['record_id'], row['occurred']
            if conn.execute('''SELECT 1 FROM windows_events
                    WHERE hostname=? AND record_id=? AND occurred=?''', identity).fetchone():
                continue
            result = store_event(conn, event, ts)
            conn.execute('''INSERT INTO windows_events
                (event,hostname,record_id,occurred,event_id,logon_type,received)
                VALUES(?,?,?,?,?,?,?)''',
                         (result['event'], *identity, row['event_id'], row['logon_type'], now))
            accepted += 1
        conn.execute('''UPDATE collectors SET seen=?,health=?,build=?,accepted=accepted+?
                        WHERE hostname=?''', (now, health, build, accepted, host))
    return {'accepted': accepted, 'duplicates': len(rows) - accepted}
