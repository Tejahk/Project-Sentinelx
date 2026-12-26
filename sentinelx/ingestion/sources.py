"""Shared event projection and authenticated, already masked live batches."""
from ipaddress import IPv6Address
import re
import time

from flask import abort

KINDS = {'linux': ('success','failure','privilege'), 'syslog': ('system','privilege'),
         'apache': ('web','web_probe'), 'nginx': ('web','web_probe')}
KINDS['json'] = ('success','failure','system','privilege','web','web_probe')
SOURCES = (*KINDS, 'windows', 'legacy', 'lab')
SOURCE = "COALESCE(o.source,CASE WHEN w.event IS NULL THEN 'legacy' ELSE 'windows' END)"
EVENTS = f"""SELECT e.*,COALESCE(w.hostname,o.sensor) AS hostname,w.record_id,w.event_id,
            w.occurred,w.logon_type,COALESCE(w.received,o.received,e.ts) AS received,
            {SOURCE} AS source,o.http_status,o.run
            FROM events e LEFT JOIN windows_events w ON w.event=e.id
            LEFT JOIN origins o ON o.event=e.id"""


def valid(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def validate(source, row, now):
    if not isinstance(row, dict) or set(row) != {'id','ts','kind','ip','account','http_status'}:
        abort(400)
    if not valid('[a-f0-9]{64}', row['id']) or row['kind'] not in KINDS[source]:
        abort(400)
    if type(row['ts']) is not int or not 0 < row['ts'] <= now+60:
        abort(400)
    if not valid('fd00(:[a-f0-9]{4}){7}', row['ip']):
        abort(400)
    if row['kind'] in ('success','failure') or row['account'] is not None:
        if not valid('u-[a-f0-9]{32}', row['account']):
            abort(400)
    status = row['http_status']
    if row['kind'] in ('web','web_probe'):
        if type(status) is not int or not 100 <= status <= 599:
            abort(400)
    elif status is not None:
        abort(400)


def batch(conn, data):
    from sentinelx.detection.engine import store_event
    if set(data) != {'source','sensor','events','rejected'}:
        abort(400)
    source, sensor, rows, rejected = (data[k] for k in ('source','sensor','events','rejected'))
    if not isinstance(source,str) or source not in KINDS or not valid('[a-z][a-z0-9-]{0,30}', sensor):
        abort(400)
    if not isinstance(rows,list) or len(rows)>16 or type(rejected) is not int or not 0<=rejected<=10000:
        abort(400)
    now = int(time.time())
    for row in rows:
        validate(source,row,now)
    accepted = 0
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if not conn.execute('SELECT 1 FROM feeds WHERE source=? AND sensor=?',(source,sensor)).fetchone():
            if conn.execute('SELECT count(*) FROM feeds').fetchone()[0] >= 100:
                abort(409)
        for row in rows:
            identity = source,sensor,row['id']
            ip = str(IPv6Address(row['ip']))
            prior = conn.execute("""SELECT e.ts,e.kind,e.ip,e.account,o.http_status
                FROM origins o JOIN events e ON e.id=o.event
                WHERE o.source=? AND o.sensor=? AND o.fingerprint=?""",identity).fetchone()
            if prior:
                # Idempotence only applies to an exact replay of the normalized evidence.
                if (prior['ts'],prior['kind'],prior['ip'],prior['account'],prior['http_status']) != (
                        row['ts'],row['kind'],ip,row['account'],row['http_status']):
                    abort(409)
                continue
            store_event(conn,(False,row['kind'],ip,row['account'],None),row['ts'],
                        (*identity,now,row['http_status'],None))
            accepted += 1
        duplicates = len(rows)-accepted
        conn.execute("""INSERT INTO feeds VALUES(?,?,?,?,?,?) ON CONFLICT(source,sensor)
          DO UPDATE SET seen=excluded.seen,accepted=feeds.accepted+excluded.accepted,
          duplicates=feeds.duplicates+excluded.duplicates,rejected=feeds.rejected+excluded.rejected""",
                     (source,sensor,now,accepted,duplicates,rejected))
    return dict(accepted=accepted,duplicates=duplicates)
