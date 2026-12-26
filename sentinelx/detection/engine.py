"""Normalize one event and correlate by server receipt time."""
from dataclasses import dataclass
import ipaddress
import re
import time

from sentinelx.integrations.dispatch import enqueue
from sentinelx.detection import builder


def normalize(data):
    kind = data.get('kind')
    sim = data.get('simulated')
    if type(sim) is not bool or kind not in ('failure', 'success', 'port'):
        raise ValueError
    ip = data.get('ip')
    if not isinstance(ip, str) or '%' in ip:
        raise ValueError
    addr = ipaddress.ip_address(ip.strip())
    ip = str(getattr(addr, 'ipv4_mapped', None) or addr)
    field = 'port' if kind == 'port' else 'account'
    if set(data) != {'kind', 'ip', 'simulated', field}:
        raise ValueError
    if kind == 'port':
        port = data[field]
        if not sim or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError
        return sim, kind, ip, None, port
    account = data[field]
    if not isinstance(account, str) or not re.fullmatch(r'[a-zA-Z0-9._@+-]{1,80}', account.strip()):
        raise ValueError
    return sim, kind, ip, account.strip().lower(), None


def ingest(db, data):
    with db:
        db.execute('BEGIN IMMEDIATE')
        return store_event(db, normalize(data), int(time.time()))


def insert_id(db, table, columns, values):
    # SQLite normally reuses deleted tail IDs. Keep stale lab links from targeting new cases.
    placeholders = ','.join('?' for _ in values)
    if hasattr(db,'reset_identities'):
        id_sql = 'DEFAULT'
    else:
        floor = 'last_event' if table=='events' else 'last_alert'
        id_sql = f'(SELECT max(coalesce((SELECT max(id) FROM {table}),0),coalesce(max({floor}),0))+1 FROM lab_runs)'
    return db.execute(f'INSERT INTO {table}(id,{columns}) VALUES({id_sql},{placeholders}) RETURNING id',
                      values).fetchone()[0]


def match_event(db, normalized, now, origin=None, windows=None):
    """Insert evidence and collect matches without creating cases or notifications."""
    # Caller owns the transaction. Windows replays use event time.
    sim, kind, ip, account, port = normalized
    sim = int(sim)
    event = insert_id(db,'events','ts,simulated,kind,ip,account,port',(now,sim,kind,ip,account,port))
    run = origin[-1] if origin else None
    if origin:
        db.execute('INSERT INTO origins VALUES(?,?,?,?,?,?,?)',(event,*origin))
    if windows:
        db.execute("""INSERT INTO windows_events(event,hostname,record_id,occurred,event_id,logon_type,received)
                      VALUES(?,?,?,?,?,?,?)""",(event,*windows))
    matches = []
    values = dict(account=account, ip=ip, port=port)
    for rule in configured(db, sim, run):
        if rule['trigger'] != kind:
            continue
        group = rule['group_by']
        subject = values[group]
        distinct = rule['distinct']
        sequence = rule['name'] == 'Success after failures'
        # Only identifiers from the fixed catalog below enter the query.
        projection = 'max(id) AS id' if distinct else 'id'
        grouping = f'GROUP BY {distinct}' if distinct else ''
        condition = 'AND ip=?' if sequence else ''
        args = [sim, 'failure' if sequence else kind, subject, now-rule['seconds'], now]
        if sequence:
            args.append(ip)
            subject += '|' + ip
        if run:
            condition += ' AND id IN (SELECT event FROM origins WHERE run=?)'
            args.append(run)
        elif sim:
            condition += ' AND NOT EXISTS (SELECT 1 FROM origins WHERE event=events.id AND run IS NOT NULL)'
        rows = db.execute(f"""SELECT {projection} FROM events
            WHERE simulated=? AND kind=? AND {group}=? AND ts BETWEEN ? AND ? {condition}
            {grouping} ORDER BY id DESC LIMIT ?""",
            (*args, rule['threshold'] + 5)).fetchall()
        if len(rows) >= rule['threshold']:
            ids = [r['id'] for r in rows]
            reason = f"{rule['description']} · at least {rule['threshold']} within {rule['seconds']}s"
            matches.append((rule, subject, reason, ids, len(ids)-rule['threshold']))

    for ioc in db.execute("""SELECT field,value FROM indicators WHERE simulated=? AND
            ((field='ip' AND value=?) OR (field='account' AND value=?))""", (sim, ip, account)):
        field = ioc['field']
        matches.append((dict(name='IOC match', weight=75, seconds=300, technique=None),
                        field + ':' + ioc['value'], 'Local indicator matched ' + field, [event], 0))

    matches.extend(builder.detections(db,sim,event,now,run))
    return event, matches


def store_event(db, normalized, now, origin=None, windows=None):
    event, matches = match_event(db, normalized, now, origin, windows)
    sim = int(normalized[0])
    run = origin[-1] if origin else None
    created = []
    for rule, subject, reason, ids, excess in matches:
        name = rule['name']
        if run:
            subject = 'lab|'+run+'|'+subject
        risk = min(100, rule['weight'] + excess * 3 + (10 if len(matches) > 1 else 0))
        if 'severity' in rule:
            risk = rule['weight']
        existing = db.execute("""SELECT f.alert FROM findings f JOIN alerts a ON a.id=f.alert
            WHERE f.simulated=? AND f.rule=? AND f.subject=? AND f.last_ts BETWEEN ? AND ?
            AND a.status!='Resolved' ORDER BY f.last_ts DESC LIMIT 1""",
            (sim, name, subject, now-rule['seconds'], now)).fetchone()
        if existing:
            aid = existing['alert']
            db.execute("""UPDATE findings SET last_ts=?,hits=hits+1,risk=max(risk,?)
                          WHERE alert=?""", (now, risk, aid))
        else:
            severity = rule.get('severity','High' if rule['weight'] >= 65 else 'Medium')
            aid = insert_id(db,'alerts','event,rule,severity,reason,updated',(event,name,severity,reason,now))
            db.execute("""INSERT INTO findings(alert,simulated,rule,subject,last_ts,risk,technique)
                          VALUES(?,?,?,?,?,?,?)""", (aid, sim, name, subject, now, risk, rule['technique']))
            detected = int(time.time())
            first = db.execute('SELECT MIN(ts) FROM events WHERE id IN (' +
                               ','.join('?' for _ in ids) + ')', ids).fetchone()[0]
            db.execute('INSERT INTO incident_clock VALUES(?,?,?,NULL)', (aid, detected, first))
            if severity == 'High':
                db.execute('INSERT INTO notifications(alert,created) VALUES(?,?)', (aid, int(time.time())))
                if not sim:
                    enqueue(db, aid)
            created.append(name)
        db.executemany('INSERT INTO evidence VALUES(?,?) ON CONFLICT DO NOTHING',
                       [(aid, i) for i in set(ids + [event])])
    return {'event': event, 'rules': created}


@dataclass(frozen=True)
class Rule:
    name: str
    trigger: str
    group_by: str
    distinct: str | None
    threshold: int
    weight: int
    technique: str | None
    description: str


WINDOWS_KINDS = ('process', 'powershell', 'explicit', 'script_block')

CATALOG = (
    Rule('Privilege warning', 'privilege', 'ip', None, 2, 70, 'T1548.003',
         'Repeated sudo authorization warnings from one source'),
    Rule('Web probe burst', 'web_probe', 'ip', None, 3, 70, 'T1190',
         'Repeated sensitive web path requests from one source'),
    Rule('Process burst', 'process', 'account', None, 80, 45, None,
         'Process starts by one masked account'),
    Rule('PowerShell script activity', 'script_block', 'account', None, 30, 45, 'T1059.001',
         'PowerShell script block records for one masked identity'),
    Rule('PowerShell burst', 'powershell', 'account', None, 8, 65, 'T1059.001',
         'PowerShell process starts by one masked account'),
    Rule('Repeated explicit credentials', 'explicit', 'account', None, 5, 65, 'T1078',
         'Explicit credential attempts targeting one masked account'),
    Rule('Repeated failures', 'failure', 'account', None, 3, 40, 'T1110', 'Failures for one account'),
    Rule('Brute force', 'failure', 'ip', None, 5, 70, 'T1110', 'Failures from one IP'),
    Rule('Suspicious IP', 'failure', 'ip', 'account', 3, 65, 'T1110', 'Distinct failed accounts per IP'),
    Rule('Simulated scan', 'port', 'ip', 'port', 5, 45, 'T1046', 'Distinct ports per IP'),
    Rule('Unusual login', 'success', 'account', 'ip', 2, 50, 'T1078', 'Distinct successful IPs per account'),
    Rule('Success after failures', 'success', 'account', None, 3, 80, 'T1078',
         'Successful login following failures for the same account and IP'),
)


def configured(db, sim, run=None):
    overrides = {r['rule']: r for r in db.execute('SELECT * FROM rule_settings WHERE simulated=?', (sim,))}
    for rule in CATALOG:
        if (not sim and rule.trigger == 'port') or (sim and not run and rule.trigger in WINDOWS_KINDS):
            continue
        setting = overrides.get(rule.name)
        yield vars(rule) | {
            'threshold': setting['threshold'] if setting else rule.threshold,
            'seconds': setting['seconds'] if setting else 300,
        }
