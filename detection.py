"""Normalize one event and correlate by server receipt time."""
import ipaddress
import re
import time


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


def store_event(db, normalized, now):
    # Caller owns the transaction. Windows replays use event time.
    sim, kind, ip, account, port = normalized
    event = db.execute('INSERT INTO events VALUES(NULL,?,?,?,?,?,?)',
                       (now, sim, kind, ip, account, port)).lastrowid
    rules = []

    def count(expression, condition, value):
        # SQL fragments are fixed constants below. Event values are bound.
        return db.execute(f'''SELECT count({expression}) FROM events
            WHERE simulated=? AND kind=? AND ts BETWEEN ? AND ? AND {condition}''',
                          (sim, kind, now - 300, now, value)).fetchone()[0]

    # Only a new distinct value can cross a distinct-count threshold.
    prior = db.execute("""SELECT 1 FROM events WHERE simulated=? AND kind=?
        AND ts BETWEEN ? AND ? AND ip=? AND account IS ? AND port IS ? AND id<?
        LIMIT 1""", (sim, kind, now - 300, now, ip, account, port, event)).fetchone()

    if kind == 'failure':
        if count('*', 'account=?', account) == 3:
            rules.append(('Repeated failures', 'Medium', f'3 failures for {account} in 5 min'))
        if count('*', 'ip=?', ip) == 5:
            rules.append(('Brute force', 'High', '5 failed logins from one IP in 5 min'))
        if not prior and count('DISTINCT account', 'ip=?', ip) == 3:
            rules.append(('Suspicious IP', 'High', 'Failures across 3 accounts in 5 min'))
    elif kind == 'port':
        if not prior and count('DISTINCT port', 'ip=?', ip) == 5:
            rules.append(('Simulated scan', 'Medium', '5 distinct ports from one IP in 5 min'))
    elif not prior and count('DISTINCT ip', 'account=?', account) == 2:
        rules.append(('Unusual login', 'Medium', f'{account} signed in from 2 IPs in 5 min'))

    db.executemany('INSERT INTO alerts(event,rule,severity,reason,updated) VALUES(?,?,?,?,?)',
                   [(event, *rule, now) for rule in rules])
    return {'event': event, 'rules': [r[0] for r in rules]}
