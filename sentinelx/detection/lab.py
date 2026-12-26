"""Synthetic records only. No subprocess, network or provider calls."""
import secrets
import time

from flask import abort

from sentinelx.detection.engine import store_event
from sentinelx.investigation.workspace import audit

# Scenario, description, expected default detection, technique, event type, volume
LIBRARY = [
    ('Brute force','Repeated failures for one account and source.','Brute force','T1110','failure',5),
    ('Password spraying','One source fails across distinct accounts.','Suspicious IP','T1110','failure',3),
    ('Unusual login','One identity signs in from two sources.','Unusual login','T1078','success',2),
    ('Suspicious PowerShell','Rapid PowerShell process records.','PowerShell burst','T1059.001','powershell',8),
    ('Privilege escalation indicators','Repeated sudo authorization warnings.','Privilege warning','T1548.003','privilege',2),
    ('Suspicious web requests','Repeated denied requests for sensitive paths.','Web probe burst','T1190','web_probe',3),
    ('Port scanning indicators','Distinct destination port observations.','Simulated scan','T1046','port',5),
]


def catalog(conn):
    scenarios = [dict(name=name,description=description,expected=expected,technique=technique,count=count)
                 for name,description,expected,technique,_,count in LIBRARY]
    runs = list(map(dict,conn.execute("""SELECT run,scenario,started,event_count FROM lab_runs
                  WHERE reset_at IS NULL ORDER BY started DESC,run LIMIT 25""")))
    lookup = {r['run']:r for r in runs}
    for r in runs:
        r['observed'] = []
    if runs:
        slots = ','.join('?' for _ in runs)
        for row in conn.execute(f"""SELECT o.run,a.id,a.rule,a.severity FROM alerts a
                JOIN origins o ON o.event=a.event JOIN events e ON e.id=o.event
                WHERE e.simulated=1 AND o.run IN ({slots}) ORDER BY a.id""",tuple(lookup)):
            lookup[row['run']]['observed'].append(dict(row))
    return dict(scenarios=scenarios,runs=runs)


def records(scenario, run, now):
    name,_,_,_,kind,count = scenario
    for index in range(count):
        # Give each training run its own identifiers in the IPv6 documentation range.
        network = ':'.join(run[i:i+4] for i in range(0,20,4))
        ip = f"2001:db8:{network}:{index+1 if kind=='success' else 1}"
        user = 'training-'+run[:8]+('-'+str(index) if name=='Password spraying' else '')
        port = 8000+index if kind=='port' else None
        account = None if port or kind=='web_probe' else user
        origin = ('lab','lab-'+run[:8],run+'-'+str(index),now,403 if kind=='web_probe' else None,run)
        yield (True,kind,ip,account,port),origin


def start(conn,data):
    if set(data)!={'scenario'}:
        abort(400)
    scenario = next((s for s in LIBRARY if data['scenario']==s[0]),None)
    if not scenario:
        abort(400)
    name,_,_,_,kind,count = scenario
    run,now = secrets.token_hex(12),int(time.time())
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if conn.execute('SELECT count(*) FROM lab_runs WHERE reset_at IS NULL').fetchone()[0]>=25:
            abort(409)
        conn.execute('INSERT INTO lab_runs(run,scenario,started,event_count) VALUES(?,?,?,?)',
                     (run,name,now,count))
        for event,origin in records(scenario,run,now):
            result = store_event(conn,event,now,origin)
        conn.execute("""UPDATE lab_runs SET last_event=?,last_alert=(SELECT max(id) FROM alerts)
                        WHERE run=?""",(result['event'],run))
        audit(conn,1,'Lab started · '+name+' · '+run)
    return dict(run=run)


def reset(conn,run):
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if not conn.execute('SELECT 1 FROM lab_runs WHERE run=? AND reset_at IS NULL',(run,)).fetchone():
            abort(404)
        events = 'SELECT event FROM origins JOIN events ON id=event WHERE run=? AND simulated=1'
        alerts = f'SELECT id FROM alerts WHERE event IN ({events})'
        # Refuse cross-case deletion if any external investigation references this run.
        if conn.execute(f"""SELECT 1 FROM case_links WHERE
            (first_id IN ({alerts})) <> (second_id IN ({alerts})) LIMIT 1""",(run,run)).fetchone():
            abort(409)
        if conn.execute(f"""SELECT 1 FROM evidence WHERE event IN ({events})
                         AND alert NOT IN ({alerts}) LIMIT 1""",(run,run)).fetchone():
            abort(409)
        conn.execute(f'DELETE FROM case_links WHERE first_id IN ({alerts})',(run,))
        conn.execute(f'UPDATE activity SET alert=NULL WHERE alert IN ({alerts})',(run,))
        for table in ('playbook_runs','notifications','evidence','findings','incident_clock','case_priority','notes'):
            conn.execute(f'DELETE FROM {table} WHERE alert IN ({alerts})',(run,))
        conn.execute(f'DELETE FROM alerts WHERE event IN ({events})',(run,))
        ids = [(r[0],) for r in conn.execute(events,(run,))]
        conn.executemany('DELETE FROM origins WHERE event=?',ids)
        conn.executemany('DELETE FROM events WHERE simulated=1 AND id=?',ids)
        conn.execute('UPDATE lab_runs SET reset_at=? WHERE run=?',(int(time.time()),run))
        audit(conn,1,'Lab reset · '+run)
    return dict(removed=len(ids))
