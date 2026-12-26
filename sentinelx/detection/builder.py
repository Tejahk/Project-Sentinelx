"""Bounded data-only rules. No user input becomes SQL or executable syntax."""
from collections import deque
import json
import re
import time

from flask import abort, g

from sentinelx.ingestion.sources import EVENTS, SOURCES, KINDS, valid
from sentinelx.investigation.workspace import audit

FIELDS = ('source','hostname','kind','ip','account','port','event_id','http_status')
KEYS = ('hostname','ip','account','source')
TECHNIQUES = ('T1110','T1110.001','T1110.003','T1078','T1059.001','T1046','T1548.003','T1190')
LIMITS = {'port':(1,65535),'http_status':(100,599),'event_id':(1,65535)}
OPERATORS = {field: ['is','is not'] + (['>=','<='] if field in LIMITS else
             ['starts with'] if field in ('ip','account','hostname') else []) for field in FIELDS}
OPTIONS = {'source':SOURCES,'kind':(*KINDS['json'],'port','process','powershell','explicit','script_block')}


def integer(value, low, high):
    if type(value) is not int or not low<=value<=high:
        abort(400)


def check_group(group, top=False):
    if (not isinstance(group,dict) or set(group)!={'mode','items'} or group['mode'] not in ('AND','OR')
            or not isinstance(group['items'],list) or not 1<=len(group['items'])<=4):
        abort(400)
    for item in group['items']:
        if top:
            check_group(item)
            continue
        if not isinstance(item,dict) or set(item)!={'field','op','value'}:
            abort(400)
        field, op, value = item['field'],item['op'],item['value']
        if field not in FIELDS or op not in OPERATORS[field]:
            abort(400)
        if field in LIMITS:
            integer(value,*LIMITS[field])
        elif field in OPTIONS:
            if value not in OPTIONS[field]:
                abort(400)
        elif not valid(r'[a-zA-Z0-9._:@+-]{1,80}',value):
            abort(400)


def validate(rule):
    if set(rule)!={'name','enabled','severity','risk','technique','threshold','seconds','key','groups'}:
        abort(400)
    if (not valid(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}',rule['name']) or type(rule['enabled']) is not bool
            or rule['severity'] not in ('Medium','High') or rule['technique'] not in TECHNIQUES
            or rule['key'] not in KEYS):
        abort(400)
    integer(rule['risk'],1,100)
    integer(rule['threshold'],1,50)
    integer(rule['seconds'],1,86400)
    check_group(rule['groups'],True)


def compare(event, condition):
    value = event[condition['field']]
    op, ref = condition['op'], condition['value']
    if value is None:
        return False
    if op=='is':
        return value==ref
    if op=='is not':
        return value!=ref
    if op=='>=':
        return value>=ref
    if op=='<=':
        return value<=ref
    return op=='starts with' and value.startswith(ref)


def combine(group, predicate):
    return (all if group['mode']=='AND' else any)(predicate(item) for item in group['items'])


def matches(rule, event):
    return combine(rule['groups'],lambda group: combine(group,lambda c: compare(event,c)))


def describe(rule):
    groups = rule['groups']
    clauses = []
    for group in groups['items']:
        terms = [f"{c['field']} {c['op']} {c['value']}" for c in group['items']]
        clauses.append('(' + (' '+group['mode']+' ').join(terms)+')')
    return (f"{rule['threshold']} per {rule['key']} in {rule['seconds']}s · "
            + (' '+groups['mode']+' ').join(clauses))


def evaluate(rule, events):
    windows = {}
    for event in events:
        subject = event[rule['key']]
        if subject is None or not matches(rule,event):
            continue
        window = windows.setdefault((event['run'],subject),deque(maxlen=rule['threshold']))
        while window and window[0]['ts'] < event['ts']-rule['seconds']:
            window.popleft()
        window.append(event)
        if len(window)==rule['threshold']:
            yield subject,list(window)


def latest(conn, sim):
    return conn.execute("""SELECT r.* FROM revisions r JOIN (
       SELECT simulated,name,max(version) AS version FROM revisions WHERE simulated=? GROUP BY simulated,name
       ) current_rules USING(simulated,name,version) ORDER BY r.name""",(sim,)).fetchall()


def detections(conn, sim, event, ts, run):
    rules = [(json.loads(row['definition']),row['version']) for row in latest(conn,sim)]
    enabled = [(rule,v) for rule,v in rules if rule['enabled']]
    if not enabled:
        return
    scope = 'o.run=?' if run else 'o.run IS NULL'
    rows = conn.execute(EVENTS+f""" WHERE e.simulated=? AND e.ts BETWEEN ? AND ? AND {scope}
        ORDER BY e.ts DESC,e.id DESC LIMIT 500""",
        (sim,ts-max(r['seconds'] for r,_ in enabled),ts,*([run] if run else []))).fetchall()
    for rule,v in enabled:
        if not matches(rule,rows[0]):
            continue
        # Only the incoming record can trigger a new hit. Stop once its window is full.
        key = rows[0][rule['key']]
        if key is None:
            continue
        window = []
        for row in rows:
            if row['ts'] < ts-rule['seconds']:
                break
            if row[rule['key']]==key and matches(rule,row):
                window.append(row)
                if len(window)==rule['threshold']:
                    break
        if len(window)==rule['threshold'] and window[0]['id']==event:
            spec = dict(name=f"Custom · {rule['name']} v{v}",technique=rule['technique'],
                        weight=rule['risk'],severity=rule['severity'],seconds=rule['seconds'])
            yield spec,str(key),describe(rule),[e['id'] for e in window],0


def preview(conn, sim, rule):
    validate(rule)
    rows = conn.execute(EVENTS+' WHERE e.simulated=? ORDER BY e.ts DESC,e.id DESC LIMIT 500',(sim,)).fetchall()
    hits = [window for _,window in evaluate(rule,reversed(rows))]
    return dict(rule=rule,reason=describe(rule),scanned=len(rows),matches=len(hits),
                evidence=[dict(e) for e in hits[-1]] if hits else [])


def catalog(conn, sim):
    return dict(operators=OPERATORS,keys=KEYS,techniques=TECHNIQUES,options=OPTIONS,
                rules=[dict(rule=json.loads(r['definition']),version=r['version']) for r in latest(conn,sim)])


def history(conn, sim, name):
    if not valid(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}',name):
        abort(400)
    rows = conn.execute('SELECT * FROM revisions WHERE simulated=? AND name=? ORDER BY version DESC LIMIT 100',(sim,name))
    return dict(history=[dict(rule=json.loads(r['definition']),version=r['version'],changed=r['changed'],
                              actor=r['actor']) for r in rows])


def save(conn, sim, data):
    if set(data)!={'rule','version'} or not isinstance(data['rule'],dict):
        abort(400)
    rule, version = data['rule'], data['version']
    validate(rule)
    integer(version,0,2**31-1)
    name = rule['name']
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        current = latest(conn,sim)
        expected = next((r['version'] for r in current if r['name']==name),0)
        if expected!=version or (not version and len(current)>=20):
            abort(409)
        conn.execute('INSERT INTO revisions VALUES(?,?,?,?,?,?)',
                     (sim,name,version+1,json.dumps(rule),int(time.time()),g.get('username',g.role)))
        state = 'enabled' if rule['enabled'] else 'disabled'
        audit(conn,sim,f"Rule {name} v{version+1} · {state}")
    return dict(version=version+1)
