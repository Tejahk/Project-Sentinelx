"""Source-scoped hunt queries and analyst-managed configuration."""
import json
import re
from sqlite3 import IntegrityError

from flask import abort, request

from sentinelx.investigation.workspace import audit
from sentinelx.detection.engine import WINDOWS_KINDS, configured, normalize


from sentinelx.ingestion.sources import EVENTS, SOURCE, SOURCES, KINDS
LINKS = """SELECT event FROM evidence WHERE alert=?
           UNION SELECT event FROM alerts WHERE id=?"""


def timeline(conn, aid):
    return list(map(dict, conn.execute(f"""{EVENTS} WHERE e.id IN ({LINKS})
        ORDER BY e.ts,e.id""", (aid, aid))))


def source():
    flag = request.args.get('simulated')
    if flag not in ('0', '1'):
        abort(400)
    return int(flag)


def number(value, high, low=1):
    if type(value) is not int or not low <= value <= high:
        abort(400)
    return value


def filters(data):
    if not isinstance(data, dict) or set(data) - {'q', 'kind', 'start', 'end', 'event_id', 'ioc', 'source'}:
        abort(400)
    q = data.get('q', '')
    if not isinstance(q, str) or not re.fullmatch(r'[\w@.:+%-]{0,80}', q, re.ASCII):
        abort(400)
    if 'source' in data and data['source'] not in SOURCES:
        abort(400)
    if data.get('kind', '') not in ('', 'failure', 'success', 'port', *KINDS['json'], *WINDOWS_KINDS):
        abort(400)
    if type(data.get('ioc', False)) is not bool:
        abort(400)
    if 'event_id' in data:
        if number(data['event_id'], 4688, 4104) not in (4104, 4624, 4625, 4648, 4688):
            abort(400)
    if number(data.get('start', 0), 253402300799, 0) > number(data.get('end', 253402300799), 253402300799, 0):
        abort(400)
    return data


def hunt(conn, sim, data):
    if set(data) != {'filters', 'page'}:
        abort(400)
    f = filters(data['filters'])
    page = number(data['page'], 1000000)
    where, params = ['e.simulated=?'], [sim]
    for field, condition in [('source', SOURCE+'=?'), ('kind', 'e.kind=?'), ('event_id', 'w.event_id=?'),
                             ('start', 'e.ts>=?'), ('end', 'e.ts<=?')]:
        if f.get(field) or f.get(field) == 0:
            where.append(condition)
            params.append(f[field])
    if f.get('q'):
        columns = ('e.ip', 'e.account', 'w.hostname', 'o.sensor', 'w.record_id', 'e.port', 'e.id')
        where.append('(' + ' OR '.join(f"lower(CAST({c} AS TEXT)) LIKE ? ESCAPE '!'" for c in columns) + ')')
        term = f['q'].lower().replace('%','!%').replace('_','!_')
        params.extend(['%' + term + '%'] * len(columns))
    if f.get('ioc'):
        where.append("""EXISTS (SELECT 1 FROM indicators i WHERE i.simulated=e.simulated
            AND ((i.field='ip' AND i.value=e.ip) OR (i.field='account' AND i.value=e.account)))""")
    query = EVENTS + ' WHERE ' + ' AND '.join(where) + ' ORDER BY e.id DESC LIMIT 26 OFFSET ?'
    rows = list(map(dict, conn.execute(query, (*params, (page-1)*25))))
    for row in rows[:25]:
        row['alerts'] = [r[0] for r in conn.execute("""SELECT alert FROM evidence WHERE event=?
            UNION SELECT id FROM alerts WHERE event=?""", (row['id'], row['id']))]
    return dict(events=rows[:25], more=len(rows) > 25)


def catalog(conn, sim):
    rules = list(configured(conn, sim))
    counts = {r['rule']:dict(r) for r in conn.execute("""
        SELECT a.rule,f.technique,count(*) AS alerts FROM alerts a JOIN events e ON a.event=e.id
        JOIN findings f ON a.id=f.alert WHERE e.simulated=? GROUP BY a.rule,f.technique""",(sim,))}
    for rule in rules:
        rule['alerts'] = counts.pop(rule['name'],{}).get('alerts',0)
    # Include observed lab-only and versioned custom techniques without adding editable built-ins.
    additional = [dict(name=name,technique=r['technique'],alerts=r['alerts'])
                  for name,r in counts.items() if r['technique']]
    searches = [dict(id=r['id'], name=r['name'], filters=json.loads(r['filters']))
                for r in conn.execute('SELECT * FROM searches WHERE simulated=? ORDER BY name', (sim,))]
    indicators = list(map(dict, conn.execute('SELECT * FROM indicators WHERE simulated=? ORDER BY id DESC', (sim,))))
    return dict(rules=rules, additional=additional, searches=searches, indicators=indicators)


def change(conn, sim, section, data):
    if section not in ('rules', 'searches', 'indicators'):
        abort(404)
    try:
        with conn:
            if set(data) == {'remove'} and section != 'rules':
                key = number(data['remove'], 2**63-1)
                if not conn.execute(f'DELETE FROM {section} WHERE simulated=? AND id=?', (sim, key)).rowcount:
                    abort(404)
            elif section == 'rules' and set(data) == {'name', 'threshold', 'seconds'}:
                if data['name'] not in [r['name'] for r in configured(conn, sim)]:
                    abort(400)
                conn.execute('INSERT INTO rule_settings VALUES(?,?,?,?) ON CONFLICT(simulated,rule) DO UPDATE SET threshold=excluded.threshold,seconds=excluded.seconds',
                             (sim, data['name'], number(data['threshold'], 100, 2), number(data['seconds'], 86400)))
            elif section == 'searches' and set(data) == {'name', 'filters'}:
                name = data['name']
                if not isinstance(name, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,47}', name):
                    abort(400)
                conn.execute('INSERT INTO searches(simulated,name,filters) VALUES(?,?,?)',
                             (sim, name, json.dumps(filters(data['filters']))))
            elif section == 'indicators' and set(data) == {'field', 'value'}:
                field = data['field']
                if field not in ('ip', 'account'):
                    abort(400)
                sample = dict(kind='failure', ip='192.0.2.1', account='example', simulated=bool(sim))
                sample[field] = data['value']
                value = normalize(sample)[2 if field == 'ip' else 3]
                conn.execute('INSERT INTO indicators(simulated,field,value) VALUES(?,?,?)', (sim, field, value))
            else:
                abort(400)
            operation = 'Removed' if 'remove' in data else 'Updated' if section == 'rules' else 'Added'
            audit(conn, sim, operation + ' · ' + section + (' · ' + data['name'] if section == 'rules' else ''))
    except ValueError:
        abort(400)
    except IntegrityError:
        abort(409)
    return {'ok': True}


def install(app, db, payload):
    @app.post('/api/hunt')
    def search_events():
        return hunt(db(), source(), payload())

    @app.get('/api/catalog')
    def settings():
        return catalog(db(), source())

    @app.patch('/api/catalog/<section>')
    def update_settings(section):
        return change(db(), source(), section, payload())
