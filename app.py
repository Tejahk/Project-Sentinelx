import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import time

from flask import Flask, abort, g, request
from werkzeug.exceptions import HTTPException

from sentinelx.auth import accounts
from sentinelx.automation import response as incident_response
from sentinelx.database import SCHEMA_PATH, recovery
from sentinelx.detection import builder, lab, quality
from sentinelx.detection.engine import ingest
from sentinelx.ingestion import sources, telemetry
from sentinelx.integrations import dispatch
from sentinelx.investigation import hunting, workspace
from sentinelx.reporting import reports


def create_app():
    app = Flask(__name__, static_url_path='/assets')
    app.config['MAX_CONTENT_LENGTH'] = 8192
    keys = {role: os.environ.get('SX_' + role.upper(), '')
            for role in ('analyst', 'viewer', 'collector')}
    if any(len(k) < 32 or not k.isascii() or not k.isprintable() or ' ' in k
           for k in keys.values()) or len(set(keys.values())) != len(keys):
        raise RuntimeError('Set three distinct SX role tokens of 32+ printable ASCII characters without spaces')
    Path(app.instance_path).mkdir(mode=0o700, exist_ok=True)
    path = os.getenv('SX_DB') or str(Path(app.instance_path) / 'sentinel.db')

    if Path(path).resolve().is_relative_to(Path(app.static_folder).resolve()):
        raise RuntimeError('SX_DB must be outside the public static directory')

    url = os.getenv('SX_POSTGRES_URL')

    def db(*, startup=False):
        if 'db' not in g:
            if url:
                from sentinelx.database.postgres import Database
                g.db = Database(url, startup=startup)
                return g.db
            g.db = sqlite3.connect(path)
            g.db.row_factory = sqlite3.Row
            g.db.execute('PRAGMA foreign_keys=ON')
        return g.db

    @app.teardown_appcontext
    def close(error):
        if 'db' in g:
            g.db.close()

    with app.app_context():
        db(startup=True).executescript(SCHEMA_PATH.read_text())

    access = accounts.Access()

    @app.post('/api/login')
    def login():
        return access.login(payload())

    @app.post('/api/logout')
    def logout():
        access.revoke()
        return {'ok': True}

    @app.post('/api/revoke')
    def revoke():
        name = payload().get('username')
        if not isinstance(name, str) or name not in access.users:
            abort(400)
        with db() as conn:
            workspace.audit(conn, hunting.source(), 'Revoked sessions · ' + name)
        access.revoke(name)
        return {'ok': True}

    # Keep previously published /assets/<file> links working.
    @app.url_value_preprocessor
    def legacy_asset(endpoint, values):
        if endpoint == 'static' and '/' not in values['filename']:
            name = values['filename']
            if name.endswith('.js'):
                values['filename'] = 'js/' + name
            elif name == 'style.css':
                values['filename'] = 'css/style.css'
            elif name == 'demo.json':
                values['filename'] = 'data/demo.json'

    @app.before_request
    def authorize():
        if request.path.startswith('/api/'):
            header = request.headers.get('Authorization', '').encode()
            if request.endpoint == 'login':
                if not request.is_secure and not (request.remote_addr in ('127.0.0.1','::1')
                        and request.host.split(':')[0] in ('localhost','127.0.0.1')):
                    abort(403)
                return
            if request.endpoint == 'recovery':
                # This endpoint checks its own dedicated operator credential.
                return
            if request.endpoint == 'windows' and request.method == 'POST':
                if not header.startswith(b'Bearer ') or len(header) != 71:
                    access.limit(('invalid',request.remote_addr), 30)
                    abort(401)
                digest = hashlib.sha256(header[7:]).hexdigest()
                device = db().execute('SELECT hostname FROM collectors WHERE digest=?', (digest,)).fetchone()
                if not device:
                    access.limit(('invalid',request.remote_addr), 30)
                    abort(401)
                access.limit(('device', digest), 180)
                g.device_digest = digest
                g.hostname = device[0]
                return
            g.role = next((role for role, key in keys.items()
                           if hmac.compare_digest(header, ('Bearer ' + key).encode())), None)
            access.identify(header)
            if request.endpoint == 'batch':
                if g.role != 'collector' or not request.is_secure:
                    abort(403)
                access.limit('masked-ingest',60)
                return
            if request.endpoint in ('save_rule','reset_run'):
                if g.role != 'admin' and not (request.endpoint=='save_rule' and g.role=='analyst' and 'username' not in g):
                    abort(403)
                return
            if request.endpoint in ('preview_rule','start_run','evaluate_quality','quality_report'):
                if g.role not in ('analyst','admin'):
                    abort(403)
                access.limit(request.endpoint,20)
                return
            if request.endpoint in ('revoke', 'rotate_device', 'test_notification') or ('username' in g and (
                    request.endpoint == 'register' or (request.endpoint == 'update_settings'
                    and request.view_args['section'] == 'rules'))):
                if g.role != 'admin':
                    abort(403)
            if g.role == 'admin':
                return
            if request.endpoint == 'logout':
                allowed = ('viewer','analyst')
            elif (request.endpoint in ('register', 'report') or
                    (request.blueprint == 'response' and request.method != 'GET')):
                allowed = ('analyst',)
            elif request.endpoint == 'search_events':
                allowed = ('viewer', 'analyst')
            elif request.method == 'POST':
                allowed = ('collector', 'analyst')
            elif request.method == 'PATCH':
                allowed = ('analyst',)
            else:
                allowed = ('viewer', 'analyst')
            if g.role not in allowed:
                abort(403)

    @app.after_request
    def secure(response):
        response.headers.update({
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
            'Referrer-Policy': 'no-referrer'
        })
        return response

    @app.errorhandler(sqlite3.OperationalError)
    def database_error(exc):
        return {'error': 'Database unavailable'}, 503

    @app.errorhandler(HTTPException)
    def error(exc):
        return {'error': exc.name}, exc.code

    def payload():
        try:
            data = request.get_json()
        except RecursionError:
            abort(400)
        if not isinstance(data, dict):
            abort(400)
        return data

    @app.get('/')
    def home():
        return app.send_static_file('index.html')

    @app.post('/api/collectors')
    def register():
        return telemetry.register(db(), enrollment())

    def enrollment():
        data = payload()
        reserved = [*keys.values(), os.getenv('SX_BACKUP_TOKEN'), os.getenv('SX_BACKUP_KEY')]
        if any(value and data.get('digest') == hashlib.sha256(value.encode()).hexdigest()
               for value in reserved):
            abort(400)
        return data

    @app.post('/api/collectors/rotate')
    def rotate_device():
        return telemetry.rotate(db(), enrollment())

    @app.post('/api/telemetry')
    def windows():
        return telemetry.receive(db(), g.hostname, payload(), g.device_digest)

    @app.post('/api/events')
    def submit():
        try:
            return ingest(db(), payload()), 201
        except ValueError:
            abort(400)

    @app.post('/api/ingest')
    def batch():
        # This route only accepts live telemetry. Never silently ignore a simulation flag.
        if request.args:
            abort(400)
        return sources.batch(db(),payload())

    @app.get('/api/builder')
    def rules():
        sim = hunting.source()
        if 'name' in request.args:
            return builder.history(db(),sim,request.args['name'])
        return builder.catalog(db(),sim)

    @app.post('/api/builder/preview')
    def preview_rule():
        return builder.preview(db(),hunting.source(),payload())

    @app.patch('/api/builder')
    def save_rule():
        return builder.save(db(),hunting.source(),payload())

    def simulation():
        if hunting.source()!=1:
            abort(400)
        return db()

    @app.get('/api/quality')
    def quality_catalog():
        return quality.catalog(simulation())

    @app.post('/api/quality')
    def evaluate_quality():
        return quality.run(simulation(), payload()), 201

    @app.get('/api/quality/<int:eid>')
    def quality_detail(eid):
        return quality.read(simulation(), eid)

    @app.post('/api/quality/<int:eid>/report')
    def quality_report(eid):
        conn = simulation()
        fmt = request.args.get('format')
        result = quality.export(quality.read(conn,eid),fmt)
        with conn:
            workspace.audit(conn,1,f'Quality evaluation #{eid} exported · {fmt}')
        return result

    @app.get('/api/lab')
    def scenarios():
        return lab.catalog(simulation())

    @app.post('/api/lab')
    def start_run():
        return lab.start(simulation(),payload()),201

    @app.post('/api/lab/reset')
    def reset_run():
        data = payload()
        if set(data)!={'run'} or not sources.valid('[a-f0-9]{24}',data['run']):
            abort(400)
        return lab.reset(simulation(),data['run'])

    @app.get('/api/dashboard')
    def dashboard():
        sim = request.args.get('simulated', '1')
        if sim not in ('0', '1'):
            abort(400)
        sim = int(sim)
        conn = db()
        conn.execute('BEGIN')
        run = request.args.get('run')
        if run is not None and (not sim or not sources.valid('[a-f0-9]{24}',run)):
            abort(400)
        condition = ' AND o.run=?' if run else ''
        events = conn.execute(sources.EVENTS+' WHERE e.simulated=?'+condition+' ORDER BY e.id DESC LIMIT 50',
                              (sim,run) if run else (sim,))
        alerts = conn.execute('''SELECT a.*, c.detected,c.first_event,c.resolved, e.ts,e.ip,e.account,e.simulated,f.risk,f.hits,f.technique,n.created AS notification,
            COALESCE(p.priority,CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority
            FROM alerts a JOIN events e ON a.event=e.id LEFT JOIN findings f ON f.alert=a.id
            LEFT JOIN notifications n ON n.alert=a.id AND n.acknowledged IS NULL
            LEFT JOIN incident_clock c ON c.alert=a.id LEFT JOIN case_priority p ON p.alert=a.id WHERE e.simulated=?
            ORDER BY a.status='Resolved', a.id DESC''', (sim,))
        collectors = conn.execute('''SELECT hostname,seen,health,build,accepted,
            CASE WHEN seen>=? THEN 1 ELSE 0 END AS online FROM collectors ORDER BY hostname''', (int(time.time())-90,))
        cases = list(map(dict, alerts))
        # Resolve direct triggers and correlated evidence in this same read snapshot.
        recent = {e['id']: dict(e, alerts=[]) for e in events}
        by_id = {case['id']: case for case in cases}
        for case in cases:
            workspace.sla(case)
            if case['event'] in recent:
                recent[case['event']]['alerts'].append(case['id'])
        if recent:
            slots = ','.join('?' for _ in recent)
            links = conn.execute(f'SELECT event,alert FROM evidence WHERE event IN ({slots}) ORDER BY alert',
                                 tuple(recent))
            for link in links:
                event, aid = link['event'], link['alert']
                if aid in by_id and aid not in recent[event]['alerts']:
                    recent[event]['alerts'].append(aid)
        return dict(trend=workspace.trend(conn, sim), metrics=workspace.metrics(cases),
                    username=g.get('username'), accounts={k:v['role'] for k,v in access.users.items()}
                    if g.role == 'admin' else {},
                    owners=[k for k,v in access.users.items() if v['role'] != 'viewer']
                    if 'username' in g and g.role != 'viewer' else [],
                    collectors=list(map(dict, collectors)) if sim == 0 else [],
                    role=g.role, events=list(recent.values()), alerts=cases,
                    total=conn.execute('SELECT count(*) FROM events WHERE simulated=?', (sim,)).fetchone()[0])

    @app.post('/api/notifications/test')
    def test_notification():
        sim = hunting.source()
        if payload():
            abort(400)
        if 'Webhook' not in dispatch.channels():
            abort(503)
        access.limit('webhook-test', 1)
        with db() as conn:
            workspace.audit(conn, sim, 'TEST notification requested')
        accepted = dispatch.test_webhook()
        with db() as conn:
            workspace.audit(conn, sim, 'TEST notification ' + ('accepted' if accepted else 'failed'))
        return {'accepted': accepted}

    @app.get('/api/health')
    def health():
        conn = db()
        conn.execute('SELECT 1').fetchone()
        providers = app.extensions['providers']
        with providers.lock:
            states = {name: providers.last.get(name, 'No requests' if os.getenv('SX_' + key + '_KEY')
                      else 'Not configured') for name,key in [('Gemini','GEMINI'), ('OpenAI','OPENAI'),
                      ('VirusTotal','VT'), ('AbuseIPDB','ABUSEIPDB')]}
        delivery = []
        sim = hunting.source()
        if not sim:
            delivery = list(map(dict,conn.execute('SELECT channel,state,count(*) AS total FROM deliveries GROUP BY channel,state')))
        feeds = [] if sim else list(map(dict,conn.execute(
            'SELECT * FROM feeds ORDER BY seen DESC,source,sensor')))
        devices = [] if sim else list(map(dict,conn.execute(
            'SELECT hostname,health,seen,accepted FROM collectors ORDER BY hostname')))
        return dict(feeds=feeds,devices=devices,now=int(time.time()),database='PostgreSQL' if url else 'SQLite', providers=states, deliveries=delivery,
                    channels=list(dispatch.channels()))

    @app.get('/api/activity')
    def activity():
        sim = hunting.source()
        rows = db().execute('SELECT * FROM activity WHERE simulated=? ORDER BY id DESC LIMIT 200', (sim,))
        return dict(entries=list(map(dict, rows)))

    @app.post('/api/incidents/<int:aid>/report')
    def report(aid):
        if aid >= 2**63:
            abort(404)
        conn = db()
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            item = case_details(conn, aid)
            fmt = request.args.get('format','json')
            if fmt not in ('json','csv','pdf'):
                abort(400)
            report_id = reports.identifier(item) if fmt == 'pdf' else None
            action = 'Incident report exported · ' + fmt
            workspace.audit(conn, item['simulated'], action + (' · '+report_id if report_id else ''), aid)
        if fmt == 'pdf':
            analyst = g.username + ' · ' + g.role if 'username' in g else 'Shared analyst token'
            return reports.export(item, fmt, report_id=report_id, analyst=analyst,
                                  guidance=app.extensions['report_guidance'](item))
        if fmt != 'json':
            return reports.export(item, fmt)
        return item

    @app.route('/api/incidents/<int:aid>', methods=['GET', 'PATCH'])
    def incident(aid):
        conn = db()
        if aid > 2**63 - 1:
            abort(404)
        if request.method == 'PATCH':
            data = payload()
            if set(data) - {'priority', 'links'} != {'status', 'owner', 'note'}:
                abort(400)
            status, owner, note = (data[k] for k in ('status', 'owner', 'note'))
            if status not in ('Open', 'Investigating', 'Resolved'):
                abort(400)
            if any(not isinstance(s, str) or not s.strip() or '\x00' in s or len(s) > limit or
                   any(0xd800 <= ord(c) <= 0xdfff for c in s)
                   for s, limit in [(owner, 64), (note, 1000)]):
                abort(400)
            if 'username' in g and access.users.get(owner.strip(),{}).get('role') not in ('admin','analyst'):
                abort(400)
            now = int(time.time())
            with conn:
                conn.execute('BEGIN IMMEDIATE')
                workspace.update(conn, aid, data)
                if status == 'Resolved':
                    conn.execute('UPDATE incident_clock SET resolved=COALESCE(resolved,?) WHERE alert=?',(now,aid))
                else:
                    conn.execute('UPDATE incident_clock SET resolved=NULL WHERE alert=?',(aid,))
                conn.execute('UPDATE alerts SET status=?,owner=?,updated=? WHERE id=?',
                             (status, owner.strip(), now, aid))
                conn.execute('INSERT INTO notes(alert,ts,body) VALUES(?,?,?)',
                             (aid, now, f'{status} · {owner.strip()} — {note.strip()}'))
        conn.execute('BEGIN')
        return case_details(conn, aid)

    def case_details(conn, aid):
        row = conn.execute('''SELECT a.*,c.detected,c.first_event,c.resolved,e.simulated,f.risk,f.technique,f.hits,
            COALESCE(p.priority,CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority
            FROM alerts a JOIN events e ON a.event=e.id LEFT JOIN findings f ON f.alert=a.id
            LEFT JOIN incident_clock c ON c.alert=a.id LEFT JOIN case_priority p ON p.alert=a.id WHERE a.id=?''', (aid,)).fetchone()
        if not row:
            abort(404)
        notes = conn.execute('SELECT * FROM notes WHERE alert=? ORDER BY id DESC', (aid,))
        actions = conn.execute('SELECT ts,actor,action FROM activity WHERE alert=? ORDER BY id DESC LIMIT 200', (aid,))
        case = dict(row)
        workspace.sla(case)
        return dict(**case, actions=list(map(dict,actions)), links=workspace.linked(conn, aid),
                    related=workspace.related(conn, aid, row['simulated']),
                    evidence=hunting.timeline(conn, aid), notes=list(map(dict, notes)))

    dispatch.install(app, db)
    recovery.install(app, db, path, keys)
    hunting.install(app, db, payload)
    incident_response.install(app, db, payload)
    return app
