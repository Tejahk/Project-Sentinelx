import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import time

from flask import Flask, abort, g, request
from werkzeug.exceptions import HTTPException

from detection import ingest
import telemetry
import hunting
import recovery
import workspace
import response as incident_response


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

    def db():
        if 'db' not in g:
            g.db = sqlite3.connect(path)
            g.db.row_factory = sqlite3.Row
            g.db.execute('PRAGMA foreign_keys=ON')
        return g.db

    @app.teardown_appcontext
    def close(error):
        if 'db' in g:
            g.db.close()

    with app.app_context():
        db().executescript(Path(__file__).with_name('schema.sql').read_text())

    @app.before_request
    def authorize():
        if request.path.startswith('/api/'):
            header = request.headers.get('Authorization', '').encode()
            if request.endpoint == 'recovery':
                # This endpoint checks its own dedicated operator credential.
                return
            if request.endpoint == 'windows' and request.method == 'POST':
                if not header.startswith(b'Bearer ') or len(header) != 71:
                    abort(401)
                digest = hashlib.sha256(header[7:]).hexdigest()
                device = db().execute('SELECT hostname FROM collectors WHERE digest=?', (digest,)).fetchone()
                if not device:
                    abort(401)
                g.hostname = device[0]
                return
            g.role = next((role for role, key in keys.items()
                           if hmac.compare_digest(header, ('Bearer ' + key).encode())), None)
            if not g.role:
                abort(401)
            if (request.endpoint in ('register', 'report') or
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

    @app.errorhandler(HTTPException)
    def error(exc):
        return {'error': exc.name}, exc.code

    def payload():
        data = request.get_json()
        if not isinstance(data, dict):
            abort(400)
        return data

    @app.get('/')
    def home():
        return app.send_static_file('index.html')

    @app.post('/api/collectors')
    def register():
        return telemetry.register(db(), payload())

    @app.post('/api/telemetry')
    def windows():
        return telemetry.receive(db(), g.hostname, payload())

    @app.post('/api/events')
    def submit():
        try:
            return ingest(db(), payload()), 201
        except ValueError:
            abort(400)

    @app.get('/api/dashboard')
    def dashboard():
        sim = request.args.get('simulated', '1')
        if sim not in ('0', '1'):
            abort(400)
        conn = db()
        conn.execute('BEGIN')
        events = conn.execute('''SELECT e.*,w.hostname,w.record_id,w.event_id,w.occurred,
            w.logon_type,w.received FROM events e LEFT JOIN windows_events w ON w.event=e.id
            WHERE simulated=? ORDER BY e.id DESC LIMIT 50''', (sim,))
        alerts = conn.execute('''SELECT a.*, e.ts,e.ip,e.account,e.simulated,f.risk,f.hits,f.technique,n.created AS notification,
            COALESCE(p.priority,CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority
            FROM alerts a JOIN events e ON a.event=e.id LEFT JOIN findings f ON f.alert=a.id
            LEFT JOIN notifications n ON n.alert=a.id AND n.acknowledged IS NULL
            LEFT JOIN case_priority p ON p.alert=a.id WHERE e.simulated=?
            ORDER BY a.status='Resolved', a.id DESC''', (sim,))
        collectors = conn.execute('''SELECT hostname,seen,health,build,accepted,
            COALESCE(seen>=?,0) AS online FROM collectors ORDER BY hostname''', (int(time.time())-90,))
        return dict(trend=workspace.trend(conn, sim), collectors=list(map(dict, collectors)) if sim == '0' else [], role=g.role, events=list(map(dict, events)), alerts=list(map(dict, alerts)),
                    total=conn.execute('SELECT count(*) FROM events WHERE simulated=?', (sim,)).fetchone()[0])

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
            workspace.audit(conn, item['simulated'], 'Incident report exported', aid)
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
            if any(not isinstance(s, str) or not s.strip() or len(s) > limit or
                   any(0xd800 <= ord(c) <= 0xdfff for c in s)
                   for s, limit in [(owner, 64), (note, 1000)]):
                abort(400)
            now = int(time.time())
            with conn:
                conn.execute('BEGIN IMMEDIATE')
                workspace.update(conn, aid, data)
                conn.execute('UPDATE alerts SET status=?,owner=?,updated=? WHERE id=?',
                             (status, owner.strip(), now, aid))
                conn.execute('INSERT INTO notes VALUES(NULL,?,?,?)',
                             (aid, now, f'{status} · {owner.strip()} — {note.strip()}'))
        conn.execute('BEGIN')
        return case_details(conn, aid)

    def case_details(conn, aid):
        row = conn.execute('''SELECT a.*,e.simulated,f.risk,f.technique,f.hits,
            COALESCE(p.priority,CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority
            FROM alerts a JOIN events e ON a.event=e.id LEFT JOIN findings f ON f.alert=a.id
            LEFT JOIN case_priority p ON p.alert=a.id WHERE a.id=?''', (aid,)).fetchone()
        if not row:
            abort(404)
        notes = conn.execute('SELECT * FROM notes WHERE alert=? ORDER BY id DESC', (aid,))
        return dict(**row, links=workspace.linked(conn, aid),
                    related=workspace.related(conn, aid, row['simulated']),
                    evidence=hunting.timeline(conn, aid), notes=list(map(dict, notes)))

    recovery.install(app, db, path, keys)
    hunting.install(app, db, payload)
    incident_response.install(app, db, payload)
    return app
