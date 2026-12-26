"""Source-scoped incident assistance and explicitly approved local actions."""
from collections import Counter, OrderedDict
import hashlib
import json
import secrets
import time

from flask import Blueprint, abort, request

from sentinelx.investigation import hunting
from sentinelx.integrations.intelligence import Providers
from sentinelx.investigation.workspace import audit


PLAYBOOKS = {
    'triage': 'Start investigation and append an evidence summary',
    'escalate': 'Set P1, start investigation and append an escalation note',
}
GUIDES = {
    'system':'Review system service logs locally and compare with planned maintenance.',
    'privilege':'Check sudo policy, authorization failures and administrative change records.',
    'web':'Verify HTTP outcomes locally and compare request volume with baseline.',
    'web_probe':'Inspect access controls, response codes and sensitive file exposure locally.',
    'process': 'Verify scheduled tasks and approved software deployments. Investigate unexpected launches locally.',
    'script_block': 'Check PowerShell logging and authorized automation. Review script provenance locally.',
    'powershell': 'Check signed administration jobs and the parent process locally. Restrict unauthorized execution after review.',
    'explicit': 'Confirm the credential use was authorized. Rotate affected credentials if misuse is confirmed.',
    'failure': 'Compare the pattern with normal retries. Check MFA and rate limits before restricting access.',
    'success': 'Confirm access with the account owner. Revoke unauthorized sessions if confirmed.',
    'port': 'Check the simulated port sequence and verify intended network access policy.',
}


def number(value):
    return hunting.number(value, 2**63 - 1)


def incident(conn, sim, aid):
    row = conn.execute("""SELECT a.*,e.kind,COALESCE(p.priority,
            CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority,
            f.risk,f.hits,f.technique FROM alerts a JOIN events e ON e.id=a.event
            LEFT JOIN case_priority p ON p.alert=a.id LEFT JOIN findings f ON f.alert=a.id
            WHERE a.id=? AND e.simulated=?""", (number(aid), sim)).fetchone()
    if not row:
        abort(404)
    return dict(row)


def summarize(conn, case, events=None):
    if events is None:
        events = hunting.timeline(conn, case['id'])
    counts = Counter(e['kind'] for e in events)
    hosts = {e['hostname'] for e in events if e['hostname']}
    sources = len({e['ip'] for e in events})
    summary = ', '.join(f'{n} {kind}' for kind, n in sorted(counts.items()))
    detail = f"{summary} · {events[-1]['ts']-events[0]['ts']}s span · {sources} distinct sources · {len(hosts)} endpoints"
    if case['rule'] == 'IOC match':
        guide = 'Validate indicator provenance and possible false positives before planning containment.'
    else:
        guide = GUIDES[case['kind']]
    return dict(summary=detail, sources=sources, mitigation=guide, count=len(events),
                citations=[{'id': e['id'], 'kind': e['kind'], 'ts': e['ts']} for e in events[-10:]])


def plan(conn, case, playbook):
    if case['status'] == 'Resolved':
        abort(409)
    facts = summarize(conn, case)
    note = f"{PLAYBOOKS[playbook]} · {case['rule']} · {facts['summary']}"
    notes = conn.execute('SELECT count(*) FROM notes WHERE alert=?', (case['id'],)).fetchone()[0]
    links = [r[0] for r in conn.execute('''SELECT first_id+second_id-? FROM case_links
        WHERE first_id=? OR second_id=? ORDER BY 1''', (case['id'],)*3)]
    signature = json.dumps([case, playbook, facts, notes, links], sort_keys=True).encode()
    return note, hashlib.sha256(signature).hexdigest()


def decide(conn, sim, data):
    now = int(time.time())
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if set(data) == {'alert', 'playbook'}:
            case = incident(conn, sim, data['alert'])
            book = data['playbook']
            if not isinstance(book, str) or book not in PLAYBOOKS:
                abort(400)
            preview, fingerprint = plan(conn, case, book)
            # Restores rewind SQLite row IDs. Use a fresh browser-safe integer
            # so stale approvals cannot target a new run at the same position.
            run = secrets.randbelow(2**53 - 1) + 1
            conn.execute("""INSERT INTO playbook_runs
                (id,alert,playbook,preview,fingerprint,created,state) VALUES(?,?,?,?,?,?,'Pending')""",
                (run, case['id'], book, preview, fingerprint, now))
            audit(conn, sim, f'Dry run #{run} · {book}', case['id'])
            return {'id': run, 'preview': preview}, 201

        if set(data) != {'run', 'decision'} or data['decision'] not in ('approve', 'cancel'):
            abort(400)
        run = conn.execute('SELECT * FROM playbook_runs WHERE id=?', (number(data['run']),)).fetchone()
        if not run:
            abort(404)
        aid, book = run['alert'], run['playbook']
        case = incident(conn, sim, aid)
        if run['state'] != 'Pending':
            abort(409)
        state = 'Cancelled'
        if data['decision'] == 'approve':
            if (not 0 <= now-run['created'] < 900 or case['status'] == 'Resolved'
                    or plan(conn, case, book)[1] != run['fingerprint']):
                state = 'Expired'
            else:
                state = 'Executed'
                if book == 'escalate':
                    conn.execute("INSERT INTO case_priority VALUES(?,'P1') ON CONFLICT(alert) DO UPDATE SET priority=excluded.priority", (aid,))
                conn.execute("UPDATE alerts SET status='Investigating',updated=? WHERE id=?", (now, aid))
                conn.execute('INSERT INTO notes(alert,ts,body) VALUES(?,?,?)',
                             (aid, now, f"SOAR #{run['id']} · {run['preview']}"))
        conn.execute('UPDATE playbook_runs SET state=?,finished=? WHERE id=?', (state, now, run['id']))
        audit(conn, sim, f"SOAR #{run['id']} · {book} · {state}", aid)
        return {'state': state}, 409 if state == 'Expired' else 200


def install(app, db, payload):
    bp = Blueprint('response', __name__, url_prefix='/api')
    providers = app.extensions['providers'] = Providers()

    # Only explicitly requested, successful guidance can appear in an export.
    # Bind it to the case and exact evidence, without retaining the event data.
    briefings = OrderedDict()

    def signature(sim, case, events):
        digest = hashlib.sha256()
        for event in events:
            digest.update(json.dumps(event, sort_keys=True).encode())
        return sim, case['id'], case['rule'], digest.digest()

    def report_guidance(case):
        key = signature(case['simulated'], case, case['evidence'])
        with providers.lock:
            result = briefings.get(key)
            if result and 0 <= time.time() - result['checked'] < 900:
                return result
            briefings.pop(key, None)

    app.extensions['report_guidance'] = report_guidance

    @bp.post('/copilot')
    def analyze():
        sim, data = hunting.source(), payload()
        if set(data) != {'alert', 'ai'} or type(data['ai']) is not bool:
            abort(400)
        conn = db()
        with conn:
            conn.execute('BEGIN')
            case = incident(conn, sim, data['alert'])
            events = hunting.timeline(conn, case['id'])
            analysis = summarize(conn, case, events)
        guidance = providers.advice(case['rule'], analysis['sources'] > 1) if data['ai'] else {'status':'Disabled'}
        with conn:
            audit(conn, sim, 'Incident analysis · ' + guidance['status'], case['id'])
        if guidance['status'] == 'Available':
            key = signature(sim, case, events)
            with providers.lock:
                briefings[key] = guidance
                briefings.move_to_end(key)
                if len(briefings) > 128:
                    briefings.popitem(last=False)
        return dict(**analysis, rule=case['rule'], reason=case['reason'], risk=case['risk'],
                    technique=case['technique'], guidance=guidance)

    @bp.post('/intel')
    def lookup():
        sim, data = hunting.source(), payload()
        if set(data) != {'ip', 'public'} or data['public'] is not True:
            abort(400)
        results = providers.lookup(data['ip'])
        with db() as conn:
            audit(conn, sim, 'Public IP lookup requested')
        return results

    @bp.route('/playbooks', methods=['GET', 'POST'])
    def playbooks():
        sim, conn = hunting.source(), db()
        if request.method == 'POST':
            return decide(conn, sim, payload())
        rows = conn.execute("""SELECT r.id,r.alert,r.playbook,r.preview,r.created,r.finished,
            CASE WHEN r.state='Pending' AND r.created<=? THEN 'Expired' ELSE r.state END state
            FROM playbook_runs r JOIN alerts a ON a.id=r.alert JOIN events e ON e.id=a.event
            WHERE e.simulated=? ORDER BY r.created DESC,r.id DESC LIMIT 100""", (int(time.time())-900, sim))
        return dict(books=PLAYBOOKS, runs=list(map(dict, rows)))

    @bp.patch('/notifications/<int:aid>')
    def acknowledge(aid):
        sim, conn = hunting.source(), db()
        with conn:
            if not conn.execute("""UPDATE notifications SET acknowledged=?
                    WHERE alert=? AND acknowledged IS NULL AND alert IN
                    (SELECT a.id FROM alerts a JOIN events e ON a.event=e.id WHERE e.simulated=?)""",
                    (int(time.time()), number(aid), sim)).rowcount:
                abort(404)
            audit(conn, sim, 'Notification acknowledged', aid)
        return {'ok': True}

    app.register_blueprint(bp)
