"""Bounded, synthetic detection benchmarks. Never pass an operational DB to replay."""
from collections import Counter
from contextlib import closing
import csv
from io import BytesIO, StringIO
import json
import sqlite3
import time

from flask import abort, g, send_file

from sentinelx.database import SCHEMA_PATH

from sentinelx.detection import builder
from sentinelx.detection import engine as detection
from sentinelx.reporting import incident_pdf as pdf
from sentinelx.detection import lab
from sentinelx.reporting import reports
from sentinelx.investigation.workspace import audit

# Each target has two threat sequences and two independent benign controls.
# Benign volume is ground truth, not derived from the rule under evaluation.
SUITE = 'Lab v1'
CONTROLS = {
    'Brute force': ('Password typos', 3),
    'Password spraying': ('Shared kiosk retries', 2),
    'Unusual login': ('Approved VPN switch', 2),
    'Suspicious PowerShell': ('Inventory scripts', 4),
    'Privilege escalation indicators': ('Operator typo', 1),
    'Suspicious web requests': ('Authorized web audit', 3),
    'Port scanning indicators': ('Approved service inventory', 5),
}


def dataset(scenario):
    name, _, _, _, _, count = scenario
    benign, volume = CONTROLS[name]
    return [('Burst', True, count, 2), ('Paced attempt', True, count, 120),
            ('Single observation', False, 1, 0), (benign, False, volume, 15)]


def replay(db, scenario, index, count, step):
    run = f'{index:08x}0000000000000000'
    db.execute('INSERT INTO lab_runs(run,scenario,started,event_count) VALUES(?,?,0,?)',
               (run, scenario[0], count))
    fired = set()
    for i, (event, origin) in enumerate(lab.records(scenario, run, 0)):
        if i == count:
            break
        _, matches = detection.match_event(db, event, i*step, origin)
        fired.update(m[0]['name'] for m in matches)
    rows = db.execute(builder.EVENTS+' WHERE o.run=? ORDER BY e.ts,e.id', (run,)).fetchall()
    return fired, rows


def score(rows):
    counts = Counter(row['outcome'] for row in rows)
    tp, fp, tn, fn = (counts[k] for k in ('TP','FP','TN','FN'))

    def ratio(n, d):
        return n/d if d else None

    return dict(TP=tp, FP=fp, TN=tn, FN=fn, precision=ratio(tp,tp+fp),
                recall=ratio(tp,tp+fn), f1=ratio(2*tp,2*tp+fp+fn), fpr=ratio(fp,fp+tn))


def result(spec, expected, fired, events, custom):
    key = spec['key'] if custom else spec['group_by']
    threshold, seconds = spec['threshold'], spec['seconds']
    if custom:
        # Use the builder's preview semantics, including for disabled revisions.
        hit = next(builder.evaluate(spec, events), None) is not None
        eligible = [e for e in events if builder.matches(spec, e) and e[key] is not None]
    else:
        hit = spec['name'] in fired
        eligible = events
    distinct = spec.get('distinct')
    peak = 0
    for end in eligible:
        group = {row[distinct or 'id'] for row in eligible if row[key] == end[key]
                 and 0 <= end['ts']-row['ts'] <= seconds}
        peak = max(peak, len(group))
    unit = 'distinct '+distinct if distinct else 'events'
    reason = f'Peak {peak}/{threshold} {unit} per {key} in {seconds}s'
    if not eligible:
        reason = 'No events satisfied the filters with a usable correlation key'
    elif hit and not expected:
        reason += ' · benign activity crossed threshold'
    elif not hit and expected:
        reason += ' · insufficient matches in one window'
    return dict(actual=hit, outcome=('T' if hit == expected else 'F')+('P' if hit else 'N'),
                reason=reason)


def evaluate(settings, revisions, scenarios):
    # One run ID per sequence. No incident persistence, dispatcher or external lookups.
    rows, previous = [], []
    targets = {}
    with closing(sqlite3.connect(':memory:')) as scratch:
        scratch.row_factory = sqlite3.Row
        scratch.executescript(SCHEMA_PATH.read_text())
        scratch.executemany('INSERT INTO rule_settings VALUES(1,?,?,?)', settings)
        builtins = {r['name']:r for r in detection.configured(scratch, 1, True)}
        for scenario in scenarios:
            name, _, target, technique, kind, _ = scenario
            spec = revisions[0] if revisions else builtins[target]
            targets[spec['name']] = spec['technique']
            for label, expected, count, step in dataset(scenario):
                fired, events = replay(scratch, scenario, len(rows)+1, count, step)
                row = dict(scenario=name, sample=label, expected=expected, technique=technique,
                           rule=spec['name'], trace=f'{count} × {kind} · {step}s apart')
                row.update(result(spec, expected, fired, events, bool(revisions)))
                if len(revisions)==2:
                    before = result(revisions[1], expected, fired, events, True)
                    previous.append(before)
                    row['before'] = before['outcome']
                    row['regression'] = before['actual']==expected and row['actual']!=expected
                rows.append(row)

    mapped = Counter(targets.values())
    coverage = []
    for code in builder.TECHNIQUES:
        tests = [r for r in rows if r['technique']==code and r['expected']]
        coverage.append(dict(code=code, mapped=mapped[code], tested=len(tests),
                             detected=sum(r['actual'] for r in tests)))
    return dict(suite=SUITE, rows=rows, metrics=score(rows), coverage=coverage,
                baseline=score(previous) if previous else None,
                regressions=sum(bool(r.get('regression')) for r in rows))


def catalog(conn):
    versions = {}
    for r in builder.latest(conn, 1):
        versions[r['name']] = [v[0] for v in conn.execute(
            'SELECT version FROM revisions WHERE simulated=1 AND name=? ORDER BY version DESC LIMIT 100',
            (r['name'],))]
    history = conn.execute('SELECT id,created,title,actor FROM evaluations ORDER BY id DESC LIMIT 25')
    return dict(versions=versions, scenarios=[s[0] for s in lab.LIBRARY], history=list(map(dict,history)))


def run(conn, data):
    scenarios, revisions = lab.LIBRARY, []
    title = 'Built-in lab targets'
    with conn:
        conn.execute('BEGIN')
        settings = [tuple(row[k] for k in ('rule','threshold','seconds')) for row in
                    conn.execute('SELECT * FROM rule_settings WHERE simulated=1')]
        if data != {'mode':'builtin'}:
            if (set(data) != {'mode','name','version','baseline','scenario'} or data['mode']!='custom'
                    or not builder.valid(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}', data['name'])):
                abort(400)
            scenarios = [s for s in scenarios if s[0]==data['scenario']]
            if not scenarios:
                abort(400)
            builder.integer(data['version'],1,2**31-1)
            if data['baseline'] is not None:
                builder.integer(data['baseline'],1,data['version']-1)
            title = data['name']+' v'+str(data['version'])
            for version in (data['version'],data['baseline']):
                if version is None:
                    continue
                row = conn.execute('SELECT definition FROM revisions WHERE simulated=1 AND name=? AND version=?',
                                   (data['name'],version)).fetchone()
                if not row:
                    abort(404)
                spec = json.loads(row[0])
                builder.validate(spec)
                revisions.append(spec)
            if len(revisions)>1:
                title += ' vs v'+str(data['baseline'])
    report = evaluate(settings, revisions, scenarios)
    report.update(title=title, actor=g.get('username',g.role), created=int(time.time()))
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        eid = conn.execute('SELECT COALESCE(MAX(id),0)+1 FROM evaluations').fetchone()[0]
        conn.execute('INSERT INTO evaluations VALUES(?,?,?,?,?)',
                     (eid,report['created'],report['actor'],title,json.dumps(report)))
        conn.execute('DELETE FROM evaluations WHERE id<=?', (eid-25,))
        audit(conn,1,f'Quality evaluation #{eid} · {title}')
    return dict(id=eid, **report)


def read(conn, eid):
    builder.integer(eid,1,2**63-1)
    row = conn.execute('SELECT result FROM evaluations WHERE id=?',(eid,)).fetchone()
    if not row:
        abort(404)
    return dict(id=eid, **json.loads(row[0]))


def tables(report):
    metrics = report['metrics']
    summary = [['Candidate', *metrics.values()]]
    if report['baseline']:
        summary.append(['Baseline', *report['baseline'].values()])
    yield 'Confusion matrix and ratios', ['Rule set','TP','FP','TN','FN','Precision','Recall','F1','FPR'], summary
    yield 'MITRE ATT&CK', ['Technique','Mapped rules','Threat tests','Detected'], [
        [r['code'],r['mapped'],r['tested'],r['detected']] for r in report['coverage']]
    yield 'Labelled sequences', ['Target / scenario','Sample','Expected','Actual','Prior','Explanation'], [
        [r['rule']+' / '+r['scenario'],r['sample']+' · '+r['trace'],
         'Threat' if r['expected'] else 'Benign', r['outcome'],r.get('before','—'),
         ('Regression · ' if r.get('regression') else '')+r['reason']] for r in report['rows']]


def export(report, fmt):
    if fmt not in ('pdf','csv'):
        abort(400)
    eid = report['id']
    title = f"#{eid} · {report['title']} · {report['suite']} · {report['actor']}"
    generated = pdf.utc(report['created'])
    warning = f"Regressions vs baseline · {report['regressions']}" if report['baseline'] else 'No baseline'
    output = BytesIO()
    if fmt=='csv':
        text = StringIO(newline='')
        writer = csv.writer(text, quoting=csv.QUOTE_ALL)
        writer.writerow(['SIMULATED',reports.cell(title),generated+' UTC',warning])
        for heading, columns, data in tables(report):
            writer.writerow([heading])
            writer.writerow(columns)
            writer.writerows([reports.cell(v if v is not None else 'N/A') for v in row] for row in data)
        output.write(text.getvalue().encode('utf-8-sig'))
    else:
        doc = pdf.SimpleDocTemplate(output,pagesize=pdf.A4, leftMargin=pdf.LEFT-6,rightMargin=pdf.LEFT-6,
                                    topMargin=74,bottomMargin=55,author='Sentinel X',title='Detection quality')

        def page(canvas, document):
            pdf.stationery(canvas,document,'SIMULATED',eid,f'SX-Q-{eid}',generated,label='Evaluation')

        story = [pdf.para('Detection quality',22,pdf.NAVY,True),pdf.para(title),pdf.para(warning),
                 pdf.para('Synthetic sequences only · N/A = undefined · FPR = false-positive rate')]
        widths = [[78,35,35,35,35,80,72,64],[120,120,120],[101,100,60,46,37]]
        for (heading, columns, data), sizes in zip(tables(report), widths):
            rows = [['N/A' if v is None else f'{v:.1%}' if isinstance(v,float) else v
                     for v in row] for row in data]
            story.extend([pdf.CondPageBreak(145),pdf.Heading(heading),pdf.ledger(columns,sizes,rows)])
        doc.build(story,onFirstPage=page,onLaterPages=page)
    output.seek(0)
    return send_file(output, as_attachment=True, download_name=f'sentinel-synthetic-quality-{eid}.{fmt}',
                     mimetype='text/csv' if fmt=='csv' else 'application/pdf')
