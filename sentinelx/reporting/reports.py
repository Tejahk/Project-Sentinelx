"""Analyst-only incident exports. Omit endpoint and account identifiers."""
import csv
from datetime import datetime, timezone
from io import BytesIO, StringIO
import secrets
import time

from sentinelx.reporting.incident_pdf import render

from flask import send_file


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if ts is not None else 'Unknown'


def rows(case):
    for key in ('rule','severity','priority','status','owner','risk','technique','reason','sla'):
        yield 'Incident', key.upper(), case[key] if case[key] not in (None,'') else '—'
    for key in ('detected','due','resolved'):
        yield 'Incident', key.title(), stamp(case[key])
    for link in case['links']:
        yield 'Linked', '#' + str(link['id']), link['rule']
    for event in case['evidence']:
        yield 'Evidence', stamp(event['ts']), f"#{event['id']}  {event['kind']}  {event['event_id'] or ''}"
    for note in reversed(case['notes']):
        yield 'Note', stamp(note['ts']), note['body']
    for action in reversed(case['actions']):
        yield 'Activity', stamp(action['ts']), action['actor'] + ' · ' + action['action']


def cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t','\r','\n')) else text


def identifier(case):
    stream = 'S' if case['simulated'] else 'L'
    return f"SX-{stream}-{case['id']}-{secrets.token_hex(6).upper()}"


def export(case, fmt, *, report_id=None, analyst=None, guidance=None):
    stream = 'SIMULATED' if case['simulated'] else 'LIVE'
    aid = case['id']
    output = BytesIO()
    if fmt == 'csv':
        text = StringIO(newline='')
        writer = csv.writer(text, quoting=csv.QUOTE_ALL)
        writer.writerow(['Stream','Incident','Section','Field or UTC time','Detail'])
        for row in rows(case):
            writer.writerow([stream,aid,*map(cell,row)])
        output.write(text.getvalue().encode('utf-8-sig'))
    else:
        render(output, case, report_id or identifier(case), stamp(time.time()), analyst, guidance)
    output.seek(0)
    return send_file(output, as_attachment=True, download_name=f'sentinel-{stream}-{aid}.{fmt}',
                     mimetype='text/csv' if fmt=='csv' else 'application/pdf')
