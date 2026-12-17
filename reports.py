"""Analyst-only incident exports. Omit endpoint and account identifiers."""
import csv
from datetime import datetime, timezone
from io import BytesIO, StringIO
from textwrap import wrap

from flask import send_file
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas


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


def export(case, fmt):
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
        pdf = Canvas(output, pagesize=A4)
        pdf.setTitle(f'Sentinel X | {stream} incident #{aid}')
        width, height = A4
        y = 0
        for group, label, detail in rows(case):
            lines = wrap(str(detail), 48) or ['']
            for index, line in enumerate(lines):
                if y < 62:
                    if y:
                        pdf.showPage()
                    pdf.setFillColorRGB(.05,.11,.19)
                    pdf.rect(0,height-84,width,84,fill=1,stroke=0)
                    pdf.setFillColorRGB(.36,.91,.8)
                    pdf.setFont('Helvetica-Bold',10)
                    pdf.drawString(36,height-28,'SENTINEL X    /    '+stream)
                    pdf.setFillColorRGB(1,1,1)
                    pdf.setFont('Helvetica-Bold',18)
                    pdf.drawString(36,height-58,f'Incident #{aid}    /    {case["severity"]}    /    {case["status"]}')
                    pdf.setFillColorRGB(.23,.34,.45)
                    pdf.setFont('Helvetica',9)
                    pdf.drawString(36,32,'CONFIDENTIAL    /    UTC    /    Analyst notes and latest 200 actions')
                    pdf.drawRightString(width-36,32,f'Page {pdf.getPageNumber()}')
                    y = height-110
                if not index:
                    pdf.setFillColorRGB(.03,.4,.39)
                    pdf.setFont('Helvetica-Bold',9)
                    pdf.drawString(36,y,group)
                    pdf.setFont('Helvetica',9)
                    pdf.drawString(102,y,label)
                pdf.setFillColorRGB(.06,.13,.21)
                pdf.setFont('Courier',10)
                pdf.drawString(232,y,line)
                y -= 14
            y -= 5
        pdf.save()
    output.seek(0)
    return send_file(output, as_attachment=True, download_name=f'sentinel-{stream}-{aid}.{fmt}',
                     mimetype='text/csv' if fmt=='csv' else 'application/pdf')
