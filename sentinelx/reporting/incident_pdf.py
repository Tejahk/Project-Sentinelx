"""A4 investigation reports. Render only allowlisted fields from the case snapshot."""
from collections import Counter
from datetime import datetime, timezone
import re
from xml.sax.saxutils import escape

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import (CondPageBreak, Flowable, LongTable, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

# Embed the ReportLab distribution's fonts for consistent metrics across readers.
for name, filename in [('SXRegular', 'Vera.ttf'), ('SXBold', 'VeraBd.ttf')]:
    pdfmetrics.registerFont(TTFont(name, filename))

NAVY = '#102943'
INK = '#243E56'
MUTED = '#50687C'
TEAL = '#00796F'
LINE = '#D8E4E8'
PAPER = '#F3F7F9'
SEVERITIES = {'High': '#B32D41', 'Medium': '#995000', 'Low': TEAL, 'Critical': '#931939'}
WIDTH, HEIGHT = A4
LEFT = 40
BODY = WIDTH - 2 * LEFT

TECHNIQUES = {
    'T1110': 'Brute Force', 'T1110.001': 'Password Guessing',
    'T1110.003': 'Password Spraying', 'T1078': 'Valid Accounts',
    'T1046': 'Network Service Discovery', 'T1059.001': 'PowerShell',
    'T1548.003': 'Sudo and Sudo Caching', 'T1190': 'Exploit Public-Facing Application',
}
KINDS = {'success': 'Sign-in success', 'failure': 'Sign-in failure', 'port': 'Port observation',
         'powershell': 'PowerShell start', 'script_block': 'Script block', 'explicit': 'Explicit credentials',
         'process': 'Process start', 'web': 'Web request', 'web_probe': 'Web probe indicator',
         'system': 'System event', 'privilege': 'Privilege warning'}
SOURCES = {'linux': 'Linux auth', 'legacy': 'Events API', 'json': 'JSON', 'lab': 'Simulation lab',
           'windows': 'Windows', 'apache': 'Apache', 'nginx': 'Nginx', 'syslog': 'Syslog'}


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if ts is not None else 'Unavailable'


def para(value, size=9.5, color=INK, bold=False):
    # Never interpret analyst notes or provider output as ReportLab markup.
    text = ' '.join(str(value).split())
    text = ''.join(c for c in text if c.isprintable()).replace('→', '->')
    text = text.encode('cp1252', 'backslashreplace').decode('cp1252')
    style = ParagraphStyle('report', fontName='SXBold' if bold else 'SXRegular',
                           fontSize=size, leading=size*1.35, textColor=HexColor(color),
                           splitLongWords=True)
    return Paragraph(escape(text), style)


def stationery(pdf, doc, stream, case_id, report_id, generated, label="Incident"):
    pdf.saveState()
    pdf.setFillColor(HexColor(TEAL))
    pdf.rect(0, HEIGHT-5, WIDTH, 5, fill=1, stroke=0)
    top = HEIGHT-45
    # Vector X mark, matching the console's alternating diagonals.
    pdf.setLineWidth(5)
    pdf.setStrokeColor(HexColor(NAVY))
    pdf.line(LEFT+2, top+15, LEFT+17, top-3)
    pdf.setStrokeColor(HexColor(TEAL))
    pdf.line(LEFT+2, top-3, LEFT+17, top+15)
    pdf.setFillColor(HexColor(NAVY))
    pdf.setFont('SXBold', 15)
    pdf.drawString(LEFT+29, top, 'Sentinel')
    pdf.setFillColor(HexColor(TEAL))
    pdf.drawString(LEFT+100, top, 'X')
    pdf.setFillColor(HexColor(MUTED))
    pdf.setFont('SXRegular', 9)
    pdf.drawString(LEFT+128, top+1, 'Security operations')
    pdf.drawRightString(WIDTH-LEFT-94, top+1, f'{label} #{case_id}')
    sim = stream == 'SIMULATED'
    pdf.setFillColor(HexColor('#FFF2D9' if sim else '#DDF5F0'))
    pdf.roundRect(WIDTH-LEFT-82, top-5, 82, 21, 5, fill=1, stroke=0)
    pdf.setFillColor(HexColor('#8A4C00' if sim else TEAL))
    pdf.setFont('SXBold', 8.5)
    pdf.drawCentredString(WIDTH-LEFT-41, top+2, stream)
    pdf.setStrokeColor(HexColor(LINE))
    pdf.setLineWidth(.7)
    for y in (HEIGHT-63, 50):
        pdf.line(LEFT, y, WIDTH-LEFT, y)
    pdf.setFillColor(HexColor(NAVY))
    pdf.setFont('SXBold', 8)
    pdf.drawString(LEFT, 32, 'CONFIDENTIAL')
    pdf.drawRightString(WIDTH-LEFT, 32, f'Page {doc.page}')
    pdf.setFont('SXRegular', 8)
    pdf.setFillColor(HexColor(MUTED))
    pdf.drawString(LEFT+78, 32, report_id)
    pdf.drawRightString(WIDTH-LEFT-62, 32, 'Generated '+generated+' UTC')
    pdf.restoreState()


class Heading(Flowable):
    def __init__(self, title):
        super().__init__()
        self.title = title
        self.height = 35

    def draw(self):
        self.canv.setFillColor(HexColor(TEAL))
        self.canv.rect(0, 8, 3, 13, fill=1, stroke=0)
        self.canv.setFillColor(HexColor(NAVY))
        self.canv.setFont('SXBold', 12)
        self.canv.drawString(10, 9, self.title)


class Timeline(Flowable):
    def __init__(self, *times):
        super().__init__()
        self.times = times
        self.height = 15

    def draw(self):
        self.canv.setStrokeColor(HexColor(TEAL))
        self.canv.line(13, 8, BODY-10, 8)
        for i, ts in enumerate(self.times):
            self.canv.setFillColor(HexColor(TEAL if ts is not None else '#FFFFFF'))
            self.canv.circle(13+i*BODY/3, 8, 3.5, fill=1)


def band(items, widths, prominent=False):
    row = [[para(label, 7.5, MUTED, True), Spacer(1, 3),
            para(value, 12 if prominent else 9.5, tone, True)]
           for label, value, tone in items]
    return Table([row], colWidths=widths, style=TableStyle([
        ('BACKGROUND',(0,0),(-1,-1),HexColor(PAPER if prominent else '#FFFFFF')),
        ('BOX',(0,0),(-1,-1),.6,HexColor(LINE)),
        ('INNERGRID',(0,0),(-1,-1),.6,HexColor(LINE)),
        ('VALIGN',(0,0),(-1,-1),'TOP'),
        ('LEFTPADDING',(0,0),(-1,-1),10),
        ('TOPPADDING',(0,0),(-1,-1),8),
        ('BOTTOMPADDING',(0,0),(-1,-1),8),
    ]))


def ledger(headers, widths, rows):
    data = [[para(label, 8, '#FFFFFF', True) for label in headers]]
    for values in rows:
        data.append([para(value, 8.6, INK if i else NAVY, i==0 and len(headers)>1) for i,value in enumerate(values)])
    return LongTable(data, colWidths=[*widths, BODY-sum(widths)], repeatRows=1, splitInRow=1,
                     style=TableStyle([
                         ('BACKGROUND',(0,0),(-1,0),HexColor(NAVY)),
                         ('ROWBACKGROUNDS',(0,1),(-1,-1),[HexColor(PAPER),HexColor('#FFFFFF')]),
                         ('LINEBELOW',(0,1),(-1,-1),.4,HexColor(LINE)),
                         ('VALIGN',(0,0),(-1,-1),'TOP'),
                         ('TOPPADDING',(0,0),(-1,-1),5),
                         ('BOTTOMPADDING',(0,0),(-1,-1),5),
                     ]))


def evidence_row(event):
    details = []
    for key, label in [('event_id','Windows ID'),('logon_type','Logon type'),
                       ('http_status','HTTP'),('port','Port')]:
        if event.get(key) is not None:
            details.append(f'{label} {event[key]}')
    return (f"#{event['id']}", utc(event['ts']), SOURCES.get(event['source'],'Other'),
            KINDS.get(event['kind'],event['kind']), ' / '.join(details) or '—')


def render(output, case, report_id, generated, analyst, guidance):
    stream = 'SIMULATED' if case['simulated'] else 'LIVE'
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=LEFT-6, rightMargin=LEFT-6,
                            topMargin=74, bottomMargin=55, author='Sentinel X',
                            title=f"Sentinel X | {stream} incident #{case['id']}")

    def page(pdf, document):
        stationery(pdf, document, stream, case['id'], report_id, generated)

    events = case['evidence']
    severity = case['severity']
    risk = 'Unscored' if case['risk'] is None else f"{case['risk']} / 100"
    technique = case['technique']
    mapping = ' · '.join(filter(None,[technique,TECHNIQUES.get(technique)])) or 'Unmapped'
    story = [para('SOC INVESTIGATION REPORT     /     ALL TIMES UTC', 8.5, TEAL, True),
             Spacer(1, 5), para(case['rule'], 23, NAVY, True),
             Spacer(1, 4), para('Exported by '+analyst, 9, MUTED),
             Heading('Executive summary'),
             band([('SEVERITY',severity,SEVERITIES.get(severity,NAVY)),
                   ('PEAK RISK',risk,NAVY),('PRIORITY',case['priority'],NAVY),
                   ('STATUS',case['status'],TEAL)], [118,123,100,BODY-341], True),
             band([('MITRE ATT&CK',mapping,NAVY),('ASSIGNED ANALYST',case['owner'] or 'Unassigned',NAVY)],
                  [BODY*.58,BODY*.42]), Spacer(1,10)]
    counts = Counter(KINDS.get(e['kind'],e['kind']) for e in events)
    summary = '   /   '.join(f'{label} ({n})' for label,n in counts.items())
    if summary:
        story.append(para(f"Evidence breakdown · {summary}"))
    sla = case['sla'] or 'Unavailable'
    story.extend([Heading('Incident lifecycle'),
                  Timeline(case['first_event'], case['detected'], case['resolved']),
                  band([('FIRST EVENT',utc(case['first_event']),NAVY),
                        ('DETECTED',utc(case['detected']),NAVY),
                        ('RESOLVED',utc(case['resolved']) if case['resolved'] is not None else
                         ('Unavailable' if case['status']=='Resolved' else 'Pending'),NAVY)],
                       [BODY/3]*3), Spacer(1,7),
                  para(f"SLA · {sla}    /    Resolution deadline · {utc(case['due'])}",9,
                       '#B32D41' if sla=='Breached' else TEAL,True)])
    if case['links']:
        story.extend([Spacer(1,5),para('Linked incidents · '+', '.join(
            f"#{a['id']} {a['rule']}" for a in case['links']))])

    def section(title, minimum=90):
        story.extend([CondPageBreak(minimum),Heading(title)])

    section('Investigation findings')
    # Custom comparison literals may contain source, account or host identifiers.
    reason = re.sub(r'\b(ip|hostname|account) (is not|is|starts with) [a-zA-Z0-9._:@+-]+',
                    r'\1 \2 [withheld]', case['reason'])
    story.append(para(reason))
    if case['hits'] is not None:
        story.extend([Spacer(1,4),para(f"Rule matches · {case['hits']}    /    Trigger event · #{case['event']}",9,MUTED)])
    section(f'Recorded evidence  /  {len(events)}')
    if events:
        story.append(ledger(['Event','Observed UTC','Source','Event type','Detail'],
                            [56,121,83,125], map(evidence_row,events)))
    else:
        story.append(para('No linked evidence records.'))

    section('Investigation and resolution notes', 105 if case['notes'] else 60)
    if case['notes']:
        story.append(ledger(['Recorded UTC','Case update'],[124],
                            ((utc(n['ts']),n['body']) for n in reversed(case['notes']))))
    else:
        story.append(para('No analyst notes recorded.',9,MUTED))
    section('Audit history', 106 if case['actions'] else 64)
    if case['actions']:
        story.append(ledger(['UTC · latest 200','Actor','Activity'],[124,125],
                            ((utc(a['ts']),a['actor'],a['action']) for a in reversed(case['actions']))))
    else:
        story.append(para('No prior case activity recorded.',9,MUTED))

    if guidance:
        # Keep the trust boundary visible even on continuation pages.
        section('Copilot advisory', 110)
        label = (f"AI guidance / Unverified · {guidance['provider']} · "
                 f"{utc(guidance['checked'])} UTC · Verify independently.")
        story.append(ledger([label], [], [(guidance['result'],)]))
    doc.build(story, onFirstPage=page, onLaterPages=page)
