"""Opt-in Chromium regression. Run from repo root with Playwright and Flask available."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright
from werkzeug.security import generate_password_hash


def exercise(page, password, mobile):
    errors=[]
    page.on('pageerror',lambda e: errors.append(str(e)))
    page.on('dialog',lambda d:d.accept())
    page.set_default_timeout(5000)
    page.goto('https://localhost:8598')
    page.wait_for_function("getComputedStyle(document.querySelector('header')).position==='sticky'")
    page.fill('#username','lead')
    page.fill('#token',password)

    def wait():
        page.wait_for_selector('main:not([inert])')
        assert not errors, errors
        assert not page.inner_text('#error'),page.inner_text('#error')

    def click(selector):
        page.locator(selector).first.click()
        wait()

    def tab(name):
        if mobile:
            click('#collapse')
        click('[data-page='+name+']')

    def snap(name):
        page.evaluate("window.scrollTo(0,0)")
        page.wait_for_timeout(350)
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),name
        if '--capture' in sys.argv:
            page.screenshot(path='docs/screenshots/phase8/'+name+('-mobile' if mobile else '')+'.png',full_page=True)

    click('#login button')
    page.select_option('#source','0')
    wait()
    tab('feeds')
    assert page.locator('#feedTable tbody tr').count()==5
    guide = Path('docs/operations.md').read_text()
    for title, heading in [('Windows collector', 'Windows live telemetry'),
                           ('File shipper', 'Connect authorized log files')]:
        link = page.get_by_role('link', name=title)
        assert link.is_visible()
        assert heading in [line.lstrip('# ') for line in guide.splitlines() if line.startswith('#')]
        anchor = heading.lower().replace(' ', '-')
        assert link.get_attribute('href') == 'https://github.com/Tejahk/Project-Sentinelx/blob/main/docs/operations.md#' + anchor
    snap('sources')
    click('#feedTable button')
    assert page.input_value('#huntSource')
    assert page.locator('#results details').count()>0
    tab('stream')
    page.select_option('#huntSource','linux')
    page.fill('#query input[name=q]','')
    click('#query .primary')
    assert page.locator('#results details').count()==3
    tab('overview')
    page.select_option('#graphSource','nginx')
    assert page.locator('#network [data-kind=Event]').count()==1
    page.locator('#network').evaluate("el=>el.scrollIntoView({block:'center'})")
    box=page.locator('#network').bounding_box()
    x,y=box['x']+6,box['y']+6
    assert page.evaluate("([x,y])=>document.elementFromPoint(x,y).id==='network'",[x,y])
    page.mouse.move(x,y)
    page.mouse.down()
    page.mouse.move(x+20,y+15)
    page.mouse.up()
    assert 'translate(0 0)' not in page.get_attribute('#network>g','transform')
    click('#fitGraph')
    page.locator('#network [data-kind=Event]').first.press('ArrowRight')
    assert 'translate(-40 0)' in page.get_attribute('#network>g','transform')
    click('#fitGraph')
    assert 'translate(0 0)' in page.get_attribute('#network>g','transform')
    tab('builder')
    name='Access review' if mobile else 'Authentication review'
    page.get_by_label('Rule name').fill(name)
    click('#builder button:has-text("Add group")')
    page.locator('#builder fieldset').nth(1).get_by_label('Field').select_option('source')
    page.locator('#builder fieldset').nth(1).get_by_label('Value').select_option('linux')
    draft=json.loads(page.input_value('#builder textarea'))
    assert draft['name']==name and draft['groups']['items'][1]['items'][0]['value']=='linux'
    click('#builder button:has-text("Preview matches")')
    assert page.locator('#builder .preview details').count()==3
    click('#builder .primary')
    assert 'v1' in page.inner_text('#sync')
    click('#builder button:has-text("Preview matches")')
    snap('builder')
    click('#builder summary:has-text("JSON")')
    with page.expect_download() as download:
        click('#builder button:has-text("Export JSON")')
    spec=json.loads(download.value.path().read_text())
    assert spec['name']==name
    page.fill('#builder textarea',json.dumps(spec | {'risk':101}))
    page.locator('#builder button:has-text("Validate and load")').click()
    page.wait_for_selector('#error:has-text("Invalid rule")')
    spec['enabled']=False
    page.fill('#builder textarea',json.dumps(spec))
    click('#builder button:has-text("Validate and load")')
    click('#builder .primary')
    assert 'v2' in page.inner_text('#sync')
    tab('lab')
    assert not page.locator('#lab button').count()
    page.select_option('#source','1')
    wait()
    click('#lab .scenario button')
    assert 'Expected detection observed' in page.inner_text('#lab')
    snap('lab')
    click('#lab button:has-text("ThreatGraph")')
    assert page.locator('#network [data-kind=Event]').count()==5
    click('#focusContent .outline')
    click('#caseAI .assistant>button')
    assert 'Non-AI analysis' in page.inner_text('#caseAI')
    tab('soar')
    click('#planForm button')
    click('#runs button:has-text("Approve")')
    assert 'Executed' in page.inner_text('#runs')
    tab('lab')
    click('#lab button:has-text("Reset run")')
    assert 'No simulations recorded' in page.inner_text('#lab')
    if mobile:
        # Two threshold-one rules over sixteen distinct synthetic accounts.
        tab('builder')
        for i in range(2):
            click('#builder button:has-text("New draft")')
            page.get_by_label('Rule name').fill('Dense '+str(i))
            page.get_by_label('Threshold').fill('1')
            click('#builder .primary')
        page.evaluate('''async () => {
          for (let i=1;i<=16;i++) await api('events','POST',{
            kind:'failure',simulated:true,ip:'192.0.2.'+i,account:'training'+i})
        }''')
        tab('overview')
        page.wait_for_selector('#graphLimit')
        assert page.locator('#network [data-kind=Incident]').count()==24
        assert '32 incidents' in page.inner_text('#graphLimit')
        page.locator('#network [data-kind=Event]').last.press('Enter')
        assert page.locator('#focusContent details button').count()==2
    tab('quality')
    click('#quality .primary')
    assert page.locator('#predictions tbody tr').count()==28
    click('#quality input[type=checkbox]')
    assert page.locator('#predictions tbody tr').count()==6
    tab('builder')
    candidate='Quality mobile' if mobile else 'Quality desktop'
    page.get_by_label('Rule name').fill(candidate)
    page.get_by_label('Threshold').fill('5')
    click('#builder .primary')
    page.get_by_label('Threshold').fill('6')
    click('#builder .primary')
    tab('quality')
    page.get_by_role('combobox', name='Rule set',exact=True).select_option(label='Custom · '+candidate)
    click('#quality .primary')
    assert 'Regression warning' in page.inner_text('#qualityResult')
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    for fmt in ('PDF','CSV'):
        with page.expect_download() as download:
            click('#quality button:has-text("Export '+fmt+'")')
        assert download.value.path().stat().st_size>100
    page.locator('#quality .chips select').select_option(index=1)
    wait()
    assert page.locator('#predictions tbody tr').count()==28
    page.select_option('#source','0')
    wait()
    assert 'Synthetic evaluations only' in page.inner_text('#quality')
    print('Mobile passed' if mobile else 'Desktop passed')


def verify_recovery(browser, directory, env):
    # Only the temporary server created below is ever opened or modified.
    page = browser.new_page()
    page.on('dialog', lambda dialog: dialog.accept())
    page.goto('https://localhost:8598/assets/recovery.html')
    password = secrets.token_hex(32)

    def authenticate(value):
        page.fill('#operator', env['SX_BACKUP_TOKEN'])
        page.fill('#password', value)

    def export(name):
        authenticate(password)
        with page.expect_download() as download:
            page.click('#backup')
        path = Path(directory) / (name+'.sx')
        download.value.save_as(path)
        raw = path.read_bytes()
        assert raw.startswith(b'SX01') and b'SQLite format' not in raw and b'demo-linux' not in raw
        return path

    with closing(sqlite3.connect(Path(directory)/'db')) as db:
        def counts():
            return [db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                    for table in ('feeds','origins','revisions','lab_runs','alerts')]
        before = counts()
        assert all(before)
        target = export('phase8')
        with db:
            db.execute('DELETE FROM revisions')
            db.execute('DELETE FROM feeds')
        guard = export('safety')
        page.set_input_files('#current',guard)
        page.set_input_files('#target',target)
        authenticate(secrets.token_hex(32))
        page.click('#restore')
        page.wait_for_selector('text=Check files')
        assert counts()[0]==0
        authenticate(password)
        page.click('#restore')
        page.wait_for_selector('text=Restore committed')
        assert counts()==before
    page.close()
    print('Phase 8 encrypted restore passed')


def main():
    with tempfile.TemporaryDirectory() as d, sync_playwright() as p:
        cert,key=d+'/cert',d+'/key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                        '-keyout',key,'-out',cert],check=True,capture_output=True)
        env={k:v for k,v in os.environ.items() if not k.startswith('SX_')}
        password=secrets.token_hex(24)
        env.update({'SX_'+k:secrets.token_hex(32) for k in ('COLLECTOR','ANALYST','VIEWER','MASK_KEY','BACKUP_TOKEN','BACKUP_KEY')},
                   SX_DB=d+'/db',SSL_CERT_FILE=cert,SX_USERS=json.dumps({'lead':dict(
                       role='admin',hash=generate_password_hash(password))}))
        server=subprocess.Popen(['.venv/bin/gunicorn','--no-control-socket','--certfile',cert,
            '--keyfile',key,'-b','127.0.0.1:8598','app:create_app()'],env=env)
        try:
            time.sleep(1)
            assert server.poll() is None
            web='192.0.2.80 - - [01/Jan/2025:00:00:01 +0000] "GET / HTTP/1.1" 200 1'
            data={'linux':['Jan  1 00:00:0%d host sshd: Failed password for sample from 192.0.2.7 port 22'%i
                           for i in range(3)], 'syslog':['Jan  1 00:00:03 host service: ready'],
                  'apache':[web],'nginx':[web.replace('/ ', '/.env ')],
                  'json':[json.dumps(dict(ts=1735689610,kind='system',ip='192.0.2.5'))]}
            for source,lines in data.items():
                path=Path(d)/source
                path.write_text('\n'.join(lines)+'\n')
                subprocess.run([sys.executable,'collectors/log_shipper.py','https://localhost:8598',source,
                    'demo-'+source,str(path),'--year','2025'],env=env,check=True)
            # Trust only the ephemeral test key in this browser process.
            public=subprocess.check_output(['openssl','pkey','-in',key,'-pubout','-outform','DER'])
            pin=base64.b64encode(hashlib.sha256(public).digest()).decode()
            browser=p.chromium.launch(executable_path='/usr/bin/chromium',
                                      args=['--ignore-certificate-errors-spki-list='+pin])
            for mobile in (False,True):
                page=browser.new_page(viewport=dict(width=390 if mobile else 1512,height=844 if mobile else 1000))
                exercise(page,password,mobile)
                page.close()
            verify_recovery(browser,d,env)
            browser.close()
        finally:
            server.terminate()
            server.wait()


if __name__=='__main__':
    main()
