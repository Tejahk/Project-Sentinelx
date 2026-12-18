"""Opt-in Chromium regression. Run from repo root with Playwright and Flask available."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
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
            page.screenshot(path='docs/phase8/'+name+('-mobile' if mobile else '')+'.png',full_page=True)

    click('#login button')
    page.select_option('#source','0')
    wait()
    tab('feeds')
    assert page.locator('#feedTable tbody tr').count()==5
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
    print('Mobile passed' if mobile else 'Desktop passed')


def main():
    with tempfile.TemporaryDirectory() as d, sync_playwright() as p:
        cert,key=d+'/cert',d+'/key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                        '-keyout',key,'-out',cert],check=True,capture_output=True)
        env={k:v for k,v in os.environ.items() if not k.startswith('SX_')}
        password=secrets.token_hex(24)
        env.update({'SX_'+k:secrets.token_hex(32) for k in ('COLLECTOR','ANALYST','VIEWER','MASK_KEY')},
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
                subprocess.run([sys.executable,'log_shipper.py','https://localhost:8598',source,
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
            browser.close()
        finally:
            server.terminate()
            server.wait()


if __name__=='__main__':
    main()
