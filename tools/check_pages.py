"""Exercise the public artifact on loopback. Requires app dependencies, Playwright and Chromium."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from sentinelx.detection import quality
from sentinelx.detection import lab

FILES = {'index.html', 'demo.js', 'demo.css', 'sample.pdf'}


def exercise(browser, url, width):
    page = browser.new_page(viewport={'width':width, 'height':860}, service_workers='block')
    page.set_default_timeout(3500)
    errors = []
    seen = set()

    def restrict(route):
        target = route.request.url
        if target in {url, url+'demo.css', url+'demo.js', url+'sample.pdf'} and route.request.method == 'GET':
            seen.add(target)
            route.continue_()
        else:
            errors.append('Unexpected network request')
            route.abort()

    page.route('**/*', restrict)
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
    page.goto(url)
    policy = page.locator('meta[http-equiv="Content-Security-Policy"]').get_attribute('content')
    for directive in ("default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"):
        assert directive in policy.split('; ')
    assert page.locator('input[type=password]').count()==0

    def click(action):
        page.locator(f'[data-action="{action}"]').first.click()

    def check():
        assert page.locator('.mode').is_visible()
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'), page.inner_text('h1')
        assert not errors, errors

    def nav(key):
        click('go:'+key)
        check()

    def metrics():
        return page.locator('.stats strong').all_text_contents()

    assert metrics()==['24','7','3','0']
    check()
    nav('quality')
    for index, seconds in enumerate((300,900,10)):
        page.select_option('#revision',index=index)
        click('benchmark')
        check()
        settings = [(s[2],s[5],seconds) for s in lab.LIBRARY] if index else []
        expected = quality.evaluate(settings,[],lab.LIBRARY)
        result = page.evaluate('benchmark(windows[revision])')
        m = expected['metrics']
        assert metrics()==[f'{m[k]:.1%}' for k in ('precision','recall','f1','fpr')]
        assert result['counts']=={k:m[k] for k in ('TP','FN','FP','TN')}
        assert result['coverage']==[[c[k] for k in ('code','mapped','tested','detected')] for c in expected['coverage']]
        for row,ref in zip(result['rows'],expected['rows'],strict=True):
            assert all(row[k]==ref[k] for k in ('scenario','sample','outcome'))
            assert row['threat']==ref['expected']
        assert page.locator('#scores details').count()==28
        assert ('Regression warning' in page.inner_text('#scores'))==(index==2)
    page.locator('#scores summary').first.press('Enter')
    assert 'Missed because' in page.inner_text('#scores details[open]')
    if '--capture' in sys.argv and width in (1440,390):
        page.evaluate('window.scrollTo(0,0)')
        page.screenshot(path=ROOT/f'docs/portfolio/quality-{width}.png', full_page=False)
    page.click('#reset')
    nav('quality')
    assert page.evaluate('revision')==0
    nav('overview')
    assert metrics()==['24','7','3','0']
    click('node:event24')
    assert page.locator('#inspect .record').count()==1
    page.locator('.vertex.source').press('Enter')
    assert page.locator('#inspect .record').count()==5
    click('in')
    assert 'scale(1.25)' in page.get_attribute('#graph svg > g','transform')
    click('out')
    click('fit')
    for node in ('host0', 'ip0', 'account0'):
        click('node:'+node)
        for _ in range(4):
            click('in')
        assert page.locator('.chosen text').evaluate("""label => {
            const graph = label.ownerSVGElement.getBoundingClientRect()
            const box = label.getBoundingClientRect()
            return box.left >= graph.left && box.right <= graph.right &&
                   box.top >= graph.top && box.bottom <= graph.bottom
        }"""), (width, node)
        click('fit')
    page.select_option('#scope','6')
    assert page.locator('.account').count()==3
    click('node:account1')
    assert page.locator('#inspect .record').count()==1
    click('case:6')
    assert 'Password spraying' in page.inner_text('h3')
    nav('stream')
    page.fill('#query','WS-07')
    assert page.locator('#results .record').count()==5
    page.select_option('#filter','HTTP 403')
    assert 'No matches' in page.inner_text('#results')
    page.fill('#query','')
    assert page.locator('#results .record').count()==3
    page.locator('#results button').first.click()
    assert 'Suspicious web requests' in page.inner_text('h3')
    nav('rules')
    click('preview')
    assert '2 threshold hits' in page.inner_text('#matches')
    page.click('summary')
    assert page.locator('details[open] .record').count()==4
    page.fill('#window','10')
    click('preview')
    assert '0 threshold hits' in page.inner_text('#matches')
    page.fill('#limit','0')
    click('preview')
    assert not page.locator('#limit').evaluate('el=>el.validity.valid')
    nav('attack')
    assert page.locator('.cards section').count()==7
    click('case:7')
    nav('soar')
    click('dry')
    click('cancel')
    assert 'Run cancelled' in page.inner_text('main')
    click('dry')
    nav('incidents')
    page.select_option('#owner','SOC lead')
    page.fill('#note','<img src=x onerror=alert(1)>')
    click('save')
    assert not page.locator('main img').count()
    assert 'Preview expired' in page.inner_text('main')
    nav('soar')
    assert not page.locator('[data-action="approve"]').count()
    click('dry')
    click('approve')
    assert 'Approved and executed' in page.inner_text('main')
    assert not page.locator('[data-action="approve"]').count()
    nav('incidents')
    assert page.input_value('#status')=='Investigating'
    page.select_option('#status','Resolved')
    click('save')
    assert 'resolution note' in page.inner_text('#notice')
    page.fill('#note','Exercise complete')
    click('save')
    nav('soar')
    assert not page.locator('[data-action="dry"]').count()
    nav('overview')
    assert metrics()==['24','6','2','1']
    for index in range(7):
        nav('lab')
        click(f'run:{index}')
        check()
        assert page.locator('.vertex.event').count()==[5,3,2,4,2,3,5][index]
        assert 'Pre-generated' in page.inner_text('#inspect')
    assert metrics()==['48','13','5','1']
    with page.expect_download() as download:
        page.click('nav a')
    # Chromium can hand downloads directly to its download manager outside page.route.
    assert download.value.url == url+"sample.pdf"
    seen.add(download.value.url)
    assert download.value.path().read_bytes()==(ROOT/'docs/reports/investigation.pdf').read_bytes()
    page.click('#reset')
    assert metrics()==['24','7','3','0']
    assert page.evaluate('localStorage.length + sessionStorage.length')==0
    assert not page.context.cookies()
    page.goto(url+'#quality')
    page.reload()
    assert page.inner_text('h1')=='Detection quality'
    check()
    assert seen=={url, url+'demo.css', url+'demo.js', url+'sample.pdf'}, seen
    check()
    page.context.close()
    print(width, 'px passed')


def main():
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as pw:
        site = Path(temp)/'Project-Sentinelx'
        site.mkdir()
        for name in FILES:
            src = ROOT/'pages'/name
            assert src.is_file() and not src.is_symlink()
            shutil.copyfile(src, site/name)
        handler = partial(SimpleHTTPRequestHandler, directory=temp)
        with ThreadingHTTPServer(('127.0.0.1',0),handler) as server:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            browser = pw.chromium.launch(executable_path=shutil.which('chromium'))
            try:
                for width in (1440, 768, 390, 320):
                    exercise(browser, f'http://127.0.0.1:{server.server_port}/Project-Sentinelx/', width)
            finally:
                browser.close()
                server.shutdown()


if __name__=='__main__':
    main()
