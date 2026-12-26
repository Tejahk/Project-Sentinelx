"""Exercise PDF exports through the same authenticated routes as the console."""
import json
import os
import re
import secrets
import time
import unittest
from unittest.mock import patch

from tests import test_operations


class InvestigationReports(unittest.TestCase):
    setUp = test_operations.Operations.setUp
    login = test_operations.Operations.login
    seed = test_operations.Operations.seed

    def pdf(self, aid):
        # Leave PDF text operators readable without adding a PDF parser dependency.
        with patch('reportlab.rl_config.pageCompression', 0):
            r = self.client.post(f'/api/incidents/{aid}/report?format=pdf', headers=self.analyst)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, 'application/pdf')
        self.assertTrue(r.data.startswith(b'%PDF-'))
        return r.data.replace(b') Tj (', b'')

    def test_short_and_access(self):
        self.seed(start=int(time.time())-6)
        url = '/api/incidents/1/report?format=pdf'
        for headers in (self.viewer, {'Authorization':'Bearer '+os.environ['SX_COLLECTOR']}):
            self.assertEqual(self.client.post(url, headers=headers).status_code, 403)
        self.assertEqual(self.client.post(url).status_code, 401)
        data = self.pdf(1)
        for label in (b'SIMULATED', b'T1110', b'Executive summary', b'Incident lifecycle',
                      b'CONFIDENTIAL', b'Exported by alex', b'Page 1'):
            self.assertIn(label, data)
        for value in (b'192.0.2.1', b'synthetic', b'AI guidance', b'Page 2'):
            self.assertNotIn(value, data)
        code = re.search(rb'SX-S-1-[0-9A-F]{12}', data).group().decode()
        activity = self.client.get('/api/activity?simulated=1', headers=self.admin).json
        self.assertIn(code, activity['entries'][0]['action'])

    def test_large_live_fixture(self):
        start = int(time.time())-100
        for i in range(15):
            self.seed(sim=False, start=start+6*i)
        update = dict(status='Resolved', owner='alex', priority='P1',
                      note='<b>literal</b> & '+('x'*400)+' closed')
        r = self.client.patch('/api/incidents/2', headers=self.analyst, json=update)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json['evidence']), 90)
        data = self.pdf(2)
        pages = len(re.findall(rb'/Type /Page\b', data))
        self.assertGreaterEqual(pages, 4)
        self.assertEqual(data.count(b'CONFIDENTIAL'), pages)
        self.assertEqual(data.count(b'(LIVE)'), pages)
        self.assertNotIn(b'SIMULATED', data)
        self.assertGreaterEqual(data.count(b'Observed UTC'), 3)
        for i in range(1,91):
            self.assertEqual(data.count(f'(#{i})'.encode()), 1)
        for value in (b'Page '+str(pages).encode(), b'<b>literal</b>', b'closed',
                      b'Note added', b'Resolved', b'SX-L-2-'):
            self.assertIn(value, data)

    def test_advice_only_for_matching_evidence(self):
        start = int(time.time())-20
        self.seed(start=start)
        with patch.dict(os.environ, SX_OPENAI_KEY=secrets.token_hex(32)), patch('sentinelx.integrations.intelligence.exchange') as call:
            variants = dict(single='Verify access.', multiple='Review sources.')
            call.return_value = {'choices':[{'message':{'content':json.dumps(variants)}}]}
            r = self.client.post('/api/copilot?simulated=1', json=dict(alert=1, ai=True), headers=self.analyst)
            self.assertEqual(r.json['guidance']['status'], 'Available')
            data = self.pdf(1)
            self.assertIn(b'AI guidance / Unverified', data)
            self.assertIn(b'Verify access.', data)
            self.assertNotIn(b'AI guidance', self.pdf(2))
            self.seed(start=start+6)
            self.assertNotIn(b'AI guidance', self.pdf(1))
            call.assert_called_once()

    def test_long_guidance_repeats_boundary_and_expires(self):
        self.seed()
        # Unicode escapes force continuation pages even at the provider's size limit.
        guidance = dict(status='Available', provider='Gemini', checked=int(time.time()),
                        result='文'*1390+' finished')
        providers = self.client.application.extensions['providers']
        with patch.object(providers, 'advice', return_value=guidance):
            reply = self.client.post('/api/copilot?simulated=1', headers=self.analyst,
                                     json=dict(alert=1, ai=True))
        self.assertEqual(reply.status_code, 200)
        data = self.pdf(1)
        pages = [part for part in data.split(b'endstream') if b'CONFIDENTIAL' in part]
        advice_pages = [page for page in pages if b'u6587' in page or b'finished' in page]
        self.assertGreaterEqual(len(advice_pages), 2)
        self.assertTrue(all(b'AI guidance / Unverified' in page for page in advice_pages))
        self.assertIn(b'finished', advice_pages[-1])
        with patch('sentinelx.automation.response.time.time', return_value=guidance['checked']+900):
            self.assertNotIn(b'AI guidance', self.pdf(1))
