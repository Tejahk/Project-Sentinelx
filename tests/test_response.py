import json
import os
import time
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from sentinelx.automation import response
from app import create_app
from tests.test_support import isolate
from sentinelx.integrations.intelligence import Providers, Quota


class ResponseTests(unittest.TestCase):
    def setUp(self):
        isolate(self)
        folder = self.enterContext(tempfile.TemporaryDirectory())
        roles = ('ANALYST', 'VIEWER', 'COLLECTOR')
        settings = {f'SX_{role}': secrets.token_hex(32) for role in roles}
        settings.update(SX_GEMINI_KEY='', SX_GEMINI_MODEL='', SX_OPENAI_KEY='', SX_VT_KEY='', SX_ABUSEIPDB_KEY='',
                        SX_DB=str(Path(folder)/'test.db'))
        self.enterContext(patch.dict(os.environ, settings))
        self.client = create_app().test_client()
        self.admin, self.viewer, self.collector = [
            {'Authorization':'Bearer ' + settings['SX_'+role]} for role in roles]
        self.event = dict(kind='failure', simulated=True, account='private-lab', ip='192.0.2.77')
        for _ in range(6):
            self.post('events', self.event)

    def post(self, route, body, sim=1, headers=None):
        return self.client.post('/api/'+route+'?simulated='+str(sim), json=body,
                                headers=self.admin if headers is None else headers)

    def case(self):
        return self.client.get('/api/incidents/1', headers=self.viewer).json

    def test_permissions(self):
        for route in ('copilot','intel','playbooks'):
            for headers, expected in [({},401),(self.viewer,403),(self.collector,403)]:
                self.assertEqual(self.post(route, {}, headers=headers).status_code, expected)
        self.assertEqual(self.post('copilot', dict(alert=1, ai=True), 0).status_code,404)
        self.assertEqual(self.post('playbooks', dict(alert=1,playbook='triage'),0).status_code,404)
        self.assertEqual(self.client.get('/api/playbooks?simulated=1',headers=self.collector).status_code,403)

    def test_offline_and_privacy(self):
        with patch('sentinelx.integrations.intelligence.exchange') as call:
            data = self.post('copilot', dict(alert=1,ai=True)).json
            self.assertEqual(data['count'],6)
            self.assertEqual(data['guidance']['status'],'Not configured')
            self.assertTrue(data['mitigation'])
            self.assertEqual(len(data['citations']),6)
            intel = self.post('intel',dict(ip='8.8.8.8',public=True)).json
            self.assertEqual(intel['VirusTotal']['status'],'Not configured')
            call.assert_not_called()
        with patch.dict(os.environ, SX_OPENAI_KEY=secrets.token_hex(32)), patch('sentinelx.integrations.intelligence.exchange') as call:
            call.return_value = {'choices':[{'message':{'content':json.dumps(dict(single='Review access.', multiple='Verify sources.'))}}]}
            self.assertEqual(self.post('copilot',dict(alert=1,ai=True)).json['guidance']['result'],'Review access.')
            self.post('events',self.event | {'ip':'192.0.2.9'})
            reply = self.post('copilot',dict(alert=1,ai=True)).json
            self.assertEqual(reply['guidance']['result'],'Verify sources.')
            self.assertTrue(reply['guidance']['cached'])
            prompt = str(call.call_args.args[3])
            for field in ('private-lab','192.0.2.77','owner','LAB-01',os.environ['SX_OPENAI_KEY']):
                self.assertNotIn(field,prompt)
            self.assertEqual(self.post('copilot',dict(alert=1,ai=True,prompt='test')).status_code,400)
            self.assertEqual(call.call_count,1)

    def test_public_ip_only_cache_and_quota(self):
        with patch.dict(os.environ,SX_VT_KEY=secrets.token_hex(32),SX_ABUSEIPDB_KEY=secrets.token_hex(32)),              patch('sentinelx.integrations.intelligence.exchange') as call:
            for ip in ('127.0.0.1','10.0.0.1','192.0.2.9','fd00::1','::ffff:8.8.8.8',
                       'fe80::ab','224.0.0.1','u-123','example.org','8.8.8.8?token='):
                self.assertEqual(self.post('intel',dict(ip=ip,public=True)).status_code,400)
            self.assertEqual(self.post('intel',dict(ip='8.8.8.8',public=False)).status_code,400)
            call.assert_not_called()
            call.side_effect = [{'data':{'attributes':{'last_analysis_stats':{'malicious':2,'suspicious':1}}}},
                                {'data':{'abuseConfidenceScore':20,'totalReports':2}}]
            for cached in (False,True):
                data = self.post('intel',dict(ip='8.8.8.8',public=True)).json
                self.assertEqual(data['VirusTotal']['cached'],cached)
                self.assertEqual(data['AbuseIPDB']['result']['Reports (90 days)'],2)
            self.assertEqual(call.call_count,2)
            call.side_effect = Quota
            for i in range(1,5):
                data = self.post('intel',dict(ip='1.1.1.'+str(i),public=True)).json
                self.assertEqual(data['VirusTotal']['status'], 'Rate limited' if i==4 else 'Provider quota reached')
            self.assertEqual(call.call_count,8)

    def test_failure_sanitized(self):
        with patch.dict(os.environ,SX_OPENAI_KEY=secrets.token_hex(32)),              patch('sentinelx.integrations.intelligence.exchange',side_effect=TimeoutError('sensitive')):
            result = self.post('copilot',dict(alert=1,ai=True))
            self.assertNotIn(b'sensitive',result.data)
            self.assertEqual(result.json['guidance']['status'],'Provider unavailable')

    def test_playbooks(self):
        self.assertEqual(self.post('playbooks',dict(alert=1,playbook='shell')).status_code,400)
        run = self.post('playbooks',dict(alert=1,playbook='escalate')).json['id']
        self.assertEqual(self.case()['status'],'Open')
        self.assertFalse(self.case()['notes'])
        approve = dict(run=run,decision='approve')
        self.assertEqual(self.post('playbooks',approve,0).status_code,404)
        self.assertEqual(self.post('playbooks',approve,headers=self.viewer).status_code,403)
        self.assertEqual(self.post('playbooks',approve).json['state'],'Executed')
        self.assertEqual(self.post('playbooks',approve).status_code,409)
        case = self.case()
        self.assertEqual((case['priority'],case['status'],len(case['notes'])),('P1','Investigating',1))
        self.assertEqual(len(self.client.get('/api/activity?simulated=1',headers=self.viewer).json['entries']),2)

    def test_pending_approval_from_before_pdf_upgrade(self):
        # The pre-upgrade SOAR fingerprint did not include the stream projection.
        incident = response.incident

        def prior_case(conn, sim, aid):
            case = incident(conn, sim, aid)
            case.pop('simulated', None)
            return case

        with patch.object(response, 'incident', prior_case):
            run = self.post('playbooks', dict(alert=1, playbook='triage')).json['id']
        approve = dict(run=run, decision='approve')
        self.assertEqual(self.post('playbooks', approve, 0).status_code, 404)
        self.assertEqual(self.post('playbooks', approve).json['state'], 'Executed')
        self.assertEqual(self.post('playbooks', approve).status_code, 409)

    def test_stale_cancelled_and_expired(self):
        for reason in ('cancel','changed','expired'):
            run = self.post('playbooks',dict(alert=1,playbook='triage')).json['id']
            if reason == 'cancel':
                self.post('playbooks',dict(run=run,decision='cancel'))
            if reason == 'changed':
                self.post('events',self.event)
            with patch('sentinelx.automation.response.time.time',return_value=4000000000 if reason=='expired' else time.time()):
                self.assertEqual(self.post('playbooks',dict(run=run,decision='approve')).status_code,409)
        self.assertFalse(self.case()['notes'])

    def test_notifications(self):
        def pending():
            rows = self.client.get('/api/dashboard',headers=self.viewer).json['alerts']
            return [r['id'] for r in rows if r['notification']]
        self.assertEqual(pending(), [2])
        route='/api/notifications/2?simulated='
        self.assertEqual(self.client.patch(route+'1',headers=self.viewer).status_code,403)
        self.assertEqual(self.client.patch(route+'0',headers=self.admin).status_code,404)
        self.assertEqual(self.client.patch(route+'1',headers=self.admin).status_code,200)
        self.post('events',self.event)
        self.assertFalse(pending())

    def test_gemini_privacy_and_cache(self):
        key = secrets.token_hex(32)
        data = dict(alert=1, ai=True)
        text = json.dumps(dict(single='Check access.', multiple='Verify sources.'))
        candidate = {'finishReason':'STOP','content':{'parts':[{'thought':True,'text':'ignored'}, {'text':text}]}}
        with patch.dict(os.environ, SX_GEMINI_KEY=key, SX_GEMINI_MODEL='models/gemini-test-flash',
                        SX_OPENAI_KEY=secrets.token_hex(32)), patch('sentinelx.integrations.intelligence.exchange') as call:
            call.return_value = {'candidates':[candidate]}
            self.post('copilot', dict(alert=1,ai=False))
            call.assert_not_called()
            response = self.post('copilot',data)
            self.assertFalse(key.encode() in response.data)
            self.assertEqual(response.json['guidance']['result'],'Check access.')
            host, path, headers, body = call.call_args.args
            self.assertEqual(host,'generativelanguage.googleapis.com')
            self.assertEqual(path,'/v1beta/models/gemini-test-flash:generateContent')
            self.assertTrue(headers['x-goog-api-key'] == key)
            for private in ('private-lab','192.0.2.77',key,'owner','LAB-01'):
                self.assertFalse(private in json.dumps(body))
            self.post('events',self.event | {'ip':'192.0.2.9'})
            reply = self.post('copilot',data).json['guidance']
            self.assertTrue(reply['cached'])
            self.assertEqual(reply['result'],'Verify sources.')
            self.assertEqual(call.call_count,1)

    def test_gemini_failure_falls_back_without_provider_switch(self):
        key = secrets.token_hex(32)
        with patch.dict(os.environ,SX_GEMINI_KEY=key,SX_OPENAI_KEY=secrets.token_hex(32)),              patch('sentinelx.integrations.intelligence.exchange') as call:
            for model in ('', 'gemini-model?key=bad', '../model'):
                os.environ['SX_GEMINI_MODEL'] = model
                self.assertIn('mitigation',self.post('copilot',dict(alert=1,ai=True)).json)
            call.assert_not_called()
            call.side_effect = [Quota(), TimeoutError(key), {'candidates':[]},
                                {'candidates':[{'finishReason':'STOP','content':{'parts':[{'text':key}]}}]}]
            for i in range(5):
                os.environ['SX_GEMINI_MODEL'] = 'gemini-test-' + str(i)
                response = self.post('copilot',dict(alert=1,ai=True))
                self.assertEqual(response.status_code,200)
                self.assertFalse(key.encode() in response.data)
                self.assertNotIn('result',response.json['guidance'])
                self.assertTrue(response.json['mitigation'])
            self.assertEqual(call.call_count,4)
            self.assertTrue(all(c.args[0]=='generativelanguage.googleapis.com' for c in call.call_args_list))

    def test_gemini_http_diagnostics(self):
        key = secrets.token_hex(32)
        with patch.dict(os.environ, SX_GEMINI_KEY=key, SX_GEMINI_MODEL='gemini-2.5-flash-lite'), \
                patch('sentinelx.integrations.intelligence.http.client.HTTPSConnection') as tls:
            conn = tls.return_value
            response = conn.getresponse.return_value
            for code, reason, expected in (
                    (400, 'API_KEY_INVALID', 'API_KEY_INVALID'),
                    (400, key, 'Request rejected'), (401, key, 'Authentication failed'),
                    (403, key, 'Access denied'), (404, key, 'Model or method unavailable'),
                    (429, key, 'Rate or quota limit'), (503, key, 'Service unavailable')):
                response.status = code
                response.read.return_value = json.dumps(
                    {'error': {'message': key, 'details': [{'reason': reason}]}}).encode()
                reply = Providers().advice('synthetic', False)
                self.assertFalse(key in json.dumps(reply))
                self.assertEqual(reply['status'], f'HTTP {code} · {expected}')
            tls.assert_called_with('generativelanguage.googleapis.com', timeout=6)
            method, path, body, headers = conn.request.call_args.args
            self.assertEqual(method, 'POST')
            self.assertEqual(path, '/v1beta/models/gemini-2.5-flash-lite:generateContent')
            self.assertTrue(headers['x-goog-api-key'] == key)
            self.assertFalse(key.encode() in body)
            self.assertEqual(json.loads(body)['generationConfig']['responseMimeType'], 'application/json')

    def test_gemini_generation_diagnostics(self):
        key = secrets.token_hex(32)
        with patch.dict(os.environ, SX_GEMINI_KEY=key, SX_GEMINI_MODEL='gemini-2.5-flash-lite'), \
                patch('sentinelx.integrations.intelligence.exchange') as call:
            call.side_effect = [TimeoutError(key), {'promptFeedback': {'blockReason': key}},
                                {'candidates': [{'finishReason': 'MAX_TOKENS'}]},
                                {'candidates': [{'finishReason': key}]}]
            for status in ('Request timed out', 'Prompt blocked', 'Output token limit reached',
                           'Generation blocked or incomplete'):
                reply = Providers().advice('synthetic', False)
                self.assertFalse(key in json.dumps(reply))
                self.assertEqual(reply['status'], status)
