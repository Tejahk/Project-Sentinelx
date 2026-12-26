import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from tests.test_support import isolate


class Workflow(unittest.TestCase):
    def setUp(self):
        isolate(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        keys = {role: secrets.token_hex(32) for role in ('ANALYST', 'VIEWER', 'COLLECTOR')}
        self.enterContext(patch.dict(os.environ, {'SX_' + k: v for k, v in keys.items()},
                                     SX_DB=directory.name + '/test.db'))
        self.a, self.v, self.c = [{'Authorization': 'Bearer ' + k} for k in keys.values()]
        self.client = create_app().test_client()
        self.logs = json.loads(Path('static/data/demo.json').read_text())

    def submit(self, data):
        return self.client.post('/api/events', headers=self.c, json=data)

    def test_private_database(self):
        with tempfile.TemporaryDirectory(dir='static') as directory:
            path = Path(directory) / 'review.db'
            with patch.dict(os.environ, SX_DB=str(path)):
                with self.assertRaisesRegex(RuntimeError, 'SX_DB'):
                    create_app()
            self.assertFalse(path.exists())

    def test_request_limits(self):
        for body, expected in [(b'[' * 1200 + b']' * 1200, 400), (b' ' * 8193, 413)]:
            result = self.client.post('/api/events', headers=self.c, data=body,
                                      content_type='application/json')
            self.assertEqual(result.status_code, expected)

    def test_distinct_thresholds(self):
        for event in self.logs[5:6] + self.logs[7:11]:
            self.assertEqual(self.submit(event).json['rules'], [])
        mapped = self.logs[5] | {'ip': '::ffff:' + self.logs[5]['ip']}
        self.assertEqual(self.submit(mapped).json['rules'], [])
        self.assertEqual(self.submit(self.logs[6]).json['rules'], ['Unusual login'])
        self.assertEqual(self.submit(self.logs[6]).json['rules'], [])
        self.assertEqual(self.submit(self.logs[7]).json['rules'], [])
        self.assertEqual(self.submit(self.logs[-1]).json['rules'], ['Simulated scan'])
        self.assertEqual(self.submit(self.logs[-1]).json['rules'], [])

    def test_roles(self):
        self.assertEqual(self.client.get('/api/dashboard').status_code, 401)
        self.assertEqual(self.client.get('/api/dashboard', headers=self.c).status_code, 403)
        self.assertEqual(self.client.post('/api/events', headers=self.v, json=self.logs[0]).status_code, 403)
        self.assertEqual(self.client.patch('/api/incidents/1', headers=self.v).status_code, 403)

    def test_validation(self):
        for change in [{'ip': 'bad'}, {'extra': 1}, {'simulated': 1}, {'account': '<html>'}]:
            self.assertEqual(self.submit(self.logs[0] | change).status_code, 400)
        self.assertEqual(self.submit(self.logs[-1] | {'simulated': False}).status_code, 400)
        self.assertEqual(self.submit(self.logs[-1] | {'port': 65536}).status_code, 400)

    def test_window_and_sources(self):
        event = self.logs[0] | {'account': ' Ava '}
        with patch('sentinelx.detection.engine.time.time', return_value=100):
            self.submit(event)
            self.submit(event)
        with patch('sentinelx.detection.engine.time.time', return_value=401):
            self.submit(event)
            self.submit(event | {'simulated': False})
            self.assertEqual(self.submit(event).json['rules'], [])
            self.assertEqual(self.submit(event).json['rules'], ['Repeated failures'])
        live = self.client.get('/api/dashboard?simulated=0', headers=self.v).json
        self.assertEqual(live['total'], 1)
        self.assertEqual(live['events'][0]['account'], 'ava')

    def test_lifecycle(self):
        for event in self.logs:
            self.assertEqual(self.submit(event).status_code, 201)
        alerts = self.client.get('/api/dashboard', headers=self.v).json['alerts']
        self.assertCountEqual([a['rule'] for a in alerts], [
            'Repeated failures', 'Brute force', 'Unusual login', 'Suspicious IP', 'Simulated scan'])
        path = '/api/incidents/1'
        for status in ['Invalid', 'Investigating', 'Resolved']:
            result = self.client.patch(path, headers=self.a, json={
                'owner': 'Alex', 'status': status, 'note': 'Reviewed sample'})
            self.assertEqual(result.status_code, 400 if status == 'Invalid' else 200)
        case = create_app().test_client().get(path, headers=self.v).json
        self.assertEqual((case['owner'], case['status'], len(case['notes'])), ('Alex', 'Resolved', 2))

    def hunt(self, page=1, sim=1, **filters):
        return self.client.post(f'/api/hunt?simulated={sim}', headers=self.v,
                                json=dict(filters=filters, page=page))

    def change(self, section, sim=1, **data):
        return self.client.patch(f'/api/catalog/{section}?simulated={sim}', headers=self.a, json=data)

    def test_correlation_scope_and_evidence(self):
        base = self.logs[0]
        success = base | {'kind': 'success'}
        for _ in range(3):
            self.submit(base)
        for other in [success | {'account': 'else'}, success | {'ip': '192.0.2.99'},
                      success | {'simulated': False}]:
            self.assertNotIn('Success after failures', self.submit(other).json['rules'])
        self.assertIn('Success after failures', self.submit(success).json['rules'])
        alerts = self.client.get('/api/dashboard', headers=self.v).json['alerts']
        hit = next(a for a in alerts if a['rule'] == 'Success after failures')
        self.assertEqual(hit['technique'], 'T1078')
        case = self.client.get('/api/incidents/' + str(hit['id']), headers=self.v).json
        self.assertEqual([e['id'] for e in case['evidence']], [1, 2, 3, 7])
        self.assertTrue(all(e['simulated'] for e in case['evidence']))

    def test_dashboard_evidence_is_stream_scoped(self):
        for _ in range(3):
            for sim in (True, False):
                self.submit(self.logs[0] | {'simulated': sim})
        for sim in (1, 0):
            data = self.client.get(f'/api/dashboard?simulated={sim}', headers=self.v).json
            self.assertEqual(len(data['alerts']), 1)
            aid = data['alerts'][0]['id']
            evidence = self.client.get(f'/api/incidents/{aid}', headers=self.v).json['evidence']
            self.assertCountEqual([e['id'] for e in evidence], [e['id'] for e in data['events']])
            for event in data['events']:
                self.assertEqual(event['simulated'], sim)
                self.assertEqual(event['alerts'], [aid])

    def test_custom_windows_and_dedup(self):
        rule = dict(name='Repeated failures', threshold=2, seconds=10)
        self.assertEqual(self.change('rules', **rule).status_code, 200)
        for ts, expected in [(100, []), (111, []), (121, ['Repeated failures']), (121, [])]:
            with patch('sentinelx.detection.engine.time.time', return_value=ts):
                self.assertEqual(self.submit(self.logs[0]).json['rules'], expected)
        item = self.client.get('/api/incidents/1', headers=self.v).json
        self.assertEqual((item['hits'], item['risk'], len(item['evidence'])), (2, 43, 3))
        for _ in range(2):
            self.assertEqual(self.submit(self.logs[0] | {'simulated': False}).json['rules'], [])

    def test_local_ioc(self):
        self.assertEqual(self.change('indicators', field='account', value='AVA').status_code, 200)
        self.assertEqual(self.submit(self.logs[0] | {'simulated': False}).json['rules'], [])
        self.assertEqual(self.submit(self.logs[0]).json['rules'], ['IOC match'])
        self.assertEqual(self.submit(self.logs[0]).json['rules'], [])
        self.assertEqual(len(self.hunt(ioc=True).json['events']), 2)
        self.assertEqual(self.hunt(sim=0, ioc=True).json['events'], [])
        self.assertEqual(self.change('indicators', sim=0, remove=1).status_code, 404)
        self.assertEqual(self.change('indicators', remove=1).status_code, 200)
        self.assertEqual(self.hunt(ioc=True).json['events'], [])

    def test_paging_and_saved_filters(self):
        for _ in range(26):
            self.submit(self.logs[5])
        query = dict(q='AVA', kind='success')
        first = self.hunt(**query).json
        second = self.hunt(page=2, **query).json
        self.assertTrue(first['more'])
        self.assertEqual(len(first['events']), 25)
        self.assertEqual([e['id'] for e in second['events']], [1])
        self.assertFalse(second['more'])
        self.assertEqual(self.hunt(kind='failure').json['events'], [])
        self.assertEqual(self.change('searches', name='Logins', filters=query).status_code, 200)
        client = create_app().test_client()
        for sim in [0, 1]:
            saved = client.get(f'/api/catalog?simulated={sim}', headers=self.v).json['searches']
            self.assertEqual([s['filters'] for s in saved], [query] if sim else [])

    def test_hunting_permissions_and_validation(self):
        for role in [self.v, self.c]:
            for section in ('rules', 'searches', 'indicators'):
                response = self.client.patch('/api/catalog/' + section + '?simulated=1', headers=role, json={})
                self.assertEqual(response.status_code, 403)
        self.assertEqual(self.client.post('/api/hunt?simulated=0', headers=self.c, json={}).status_code, 403)
        self.assertEqual(self.client.get('/api/catalog?simulated=0', headers=self.c).status_code, 403)
        for bad in [dict(q="'"), dict(start=100, end=10), dict(kind='other'), dict(page=False), dict(ioc=1)]:
            self.assertEqual(self.hunt(**bad).status_code, 400)
        for bad in [False, 0, 101]:
            self.assertEqual(self.change('rules', name='Brute force', threshold=bad, seconds=10).status_code, 400)
        self.assertEqual(self.change('indicators', field='ip', value='bad').status_code, 400)

    def test_workspace_scope_and_authorization(self):
        for sample in self.logs:
            self.submit(sample)
        for _ in range(3):
            self.submit(self.logs[0] | {'simulated': False})
        case = '/api/incidents/1'
        update = dict(priority='P1', owner='Test', note='triaged', links=[2], status='Investigating')
        for role in (self.c, self.v):
            self.assertEqual(self.client.patch(case, headers=role, json=update).status_code, 403)
            self.assertEqual(self.client.post(case + '/report', headers=role).status_code, 403)
        self.assertEqual(self.client.get('/api/activity?simulated=1', headers=self.c).status_code, 403)
        self.assertEqual(self.client.get('/api/activity?simulated=1').status_code, 401)
        for change in [dict(links=[1]), dict(links=[2,6]), dict(links=[True]), dict(priority='P0')]:
            self.assertEqual(self.client.patch(case, headers=self.a, json=update | change).status_code, 400)
        self.assertEqual(self.client.get(case, headers=self.v).json['links'], [])
        self.assertEqual(self.client.get('/api/activity?simulated=1', headers=self.v).json['entries'], [])
        result = self.client.patch(case, headers=self.a, json=update).json
        self.assertEqual((result['priority'],result['links'][0]['id']), ('P1', 2))
        self.assertTrue(result['related'])
        self.assertTrue(all(e['simulated'] for e in result['related']))
        self.assertEqual(self.client.get('/api/incidents/2', headers=self.v).json['links'][0]['id'], 1)
        report = self.client.post(case + '/report', headers=self.a).json
        self.assertEqual(report['notes'], result['notes'])
        self.assertEqual(report['evidence'], result['evidence'])
        self.assertEqual(self.client.get('/api/activity?simulated=0', headers=self.a).json['entries'], [])
        entries = self.client.get('/api/activity?simulated=1', headers=self.v).json['entries']
        self.assertEqual([e['actor'] for e in entries], ['analyst','analyst'])
        self.assertNotIn('triaged', str(entries))
        del update['links'], update['priority']
        legacy = self.client.patch(case, headers=self.a, json=update | dict(status='Resolved')).json
        self.assertEqual((legacy['priority'],legacy['links'][0]['id']), ('P1', 2))
        unlinked = self.client.patch(case, headers=self.a, json=update | dict(links=[])).json
        self.assertFalse(unlinked['links'])

    def test_trend_and_activity(self):
        with patch('time.time', return_value=1700000000):
            self.submit(self.logs[0])
            self.submit(self.logs[1] | {'simulated':False})
        with patch('time.time', return_value=1700003600):
            self.submit(self.logs[0])
            data = self.client.get('/api/dashboard?simulated=1',headers=self.v).json
            self.assertEqual([t['count'] for t in data['trend']], [0]*22+[1,1])
        self.change('indicators', field='account',value='PrivateLabel')
        actions = self.client.get('/api/activity?simulated=1',headers=self.a).json['entries']
        self.assertIn('indicators', actions[0]['action'])
        self.assertNotIn('privatelabel', str(actions).lower())
