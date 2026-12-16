import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from app import create_app


class Workflow(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        keys = {role: secrets.token_hex(32) for role in ('ANALYST', 'VIEWER', 'COLLECTOR')}
        self.enterContext(patch.dict(os.environ, {'SX_' + k: v for k, v in keys.items()},
                                     SX_DB=directory.name + '/test.db'))
        self.a, self.v, self.c = [{'Authorization': 'Bearer ' + k} for k in keys.values()]
        self.client = create_app().test_client()
        self.logs = json.loads(Path('static/demo.json').read_text())

    def submit(self, data):
        return self.client.post('/api/events', headers=self.c, json=data)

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
        with patch('detection.time.time', return_value=100):
            self.submit(event)
            self.submit(event)
        with patch('detection.time.time', return_value=401):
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
