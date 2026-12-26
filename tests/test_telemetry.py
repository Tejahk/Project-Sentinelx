import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from tests.test_support import isolate
from collectors.collector import deliver, redact


class Windows(unittest.TestCase):
    def setUp(self):
        isolate(self)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.keys = {role: secrets.token_hex(32) for role in ('ANALYST', 'VIEWER', 'COLLECTOR')}
        self.enterContext(patch.dict(os.environ, {'SX_' + k: v for k, v in self.keys.items()},
                                     SX_DB=str(self.root / 'events.db')))
        self.client = create_app().test_client()
        self.secret = secrets.token_hex(32)
        self.device = {'Authorization': 'Bearer ' + self.secret}
        self.admin = {'Authorization': 'Bearer ' + self.keys['ANALYST']}
        self.registration = dict(hostname='LAB-01', digest=hashlib.sha256(self.secret.encode()).hexdigest())
        self.assertEqual(self.client.post('/api/collectors', json=self.registration,
                                          headers=self.admin).status_code, 201)

    def event(self, i, eid=4625, minute=0):
        return redact(dict(event_id=eid, record_id=i, logon_type=3,
                           occurred=f'2025-02-03T10:{minute:02d}:{i:02d}.123456Z',
                           account='Synthetic', ip='192.0.2.7'), self.secret.encode())

    def send(self, rows, **changes):
        data = dict(hostname='LAB-01', build=22631, events=rows, health='ok')
        return self.client.post('/api/telemetry', headers=self.device, json=data | changes)

    def dashboard(self, sim=0):
        return self.client.get('/api/dashboard?simulated=' + str(sim), headers=self.admin).json

    def test_authorization(self):
        for role in ('VIEWER', 'COLLECTOR'):
            headers = {'Authorization': 'Bearer ' + self.keys[role]}
            self.assertEqual(self.client.post('/api/collectors', headers=headers,
                                              json=self.registration).status_code, 403)
        for headers in ({}, self.admin, {'Authorization': 'Bearer ' + secrets.token_hex(32)}):
            self.assertEqual(self.client.post('/api/telemetry', headers=headers, json={}).status_code, 401)
        self.assertEqual(self.client.get('/api/dashboard', headers=self.device).status_code, 401)
        self.assertEqual(self.send([], hostname='OTHER').status_code, 400)
        self.assertEqual(self.client.post('/api/collectors', headers=self.admin,
                                          json=self.registration).status_code, 409)

    def test_replay_restart_and_detection(self):
        rows = [self.event(i) for i in range(1, 6)]
        self.assertEqual(self.send(rows).json, {'accepted': 5, 'duplicates': 0})
        self.client = create_app().test_client()
        self.assertEqual(self.send(rows).json, {'accepted': 0, 'duplicates': 5})
        result = self.dashboard()
        self.assertEqual(result['total'], 5)
        self.assertCountEqual([a['rule'] for a in result['alerts']], ['Brute force', 'Repeated failures'])
        self.assertEqual(result['events'][0]['occurred'], rows[-1]['occurred'])
        self.assertEqual(result['events'][0]['hostname'], 'LAB-01')
        self.assertEqual(self.dashboard(1)['total'], 0)
        for value in ('Synthetic', '192.0.2.7', self.secret, self.registration['digest']):
            self.assertNotIn(value, str(result))

    def test_event_time_and_heartbeat(self):
        self.send([self.event(1), self.event(2), self.event(3, minute=6), self.event(4, 4624, 6)])
        self.assertEqual(self.dashboard()['alerts'], [])
        self.assertEqual(self.dashboard()['events'][0]['kind'], 'success')
        with patch('time.time', return_value=200):
            self.send([], health='read_error')
            c = self.dashboard()['collectors'][0]
            self.assertEqual((c['seen'], c['online'], c['accepted'], c['health']), (200, 1, 4, 'read_error'))
        self.assertFalse(self.dashboard()['collectors'][0]['online'])

    def test_atomic_validation(self):
        for change in [dict(record_id=True), dict(event_id=1), dict(ip='192.0.2.7'),
                       dict(account='raw'), dict(occurred='bad'), dict(message='forbidden')]:
            self.assertEqual(self.send([self.event(1), self.event(2) | change]).status_code, 400)
        self.assertEqual(self.send([self.event(1)] * 17).status_code, 400)
        self.assertEqual(self.dashboard()['total'], 0)

    def test_lost_ack(self):
        checkpoint = self.root / 'test.cursor'
        batch = {'events': [self.event(1)]}
        def lost(data):
            self.send(data['events'])
            raise TimeoutError
        with self.assertRaises(TimeoutError):
            deliver(lost, batch, checkpoint, 1)
        self.assertFalse(checkpoint.exists())
        deliver(lambda data: self.send(data['events']).json, batch, checkpoint, 1)
        self.assertEqual(checkpoint.read_text(), '1')
        self.assertEqual(self.dashboard()['total'], 1)

    def test_masked_windows_hunt_and_timeline(self):
        self.send([self.event(i) for i in range(1, 4)])
        query = dict(page=1, filters={'q': 'lab-01', 'event_id': 4625})
        live = self.client.post('/api/hunt?simulated=0', headers=self.admin, json=query).json
        sim = self.client.post('/api/hunt?simulated=1', headers=self.admin, json=query).json
        self.assertEqual(sim['events'], [])
        self.assertEqual(len(live['events']), 3)
        aid = live['events'][0]['alerts'][0]
        case = self.client.get(f'/api/incidents/{aid}', headers=self.admin).json
        self.assertEqual([e['record_id'] for e in case['evidence']], [1, 2, 3])
        for private in ('Synthetic', '192.0.2.7', self.secret, self.registration['digest']):
            self.assertNotIn(private, str([case, live]))

    def test_windows_builder_and_filter(self):
        spec = dict(name='Windows authentication',severity='Medium',risk=45,enabled=True,
                    key='hostname',technique='T1110',seconds=60,threshold=2,
                    groups=dict(mode='AND',items=[dict(mode='AND',items=[
                        dict(field='source',op='is',value='windows'),
                        dict(field='event_id',op='is',value=4625)])]))
        reply = self.client.patch('/api/builder?simulated=0',headers=self.admin,
                                  json=dict(rule=spec,version=0))
        self.assertEqual(reply.status_code,200)
        self.send([self.event(1),self.event(2)])
        cases=self.dashboard()['alerts']
        self.assertEqual(cases[0]['rule'],'Custom · Windows authentication v1')
        for source,count in [('windows',2),('linux',0)]:
            result=self.client.post('/api/hunt?simulated=0',headers=self.admin,
                                    json=dict(page=1,filters=dict(source=source)))
            self.assertEqual(len(result.json['events']),count)

    def test_extended_channel_and_privacy(self):
        for n, (eid, kind, name) in enumerate([
            (4688,'process','Process burst'), (4688,'powershell','PowerShell burst'),
            (4648,'explicit','Repeated explicit credentials'), (4104,'script_block','PowerShell script activity')
        ]):
            settings = dict(name=name, threshold=2, seconds=120)
            self.assertEqual(self.client.patch('/api/catalog/rules?simulated=0',
                headers=self.admin, json=settings).status_code,200)
            rows = []
            for i in (1,2):
                raw = dict(event_id=eid, record_id=n*10+i, logon_type=0,
                           occurred=f'2025-02-03T10:00:{n*10+i:02d}.000000Z',
                           account='private', ip='-', script_text='sensitive', path='sensitive')
                if eid == 4688:
                    raw['process_class'] = kind
                rows.append(redact(raw,self.secret.encode()))
            self.assertNotIn('sensitive',str(rows))
            self.assertEqual(self.send([rows[0] | {'path':'private'}]).status_code,400)
            self.assertEqual(self.send(rows[:1]).json['accepted'],1)
            self.assertNotIn(name,[a['rule'] for a in self.dashboard()['alerts']])
            self.assertEqual(self.send(rows).json,dict(accepted=1,duplicates=1))
            self.assertEqual(self.dashboard()['events'][0]['kind'],kind)
            self.assertIn(name,[a['rule'] for a in self.dashboard()['alerts']])
            self.assertFalse(self.dashboard(1)['events'])

    def test_separate_channel_checkpoints(self):
        from collectors.collector import collect, urlsplit
        page = dict(rows=[self.event(1)], gap=False, cursor=19,
                    scripts=dict(rows=[self.event(2,4104)], gap=False, cursor=7))
        with patch.dict(os.environ, LOCALAPPDATA=str(self.root)),              patch('collectors.collector.platform.win32_ver',return_value=('11','10.0.22631')),              patch('collectors.collector.read_security',side_effect=[page,KeyboardInterrupt]) as read,              patch('collectors.collector.time.sleep'),patch('builtins.print'),              patch('collectors.collector.post',return_value={'accepted':1,'duplicates':0}) as post:
            with self.assertRaises(KeyboardInterrupt):
                collect(urlsplit('https://localhost'), 'LAB-01', self.secret, True, True)
            self.assertEqual(post.call_count,2)
            self.assertEqual(read.call_args.args,(19,True,7))
