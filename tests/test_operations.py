import csv
from io import StringIO
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from sentinelx.integrations import dispatch
from app import create_app
from tests.test_support import isolate


class Operations(unittest.TestCase):
    def setUp(self):
        isolate(self)
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.password = secrets.token_urlsafe(24)
        hashed = generate_password_hash(self.password, method='scrypt:32768:8:1')
        users = {name:dict(role=role, hash=hashed) for name,role in
                 [('lead','admin'), ('alex','analyst'), ('guest','viewer')]}
        config = {'SX_'+k:secrets.token_hex(32) for k in
                  ('ANALYST','VIEWER','COLLECTOR','BACKUP_TOKEN','BACKUP_KEY')}
        config.update(SX_USERS=json.dumps(users), SX_NAMED_ONLY='1', SX_DB=directory+'/test.db',
                      SX_WEBHOOK_URL='', SX_SMTP_HOST='')
        self.enterContext(patch.dict(os.environ, config))
        self.client = create_app().test_client()
        self.viewer = self.login('guest')
        self.admin = self.login('lead')
        self.analyst = self.login('alex')
        self.operator = {'Authorization':'Bearer '+config['SX_BACKUP_TOKEN'],'X-Sentinel-Recovery':'1'}

    def login(self, name):
        reply = self.client.post('/api/login', json=dict(username=name, password=self.password))
        self.assertEqual(reply.status_code, 200)
        return {'Authorization':'Bearer '+reply.json['token']}

    def seed(self, sim=True, start=100):
        for i in range(6):
            with patch('sentinelx.detection.engine.time.time', return_value=start+i):
                reply = self.client.post('/api/events', headers=self.admin, json=dict(
                    simulated=sim, kind='failure', ip='192.0.2.1', account='synthetic'))
                self.assertEqual(reply.status_code,201)

    def test_permissions_sessions_and_limits(self):
        for headers in (self.analyst, self.viewer):
            for path in ('/api/revoke?simulated=0','/api/collectors'):
                self.assertEqual(self.client.post(path, headers=headers,json={}).status_code,403)
            self.assertEqual(self.client.patch('/api/catalog/rules?simulated=0',headers=headers,json={}).status_code,403)
        self.assertEqual(self.client.get('/api/dashboard',headers={'Authorization':'Bearer '+os.environ['SX_ANALYST']}).status_code,401)
        self.assertEqual(self.client.post('/api/revoke?simulated=0',headers=self.admin,json={'username':'alex'}).status_code,200)
        self.assertEqual(self.client.get('/api/dashboard',headers=self.analyst).status_code,401)
        self.assertEqual(self.client.post('/api/logout',headers=self.viewer).status_code,200)
        self.assertEqual(self.client.get('/api/health?simulated=0',headers=self.viewer).status_code,401)
        with patch('sentinelx.auth.accounts.time.monotonic',return_value=10**12):
            self.assertEqual(self.client.get('/api/dashboard',headers=self.admin).status_code,401)
        for _ in range(5):
            self.assertEqual(self.client.post('/api/login',json={}).status_code,401)
        self.assertEqual(self.client.post('/api/login',json={}).status_code,429)

    def test_case_metrics_and_exports(self):
        self.seed()
        path = '/api/incidents/1'
        data = dict(status='Resolved', priority='P1', owner='guest', note='Synthetic')
        self.assertEqual(self.client.patch(path,headers=self.analyst,json=data).status_code,400)
        data.update(owner='alex')
        with patch('app.time.time',return_value=4102):
            case = self.client.patch(path,headers=self.analyst,json=data).json
        self.assertEqual(case['sla'],'Breached')
        self.assertEqual(case['actions'][0]['actor'],'alex · analyst')
        self.assertIn('Escalated',case['actions'][0]['action'])
        self.assertLessEqual(case['detected'],105)
        metrics = self.client.get('/api/dashboard',headers=self.viewer).json['metrics']
        self.assertEqual(metrics['mttr'],4102-case['detected'])
        self.assertGreater(metrics['mttd'],0)
        self.assertIsNone(self.client.get('/api/dashboard?simulated=0',headers=self.viewer).json['metrics']['mttd'])
        for fmt in ('csv','pdf'):
            uri = path+'/report?format='+fmt
            self.assertEqual(self.client.post(uri,headers=self.viewer).status_code,403)
            report = self.client.post(uri,headers=self.analyst)
            self.assertEqual(report.status_code,200)
            if fmt == 'pdf':
                self.assertTrue(report.data.startswith(b'%PDF-'))
            else:
                rows = list(csv.reader(StringIO(report.data.decode('utf-8-sig'))))
                self.assertEqual(rows[1][0],'SIMULATED')
                self.assertNotIn(b'192.0.2.',report.data)
        data['status'] = 'Investigating'
        self.assertIsNone(self.client.patch(path,headers=self.admin,json=data).json['resolved'])

    def test_snapshot_guard_and_clock(self):
        def backup():
            reply = self.client.post('/api/recovery/backup',headers=self.operator)
            self.assertEqual(reply.status_code,200)
            return reply.data

        def restore(image, guard):
            return self.client.post('/api/recovery/restore',data=image,content_type='application/octet-stream',
                headers=self.operator | {'X-Snapshot-Guard':guard[:32].hex()}).status_code

        self.seed()
        original = backup()
        self.seed(False)
        self.assertEqual(restore(original, original),409)
        self.assertEqual(restore(original, backup()),200)
        self.assertEqual(self.client.get('/api/dashboard?simulated=0',headers=self.viewer).json['total'],0)
        self.assertGreater(self.client.get('/api/dashboard',headers=self.viewer).json['metrics']['detected'],0)
        self.seed(False)
        if os.getenv('SX_POSTGRES_URL'):
            # Check signed snapshot portability in both directions.
            with patch.dict(os.environ, SX_POSTGRES_URL=''):
                postgres = self.client
                self.client = create_app().test_client()
                self.assertEqual(restore(original, backup()), 200)
                sqlite_image = backup()
                self.client = postgres
            self.assertEqual(restore(sqlite_image, backup()), 200)
            self.assertEqual(self.client.get('/api/dashboard',headers=self.viewer).json['total'],6)

    def test_notification_dedup(self):
        with patch.dict(os.environ,SX_WEBHOOK_URL='https://example.invalid',SX_SMTP_HOST='example.invalid',
                        SX_SMTP_FROM='test@example.invalid', SX_SMTP_TO='soc@example.invalid'):
            # Install was disabled at startup. Exercise the queue synchronously.
            self.seed()
            self.seed(False)
            self.seed(False, start=106)
            if os.getenv('SX_POSTGRES_URL'):
                from sentinelx.database.postgres import Database
                db = Database(os.environ['SX_POSTGRES_URL'])
            else:
                db = sqlite3.connect(os.environ['SX_DB'])
                db.row_factory = sqlite3.Row
            self.addCleanup(db.close)
            with patch('sentinelx.integrations.dispatch.send') as send:
                dispatch.drain(db)
                dispatch.drain(db)
                self.assertEqual(send.call_count,2)
                self.assertEqual({c.kwargs['channel'] for c in send.call_args_list},{'Email','Webhook'})
            result = self.client.get('/api/health?simulated=0',headers=self.viewer).json
            self.assertEqual(len(result['deliveries']),2)
            self.assertEqual(self.client.get('/api/health?simulated=1',headers=self.viewer).json['deliveries'],[])
            with patch('sentinelx.integrations.dispatch.http.client.HTTPSConnection') as tls:
                tls.return_value.getresponse.return_value.status = 204
                dispatch.send('Webhook',1)
                self.assertEqual(set(json.loads(tls.return_value.request.call_args.args[2])),{'text'})
            with patch('sentinelx.integrations.dispatch.smtplib.SMTP_SSL') as mail:
                dispatch.send('Email',1)
                mail.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_logout_still_revokes_when_throttled(self):
        for _ in range(300):
            self.client.post('/api/revoke',headers=self.viewer)
        self.assertEqual(self.client.get('/api/dashboard',headers=self.viewer).status_code,429)
        self.assertEqual(self.client.post('/api/logout',headers=self.viewer).status_code,200)
        self.assertEqual(self.client.get('/api/dashboard',headers=self.viewer).status_code,401)

    def test_session_capacity_is_per_user(self):
        for _ in range(5):
            latest = self.login('guest')
        self.assertEqual(self.client.get('/api/dashboard',headers=self.viewer).status_code,401)
        for headers in (latest, self.admin, self.analyst):
            self.assertEqual(self.client.get('/api/dashboard',headers=headers).status_code,200)

    def test_mixed_mode_upgrade(self):
        import hashlib
        device = secrets.token_hex(32)
        headers = {key: {'Authorization':'Bearer '+os.environ['SX_'+key]}
                   for key in ('ANALYST','VIEWER','COLLECTOR')}
        with patch.dict(os.environ, SX_USERS='', SX_NAMED_ONLY=''):
            legacy = create_app().test_client()
            result = legacy.post('/api/collectors', headers=headers['ANALYST'],
                json=dict(hostname='LAB',digest=hashlib.sha256(device.encode()).hexdigest()))
            self.assertEqual(result.status_code,201)
        with patch.dict(os.environ, SX_NAMED_ONLY='0'):
            self.client = create_app().test_client()
            for key in ('ANALYST','VIEWER'):
                self.assertEqual(self.client.get('/api/dashboard',headers=headers[key]).json['role'],key.lower())
            self.assertEqual(self.client.get('/api/dashboard',headers=self.login('lead')).json['role'],'admin')
            self.assertEqual(self.client.get('/api/dashboard',headers=headers['COLLECTOR']).status_code,403)
            self.assertEqual(self.client.post('/api/revoke',headers=headers['ANALYST']).status_code,403)
        self.client = create_app().test_client()
        batch = dict(hostname='LAB',build=22631,health='ok',events=[])
        for auth in (headers['ANALYST'], headers['COLLECTOR'], self.login('lead')):
            self.assertEqual(self.client.post('/api/telemetry',headers=auth,json=batch).status_code,401)
        result = self.client.post('/api/telemetry',headers={'Authorization':'Bearer '+device},json=batch)
        self.assertEqual(result.status_code,200)

    def test_device_reenrollment_preserves_history(self):
        import hashlib
        from collectors.collector import redact

        old, new = secrets.token_hex(32), secrets.token_hex(32)
        route = '/api/collectors/rotate'

        def body(key):
            return dict(hostname='TEJA', digest=hashlib.sha256(key.encode()).hexdigest())

        def batch(key):
            row = redact(dict(event_id=4624, record_id=42, logon_type=2, account='synthetic',
                              ip='192.0.2.7', occurred='2025-02-03T10:00:00.000000Z'), key.encode())
            return self.client.post('/api/telemetry', headers={'Authorization':'Bearer '+key},
                json=dict(hostname='TEJA',build=22631,health='ok',events=[row]))

        self.assertEqual(self.client.post(route,headers=self.admin,json=body(new)).status_code,404)
        self.assertEqual(self.client.post('/api/collectors',headers=self.admin,json=body(old)).status_code,201)
        self.assertEqual(batch(old).json['accepted'],1)
        def backup():
            return self.client.post('/api/recovery/backup',headers=self.operator).data
        before = backup()
        with patch.dict(os.environ, SX_NAMED_ONLY='0'):
            mixed = create_app().test_client()
            shared = {'Authorization':'Bearer '+os.environ['SX_ANALYST']}
            self.assertEqual(mixed.post(route,headers=shared,json=body(new)).status_code,403)
        for secret in (old,os.environ['SX_BACKUP_TOKEN']):
            self.assertEqual(self.client.post(route,headers={'Authorization':'Bearer '+secret},
                                              json=body(new)).status_code,401)
        self.assertEqual(batch(new).status_code,401)
        self.assertEqual(self.client.post('/api/collectors',headers=self.admin,json=body(new)).status_code,409)
        for header in [self.viewer,self.analyst,{'Authorization':'Bearer '+os.environ['SX_COLLECTOR']}]:
            self.assertEqual(self.client.post(route,headers=header,json=body(new)).status_code,403)
        self.assertEqual(self.client.post(route,headers=self.admin,json=body(os.environ['SX_ANALYST'])).status_code,400)
        self.assertEqual(self.client.post(route,headers=self.admin,json=body(new)).status_code,200)
        self.assertEqual(self.client.post(route,headers=self.admin,json=body(new)).status_code,409)
        self.client = create_app().test_client()
        self.assertEqual(batch(old).status_code,401)
        self.assertEqual(batch(new).json['duplicates'],1)
        viewer = self.login('guest')
        data = self.client.get('/api/dashboard?simulated=0',headers=viewer).json
        self.assertEqual((data['total'],data['collectors'][0]['accepted']),(1,1))
        audit = self.client.get('/api/activity?simulated=0',headers=viewer).json['entries']
        self.assertEqual(audit[0]['actor'],'lead · admin')
        self.assertIn('rotated',audit[0]['action'])
        for value in (old,new,body(new)['digest']):
            self.assertFalse(value in str([audit,data]))

        guard = backup()[:32].hex()
        result = self.client.post('/api/recovery/restore',data=before,content_type='application/octet-stream',
                                  headers=self.operator | {'X-Snapshot-Guard':guard})
        self.assertEqual(result.status_code,200)
        self.assertEqual(batch(old).status_code,401)
        self.assertEqual(batch(new).json['duplicates'],1)

    def test_named_soar_approval_audit(self):
        self.seed()
        path = '/api/playbooks?simulated=1'
        preview = self.client.post(path,headers=self.analyst,json=dict(alert=1,playbook='escalate'))
        decision = dict(run=preview.json['id'],decision='approve')
        for headers, code in ((self.viewer,403),(self.admin,200),(self.analyst,409)):
            self.assertEqual(self.client.post(path,headers=headers,json=decision).status_code,code)
        case = self.client.get('/api/incidents/1',headers=self.viewer).json
        self.assertEqual([a['actor'] for a in case['actions']],['lead · admin','alex · analyst'])
        self.assertIn('Executed',case['actions'][0]['action'])
        self.assertEqual((case['priority'],len(case['notes'])),('P1',1))

    def test_admin_webhook_test(self):
        def send(headers, body=None, sim=1):
            return self.client.post(f'/api/notifications/test?simulated={sim}', headers=headers, json=body or {})

        self.assertEqual(send({}).status_code,401)
        for headers in (self.viewer,self.analyst,{'Authorization':'Bearer '+os.environ['SX_COLLECTOR']}):
            self.assertEqual(send(headers).status_code,403)
        self.assertEqual(send(self.admin).status_code,503)
        secret = secrets.token_hex(32)
        with patch.dict(os.environ,SX_WEBHOOK_URL='https://example.invalid/'+secret), \
                patch('sentinelx.integrations.dispatch.http.client.HTTPSConnection') as tls:
            conn = tls.return_value
            conn.getresponse.return_value.status = 200
            self.assertEqual(send(self.admin,{'text':'override'}).status_code,400)
            response = send(self.admin)
            self.assertEqual(response.json,{'accepted':True})
            message = json.loads(conn.request.call_args.args[2])
            self.assertTrue(message['text'].startswith('TEST'))
            self.assertEqual(send(self.admin,sim=0).status_code,429)
            self.assertEqual(conn.request.call_count,1)
            audit = self.client.get('/api/activity?simulated=1',headers=self.admin).json['entries']
            self.assertEqual((audit[0]['actor'],audit[0]['action'],audit[0]['alert']),
                             ('lead · admin','TEST notification accepted',None))
            self.assertFalse(secret in str([message,response.json,audit]))
            for sim in (0,1):
                data = self.client.get(f'/api/dashboard?simulated={sim}',headers=self.admin).json
                self.assertEqual((data['total'],data['alerts']),(0,[]))

    def test_webhook_error_is_private(self):
        secret = secrets.token_hex(32)
        with patch.dict(os.environ,SX_WEBHOOK_URL='https://example.invalid/'+secret), \
                patch('sentinelx.integrations.dispatch.http.client.HTTPSConnection',side_effect=TimeoutError(secret)):
            result = self.client.post('/api/notifications/test?simulated=0',headers=self.admin,json={})
            self.assertEqual(result.json,{'accepted':False})
            audit = self.client.get('/api/activity?simulated=0',headers=self.admin).json
            self.assertEqual(audit['entries'][0]['action'],'TEST notification failed')
            self.assertFalse(secret in str(audit))
