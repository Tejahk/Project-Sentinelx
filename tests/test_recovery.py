from contextlib import closing
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from tests.test_support import isolate
from sentinelx.database import recovery


class Recovery(unittest.TestCase):
    def setUp(self):
        isolate(self, sqlite_only=True)
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = str(Path(folder) / 'database.db')
        keys = {k: secrets.token_hex(32) for k in
                ('SX_ANALYST', 'SX_VIEWER', 'SX_COLLECTOR', 'SX_BACKUP_TOKEN', 'SX_BACKUP_KEY')}
        self.enterContext(patch.dict(os.environ, keys, SX_DB=self.path))
        self.client = create_app().test_client()
        self.headers = {'Authorization': 'Bearer ' + keys['SX_BACKUP_TOKEN'], 'X-Sentinel-Recovery': '1'}
        self.db = self.enterContext(closing(sqlite3.connect(self.path)))

    def backup(self):
        response = self.client.post('/api/recovery/backup', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        return response.data

    def restore(self, data, current):
        return self.client.post('/api/recovery/restore', data=data, content_type='application/octet-stream',
                                headers=self.headers | {'X-Snapshot-Guard': current[:32].hex()})

    def state(self):
        return [self.db.execute(f'SELECT * FROM {name} ORDER BY rowid').fetchall()
                for name in recovery.TABLES]

    def seed(self):
        self.db.executescript("""
            INSERT INTO events VALUES(1,1,0,'failure','192.0.2.1','synthetic',NULL);
            INSERT INTO events VALUES(2,2,1,'port','192.0.2.2',NULL,443);
            INSERT INTO alerts VALUES(1,1,'Repeated failures','Medium','test','Investigating','lab',1);
            INSERT INTO notes VALUES(1,1,1,'investigation');
            INSERT INTO windows_events VALUES(1,'LAB',1,4625,'2025-01-01T00:00:00.000000Z',3,1);
            INSERT INTO rule_settings VALUES(0,'Repeated failures',4,120);
            INSERT INTO findings VALUES(1,0,'Repeated failures','test',1,50,1,'T1110');
            INSERT INTO evidence VALUES(1,1);
            INSERT INTO indicators VALUES(1,1,'ip','192.0.2.2');
            INSERT INTO searches VALUES(1,0,'test','{}');
        """)
        self.device = secrets.token_hex(32)
        self.db.execute('INSERT INTO collectors(hostname,digest) VALUES(?,?)',
                        ('LAB', hashlib.sha256(self.device.encode()).hexdigest()))
        self.db.commit()

    def test_recovery_and_undo(self):
        self.db.execute('PRAGMA journal_mode=WAL')
        self.seed()
        before = self.state()
        data = self.backup()
        for var in ('SX_ANALYST','SX_VIEWER','SX_COLLECTOR','SX_BACKUP_TOKEN','SX_BACKUP_KEY'):
            self.assertFalse(os.environ[var].encode() in data)
        self.assertFalse(self.device.encode() in data)
        with self.db:
            for table in reversed(recovery.TABLES):
                self.db.execute(f'DELETE FROM {table}')
        empty = self.backup()
        self.assertEqual(self.restore(data, empty).status_code, 200)
        self.assertEqual(self.state(), before)
        self.client = create_app().test_client()
        response = self.client.post('/api/telemetry', headers={'Authorization':'Bearer ' + self.device},
                                    json=dict(hostname='LAB', build=22631, health='ok', events=[]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.restore(empty, self.backup()).status_code, 200)
        self.assertFalse(any(self.state()))

    def test_authorization_and_limits(self):
        for operation in ('backup', 'restore'):
            url = '/api/recovery/' + operation
            for role in ('SX_ANALYST','SX_VIEWER','SX_COLLECTOR','SX_BACKUP_KEY'):
                headers = self.headers | {'Authorization':'Bearer ' + os.environ[role]}
                self.assertEqual(self.client.post(url, headers=headers).status_code, 401)
            self.assertEqual(self.client.post(url).status_code, 401)
            self.assertEqual(self.client.post(url, headers={'Authorization':self.headers['Authorization']}).status_code,403)
        self.assertEqual(self.client.post('/api/recovery/backup', headers=self.headers,
                                          base_url='http://example.org').status_code, 403)
        self.assertEqual(self.client.post('/api/recovery/backup', headers=self.headers,
                                          base_url='https://example.org').status_code, 200)
        self.assertEqual(self.client.get('/api/dashboard', headers=self.headers).status_code,401)
        self.assertEqual(self.client.post('/api/recovery/restore', headers=self.headers).status_code,428)
        with patch.object(recovery,'LIMIT',128):
            self.assertEqual(self.restore(bytes(161), bytes(32)).status_code,413)

    def test_corruption_stale_guard_and_transaction_failure(self):
        blank = self.backup()
        self.seed()
        saved = self.backup()
        before = self.state()
        self.assertEqual(self.restore(blank, blank).status_code,409)
        for bad in (saved[1:], saved[:-1], b'not a database'):
            self.assertEqual(self.restore(bad,saved).status_code,422)
        with closing(sqlite3.connect(':memory:')) as other:
            for sql in ('CREATE TABLE extra(value)', 'DELETE FROM events'):
                other.deserialize(saved[32:])
                other.execute(sql)
                other.commit()
                image = other.serialize()
                tag = hmac.digest(bytes.fromhex(os.environ['SX_BACKUP_KEY']), recovery.PREFIX + image,'sha256')
                self.assertEqual(self.restore(tag + image, saved).status_code,422)
        with patch('sentinelx.database.recovery.validate', side_effect=[None, None, sqlite3.OperationalError()]):
            self.assertEqual(self.restore(blank,saved).status_code,503)
        self.assertEqual(self.state(),before)

    def test_uncommitted_writes_excluded(self):
        self.seed()
        self.db.execute('DELETE FROM notes')
        snapshot = self.backup()
        self.db.rollback()
        self.assertEqual(snapshot, self.backup())

    def test_prior_snapshot_without_quality_history(self):
        self.seed()
        self.db.execute('DROP TABLE evaluations')
        prior = recovery.snapshot(self.db, recovery.schema(self.db),
                                  bytes.fromhex(os.environ['SX_BACKUP_KEY']))
        self.client = create_app().test_client()
        response = self.client.post('/api/quality?simulated=1',json={'mode':'builtin'},
            headers={'Authorization':'Bearer '+os.environ['SX_ANALYST']})
        self.assertEqual(response.status_code,201)
        self.assertEqual(self.restore(prior, self.backup()).status_code,200)
        self.assertEqual(self.db.execute('SELECT count(*) FROM evaluations').fetchone()[0],0)
        self.assertIsNotNone(self.db.execute('SELECT id FROM alerts').fetchone())

    def test_signed_phase_seven_migration(self):
        self.seed()
        for table in reversed(recovery.TABLES[len(recovery.PHASE5):]):
            self.db.execute(f'DROP TABLE {table}')
        self.db.execute('DROP INDEX stream_time')
        prior = recovery.snapshot(self.db, recovery.schema(self.db),
                                  bytes.fromhex(os.environ['SX_BACKUP_KEY']))
        self.client = create_app().test_client()
        create_app()
        self.assertEqual(self.restore(prior,self.backup()).status_code,200)
        self.assertEqual(self.db.execute('SELECT count(*) FROM events').fetchone()[0],2)
        self.assertFalse(self.db.execute('SELECT * FROM origins').fetchall())

    def test_phase_two_migration_and_signed_restore(self):
        self.seed()
        with self.db:
            self.db.execute("INSERT INTO case_priority VALUES(1,'P1')")
            self.db.execute("INSERT INTO activity VALUES(1,1,0,'analyst','test',1)")
            self.db.execute("INSERT INTO alerts VALUES(2,1,'Other','Medium','test','Open','',1)")
            self.db.execute("INSERT INTO case_links VALUES(1,2)")
        full = self.backup()
        original = self.state()
        # Recreate the prior schema on the temporary test database.
        for name in reversed(recovery.TABLES[len(recovery.LEGACY):]):
            self.db.execute(f'DROP TABLE {name}')
        self.db.execute('DROP INDEX stream_time')
        old = recovery.snapshot(self.db, recovery.schema(self.db),
                                bytes.fromhex(os.environ['SX_BACKUP_KEY']))
        for _ in range(2):
            self.client = create_app().test_client()
            self.assertEqual(self.state()[:10], original[:10])
        self.assertEqual(self.restore(full, self.backup()).status_code, 200)
        self.assertEqual(self.state(), original)
        self.assertEqual(self.restore(old, self.backup()).status_code, 200)
        self.assertEqual(self.state(), original[:10] + [[] for _ in original[10:]])

    def test_phase_three_and_playbook_recovery(self):
        self.seed()
        with self.db:
            self.db.execute("INSERT INTO case_priority VALUES(1,'P1')")
            self.db.execute("INSERT INTO notifications VALUES(1,1,NULL)")
            self.db.execute("""INSERT INTO playbook_runs VALUES
                (1,1,'triage','test','test',1,NULL,'Pending'),
                (2,1,'triage','test','test',1,2,'Executed')""")
        full = self.backup()
        for table in reversed(recovery.TABLES[len(recovery.PHASE3):]):
            self.db.execute(f'DROP TABLE {table}')
        self.db.execute('DROP INDEX stream_time')
        old = recovery.snapshot(self.db, recovery.schema(self.db),
                                bytes.fromhex(os.environ['SX_BACKUP_KEY']))
        self.client = create_app().test_client()
        self.assertEqual(self.restore(full,self.backup()).status_code,200)
        self.assertEqual(self.db.execute('SELECT state FROM playbook_runs ORDER BY id').fetchall(),
                         [('Expired',), ('Executed',)])
        self.assertEqual(self.db.execute('SELECT count(*) FROM notifications').fetchone()[0],1)
        self.assertEqual(self.restore(old,self.backup()).status_code,200)
        self.assertEqual(self.db.execute('SELECT priority FROM case_priority').fetchone()[0],'P1')
        self.assertFalse(self.db.execute('SELECT * FROM playbook_runs').fetchall())

    def test_approval_cannot_replay_after_restore(self):
        self.seed()
        headers = {'Authorization': 'Bearer ' + os.environ['SX_ANALYST']}
        def submit(**body):
            return self.client.post('/api/playbooks?simulated=0', headers=headers, json=body)

        before = self.backup()
        run = submit(alert=1, playbook='triage').json['id']
        self.assertEqual(submit(run=run, decision='approve').status_code, 200)
        self.assertEqual(self.restore(before, self.backup()).status_code, 200)
        new = submit(alert=1, playbook='escalate').json['id']
        self.assertEqual(submit(run=run, decision='approve').status_code, 404)
        self.assertEqual(self.db.execute('SELECT state FROM playbook_runs WHERE id=?',
                                         (new,)).fetchone()[0], 'Pending')
        self.assertEqual(submit(run=new, decision='approve').status_code, 200)

    def test_signed_phase_four_migration(self):
        self.seed()
        with self.db:
            self.db.execute("INSERT INTO notifications VALUES(1,1,NULL)")
            for table in reversed(recovery.TABLES[len(recovery.PHASE4):]):
                self.db.execute(f'DROP TABLE {table}')
        self.db.execute('DROP INDEX stream_time')
        old = recovery.snapshot(self.db, recovery.schema(self.db),
                                bytes.fromhex(os.environ['SX_BACKUP_KEY']))
        self.client = create_app().test_client()
        with self.db:
            self.db.execute("INSERT INTO deliveries VALUES(1,'Webhook','Queued')")
        full = self.backup()
        self.assertEqual(self.restore(full, full).status_code,200)
        self.assertEqual(self.db.execute('SELECT state FROM deliveries').fetchone()[0],'Skipped')
        self.assertEqual(self.restore(old, self.backup()).status_code,200)
        self.assertEqual(self.db.execute('SELECT alert FROM notifications').fetchone()[0],1)
        self.assertFalse(self.db.execute('SELECT * FROM deliveries').fetchall())
