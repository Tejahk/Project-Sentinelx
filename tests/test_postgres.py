"""Synthetic startup failures only. PostgreSQL remains an optional dependency."""
import importlib.util
import secrets
import sqlite3
import traceback
import unittest
from unittest.mock import patch


@unittest.skipUnless(importlib.util.find_spec('psycopg'), 'Optional PostgreSQL driver')
class Startup(unittest.TestCase):
    def setUp(self):
        from sentinelx.database import postgres
        self.pg = postgres
        self.connect = self.enterContext(patch('sentinelx.database.postgres.psycopg.connect'))
        self.sleep = self.enterContext(patch('sentinelx.database.postgres.time.sleep'))
        self.secret = secrets.token_hex(24)
        self.url = f'postgresql://operator:{self.secret}@test.invalid/db?sslmode=require&channel_binding=require'

    def test_redacted_failures(self):
        for message, code in [('password authentication failed', 'PG_AUTH'),
                              ('failed to resolve host', 'PG_DNS'),
                              ('server certificate does not match host name', 'PG_TLS'),
                              ('connection timeout expired', 'PG_TIMEOUT'),
                              ('network is unreachable', 'PG_NETWORK'),
                              ('unrecognized failure', 'PG_CONNECT')]:
            self.connect.reset_mock()
            self.connect.side_effect = self.pg.psycopg.OperationalError(message + ' ' + self.url)
            try:
                self.pg.Database(self.url, startup=True)
            except sqlite3.OperationalError as error:
                self.assertFalse(self.secret in traceback.format_exc())
                self.assertEqual(str(error), f'PostgreSQL connection failed [{code}]')
                self.assertIsNone(error.__context__)
            else:
                self.fail('Expected startup to fail')
            self.assertEqual(self.connect.call_count, 2 if code == 'PG_TIMEOUT' else 1)

    def test_cold_start_keeps_tls(self):
        self.connect.side_effect = [self.pg.psycopg.errors.CannotConnectNow(), object()]
        self.pg.Database(self.url, startup=True)
        self.sleep.assert_called_once_with(1)
        self.assertEqual(self.connect.call_count, 2)
        for call in self.connect.call_args_list:
            config = call.kwargs
            self.assertEqual(config['sslmode'], 'verify-full')
            self.assertEqual(config['sslrootcert'], 'system')
            self.assertEqual(config['channel_binding'], 'require')
            self.assertEqual(config['connect_timeout'], '12')

    def test_timeout_budget_and_explicit_settings(self):
        self.connect.side_effect = self.pg.psycopg.errors.ConnectionTimeout()
        with patch('sentinelx.database.postgres.time.monotonic', side_effect=[0,12]):
            with self.assertRaisesRegex(sqlite3.OperationalError, 'PG_TIMEOUT'):
                self.pg.Database(self.url+'&connect_timeout=15', startup=True)
        self.assertEqual(self.connect.call_args.kwargs['connect_timeout'], '15')
        self.assertEqual(self.connect.call_count, 1)
        self.sleep.assert_not_called()

    def test_malformed_config(self):
        with self.assertRaisesRegex(sqlite3.OperationalError, 'PG_CONFIG'):
            self.pg.Database('invalid-option=' + self.secret, startup=True)
        self.assertFalse(self.connect.called)

    def test_runtime_never_retries_or_downgrades_remote_tls(self):
        self.connect.side_effect = TimeoutError()
        with self.assertRaisesRegex(sqlite3.OperationalError, 'PG_TIMEOUT'):
            self.pg.Database('host=/tmp,test.invalid sslmode=disable')
        self.assertEqual(self.connect.call_count, 1)
        self.assertEqual(self.connect.call_args.kwargs['sslmode'], 'verify-full')
        self.sleep.assert_not_called()
