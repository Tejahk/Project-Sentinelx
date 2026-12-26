"""Keep automated checks off configured services, including production databases."""
import os
import secrets
from unittest.mock import patch


def isolate(test, sqlite_only=False):
    uri = os.getenv('SX_TEST_POSTGRES')
    test.enterContext(patch.dict(os.environ))
    for key in list(os.environ):
        if key.startswith('SX_'):
            del os.environ[key]
    if not uri or sqlite_only:
        return
    # Use a private local test socket and a new, isolated schema per test.
    import psycopg
    from psycopg.conninfo import conninfo_to_dict, make_conninfo
    if not conninfo_to_dict(uri).get('host','').startswith('/'):
        raise RuntimeError('SX_TEST_POSTGRES requires a local Unix socket')
    schema = 'sx_test_' + secrets.token_hex(12)
    conn = test.enterContext(psycopg.connect(uri, autocommit=True))
    conn.execute('CREATE SCHEMA ' + schema)
    test.addCleanup(conn.execute, 'DROP SCHEMA ' + schema + ' CASCADE')
    os.environ['SX_POSTGRES_URL'] = make_conninfo(uri, options='-csearch_path=' + schema)
