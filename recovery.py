"""Authenticated snapshots for the dedicated recovery operator."""
from contextlib import closing
import hmac
import os
from pathlib import Path
import re
import sqlite3
import time

from flask import Response, abort, request


# Parent tables first. Never execute SQL from an uploaded database.
LEGACY = ('events', 'alerts', 'notes', 'collectors', 'windows_events',
          'rule_settings', 'findings', 'evidence', 'indicators', 'searches')
PHASE3 = LEGACY + ('case_priority', 'case_links', 'activity')
PHASE4 = PHASE3 + ('playbook_runs', 'notifications')
PHASE5 = PHASE4 + ("incident_clock", "deliveries")
PHASE8 = PHASE5 + ("lab_runs", "origins", "feeds", "revisions")
TABLES = PHASE8 + ("evaluations",)
LIMIT = 16 * 1024 * 1024
PREFIX = b'SentinelX-SQLite-v1\0'


def schema(conn):
    return [tuple(row) for row in conn.execute(
        'SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name')]


def validate(conn, expected):
    if (schema(conn) != expected or conn.execute('PRAGMA integrity_check').fetchone()[0] != 'ok'
            or conn.execute('PRAGMA foreign_key_check').fetchone()):
        abort(422)


def snapshot(conn, expected, key):
    with closing(sqlite3.connect(':memory:')) as copy:
        def limit_size(status, remaining, pages):
            if pages * page_size > LIMIT:
                abort(413)

        if hasattr(conn, 'snapshot_into'):
            copy.executescript(Path(__file__).with_name('schema.sql').read_text())
            conn.snapshot_into(copy, TABLES, LIMIT)
            return snapshot(copy, expected, key)
        page_size = conn.execute('PRAGMA page_size').fetchone()[0]
        conn.backup(copy, pages=128, progress=limit_size)
        validate(copy, expected)
        image = copy.serialize()
        # The online backup already contains committed WAL pages. An in-memory
        # deserialized copy must use rollback journal format (no WAL sidecar).
        if image[18:20] == b'\x02\x02':
            image = image[:18] + b'\x01\x01' + image[20:]
        if len(image) > LIMIT:
            abort(413)
        return hmac.digest(key, PREFIX + image, 'sha256') + image


def recovered_collectors(rows, current_keys, owners):
    for row in rows:
        host, digest = row[:2]
        if host in current_keys and current_keys[host] != digest:
            # A historical heartbeat cannot verify the credential retained here.
            yield (host, current_keys[host], None, 'pending', *row[4:])
        elif owners.get(digest, host) != host:
            abort(409)
        else:
            yield row


def restore(conn, path, expected, key, data, guard):
    tag, image = data[:32], data[32:]
    if not hmac.compare_digest(tag, hmac.digest(key, PREFIX + image, 'sha256')):
        abort(422)
    with closing(sqlite3.connect(':memory:')) as source:
        source.deserialize(image)
        source.execute('PRAGMA trusted_schema=OFF')
        source.execute('PRAGMA query_only=ON')
        # Legacy signed snapshots predate the Phase 8 event-time index.
        layout = schema(source)
        tables, target = TABLES, expected
        for version in (LEGACY, PHASE3, PHASE4, PHASE5, PHASE8):
            previous = [r for r in expected if r[2] in version and (version == PHASE8 or r[1]!='stream_time')]
            if layout == previous:
                tables, target = version, previous
                break
        validate(source, target)
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            # Block writers before comparing the safety copy. A separate reader
            # avoids calling SQLite backup on a connection holding a write lock.
            if hasattr(conn, 'snapshot_into'):
                conn.execute('LOCK TABLE ' + ','.join(TABLES) + ' IN EXCLUSIVE MODE')
                current = snapshot(conn, expected, key)
            else:
                with closing(sqlite3.connect(path)) as reader:
                    current = snapshot(reader, expected, key)
            if not hmac.compare_digest(current[:32].hex(), guard):
                abort(409)
            # Recover evidence without rolling back existing device credentials.
            current_keys = {r[0]: r[1] for r in conn.execute('SELECT hostname,digest FROM collectors')}
            owners = {digest: host for host, digest in current_keys.items()}
            for table in reversed(TABLES):
                conn.execute(f'DELETE FROM {table}')
            for table in tables:
                rows = source.execute(f'SELECT * FROM {table}')
                params = ','.join('?' for _ in rows.description)
                if table == 'collectors':
                    rows = recovered_collectors(rows, current_keys, owners)
                conn.executemany(f'INSERT INTO {table} VALUES({params})', rows)
            conn.execute("UPDATE deliveries SET state='Skipped' WHERE state IN ('Queued','Sending')")
            # A pending approval must never be replayed from a restored snapshot.
            conn.execute("UPDATE playbook_runs SET state='Expired', finished=? WHERE state='Pending'", (int(time.time()),))
            if hasattr(conn, 'reset_identities'):
                conn.reset_identities()
            else:
                validate(conn, expected)


def install(app, db, path, roles):
    token = os.getenv('SX_BACKUP_TOKEN', '')
    secret = os.getenv('SX_BACKUP_KEY', '')
    if not token and not secret:
        return
    if (not all(re.fullmatch('[a-f0-9]{64}', s) for s in (token, secret))
            or len(set([token, secret, *roles.values()])) != len(roles) + 2):
        raise RuntimeError('Configure distinct 64-character lowercase hex recovery credentials')
    key = bytes.fromhex(secret)
    with closing(sqlite3.connect(':memory:')) as reference:
        reference.executescript(Path(__file__).with_name('schema.sql').read_text())
        expected = schema(reference)

    @app.post('/api/recovery/<operation>')
    def recovery(operation):
        if not request.is_secure and not (
                request.remote_addr in ('127.0.0.1', '::1')
                and request.host.split(':')[0] in ('127.0.0.1', 'localhost')):
            abort(403)
        auth = request.headers.get('Authorization', '').encode()
        if not hmac.compare_digest(auth, ('Bearer ' + token).encode()):
            abort(401)
        if request.headers.get('X-Sentinel-Recovery') != '1':
            abort(403)
        try:
            if operation == 'backup':
                if hasattr(db(), 'snapshot_into'):
                    db().execute('BEGIN')
                return Response(snapshot(db(), expected, key), mimetype='application/octet-stream')
            if operation != 'restore':
                abort(404)
            guard = request.headers.get('X-Snapshot-Guard', '')
            if not re.fullmatch('[a-f0-9]{64}', guard):
                abort(428)
            if request.mimetype != 'application/octet-stream':
                abort(415)
            request.max_content_length = LIMIT + 32
            restore(db(), path, expected, key, request.get_data(cache=False), guard)
            return {'restored': True}
        except sqlite3.Error:
            abort(503)
