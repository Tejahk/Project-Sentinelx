"""Operator-provisioned accounts and bounded, worker-local bearer sessions."""
from collections import OrderedDict, deque
import getpass
import hashlib
import json
import os
import re
import secrets
import threading
import time

from flask import abort, g, request
from werkzeug.security import check_password_hash, generate_password_hash


def users():
    data = json.loads(os.getenv('SX_USERS') or '{}')
    if not isinstance(data, dict) or len(data) > 100:
        raise RuntimeError('Invalid SX_USERS')
    for name, user in data.items():
        if (not re.fullmatch('[a-z][a-z0-9._-]{0,31}', name)
                or not isinstance(user, dict) or user.get('role') not in ('admin','analyst','viewer')
                or not re.fullmatch(r'scrypt:32768:8:1\$[A-Za-z0-9]{16}\$[a-f0-9]{128}', user.get('hash',''))):
            raise RuntimeError('Invalid account configuration')
    if data and not any(u['role'] == 'admin' for u in data.values()):
        raise RuntimeError('SX_USERS requires an admin')
    return data


def digest(token):
    return hashlib.sha256(token).digest()


class Access:
    def __init__(self):
        self.users = users()
        self.named_only = os.getenv('SX_NAMED_ONLY') == '1'
        if self.named_only and not self.users:
            raise RuntimeError('Configure SX_USERS first')
        self.sessions = {}
        self.buckets = OrderedDict()
        self.lock = threading.Lock()

    def limit(self, key, maximum):
        now = time.monotonic()
        with self.lock:
            bucket = self.buckets.setdefault(key, deque())
            self.buckets.move_to_end(key)
            if len(self.buckets) > 2048:
                self.buckets.popitem(last=False)
            while bucket and bucket[0] <= now - 60:
                bucket.popleft()
            if len(bucket) >= maximum:
                abort(429)
            bucket.append(now)

    def login(self, data):
        if not self.users:
            abort(403)
        self.limit(('login', request.remote_addr), 8)
        self.limit('global-login', 40)
        name, password = data.get('username'), data.get('password')
        if (not isinstance(name, str) or not isinstance(password, str) or len(password) > 256
                or any(0xD800 <= ord(c) <= 0xDFFF for c in password)):
            abort(401)
        user = self.users.get(name)
        # Spend the same scrypt work on unknown accounts.
        valid = check_password_hash((user or next(iter(self.users.values())))['hash'], password)
        if not valid or not user:
            abort(401)
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions = {k:v for k,v in self.sessions.items() if v[1] > now}
            # Bound each account independently so reloads cannot lock out other users.
            own = [key for key, session in self.sessions.items() if session[0] == name]
            if len(own) >= 5:
                del self.sessions[own[0]]
            self.sessions[digest(token.encode())] = (name, now + 3600)
        return dict(token=token, expires_in=3600)

    def identify(self, header):
        g.session_id = digest(header[7:]) if header.startswith(b'Bearer ') else None
        with self.lock:
            session = self.sessions.get(g.session_id)
            if session and session[1] > time.monotonic():
                g.username = session[0]
                g.role = self.users[g.username]['role']
            elif self.named_only and g.role in ('analyst','viewer'):
                g.role = None
        if not g.role:
            self.limit(('invalid',request.remote_addr), 30)
            abort(401)
        if request.endpoint != 'logout':
            self.limit(('api', g.role, g.get('username')), 300)

    def revoke(self, name=None):
        with self.lock:
            for key, session in list(self.sessions.items()):
                if (name is None and key == g.session_id) or session[0] == name:
                    del self.sessions[key]


if __name__ == '__main__':
    password = getpass.getpass('New password (14–256 characters): ')
    if not 14 <= len(password) <= 256 or password != getpass.getpass('Confirm password: '):
        raise SystemExit('Length or confirmation failed')
    print(generate_password_hash(password, method='scrypt:32768:8:1'))
