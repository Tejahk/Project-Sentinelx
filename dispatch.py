"""At-most-once notifications for new live high-severity incidents."""
from email.message import EmailMessage
import http.client
import sqlite3
import json
import os
import smtplib
import ssl
import threading
from urllib.parse import urlsplit


def channels():
    if os.getenv('SX_WEBHOOK_URL'):
        yield 'Webhook'
    if all(os.getenv('SX_SMTP_' + k) for k in ('HOST', 'FROM', 'TO')):
        yield 'Email'


def enqueue(db, aid):
    for channel in channels():
        db.execute("INSERT INTO deliveries VALUES(?,?,'Queued') ON CONFLICT DO NOTHING",
                   (aid, channel))


def webhook(text):
    url = urlsplit(os.environ['SX_WEBHOOK_URL'])
    if url.scheme != 'https' or not url.hostname or url.username or url.fragment:
        raise ValueError
    conn = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=5)
    try:
        path = (url.path or '/') + ('?' + url.query if url.query else '')
        headers = {'Content-Type':'application/json'}
        if os.getenv('SX_WEBHOOK_TOKEN'):
            headers['Authorization'] = 'Bearer ' + os.environ['SX_WEBHOOK_TOKEN']
        conn.request('POST', path, json.dumps({'text':text}), headers)
        if not 200 <= conn.getresponse().status < 300:
            raise ValueError
    finally:
        conn.close()


def test_webhook():
    try:
        webhook('TEST · Sentinel X notification check. No incident or action required.')
        return True
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        return False


def send(channel, aid):
    # No rule, endpoint identifiers, analyst text or telemetry leave the server.
    text = f'Sentinel X · Live high-severity incident #{aid}. Review in the SOC console.'
    if channel == 'Webhook':
        webhook(text)
    elif channel == 'Email':
        msg = EmailMessage()
        msg['Subject'] = text
        msg['From'], msg['To'] = os.environ['SX_SMTP_FROM'], os.environ['SX_SMTP_TO']
        msg.set_content(text)
        with smtplib.SMTP_SSL(os.environ['SX_SMTP_HOST'], int(os.getenv('SX_SMTP_PORT','465')),
                              context=ssl.create_default_context(), timeout=5) as smtp:
            if os.getenv('SX_SMTP_USER'):
                smtp.login(os.environ['SX_SMTP_USER'], os.environ['SX_SMTP_PASSWORD'])
            smtp.send_message(msg)
    else:
        raise ValueError


def drain(db):
    while True:
        with db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute("""SELECT d.alert,d.channel FROM deliveries d
                JOIN alerts a ON a.id=d.alert JOIN events e ON e.id=a.event
                WHERE d.state='Queued' AND e.simulated=0 ORDER BY d.alert LIMIT 1""").fetchone()
            if not row:
                return
            pair = row['alert'], row['channel']
            db.execute("UPDATE deliveries SET state='Sending' WHERE alert=? AND channel=?", pair)
        try:
            send(channel=row["channel"], aid=row["alert"])
            state = 'Sent'
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            state = 'Failed'
        with db:
            db.execute("UPDATE deliveries SET state=? WHERE alert=? AND channel=? AND state='Sending'",
                       (state, *pair))


def install(app, db):
    if not list(channels()):
        return
    from flask import request
    lock = threading.Lock()
    pending = threading.Event()

    def worker():
        try:
            while pending.is_set():
                pending.clear()
                with app.app_context():
                    drain(db())
        except sqlite3.Error:
            app.logger.warning('Notification queue unavailable')
        finally:
            lock.release()
            if pending.is_set():
                wake()

    def wake():
        if lock.acquire(False):
            threading.Thread(target=worker, daemon=True).start()

    @app.after_request
    def schedule(response):
        if request.endpoint in ('windows','submit','batch') and response.status_code < 300:
            pending.set()
            wake()
        return response
