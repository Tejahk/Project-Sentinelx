"""Operational summaries and case changes, using the caller's transaction."""
import time

from flask import abort, g


def audit(conn, sim, action, aid=None):
    # Authentication identifies a role. The assigned owner is not the actor.
    conn.execute('INSERT INTO activity VALUES(NULL,?,?,?,?,?)',
                 (int(time.time()), sim, g.role, action, aid))


def trend(conn, sim):
    hour = int(time.time()) // 3600
    start = (hour - 23) * 3600
    counts = {r[0]: r[1] for r in conn.execute(
        '''SELECT ts/3600,count(*) FROM events WHERE simulated=? AND ts>=? AND ts<?
           GROUP BY ts/3600''', (sim, start, (hour+1)*3600))}
    return [dict(ts=h*3600, count=counts.get(h, 0)) for h in range(hour-23, hour+1)]


def update(conn, aid, data):
    current = conn.execute('''SELECT e.simulated,a.status,a.owner,
        COALESCE(p.priority,CASE a.severity WHEN 'High' THEN 'P2' ELSE 'P3' END) priority
        FROM alerts a JOIN events e ON e.id=a.event LEFT JOIN case_priority p ON p.alert=a.id
        WHERE a.id=?''', (aid,)).fetchone()
    if not current:
        abort(404)
    sim = current['simulated']
    priority = data.get('priority', current['priority'])
    if priority not in ('P1', 'P2', 'P3', 'P4'):
        abort(400)
    changes = ['Note added']
    if 'links' in data:
        links = data['links']
        if (not isinstance(links, list) or len(links) > 50 or
                any(type(i) is not int or not 0 < i < 2**63 or i == aid for i in links)
                or len(set(links)) != len(links)):
            abort(400)
        old = {item['id'] for item in linked(conn, aid)}
        for i in old ^ set(links):
            pair = (min(i, aid), max(i, aid))
            if i in old:
                conn.execute('DELETE FROM case_links WHERE first_id=? AND second_id=?', pair)
                changes.append(f'Unlinked #{i}')
            else:
                if not conn.execute('''SELECT 1 FROM alerts a JOIN events e ON e.id=a.event
                        WHERE a.id=? AND e.simulated=?''', (i, sim)).fetchone() or len(linked(conn, i)) >= 50:
                    abort(400)
                conn.execute('INSERT INTO case_links VALUES(?,?)', pair)
                changes.append(f'Linked #{i}')
    if current['owner'] != data['owner'].strip():
        changes.append('Assignment changed')
    if priority != current['priority']:
        changes.append(f"{current['priority']} → {priority}")
        conn.execute('INSERT OR REPLACE INTO case_priority VALUES(?,?)', (aid, priority))
    if data['status'] != current['status']:
        changes.append(f"{current['status']} → {data['status']}")
    audit(conn, sim, ' · '.join(changes), aid)


def linked(conn, aid):
    return list(map(dict, conn.execute('''SELECT id,rule,severity,status FROM alerts WHERE id IN
        (SELECT second_id FROM case_links WHERE first_id=? UNION
         SELECT first_id FROM case_links WHERE second_id=?) ORDER BY id''', (aid, aid))))


def related(conn, aid, sim):
    # Compare exact stored identities only, including per-device pseudonyms.
    return list(map(dict, conn.execute('''WITH seed AS (
        SELECT e.id,e.account,e.ip,w.hostname FROM events e LEFT JOIN windows_events w ON w.event=e.id
        WHERE e.id IN (SELECT event FROM evidence WHERE alert=? UNION SELECT event FROM alerts WHERE id=?)
    )
    SELECT e.id,e.ts,e.kind,e.account,e.ip,e.simulated,e.port,w.hostname,w.record_id,w.event_id,w.occurred,w.received,w.logon_type,
           e.account IN (SELECT account FROM seed) AS same_account,
           e.ip IN (SELECT ip FROM seed) AS same_ip,
           w.hostname IN (SELECT hostname FROM seed) AS same_host
    FROM events e LEFT JOIN windows_events w ON w.event=e.id
    WHERE e.simulated=? AND e.id NOT IN (SELECT id FROM seed)
      AND (same_account OR same_ip OR same_host)
    ORDER BY e.id DESC LIMIT 20''', (aid, aid, sim))))
