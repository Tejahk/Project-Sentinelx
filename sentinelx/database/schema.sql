CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, simulated INTEGER NOT NULL,
 kind TEXT NOT NULL, ip TEXT NOT NULL, account TEXT, port INTEGER
);
CREATE INDEX IF NOT EXISTS timeline ON events(simulated,kind,ts);
CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY, event INTEGER NOT NULL REFERENCES events(id),
 rule TEXT NOT NULL, severity TEXT NOT NULL, reason TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Open', owner TEXT NOT NULL DEFAULT '',
 updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS notes(
 id INTEGER PRIMARY KEY, alert INTEGER NOT NULL REFERENCES alerts(id),
 ts INTEGER NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS history ON notes(alert,id);

CREATE TABLE IF NOT EXISTS collectors(
 hostname TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, seen INTEGER,
 health TEXT NOT NULL DEFAULT 'pending', build INTEGER, accepted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS windows_events(
 event INTEGER PRIMARY KEY REFERENCES events(id),
 hostname TEXT NOT NULL REFERENCES collectors(hostname),
 record_id INTEGER NOT NULL, event_id INTEGER NOT NULL, occurred TEXT NOT NULL,
 logon_type INTEGER NOT NULL, received INTEGER NOT NULL,
 UNIQUE(hostname, record_id, occurred)
);

CREATE TABLE IF NOT EXISTS rule_settings(
 simulated INTEGER NOT NULL, rule TEXT NOT NULL, threshold INTEGER NOT NULL,
 seconds INTEGER NOT NULL, PRIMARY KEY(simulated,rule)
);
CREATE TABLE IF NOT EXISTS findings(
 alert INTEGER PRIMARY KEY REFERENCES alerts(id), simulated INTEGER NOT NULL,
 rule TEXT NOT NULL, subject TEXT NOT NULL, last_ts INTEGER NOT NULL,
 risk INTEGER NOT NULL, hits INTEGER NOT NULL DEFAULT 1, technique TEXT
);
CREATE INDEX IF NOT EXISTS related ON findings(simulated,rule,subject,last_ts);
CREATE TABLE IF NOT EXISTS evidence(
 alert INTEGER NOT NULL REFERENCES alerts(id), event INTEGER NOT NULL REFERENCES events(id),
 PRIMARY KEY(alert,event)
);
CREATE INDEX IF NOT EXISTS linked_event ON evidence(event,alert);
CREATE TABLE IF NOT EXISTS indicators(
 id INTEGER PRIMARY KEY, simulated INTEGER NOT NULL, field TEXT NOT NULL,
 value TEXT NOT NULL, UNIQUE(simulated,field,value)
);
CREATE TABLE IF NOT EXISTS searches(
 id INTEGER PRIMARY KEY, simulated INTEGER NOT NULL, name TEXT NOT NULL,
 filters TEXT NOT NULL, UNIQUE(simulated,name)
);
CREATE INDEX IF NOT EXISTS account_window ON events(simulated,kind,account,ts);
CREATE INDEX IF NOT EXISTS ip_window ON events(simulated,kind,ip,ts);

CREATE TABLE IF NOT EXISTS case_priority(
 alert INTEGER PRIMARY KEY REFERENCES alerts(id), priority TEXT NOT NULL
 CHECK(priority IN ('P1','P2','P3','P4'))
);
CREATE TABLE IF NOT EXISTS case_links(
 first_id INTEGER NOT NULL REFERENCES alerts(id),
 second_id INTEGER NOT NULL REFERENCES alerts(id),
 PRIMARY KEY(first_id,second_id), CHECK(first_id<second_id)
);
CREATE TABLE IF NOT EXISTS activity(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, simulated INTEGER NOT NULL,
 actor TEXT NOT NULL, action TEXT NOT NULL, alert INTEGER REFERENCES alerts(id)
);
CREATE INDEX IF NOT EXISTS activity_source ON activity(simulated,id);

CREATE TABLE IF NOT EXISTS playbook_runs(
 id INTEGER PRIMARY KEY, alert INTEGER NOT NULL REFERENCES alerts(id),
 playbook TEXT NOT NULL, preview TEXT NOT NULL, fingerprint TEXT NOT NULL,
 created INTEGER NOT NULL, finished INTEGER, state TEXT NOT NULL
 CHECK(state IN ('Pending','Executed','Cancelled','Expired'))
);
CREATE TABLE IF NOT EXISTS notifications(
 alert INTEGER PRIMARY KEY REFERENCES alerts(id), created INTEGER NOT NULL,
 acknowledged INTEGER
);

CREATE TABLE IF NOT EXISTS incident_clock(
 alert INTEGER PRIMARY KEY REFERENCES alerts(id), detected INTEGER NOT NULL,
 first_event INTEGER NOT NULL, resolved INTEGER
);
CREATE TABLE IF NOT EXISTS deliveries(
 alert INTEGER NOT NULL REFERENCES notifications(alert), channel TEXT NOT NULL,
 state TEXT NOT NULL, PRIMARY KEY(alert,channel)
);

CREATE TABLE IF NOT EXISTS lab_runs(
 run TEXT PRIMARY KEY, scenario TEXT NOT NULL, started INTEGER NOT NULL,
 event_count INTEGER NOT NULL, reset_at INTEGER, last_event INTEGER, last_alert INTEGER
);
CREATE TABLE IF NOT EXISTS origins(
 event INTEGER PRIMARY KEY REFERENCES events(id), source TEXT NOT NULL,
 sensor TEXT NOT NULL, fingerprint TEXT NOT NULL, received INTEGER NOT NULL,
 http_status INTEGER, run TEXT REFERENCES lab_runs(run),
 UNIQUE(source,sensor,fingerprint)
);
CREATE INDEX IF NOT EXISTS run_events ON origins(run,event);
CREATE TABLE IF NOT EXISTS feeds(
 source TEXT NOT NULL, sensor TEXT NOT NULL, seen INTEGER NOT NULL,
 accepted INTEGER NOT NULL, duplicates INTEGER NOT NULL, rejected INTEGER NOT NULL,
 PRIMARY KEY(source,sensor)
);
CREATE TABLE IF NOT EXISTS revisions(
 simulated INTEGER NOT NULL, name TEXT NOT NULL, version INTEGER NOT NULL,
 definition TEXT NOT NULL, changed INTEGER NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(simulated,name,version)
);
CREATE INDEX IF NOT EXISTS stream_time ON events(simulated,ts,id);

CREATE TABLE IF NOT EXISTS evaluations(
 id INTEGER PRIMARY KEY, created INTEGER NOT NULL, actor TEXT NOT NULL,
 title TEXT NOT NULL, result TEXT NOT NULL
);
