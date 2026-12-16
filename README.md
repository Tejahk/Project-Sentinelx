# Sentinel X

A single-node mini-SIEM for triaging authentication events and simulated port activity. Flask serves a same-origin dashboard and JSON API. SQLite stores events, alerts and investigation history. No external feeds or network probes run.

## Local setup

Use Python 3.12 on Linux. Generate three separate 64-character random hex tokens with a password manager. Run these commands from the repository root in a private Bash shell and paste each token at its hidden prompt.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
read -rsp 'ANALYST token: ' SX_ANALYST && echo && export SX_ANALYST
read -rsp 'VIEWER token: ' SX_VIEWER && echo && export SX_VIEWER
read -rsp 'COLLECTOR token: ' SX_COLLECTOR && echo && export SX_COLLECTOR
gunicorn --no-control-socket -b 127.0.0.1:8591 'app:create_app()'
```

The app reads the process environment directly. See .env.example for names. Never paste tokens into chat, logs or source files.

Open http://127.0.0.1:8591 in a local browser or over an SSH tunnel. Enter the analyst token. Choose **Load sample logs** once on a fresh database. The 12 synthetic events in static/demo.json produce five alerts. Select an alert, assign an owner, choose Investigating, add a note and save. Repeat with Resolved. Switch to Live events to check isolation. Refresh manually after external submissions. Sign out clears the in-memory token.

## Modules and interview guide

- **app.py** checks distinct bearer tokens and role permissions on the server. Viewers read, collectors ingest and analysts do both plus incident updates. A case starts with each alert. Updating its state and appending a note share one transaction.
- **detection.py** validates exact fields, canonicalizes IPs and lowercases account names. A SQLite write transaction serializes ingestion and correlation so concurrent arrivals cannot both observe the same threshold crossing.
- **schema.sql** links alerts to triggering events and notes to alerts. The timeline index narrows correlation to one source, event kind and five-minute receipt window. Unix seconds come from the server. Historical replay therefore models arrival time.
- **static/ui.js** renders untrusted fields as text and fetches counts, the latest 50 events and the alert queue. Simulated and live streams never correlate. The sender declares which stream to use.
- **test_app.py** uses temporary databases and random credentials to verify permissions, validation, window expiry, isolation, rule results and persistence.

| Rule | Threshold within five minutes | Severity |
|---|---|---|
| Repeated failures | 3 failures for one account | Medium |
| Brute force | 5 failures from one IP | High |
| Suspicious IP | 3 distinct failed accounts from one IP | High |
| Unusual login | 2 successful source IPs for one account | Medium |
| Simulated scan | 5 distinct ports from one IP | Medium |

Rules fire when the threshold is reached. Counts can fall and trigger again. Treat findings as investigation leads.

## API

Send an Authorization header with Bearer followed by the role token. Write JSON with Content-Type application/json. The request limit is 8 KiB.

- POST /api/events accepts one event such as `{"kind":"failure","account":"ava","ip":"192.0.2.9","simulated":true}`. Use success for a successful login. For port events replace account with an integer port from 1 through 65535 and keep simulated true. Only submit authorized authentication logs with simulated false. Returns 201 with event ID and triggered rules.
- GET /api/dashboard?simulated=1 selects sample data. Use 0 for live.
- GET /api/incidents/1 reads a case and its notes. PATCH the same path with `{"owner":"Alex","status":"Resolved","note":"Confirmed training event"}`. Allowed states are Open, Investigating and Resolved.

## Deployment and limits

Run the Gunicorn command above as an unprivileged service behind a rate-limited HTTPS reverse proxy. Keep the upstream private. Inject stable, distinct random tokens via a secret manager, rotate by restarting and keep authorization headers out of logs. Set SX_DB to a file in a private writable persistent directory or persist instance/sentinel.db. Back up SQLite using its backup API and plan retention before ingesting live records.

This MVP targets small trusted teams. Tokens identify roles only, owner names are labels, and notes do not establish personal identity. The alert list is unpaginated. There is no automatic retention or external log collector.
