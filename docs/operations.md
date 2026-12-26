# Sentinel X · Operations guide

[Portfolio](../README.md) · [Isolated demo](demo.md) · [Engineering notes](engineering.md)

[Local setup](#local-setup) · [Deployment and accounts](#deployment-and-accounts) · [Neon diagnostics](#neon-startup-diagnostics-on-render) · [Notifications](#operations-and-notifications) · [Providers](#optional-integrations) · [Windows](#windows-live-telemetry) · [Recovery](#backup-and-restore)

Run commands from the repository root. Examples use a reserved host and an example device. Replace them only with an authorized HTTPS origin and enrolled hostname. For a portfolio review use the isolated demo instead of connecting a device.

A single-node mini-SIEM for triaging Windows, Linux, syslog, web and structured security events. Flask serves a same-origin dashboard and JSON API. SQLite or optional PostgreSQL stores events, alerts and investigation history. An optional Windows collector forwards authorized logons. No network probes run.

## SOC workspace

[Command center](screenshots/phase7/after-desktop.png) · [Mobile](screenshots/phase7/after-mobile.png) · [Investigation](screenshots/phase7/after-incident.png) — screenshots use isolated simulation data.

Choose Live or Simulated in the command center. ThreatGraph displays up to 16 matching events from the latest 50 in that stream. Lines connect each event to its recorded source, account, endpoint when present, and incidents where it triggered detection or appears as evidence. Position and distance carry no geographic, routing or causal meaning. An absent link may simply fall outside the window.

- Select a node or press Enter to inspect evidence. Drag the background to pan, zoom with +/− or Shift + wheel, and use the crosshair to reset. Filter by incident severity or unlinked events. Use Threat Hunting for older records.
- While visible, the command center polls every 10 seconds. Metrics cover the selected stream. Sparklines group events by event hour and incidents by detection hour for their current status over 24 hourly buckets. Collector health appears only for live data.
- Open an investigation to review the queue, update the incident and inspect its timeline. Analysts and admins can explicitly request Copilot guidance. The existing provider privacy controls and labelled local fallback apply.

## Sources, rule builder and lab

| Workspace | Desktop | Mobile |
| --- | --- | --- |
| Log sources | [Registry](screenshots/phase8/sources.png) | [Registry](screenshots/phase8/sources-mobile.png) |
| Rule builder | [Definition and preview](screenshots/phase8/builder.png) | [Definition and preview](screenshots/phase8/builder-mobile.png) |
| Simulation lab | [Library and results](screenshots/phase8/lab.png) | [Library and results](screenshots/phase8/lab-mobile.png) |

Screenshots use synthetic fixtures in a disposable local database. The importer tests exercise the live ingestion path locally. Use the **Simulation lab** for training on a hosted instance.

### Connect authorized log files

Keep the Windows collector and its existing enrollment unchanged. For Linux, copy `collectors/log_shipper.py` and `collectors/collector.py` together onto an authorized machine with Python 3.12. Run with least-privilege read access to stable files. Use a private shell or inject secrets with a protected service environment. The existing `SX_COLLECTOR` bearer is a privileged shared ingestion token. Restrict it to trusted shippers. Create a separate random 64-hex-character `SX_MASK_KEY` in your secret manager for local pseudonymization. Keep it stable and local. Changing it breaks historical correlation and replay detection.

```bash
read -rsp 'Collector bearer: ' SX_COLLECTOR && echo && export SX_COLLECTOR
read -rsp 'Local masking key: ' SX_MASK_KEY && echo && export SX_MASK_KEY
origin=https://soc.example.org
python3 log_shipper.py "$origin" linux auth-01 /private/auth.log --year 2026
python3 log_shipper.py "$origin" syslog os-01 /private/syslog --year 2026
python3 log_shipper.py "$origin" apache http-01 /private/apache-access.log
python3 log_shipper.py "$origin" nginx edge-01 /private/nginx-access.log
python3 log_shipper.py "$origin" json service-01 /private/events.jsonl
unset SX_COLLECTOR SX_MASK_KEY
```

Choose the applicable command, replace the file path and year, and use an approved non-personal sensor alias matching `[a-z][a-z0-9-]{0,30}`. These commands ingest **live records** and may generate real notifications. Verify HTTPS origin and trusted proxy configuration before use. Each invocation reads a UTF-8 file once. It retries transient failures, reports counts only and skips malformed or unsupported lines. Replaying an unchanged file is safe. Identity is scoped to source and sensor and uses a keyed digest of byte offset and line, plus the supplied year for classic syslog timestamps. IPv4-mapped IPv6 addresses use the IPv4 pseudonym. If you tested the initial PR build, do not replay those files against the revised importer without checking for changed identities. Rotation, reformatting or changed keys can defeat deduplication. Use stable, nonoverlapping exports. This importer does not tail files.

- Linux accepts OpenSSH password/public-key failure and success lines and sudo denial indicators. Syslog accepts generic messages and sudo warnings. Use RFC 3339 timestamps with offsets or classic English month/day/time in UTC with an explicit year. Split classic files at year boundaries. No general RFC 5424 decoder is included.
- Apache and Nginx accept common/combined access lines with explicit UTC offsets. Only the HTTP status and event class survive parsing. Sensitive path indicators are heuristic signals. A match does not prove compromise.
- JSON Lines uses one object per line. Supply Unix seconds `ts`, an IP string `ip`, and `kind` from `failure`, `success`, `system`, `privilege`, `web` or `web_probe`. Authentication requires `account`. Web events require numeric `http_status`. Avoid personal data in sensor names and rule labels.

The shipper masks accounts and IPs with domain-separated HMAC-SHA256. Local system messages use a masked originating host as the source identifier. Raw messages, URL paths, queries and user agents remain on the sender. The transport reuses the Windows HTTPS client with certificate and hostname checks. For another authorized producer, follow `log_shipper.mask` and send `POST /api/ingest` with the collector bearer and JSON containing `source`, `sensor`, `rejected` (local skip count) and `events`. Each event must have exactly these fields.

| Field | Wire format |
| --- | --- |
| id | 64 lowercase hexadecimal digest characters |
| ts | Positive integer Unix seconds, at most 60 seconds ahead |
| kind | Source-specific class from the list above |
| ip | Masked identifier, fd00 followed by seven groups of four lowercase hex digits |
| account | u- followed by 32 lowercase hex digits, or null when absent |
| http_status | 100–599 for web events, otherwise null |

Limits are 16 records and 8 KiB per request, 60 requests per minute per worker across masked feeds and 100 source/sensor pairs. Send no query parameters. The endpoint rejects stream selectors. An exact replay increments the duplicate count. Reusing an ID with different normalized evidence returns HTTP 409. Invalid or conflicting batches roll back atomically. Empty batches report contact. File status describes last receipt, not continuous availability. Check **Live events → Log sources**, then select a sensor to hunt. Event stream, hunting and ThreatGraph support source filters. ThreatGraph filters within its 50 latest records and displays up to 16 events and 24 linked incidents, prioritizing high severity. Select an event for the full list of case links. Use hunting for older data.

### Rules and simulations

All ingestion routes share `detection.store_event`. The event projection includes event time, receipt time, stream, type, source, hostname or sensor, account, source identifier and optional Windows or HTTP evidence. Older API events use source `legacy`. Existing Windows events use `windows`. Rule previews are read-only. Matching uses typed comparisons on fixed fields with AND/OR across up to four groups of four conditions. Missing values never match. The correlation key is account, IP identifier, hostname or source. The builder never executes rule text.

1. Choose a stream and open **Rule builder**. Select **New draft**, choose conditions and set window (1–86400 seconds), threshold (1–50), severity, fixed custom risk (1–100) and an allowed ATT&CK technique.
2. **Preview matches** shows qualifying windows and the latest evidence among up to 500 recent events. Each qualifying event is a hit. Open incidents consolidate repeated hits. During ingestion only the newest 500 records in the applicable event-time window are considered. Late records do not replay later detections. High-volume windows can undercount. Use ordered inputs.
3. Save or disable a rule by creating a revision. Each stream supports 20 named definitions. The latest 100 versions per rule are shown. Loading history or validated JSON creates a draft. Review before saving. Exports can contain local identifiers, so store them privately. Names are immutable and concurrent stale edits are rejected.
4. Viewers can read definitions and results. Analysts can preview and run scenarios. Custom rule saves require a named admin or the legacy shared analyst token when enabled. Use named-only mode for strict admin-only editing. Only named admins can reset a lab run.
5. Select **Simulated events → Simulation lab**. Compare expected defaults with observed results, open ThreatGraph or a case and use the existing opt-in Copilot and dry-run SOAR workflow. The lab creates synthetic records locally, with a distinct correlation scope for every run. No shell commands, endpoint actions or outbound incident deliveries run. Configured thresholds may change results. Explicit AI requests retain provider privacy controls.
6. Up to 25 active runs are allowed. Reset deletes that run's events, cases, notes and approvals. Unlink any external cases first. Audit entries and retired IDs remain. A reset is irreversible without a backup.

### Detection quality

Select **Simulated → Detection quality**. Analysts and admins can run evaluations and export PDF or CSV. Viewers can inspect saved results. Runs and exports are audited and each operation is limited to 20 requests per minute.

1. Choose **Built-in targets** and run an evaluation. Lab v1 scores the designated rule for each of seven scenarios using current simulation thresholds and windows. Each scenario has two threats (2 and 120 seconds between events) and two benign controls (a single observation and a scenario-specific activity). Labels are fixed before detection. An approved audit can look like a real probe.
2. Select **Show failures only**. Compare matching volume, correlation key and window against the expected label. A sequence counts once if its target fires at least once. The confusion matrix pools sequences across the selected targets.
3. To test a saved simulation rule, choose its name, dataset and candidate revision. Optionally select an earlier version of the same rule. Both use the builder preview logic on identical inputs, including disabled rules. Each newly incorrect decision raises a regression warning even if another decision improved. No revision is activated or changed.
4. Inspect **MITRE ATT&CK**. Mapped counts candidate rules by declared technique. Tested counts threat sequences by scenario technique. Detected counts successful threat predictions. A mapping alone provides no test evidence.
5. Use **History** to reopen the latest 25 evaluations across users. Export before older results expire. CSV ratios are fractions. Precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is 2TP/(2TP+FP+FN) and false-positive rate is FP/(FP+TN). Undefined ratios display as N/A.

Each run uses a disposable SQLite database even on PostgreSQL deployments. Only simulation settings and requested revisions are read for replay. The fixed lab generator produces 28 sequences for built-ins or four for one custom rule. No uploaded data, telemetry, incidents, notifications or provider calls participate. Rules requiring other sources may match nothing. These small controlled tests measure fixture behavior and cannot estimate production accuracy.

The authenticated API requires `simulated=1`. GET `/api/quality` lists choices and history. POST to the same route with `{"mode":"builtin"}` or `{"mode":"custom","name":"Retries","version":2,"baseline":1,"scenario":"Brute force"}` (use a saved name and versions, or null for baseline). GET `/api/quality/<id>` returns results. POST `/api/quality/<id>/report?simulated=1&format=pdf` exports them. Use `csv` for machine-readable output.

### Upgrade and verification

No additional server secrets or runtime dependencies are required. Before upgrading, pause writers, download and verify an encrypted recovery file and preserve all existing Render secrets and database settings. Build with `pip install -r requirements-postgres.txt` for Neon or `pip install -r requirements.txt` for private persistent SQLite. Keep the existing one-worker start command. Preserve SX_ANALYST, SX_VIEWER, SX_COLLECTOR, SX_POSTGRES_URL, account settings, recovery keys and any configured integrations. Confirm the trusted proxy forwards HTTPS, and avoid logging request bodies or credentials.

```bash
gunicorn --no-control-socket --workers 1 --bind 0.0.0.0:$PORT 'app:create_app()'
```

Startup adds origins, feeds, revisions, lab_runs and indexes idempotently. Allow time for the event-time index on large databases. Use the existing verified TLS PostgreSQL configuration on Render Free. The free local filesystem is ephemeral. Confirm sign-in, both streams, source inventory and an isolated simulation before resuming writers. Verify backup size against the existing 16 MiB limit. For rollback, restore the pre-upgrade snapshot into a clean database running the prior release before switching back. Older code does not understand the new snapshot layout.

Run `python -m unittest` for SQLite. With the PostgreSQL driver installed and a disposable local PostgreSQL socket, set `SX_TEST_POSTGRES='host=/path/to/socket dbname=postgres'` and rerun the same command. Tests create temporary schemas. SQLite file-format tests always run on SQLite. Optional browser checks require the project virtualenv at `.venv`, Playwright Python, OpenSSL and Chromium at `/usr/bin/chromium`. Run `python tests/browser/browser_phase8.py` from the repository root. Use `--capture` to update screenshots. The test creates an isolated HTTPS server and test-only certificate on localhost port 8598.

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

Open http://127.0.0.1:8591 in a local browser or over an SSH tunnel. Enter the analyst token. Choose **Load sample logs** once on a fresh database. The 12 synthetic events in static/data/demo.json produce five alerts. Open **Incidents**, select an alert, assign an owner, choose Investigating, add a note and save. Repeat with Resolved. Switch to Live events to check isolation. Live events refresh every 10 seconds while visible. Sign out clears the in-memory token.

## Analyst workspace

The source selector applies across the workspace. The sidebar remembers only the collapse preference. Command center shows the selected stream’s counts, hourly event volume and severity distribution. Event stream refreshes the latest 25 results every 10 seconds while visible. Pause to inspect a page. Paging forward pauses updates, and Resume returns to the latest matches. Pausing the display does not stop ingestion.

In Incidents, review the expandable evidence and notes, then pivot from the related activity panel to Threat Hunting. Related records share a stored host, account or IP and are limited to the latest 20 in the same stream. Analysts can assign P1 (highest) to P4, link up to 50 other alerts in the same stream, and download a JSON report. Protect reports as sensitive files containing notes and evidence. Existing clients may omit priority and links on updates.

System health shows Windows heartbeat and ingestion health in the live stream. Activity audit lists the last 200 recorded changes and report exports by stream. Shared tokens identify roles only. This is an operational history in the database and is replaced during recovery.

## Deployment and accounts

1. Before any Render change, pause writers, let notification delivery finish and download a verified encrypted backup at `/assets/recovery.html`. Keep the signing key, recovery token, role tokens, provider settings and backup password. Render Free local files can disappear on restart or redeploy.
2. Keep **SQLite** with `pip install -r requirements.txt` and an existing private `SX_DB`. For **PostgreSQL**, use `pip install -r requirements-postgres.txt` and set secret `SX_POSTGRES_URL` to a dedicated database URL. Use a direct connection with a trusted certificate and a database owner limited to that database. Remote connections require TLS with hostname verification. Leave the URL unset for SQLite. Switching backends creates missing tables without copying data.
3. After approval start one worker with `gunicorn --no-control-socket --workers 1 --bind 0.0.0.0:$PORT 'app:create_app()'`. Use Python 3.12. Require HTTPS at the trusted proxy. Ensure Gunicorn recognizes forwarded HTTPS only from that proxy. Never expose the upstream directly. Startup adds missing tables. To migrate backends or recover an empty instance, take a safety backup on the destination and restore the source file using the recovery procedure below. Check both streams, roles, registrations, counts and heartbeat before resuming ingestion. For rollback to Phase 4, restore the pre-upgrade backup on a fresh Phase 4 SQLite instance with the original key.
4. Keep all three original role tokens configured. To add individual accounts, run `python -m sentinelx.auth.accounts` locally for each account and enter an independent strong password at the hidden prompts. Save only the generated scrypt hashes in the secret `SX_USERS` JSON object. Replace both placeholders with distinct hashes. Do not commit the object.

```json
{"lead":{"role":"admin","hash":"<hash>"},"alex":{"role":"analyst","hash":"<hash>"},"review":{"role":"viewer","hash":"<hash>"}}
```

Use lowercase usernames (1–32 characters, starting with a letter). Include at least one admin. Edit the secret and restart to add, rotate or remove accounts. Keep it separately backed up. Accounts and session tokens are excluded from snapshots. Test sign-in, then set `SX_NAMED_ONLY=1` to disable shared analyst and viewer access. Leaving it off preserves the original analyst token's rule editing and registration privileges. Collector and recovery credentials remain separate. Existing devices keep using their device secrets. For new registrations in named-only mode, supply a short-lived admin session token at the collector’s analyst token prompt. Never enter an account password there.

| Named role | Permissions |
|---|---|
| Viewer | Read dashboard, health, audit, investigations and hunt events |
| Analyst | Viewer plus ingest, assign cases to analysts/admins, edit incidents, export reports, manage indicators/searches and run response workflows |
| Admin | Analyst plus rule changes, collector registration and session revocation in System health |

`POST /api/login` accepts JSON with `username` and `password`. Use the returned bearer token in memory. `POST /api/logout` revokes it. Named sessions expire after one hour or worker restart. A sixth login replaces the oldest session for that account. Authenticated logout remains available when rate limited. Login is limited to 8 attempts per peer and 40 total per minute. Authenticated APIs allow 300 requests per principal per minute, device ingestion 180 per device. Limits and sessions are process-local. Retain edge throttling, especially behind shared proxies.

### Neon startup diagnostics on Render

Build with `pip install -r requirements-postgres.txt`. Keep the direct Neon connection string only in the Render secret `SX_POSTGRES_URL`. Use the hostname from the Neon dashboard and retain channel binding settings. Remote connections enforce `verify-full` and default to system CA roots. Never disable certificate verification.

For sleeping compute, the default connection timeout is 12 seconds per address. An explicit `connect_timeout` takes precedence. At startup only, a timeout or server-starting error within the first six seconds gets one retry after one second, before any SQL runs. DNS and multiple addresses can extend total startup time beyond a single timeout.

In Render logs look for `PostgreSQL connection failed [PG_…]`. Share only the bracketed code. Never share connection URLs, credentials or full logs.

| Code | Check |
|---|---|
| PG_TLS | Certificate chain, trusted CA and original hostname |
| PG_AUTH | Neon role, password encoding, access policy and channel binding |
| PG_DNS / PG_NETWORK | Endpoint spelling, resolver, routing and port |
| PG_TIMEOUT / PG_STARTING | Compute state and explicit timeout. Remove an overly short timeout to use the default |
| PG_CONFIG / PG_DATABASE | Connection string syntax, supported options and database name |
| PG_CONNECT | Other driver failure. Check Neon service status and project availability |

### Operations and notifications

- Command center separates streams. MTTD averages first matched evidence to server detection. MTTR averages detection to resolution for currently resolved cases. Reopening resets resolution time. Negative intervals from clock skew are excluded. Trends use 24 hourly detection buckets. Pre-upgrade cases lack reliable clocks and stay outside timing metrics and SLA. Severity includes historical cases.
- Resolution targets from detection are P1 1h, P2 4h, P3 24h and P4 72h. Escalation selects P1 and Investigating. Save with owner and note to record it. Filter and sort the timeline or expand a technique in ATT&CK. Health displays collector heartbeats, database connectivity, local configuration and last observed provider outcomes without polling external services.
- Analysts and admins can export a case via `POST /api/incidents/<id>/report?format=pdf` or `?format=csv`. Both include notes, evidence references and the latest 200 prior case actions. The PDF adds UTC lifecycle and SLA details, ATT&CK classification when mapped, and a report ID recorded in the activity log. Every page labels the stream. Treat exports as confidential. Analyst names and free-text notes are included, so keep sensitive identifiers out of notes. Use CSV for Unicode beyond the PDF character set.
- PDF export never calls an external service. Successful Copilot guidance requested for the same incident, stream and unchanged evidence can appear separately as unverified advice. This cache holds up to 128 entries per worker for up to 15 minutes from the provider check. Restarting the worker clears it.
- Simulation previews show a [one-page open incident](reports/short.pdf) and a [four-page resolved incident](reports/large.pdf). The PDF embeds subsets of ReportLab’s bundled [Bitstream Vera fonts](reports/bitstream-vera-license.txt).
- For new **live High** incidents only, set an operator-controlled `SX_WEBHOOK_URL` (HTTPS, JSON text field, optional `SX_WEBHOOK_TOKEN` bearer) or `SX_SMTP_HOST`, `SX_SMTP_FROM`, `SX_SMTP_TO` with implicit TLS on `SX_SMTP_PORT` (default 465). Set `SX_SMTP_USER` and `SX_SMTP_PASSWORD` together if needed. Prefer HTTPS on Render Free where SMTP ports may be blocked. Only the incident number and a fixed high-severity notice leave the server. No simulated notifications go out. Each incident/channel is claimed once. A background worker drains queued rows on successful ingestion. Failures or interrupted sends require operator follow-up in System health. Restore skips unfinished deliveries to avoid replay.
- Run `python -m unittest` for SQLite. For optional PostgreSQL regression tests install the PostgreSQL requirements and set `SX_TEST_POSTGRES` to a disposable local socket DSN such as `host=/var/run/postgresql dbname=sx_test`. Run `python -m unittest tests.test_app tests.test_telemetry tests.test_response tests.test_operations`. Each test creates and removes its own schema.

## Optional integrations

The existing build and start commands apply. Back up SQLite before updating. Configure optional credentials only in the server secret manager or Render Environment. Leave unused keys unset. Changing Render settings can replace the free instance and its local SQLite file.

| Server variable | Enables |
|---|---|
| `SX_GEMINI_KEY` | Optional server-side Google AI Studio API key |
| `SX_GEMINI_MODEL` | Required with the Gemini key. Use the model ID with or without the `models/` prefix. |
| `SX_OPENAI_KEY` | Optional OpenAI guidance via Chat Completions with gpt-4o-mini |
| `SX_VT_KEY` | VirusTotal v3 IP analysis statistics |
| `SX_ABUSEIPDB_KEY` | AbuseIPDB v2 confidence and 90-day report count |

**Gemini setup.** In [AI Studio](https://aistudio.google.com/rate-limit), select your free-tier project and check its available quota. Choose a text model supporting JSON output and confirm [free-tier pricing](https://ai.google.dev/gemini-api/docs/pricing). In Render → Environment, set `SX_GEMINI_KEY` as a secret and `SX_GEMINI_MODEL` to that exact model ID. Keep keys out of the browser and repository. After restart, select an incident and request AI guidance. The heading identifies the responding provider.

A configured Gemini key takes precedence over OpenAI. No model is assumed. Missing or invalid model settings, quota limits and provider failures retain local analysis without forwarding the request to another provider. Unset the Gemini key to use configured OpenAI guidance.

**AI Copilot.** An analyst chooses an incident. The local briefing shows the stored reason, risk, technique, counts, time span and up to ten recent evidence references. Optional guidance sends a fixed public rule description only. The model produces interpretations for single and multiple sources. The server selects one locally using distinct stored source identifiers. Masking and missing addresses can affect those counts. No event records, notes, hostnames, addresses, user identifiers or incident IDs enter the prompt. AI output is advisory and never executed. Missing keys, errors and quotas leave a labelled non-AI briefing.

**Threat Intelligence.** Only submit an independently sourced, authorized public IP. The lookup form never imports events or local indicators. The server rejects private, masked, reserved and non-IP input. Each configured provider receives the manually entered IP. Results are limited to numeric reputation data. Missing results do not imply safety. All integrations use fixed HTTPS hosts, a six-second socket timeout and a shared limit per provider of four outbound requests per minute per worker. Successful public results and generic guidance are cached in memory for 15 minutes. Failures are cached for 30 seconds and quota errors for 60 seconds. The cache and rate limits reset on restart. Provider usage can incur charges.

**SOAR.** Select an active incident and preview a triage or escalation playbook. Dry runs write only history and audit entries. Review the preview before explicitly approving or cancelling. Approval starts investigation and adds a summary note. Escalation also sets P1. No endpoint commands, external tickets, blocks or destructive actions are performed. A pending run expires after 15 minutes, case changes or restoration. The analyst role can both preview and approve. Shared tokens cannot enforce separation between two individuals. The page shows the latest 100 runs per stream.

**Notifications.** Newly created high-severity incidents appear in the command center’s notification panel. Repeated matches on an existing incident do not send duplicates. Analyst acknowledgment is shared. Historical alerts are not backfilled.

## Modules and built-in rules

- **app.py** checks distinct bearer tokens and role permissions on the server. Viewers read, collectors ingest and analysts do both plus incident updates. A case starts with each alert. Updating its state and appending a note share one transaction.
- **sentinelx/detection/engine.py** validates exact fields, canonicalizes IPs and lowercases account names. A SQLite write transaction serializes ingestion and correlation so concurrent arrivals cannot both observe the same threshold crossing.
- **sentinelx/database/schema.sql** links alerts to triggering events and notes to alerts. The timeline index narrows correlation to one source, event kind and five-minute window. The original API uses receipt time. Windows batches use UTC event time and separately record receipt time.
- **static/js/ui.js** renders untrusted fields as text and fetches counts, the latest 50 events and the alert queue. Simulated and live streams never correlate. The single-event API accepts a stream flag. Collector routes ingest live data and the lab writes simulated events only.
- **tests/test_app.py** uses temporary databases and random credentials to verify permissions, validation, window expiry, isolation, rule results and persistence.

| Rule | Threshold within five minutes | Severity |
|---|---|---|
| Repeated failures | 3 failures for one account | Medium |
| Brute force | 5 failures from one IP | High |
| Suspicious IP | 3 distinct failed accounts from one IP | High |
| Unusual login | 2 successful source IPs for one account | Medium |
| Simulated scan | 5 distinct ports from one IP | Medium |
| Success after failures | Successful login after 3 failures for the same IP and account | High |

### Detection and hunting

Select Live or Simulated before opening a page. Each stream has separate rule settings, local indicators and saved searches. Analysts maintain these shared lists. Viewers can query and inspect evidence. Collectors have no hunting access.

- **Detection Rules** sets thresholds from 2 to 100 and windows from 1 to 86,400 seconds. Changes affect subsequent evaluations, including earlier events still inside the window. The scan rule remains simulation only.
- **Threat Hunting** searches by substring across stored IP, account, hostname, port, record and internal event numbers. Combine with outcome, Windows ID, local date range or current indicator matches. Results are newest ingested first, 25 per page. Expand an event to open linked investigations. Saved filters and names are shared, so avoid sensitive input.
- **Local indicators** match exact normalized IPs and accounts. Use the stored pseudonyms for Windows events. Adding an indicator enables retrospective search and alerts on new matches. Removing it preserves prior evidence.
- **MITRE ATT&CK** links rule coverage and alert counts to technique references. These are hypotheses. Local indicators have no inferred technique.
- **Investigations** combine notes and linked events. Older alerts retain their trigger and notes without invented scores or reconstructed history. New alerts group by rule, stream and subject while unresolved and within the window since the last match (300 seconds for indicators). A sequence uses the account and IP pair. Risk retains the highest match score, capped at 100. Each match uses the displayed base (75 for indicators), 3 per observation above threshold up to 15, and 10 if other detections also match. Distinct rules count one observation per unique value.

Startup adds tables and indexes to the existing SQLite database. Back up before upgrading. Detection runs in ingestion order and does not recompute past decisions for late events.

## API

Send an Authorization header with Bearer followed by an authorized session or role token. Write JSON with Content-Type application/json. The request limit is 8 KiB.

- POST /api/events accepts one event such as `{"kind":"failure","account":"ava","ip":"192.0.2.9","simulated":true}`. Use success for a successful login. For port events replace account with an integer port from 1 through 65535 and keep simulated true. Only submit authorized authentication logs with simulated false. Returns 201 with event ID and triggered rules.
- GET /api/dashboard?simulated=1 selects sample data. Use 0 for live. Each recent event includes an `alerts` array of same-stream incident IDs.
- GET /api/incidents/1 reads a case and its notes. PATCH the same path with `{"owner":"alex","status":"Resolved","note":"Confirmed training event"}`. For named sessions use an existing analyst or admin username. Allowed states are Open, Investigating and Resolved.

## Deployment and limits

Run the Gunicorn command above as an unprivileged service behind a rate-limited HTTPS reverse proxy. Keep the upstream private. Inject stable, distinct random tokens via a secret manager, rotate by restarting and keep authorization headers out of logs. Set SX_DB to a file in a private writable persistent directory or persist instance/sentinel.db. Back up SQLite using its backup API and plan retention before ingesting live records.

This MVP targets small trusted teams. Shared tokens identify roles only. Use named accounts for individual attribution. The alert list is unpaginated. There is no automatic retention.

### Low-cost deployment on DigitalOcean

Use one [Basic Droplet](https://www.digitalocean.com/pricing/droplets) with 1 GiB RAM and Ubuntu 24.04 LTS. Its local SSD survives service restarts and reboots. Destroying the Droplet can destroy the database. Budget for a domain and off-host backups. This setup assumes direct DNS without a CDN.

1. After approval, create the Droplet with SSH key access. Allow inbound TCP 22 from your admin IP only and 80/443 publicly. Point a DNS A record to its IPv4 address. Once DNS resolves, connect as root and use the same Bash session throughout. Replace the example hostname.

```bash
DOMAIN=soc.example.org
apt-get update
apt-get install -y git python3-venv nginx certbot nano curl
useradd --system --home-dir /var/lib/sentinel --shell /usr/sbin/nologin sentinel
install -d -m 700 -o sentinel -g sentinel /var/lib/sentinel
git clone --depth 1 --branch main https://github.com/Tejahk/Project-Sentinelx.git /opt/sentinel
cd /opt/sentinel
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest
```

2. Create a private environment file once. Use the editor to enter one KEY=value per line without export. Set SX_DB=/var/lib/sentinel/sentinel.db and supply SX_ANALYST, SX_VIEWER and SX_COLLECTOR from your password manager, each a different 64-character random hex value.

```bash
install -m 600 /dev/null /etc/sentinel.env
nano /etc/sentinel.env
```

3. Start one Gunicorn worker under systemd. Ensure the Flask instance directory exists before startup. SQLite writes go to the private directory specified by SX_DB.

```bash
install -d -m 700 -o sentinel -g sentinel /opt/sentinel/instance
cat >/etc/systemd/system/sentinel.service <<'UNIT'
[Unit]
Description=Sentinel X
[Service]
User=sentinel
WorkingDirectory=/opt/sentinel
EnvironmentFile=/etc/sentinel.env
ExecStart=/opt/sentinel/.venv/bin/gunicorn --no-control-socket --workers 1 --bind 127.0.0.1:8591 app:create_app()
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now sentinel
curl -fsS -o /dev/null http://127.0.0.1:8591/
```

4. On this fresh Ubuntu host, use Nginx's default web root for certificate validation. Stop if certificate issuance fails. Only HTTPS proxies to Gunicorn. The limit allows a burst for sample ingestion and returns 429 for excess requests.

```bash
certbot certonly --webroot -w /var/www/html -d "$DOMAIN"
cat >/etc/nginx/sites-available/default <<PROXY
limit_req_zone \$binary_remote_addr zone=sentinel:10m rate=5r/s;
server {
    listen 80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://$DOMAIN\$request_uri; }
}
server {
    listen 443 ssl;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    location / {
        limit_req zone=sentinel burst=30 nodelay;
        limit_req_status 429;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_pass http://127.0.0.1:8591;
    }
}
PROXY
nginx -t && systemctl reload nginx
printf '%s\n' '#!/bin/sh' 'systemctl reload nginx' >/etc/letsencrypt/renewal-hooks/deploy/sentinel
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/sentinel
systemctl enable --now certbot.timer
certbot renew --dry-run
```

5. Verify HTTP redirects and the unauthenticated HTTPS API returns 401. Sign in over HTTPS, load synthetic logs, restart the service and confirm the alerts persist. Back up the database off-host before replacing the Droplet.

```bash
curl -I "http://$DOMAIN/"
curl -sS -o /dev/null -w '%{http_code}\n' "https://$DOMAIN/api/dashboard"
# After loading the sample
systemctl restart sentinel
```

## Windows live telemetry

**Server first.** Deploy the release containing `collectors/collector.py` through the existing Gunicorn service after backing up SQLite. Startup creates missing tables in the existing database. Keep the three existing role tokens unchanged. Require a trusted HTTPS origin and restrict access to authorized devices. Keep request bodies and Authorization headers out of proxy logs.

**1. Prepare the authorized laptop.** Use a non-personal Windows computer name approved for display to all dashboard viewers. Use a standard account with permission to read Security events, typically via Event Log Readers. Have the administrator confirm success and failure auditing for Logon. In Windows PowerShell install Python if needed, reopen PowerShell, then check access without printing event contents.

```powershell
winget install --exact --id Python.Python.3.12
py -3.12 --version
Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null
$env:COMPUTERNAME
```

**2. Register once from a trusted admin workstation.** Use the reviewed `collectors/collector.py` from the same release. No pip packages are required. Replace the example origin and LAB-01 with the HTTPS service origin and laptop computer name. Use a password manager to supply a unique random 64-character lowercase hex device secret. Enter that secret and a named admin session token at the hidden prompts. Legacy shared analyst access also works when enabled. Never distribute a role token with the collector.

```powershell
py -3.12 .\collector.py https://soc.example.org --register LAB-01
```

The authenticated POST /api/collectors stores the uppercase hostname and SHA-256 digest. Duplicate registrations return 409. To invalidate a lost credential, stop collection and use [admin rotation](#production-verification-and-collector-recovery). This preserves the collector row and event history.

**3. Run in the foreground on the laptop.** Copy only `collectors/collector.py` from the reviewed release. Use one process per device and the same Windows profile on restart. Enter only the device secret.

```powershell
py -3.12 .\collector.py https://soc.example.org
```

Press Ctrl+C to stop. First run sends the latest available Security 4624 or 4625, then reads newer records oldest first. The collector sends up to 16 records per authenticated HTTPS POST /api/telemetry, including Windows build and health. Empty batches are heartbeats. It retries network failures, 429 and server errors with backoff up to 60 seconds. Other HTTP errors stop collection for operator intervention. Only acknowledged cursors persist under %LOCALAPPDATA%\SentinelX. An outage exceeding Security log retention can lose records. A detected rollover or reset reports gap and resumes at the oldest available record.

The device sends hostname, record ID, event ID, UTC time, logon type and device-specific keyed pseudonyms for account and source IP. Raw names, original addresses, XML and rendered messages stay local. Masked addresses are identifiers, never network targets. Missing addresses share a local/unknown identifier, which can group unrelated local activity. Device-specific identifiers limit correlation to that device. Treat the remaining metadata as sensitive.

**Optional additional channels.** Upgrade the server before the collector. Stop the previous collector and run the updated file with the same registration and device secret. Either flag may be omitted.

```powershell
py -3.12 .\collector.py https://soc.example.org --hostname LAB-01 --extended --script-blocks
```

Replace LAB-01 with the enrolled name. Use only authorized audit channels. The default continues reading 4624 and 4625. Enable Audit Process Creation and applicable logon auditing for `--extended`. Security 4688 is classified locally as a PowerShell launch or another process start. Security 4648 records explicit credential attempts, not confirmed successes. The collector discards executable paths and command lines.

`--script-blocks` requires read access to Microsoft-Windows-PowerShell/Operational and existing script block logging. It reads 4104 metadata only, using a separate checkpoint. Script text stays off the wire. Local Windows logs may themselves contain sensitive data. Record counts can include fragments of one script or legitimate automation.

The live-only rules default to 80 other process starts, 8 PowerShell launches, 30 script block records or 5 explicit credential attempts per masked identity over five minutes. Tune these thresholds to the endpoint baseline. The existing Security checkpoint advances with the enabled channels, so later enabling an event type does not backfill older records.

**4. Verify before relying on the deployment.** Select **Live events**. Confirm Online, last seen and healthy ingestion. A read_error means the log query failed. A collector becomes offline after 90 seconds without contact. Lock and unlock the laptop normally. With successful logon auditing enabled, confirm a new 4624 for its hostname and timestamp. No sample loading is needed.

On the server verify the configured database sits on a persistent disk. For the documented Droplet layout run the following during an approved maintenance window. Record a visible event's hostname, record ID and UTC time before restarting.

```bash
sudo findmnt -T /var/lib/sentinel/sentinel.db
sudo stat -c '%a %U' /var/lib/sentinel
sudo systemctl restart sentinel
```

Confirm directory mode 700 and owner sentinel. Confirm the same record and registration survive restart and the next normal redeploy or reboot. Check the provider's disk lifecycle separately. A restart alone cannot establish durability across instance replacement. Keep off-host backups.

## Backup and restore

Recovery is disabled by default. Configure both settings together in the service secret manager. Use two independent random 64-character lowercase hex values, separate from all role tokens.

- `SX_BACKUP_TOKEN` authorizes the recovery operator only. Keep this out of URLs and logs. Rotate it independently.
- `SX_BACKUP_KEY` signs snapshots with HMAC-SHA256. Keep it server-side and escrow a secure copy. Restoring requires the original signing key and the current schema or the exact Phase 2, 3, 4, 5–7 or 8 schema. Startup adds the evaluations table without additional configuration. Restoring a pre-analyzer snapshot clears evaluation history. Keep a pre-upgrade backup for rollback because older releases cannot restore the new layout. Pre-Phase 8 snapshots clear custom rules, file source metadata and lab runs. Pre-Phase 5 snapshots also clear timings and deliveries. PostgreSQL uses the same signed SQLite format. Phase 2 and 3 restores clear playbook history and notifications. Pending approvals always expire on restore. Restoring a Phase 2 snapshot clears priority overrides, case links and activity history. Changing it invalidates old backups.

Use a trusted browser at `/assets/recovery.html` over HTTPS. The proxy must forward HTTPS accurately to Gunicorn from a trusted address, accept the backup size and never log authorization or bodies. Only local development allows HTTP on loopback. Avoid direct API downloads. The signed SQLite bytes travel over TLS and the browser encrypts the downloaded file with AES-256-GCM and PBKDF2-SHA256 (600,000 iterations). The file contains all streams, notes and collector authentication digests. Store it off-service with restricted access.

1. Enter the operator token and a separate high-entropy backup password of at least 20 characters. Download the encrypted .sx file. Verify the download and retain the password separately. Test restoration in an isolated environment before relying on it.
2. To restore, pause collectors and all other writers. First download a new safety copy with the same password as the target. Select that current copy and the older target file, re-enter the token and password and confirm replacement. A changed database returns HTTP 409. Take another safety copy before retrying.
3. After commit, verify both streams, incidents and device registrations. Matching hostnames keep their current credential across restores. Hosts absent from the destination recover their backed-up credential, which may be stale or revoked. Review registrations before resuming collection. Collector checkpoints stay on the endpoints, so records newer than the backup may require separate recovery.
4. Failed transactions roll back automatically. To undo a completed restore, download the now-current state and use it as the guard with the previous safety copy as the target. If the connection dropped, check the database before retrying.

The snapshot limit is 16 MiB including SQLite pages. The restore request permits an additional 32 bytes for authentication. Existing API limits are unchanged. Free Render storage remains ephemeral. A first deploy or environment change can discard the old database before recovery is enabled. This feature cannot rescue records already lost.

## Production verification and collector recovery

Use an authorized Windows workstation, the reviewed collector from the deployed release and a private interactive PowerShell console. Stop the old collector first. Do not put credentials in commands, environment variables or screenshots.

**Diagnose first.** In Live → System health, look for LAB-01. During collection, application HTTP 401 means the Authorization bearer is malformed, missing or its SHA-256 digest does not match a registered device. An authenticated hostname mismatch returns 400. Registration uses a separate operator credential. A restore to an empty database can reinstate a previous digest. Check the origin and original device secret first. A 401 generated upstream may require checking that the proxy forwards Authorization.

```powershell
$Origin = 'https://soc.example.org'
py -3.12 --version
Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null
py -3.12 .\collector.py $Origin --hostname LAB-01
```

If LAB-01 is **missing**, verify the intended database and restore first if necessary. Only for a missing registration, use `py -3.12 .\collector.py $Origin --register LAB-01`. A duplicate returns 409. Never change hostname just to bypass the conflict.

**Existing registration with lost secret.** Requires this release on both server and trusted admin workstation. Keep a current encrypted backup. Confirm a named admin works over HTTPS (see deployment and accounts, keep shared access enabled during transition). If LAB-01 is still failing with 401, use a password manager to generate and retain a new random 32-byte secret encoded as 64 lowercase hex characters. Run only on the trusted workstation.

```powershell
py -3.12 .\collector.py $Origin --rotate LAB-01
```

Enter the new device secret twice, then the named admin username and password. The collector signs out its temporary session. Only named admins can rotate. This immediately replaces the digest and resets heartbeat status. Accepted counts and earlier events remain. New pseudonyms differ because the masking key changes. After rotation, take another backup. When restoring to an empty instance use the latest post-rotation backup. An older snapshot can reactivate the old secret on a fresh host.

On LAB-01, retain the original Windows profile and cursors. Run the following in the collector folder and enter only the new device secret.

```powershell
$Origin = 'https://soc.example.org'
py -3.12 .\collector.py $Origin --hostname LAB-01
```

Wait for an acknowledged heartbeat. In a second PowerShell console on the authorized laptop, lock your own session with `rundll32.exe user32.dll,LockWorkStation` and unlock normally. If successful logon auditing is enabled, check the latest local record without displaying account data.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 1 | Select-Object RecordId,TimeCreated
```

Check Live → System health for a recent heartbeat, then Threat Hunting for LAB-01 and 4624. Compare record ID and time. A heartbeat alone does not establish event ingestion. Do not induce failures or clear logs.

**Remaining hosted checks**

- Sign in separately as viewer, analyst and admin. Verify read-only versus edit and admin controls. Use an approved simulated incident to dry-run and approve a triage playbook once. Verify one execution, note and named audit trail. Resolve with a note and check the SLA, metrics and PDF/CSV. Do not modify live incidents for a drill.
- Request guidance for a simulated case and check for an uncached Gemini result. Check VirusTotal and AbuseIPDB separately in Threat Intelligence with a public IP you control and are authorized to submit. Check service status. Local fallback and cached responses cannot establish current provider availability.
- For a free-tier database option, check Neon Free availability, use the direct PostgreSQL URL in `SX_POSTGRES_URL` and build with `pip install -r requirements-postgres.txt`. Follow Phase 5 backup and migration steps. For notifications, use an approved Slack incoming webhook on a free workspace if permitted, setting only `SX_WEBHOOK_URL` as a secret. For SMTP on hosts allowing port 465, a free Brevo SMTP account with implicit TLS is another option. Check current provider quotas and plan restrictions. Verify delivery only in an isolated test deployment.
- Verify encrypted restore on an isolated instance with matching signing key and external integrations disabled. Do not overwrite production as a test.
