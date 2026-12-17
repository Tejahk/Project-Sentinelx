# Sentinel X

A single-node mini-SIEM for triaging authentication events and simulated port activity. Flask serves a same-origin dashboard and JSON API. SQLite stores events, alerts and investigation history. An optional Windows collector forwards authorized logons. No network probes run.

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

Open http://127.0.0.1:8591 in a local browser or over an SSH tunnel. Enter the analyst token. Choose **Load sample logs** once on a fresh database. The 12 synthetic events in static/demo.json produce five alerts. Open **Incidents**, select an alert, assign an owner, choose Investigating, add a note and save. Repeat with Resolved. Switch to Live events to check isolation. Live events refresh every 10 seconds while visible. Sign out clears the in-memory token.

## Analyst workspace

The source selector applies across the workspace. The sidebar remembers only the collapse preference. Command center shows the selected stream’s counts, hourly event volume and severity distribution. Event stream refreshes the latest 25 results every 10 seconds while visible. Pause to inspect a page. Paging forward pauses updates, and Resume returns to the latest matches. Pausing the display does not stop ingestion.

In Incidents, review the expandable evidence and notes, then pivot from the related activity panel to Threat Hunting. Related records share a stored host, account or IP and are limited to the latest 20 in the same stream. Analysts can assign P1 (highest) to P4, link up to 50 other alerts in the same stream, and download a JSON report. Protect reports as sensitive files containing notes and evidence. Existing clients may omit priority and links on updates.

Endpoints shows Windows heartbeat and ingestion health in the live stream. Activity audit lists the last 200 recorded changes and report exports by stream. Shared tokens identify roles only. This is an operational history in SQLite and is replaced during recovery.

## Phase 4 operations

The existing build and start commands apply. Back up SQLite before updating. No new packages are needed. Configure optional credentials only in the server secret manager or Render Environment. Leave unused keys unset. Changing Render settings can replace the free instance and its local SQLite file.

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

## Modules and interview guide

- **app.py** checks distinct bearer tokens and role permissions on the server. Viewers read, collectors ingest and analysts do both plus incident updates. A case starts with each alert. Updating its state and appending a note share one transaction.
- **detection.py** validates exact fields, canonicalizes IPs and lowercases account names. A SQLite write transaction serializes ingestion and correlation so concurrent arrivals cannot both observe the same threshold crossing.
- **schema.sql** links alerts to triggering events and notes to alerts. The timeline index narrows correlation to one source, event kind and five-minute window. The original API uses receipt time. Windows batches use UTC event time and separately record receipt time.
- **static/ui.js** renders untrusted fields as text and fetches counts, the latest 50 events and the alert queue. Simulated and live streams never correlate. The sender declares which stream to use.
- **test_app.py** uses temporary databases and random credentials to verify permissions, validation, window expiry, isolation, rule results and persistence.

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

Send an Authorization header with Bearer followed by the role token. Write JSON with Content-Type application/json. The request limit is 8 KiB.

- POST /api/events accepts one event such as `{"kind":"failure","account":"ava","ip":"192.0.2.9","simulated":true}`. Use success for a successful login. For port events replace account with an integer port from 1 through 65535 and keep simulated true. Only submit authorized authentication logs with simulated false. Returns 201 with event ID and triggered rules.
- GET /api/dashboard?simulated=1 selects sample data. Use 0 for live.
- GET /api/incidents/1 reads a case and its notes. PATCH the same path with `{"owner":"Alex","status":"Resolved","note":"Confirmed training event"}`. Allowed states are Open, Investigating and Resolved.

## Deployment and limits

Run the Gunicorn command above as an unprivileged service behind a rate-limited HTTPS reverse proxy. Keep the upstream private. Inject stable, distinct random tokens via a secret manager, rotate by restarting and keep authorization headers out of logs. Set SX_DB to a file in a private writable persistent directory or persist instance/sentinel.db. Back up SQLite using its backup API and plan retention before ingesting live records.

This MVP targets small trusted teams. Tokens identify roles only, owner names are labels, and notes do not establish personal identity. The alert list is unpaginated. There is no automatic retention.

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

**Server first.** Deploy the release containing collector.py through the existing Gunicorn service after backing up SQLite. Startup creates missing tables in the existing database. Keep the three existing role tokens unchanged. Require a trusted HTTPS origin and restrict access to authorized devices. Keep request bodies and Authorization headers out of proxy logs.

**1. Prepare the authorized laptop.** Use a non-personal Windows computer name approved for display to all dashboard viewers. Use a standard account with permission to read Security events, typically via Event Log Readers. Have the administrator confirm success and failure auditing for Logon. In Windows PowerShell install Python if needed, reopen PowerShell, then check access without printing event contents.

```powershell
winget install --exact --id Python.Python.3.12
py -3.12 --version
Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null
$env:COMPUTERNAME
```

**2. Register once from a trusted admin workstation.** Use the reviewed collector.py from the same release. No pip packages are required. Replace the example origin and LAB-01 with the HTTPS service origin and laptop computer name. Use a password manager to supply a unique random 64-character lowercase hex device secret. Enter that secret and the analyst token at the hidden prompts. Never distribute a role token with the collector.

```powershell
py -3.12 .\collector.py https://soc.example.org --register LAB-01
```

The analyst-only POST /api/collectors stores the uppercase hostname and SHA-256 digest. Duplicate registrations return 409. To revoke a device, stop its collector and have the database administrator replace its digest with a unique non-hash value such as 'disabled-' concatenated with its hostname. Preserve the collector row for event history.

**3. Run in the foreground on the laptop.** Copy only collector.py from the reviewed release. Use one process per device and the same Windows profile on restart. Enter only the device secret.

```powershell
py -3.12 .\collector.py https://soc.example.org
```

Press Ctrl+C to stop. First run sends the latest available Security 4624 or 4625, then reads newer records oldest first. The collector sends up to 16 records per authenticated HTTPS POST /api/telemetry, including Windows build and health. Empty batches are heartbeats. It retries network failures, 429 and server errors with backoff up to 60 seconds. Other HTTP errors stop collection for operator intervention. Only acknowledged cursors persist under %LOCALAPPDATA%\SentinelX. An outage exceeding Security log retention can lose records. A detected rollover or reset reports gap and resumes at the oldest available record.

The device sends hostname, record ID, event ID, UTC time, logon type and device-specific keyed pseudonyms for account and source IP. Raw names, original addresses, XML and rendered messages stay local. Masked addresses are identifiers, never network targets. Missing addresses share a local/unknown identifier, which can group unrelated local activity. Device-specific identifiers limit correlation to that device. Treat the remaining metadata as sensitive.

**Optional additional channels.** Upgrade the server before the collector. Stop the previous collector and run the updated file with the same registration and device secret. Either flag may be omitted.

```powershell
py -3.12 .\collector.py https://project-sentinelx.onrender.com --hostname LAB-01 --extended --script-blocks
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

## SQLite backup and restore

Recovery is disabled by default. Configure both settings together in the service secret manager. Use two independent random 64-character lowercase hex values, separate from all role tokens.

- `SX_BACKUP_TOKEN` authorizes the recovery operator only. Keep this out of URLs and logs. Rotate it independently.
- `SX_BACKUP_KEY` signs snapshots with HMAC-SHA256. Keep it server-side and escrow a secure copy. Restoring requires the original signing key and the exact Phase 2, 3 or 4 schema. Phase 2 and 3 restores clear playbook history and notifications. Pending approvals always expire on restore. Restoring a Phase 2 snapshot clears priority overrides, case links and activity history. Changing it invalidates old backups.

Use a trusted browser at `/assets/recovery.html` over HTTPS. The proxy must forward HTTPS accurately to Gunicorn from a trusted address, accept the backup size and never log authorization or bodies. Only local development allows HTTP on loopback. Avoid direct API downloads. The signed SQLite bytes travel over TLS and the browser encrypts the downloaded file with AES-256-GCM and PBKDF2-SHA256 (600,000 iterations). The file contains all streams, notes and collector authentication digests. Store it off-service with restricted access.

1. Enter the operator token and a separate high-entropy backup password of at least 20 characters. Download the encrypted .sx file. Verify the download and retain the password separately. Test restoration in an isolated environment before relying on it.
2. To restore, pause collectors and all other writers. First download a new safety copy with the same password as the target. Select that current copy and the older target file, re-enter the token and password and confirm replacement. A changed database returns HTTP 409. Take another safety copy before retrying.
3. After commit, verify both streams, incidents and device registrations. An older backup can reactivate a revoked device. Review registrations before resuming collection. Collector checkpoints stay on the endpoints, so records newer than the backup may require separate recovery.
4. Failed transactions roll back automatically. To undo a completed restore, download the now-current state and use it as the guard with the previous safety copy as the target. If the connection dropped, check the database before retrying.

The snapshot limit is 16 MiB including SQLite pages. The restore request permits an additional 32 bytes for authentication. Existing API limits are unchanged. Free Render storage remains ephemeral. A first deploy or environment change can discard the old database before recovery is enabled. This feature cannot rescue records already lost.
