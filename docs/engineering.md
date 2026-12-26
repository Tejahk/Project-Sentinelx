# Engineering notes · From event to case

[Portfolio](../README.md) · [Demo](demo.md) · [Operations guide](operations.md)

![Data flow through the Sentinel X application](portfolio/architecture.svg)

## API boundaries

The same Flask application serves the browser and JSON API. [Request authorization](../app.py) runs before the view. The dashboard hides unavailable controls, but server checks determine access.

| Request | Identity | Contract |
| --- | --- | --- |
| `POST /api/login` | Named user | scrypt password check, throttled by address and globally. Returns a one-hour bearer session. |
| `POST /api/telemetry` | Enrolled Windows device | Up to 16 events or a heartbeat. Check the digest and registered hostname again in the write transaction to catch rotation races. |
| `POST /api/ingest` | Collector over HTTPS | Up to 16 validated Linux, syslog, web or structured JSON records. A reused fingerprint with changed evidence yields 409. |
| `POST /api/builder/preview?simulated=1` | Analyst or admin | Evaluate a draft against up to 500 recent events without creating alerts. |
| `POST /api/lab?simulated=1` | Analyst or admin | Accept a scenario name from a fixed library. Assign a new run ID and write synthetic records through detection. |
| `PATCH /api/incidents/<id>` | Analyst or admin | Validate owner, status, notes, priority and optional same-stream links. Record changes in the case history. |
| `POST /api/playbooks?simulated=1` | Analyst or admin | Create a pending preview or decide a run. Check state, age and fingerprint before committing. |
| `POST /api/incidents/<id>/report?format=pdf` | Analyst or admin | Read a consistent case snapshot, audit the export ID and render allowlisted evidence fields. |

[Named sessions](../sentinelx/auth/accounts.py) are stored by token digest in worker memory. Restart invalidates them. Viewers can inspect both streams. Named admins manage enrollment, rule changes and simulation resets. Legacy shared analyst access retains registration and rule editing unless named-only mode is enabled. Recovery has a separate operator credential. **Streams separate evidence, not user permissions.**

## Storage and correlation

[Schema](../sentinelx/database/schema.sql) · [Detection](../sentinelx/detection/engine.py) · [Custom evaluation](../sentinelx/detection/builder.py) · [Search](../sentinelx/investigation/hunting.py)

- **Event identity.** The Windows collector persists acknowledged cursors per channel. If a response is lost, the server recognizes the same hostname, record ID and occurrence timestamp. File batches use source, sensor and fingerprint plus a normalized content comparison. The single-event API has no such replay key.
- **Incident identity.** An alert becomes the case. Its trigger points to one event. The composite key on `evidence(alert,event)` lets several detections cite the same record once each. A related open finding in the same stream, rule, subject and window gains hits and retains peak risk. Closing a case permits a new one. Lab runs have separate subjects and evidence windows.
- **Time.** Windows and file inputs use event time. Single-event submission uses receipt time. Detection and resolution use server time. MTTD measures first matching evidence to detection and can include shipping delay. MTTR measures detection to resolution for resolved cases. Clock skew and late arrivals matter.
- **Concurrency.** SQLite uses `BEGIN IMMEDIATE` for serialized writes. [PostgreSQL](../sentinelx/database/postgres.py) maps that operation to a transaction-scoped advisory lock. This simplifies concurrent threshold and approval decisions while limiting write parallelism. The client graph shows at most 16 matching events from a recent 50-event window. Use hunting for older records.

## Why the score was 80

In [incident #8](reports/investigation.pdf), event #17 was the fifth failure from one source within 300 seconds. The built-in Brute force rule has weight 70. The fifth event had no excess failures beyond threshold and matched multiple rules, adding 10. Its score was therefore **70 + 0 + 10 = 80**. The High severity comes from the rule weight. The custom rule kept its configured 70. Neither number is a probability.

For built-ins, each excess match in the bounded query adds three points, up to five excess records. The overall score is capped at 100. The rule builder compares typed values against allowlisted fields and operators. It accepts no executable expressions. Preview and ingestion have bounded windows, so high-volume or out-of-order data can produce incomplete results.

## Failure modes and tradeoffs

| Failure | Control and residual risk |
| --- | --- |
| Collector cannot reach the API | [Collector](../collectors/collector.py) retries transient errors with backoff and advances only on acknowledgment. Logs can roll over during a long outage. Check gap and heartbeat status. |
| Account names or IPs cross the boundary | Windows uses keyed HMAC pseudonyms before transmission. The enrolled hostname, times and IDs are visible. Device-specific aliases limit cross-host matching. Missing IPs share a fallback identifier. Free-text notes and the legacy events route require operator care. |
| Provider unavailable or out of quota | [Provider adapter](../sentinelx/integrations/intelligence.py) bounds calls, caches results and returns sanitized status. Copilot sends a fixed detection description and selects a single-source or multiple-source answer locally. No notes, raw identifiers or event payloads enter that prompt. VirusTotal and AbuseIPDB receive only a separately supplied, authorized public IP. |
| AI advice becomes stale | [Case assistance](../sentinelx/automation/response.py) binds successful guidance to stream, incident, rule and evidence digest for up to 15 minutes. [PDF export](../sentinelx/reporting/incident_pdf.py) labels it unverified on every advisory page and makes no provider call. |
| Approval refers to an old case state | The server recalculates a fingerprint from case fields, playbook, summarized facts, note count and links. A changed fingerprint, resolved case, replay or elapsed 15-minute window prevents execution. This is an explicit confirmation step. The initiator can approve their own preview. |
| Notification delivery is ambiguous | [Dispatcher](../sentinelx/integrations/dispatch.py) records one delivery per incident and channel. It sends the live High incident ID without event content. At-most-once handling avoids automatic repeat sends but a failure can lose a notification. Review delivery status. |

## Deployment and recovery

The [Render configuration](operations.md#deployment-and-accounts) uses an HTTPS edge, one Gunicorn worker and a private database connection. Configure Neon through `SX_POSTGRES_URL` with the PostgreSQL requirements. Remote connections force `verify-full`. Startup permits one bounded retry for an early timeout or starting database before SQL runs. Connection diagnostics use fixed error codes. A local SQLite database needs persistent private storage. Render Free local files are ephemeral.

Startup applies repeatable table and index creation. Switching database URLs does **not** migrate existing rows. Pause writers and use a checked snapshot when moving data. [Recovery](../sentinelx/database/recovery.py) uses a signed SQLite representation for both backends, with a 16 MiB ceiling. The browser encrypts the downloaded file with AES-256-GCM and a PBKDF2-derived key. Server signing and browser encryption serve different purposes.

Restore verifies the HMAC, accepted schema, database integrity and foreign keys. Inside the write transaction it checks a digest of the current database against a recent safety copy. A mismatch stops the restore. Existing matching hostnames retain current credentials, and pending approvals expire. Older layouts can omit newer tables. Keep deployment secrets separately and rehearse [rollback](operations.md#backup-and-restore).

## Verification

The [package reorganization](architecture.md) was checked against main at `38986cd`. Both layouts passed the same 86 tests in each database configuration. The browser checks use synthetic data on loopback. The earlier portfolio verification below remains historical evidence.

Run from the repository root with a fresh Python 3.12 virtual environment. Use a disposable **local** PostgreSQL server with schema creation permission. Never supply a hosted URL to these tests.

```bash
python -m pip install -r requirements-postgres.txt
python -m unittest
SX_TEST_POSTGRES='host=/path/to/local/socket dbname=postgres' python -m unittest
```

| Check on the reviewed application at `d474c88` | Observed result |
| --- | --- |
| SQLite, optional driver installed | 80 passed |
| Local PostgreSQL via private Unix socket | 80 passed across the suite. SQLite-specific checks retain SQLite. |
| [Browser regression](../tests/browser/browser_phase8.py) | Desktop and mobile Chromium passed, including local encrypted export and restoration. |
| [Disposable demo](../tools/demo.py) | Chromium login, sample import, preview, rule creation, lab run, graph, case analysis, approved triage, resolution and PDF download verified. |

For browser checks, use a repository-root `.venv` with the application requirements, Playwright Python, OpenSSL and Chromium at `/usr/bin/chromium`. Run `python tests/browser/browser_phase8.py`. The test creates a local HTTPS fixture. Playwright is a test tool only.

**Review the negative cases** · [Authorization and sessions](../tests/test_operations.py) · [Collector retries](../tests/test_telemetry.py) · [Invalid rules and isolated runs](../tests/test_phase8.py) · [Stale approvals and mocked providers](../tests/test_response.py) · [PDF privacy](../tests/test_reports.py) · [Legacy migration and recovery](../tests/test_recovery.py) · [Mocked startup failures](../tests/test_postgres.py)

These checks establish local behavior. They do not measure sustained throughput, provider availability, hosted durability or deployment uptime.
