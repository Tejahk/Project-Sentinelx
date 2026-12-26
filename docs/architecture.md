# Sentinel X repository architecture

[Overview](../README.md) · [API and storage design](engineering.md) · [Deployment and recovery](operations.md)

Sentinel X runs as one Flask application. Package boundaries separate responsibilities inside the same process. The collectors run on authorized hosts. The public demo runs independently in the browser.

## Directory map

```text
app.py                         Flask factory, route registration and authorization
sentinelx/
  auth/accounts.py             Named sessions, rate limits and account provisioning
  database/
    __init__.py                Shared SCHEMA_PATH
    schema.sql                 Tables and indexes
    postgres.py                Optional PostgreSQL adapter
    recovery.py                Snapshot validation and restoration
  ingestion/
    sources.py                 Structured batches and source registry
    telemetry.py               Windows enrollment, events and heartbeat
  detection/
    engine.py                  Normalization, correlation and alert creation
    builder.py                 Custom rules and versioned previews
    lab.py                     Synthetic scenarios
    quality.py                 Isolated evaluation, comparisons and exports
  investigation/
    hunting.py                 Event search, timelines and catalog
    workspace.py               Analyst workspace and audit
  integrations/
    intelligence.py            AI and threat intelligence adapters
    dispatch.py                External notification delivery
  automation/response.py       Analysis, approval and playbook routes
  reporting/
    reports.py                 Incident export orchestration
    incident_pdf.py            PDF layout and rendering
collectors/                    Standalone Windows collector and file shipper
static/                        Flask HTML, css/, js/ and data/
pages/                         Public synthetic demo and sample PDF
tests/                         Regression tests and shared test support
  browser/                     Local HTTPS browser exercises
tools/                         Isolated demo launcher and public site checks
docs/                          Guides, portfolio/, reports/ and screenshots/
.github/workflows/             Manual Pages publication
```

## Runtime contracts

- Start from the repository root. Keep Gunicorn's `app:create_app()` entry point and existing worker count. [app.py](../app.py) remains beside `static/` so Flask's application root and default instance database location stay stable.
- Startup, recovery and the quality analyzer read the same [schema](../sentinelx/database/schema.sql). Existing SQLite and PostgreSQL settings remain valid. File relocation requires no database migration or credential rotation.
- Import modules by their package names. Keep the PostgreSQL driver optional. The ingestion path calls detection after validation. The quality analyzer replays synthetic sequences in memory without dispatching notifications.
- The console loads `/assets/js/`, `/assets/css/` and `/assets/data/`. Existing flat asset URLs remain valid. The recovery interface stays at `/assets/recovery.html`.
- [Collectors](../collectors/README.md) require no server package on an endpoint. The [Pages workflow](../.github/workflows/pages-demo.yml) publishes only the four reviewed files under `pages/`. The private console and public demo have separate entry points.

## Developer commands

Run `python -m unittest` at the root. A focused example is `python -m unittest tests.test_telemetry`. Use [the verification guide](engineering.md#verification) for disposable PostgreSQL and browser prerequisites. Run `python tests/browser/browser_phase8.py` for the console and `python tools/check_pages.py` for the public demo.
