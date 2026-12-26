# Sentinel X · Security monitoring and incident response

**Five failed sign-ins. Three alerts. One investigation.** Sentinel X is a Python mini-SIEM for Windows, Linux and web logs. Analysts can trace overlapping alerts to the same events, approve a response and export an auditable report.

[**Try the detection benchmark**](docs/pages.md#detection-quality-in-one-minute) · [Browser demo guide](docs/pages.md) · [Five-minute walkthrough](docs/demo.md) · [**Read the investigation PDF**](docs/reports/investigation.pdf) · [Architecture and APIs](docs/engineering.md) · [Operator guide](docs/operations.md) · [Case study](docs/case-study.md)

[![Sentinel X command center with a simulated brute force investigation scoped to five events and three related alerts](docs/portfolio/graph.png)](docs/portfolio/graph.png)

*Simulation captured in Chromium. ThreatGraph shows five events from this run. The counters include the [12 earlier sample events](docs/portfolio/command.png), for 17 events and eight alerts in total.*

## Detection Engineering Quality Analyzer

**Would you ship a rule with 100% precision?** In the [one-minute browser walkthrough](docs/pages.md#detection-quality-in-one-minute), shortening the window to ten seconds removes all three false alarms but misses eight of fourteen threats. Compare the same 28 labelled sequences across three versions, inspect the failures and check which MITRE ATT&CK techniques actually have tests.

[![Synthetic benchmark showing five new misses and three corrected false alarms compared with the baseline](docs/portfolio/quality-1440.png)](docs/pages.md#detection-quality-in-one-minute)

[Mobile view](docs/portfolio/quality-390.png) · [Full analyzer and saved rule comparisons](docs/operations.md#detection-quality). These results describe controlled synthetic inputs only. Production accuracy remains unmeasured.

## Follow the evidence

| Analyst question | Evidence from the recorded exercise |
| --- | --- |
| Why did the alert fire? | [Simulation lab](docs/portfolio/scenario.png) sent five failures through the detection engine. A built-in account rule, a custom four-failure rule and an IP rule fired. |
| Did three independent attacks occur? | [ThreatGraph](docs/portfolio/graph.png) connects the three incidents to overlapping records for one synthetic source and account. These failures alone cannot establish compromise. |
| What would I do next? | [Incident #8](docs/portfolio/incident.png) shows the timeline and evidence. In a live case, check for a later successful sign-in and confirm the account owner’s activity. |
| What changed? | [Approved triage](docs/portfolio/approval.png) wrote a case note and moved the case to Investigating. The analyst closed the exercise. [Report page 2](docs/reports/investigation.pdf) records both actions. |

**Access** · All examples above open without credentials. The [Render sign-in page](https://project-sentinelx.onrender.com/) is restricted to authorized operators. Availability was not independently confirmed during this review. Use the local demo for hands-on access without production data, API keys or a cloud account.

## System design

![Windows and file collectors send masked events to an authenticated Flask API. Detection stores evidence in PostgreSQL or SQLite. The dashboard, Copilot, approvals and live notifications use the resulting cases.](docs/portfolio/architecture.svg)

- **Detection engineering** · Time-window correlation, versioned rules with bounded previews, local indicator matching and MITRE ATT&CK mappings. [Trace the scoring decision](docs/engineering.md#why-the-score-was-80).
- **Detection quality** · [Benchmark rules on labelled synthetic sequences](docs/operations.md#detection-quality), inspect false alarms and missed threats, and compare saved versions without activating them.
- **Backend engineering** · Flask and Gunicorn, relational event and evidence tables, idempotent collector retries and transactional approval checks. [Inspect the API contracts](docs/engineering.md#api-boundaries).
- **Security** · Named roles, device-specific pseudonyms, signed recovery snapshots and explicit approval for local case changes. [Review failure modes](docs/engineering.md#failure-modes-and-tradeoffs).

## Repository map

```text
app.py                  Flask and Gunicorn entry point
sentinelx/              auth, database, ingestion, detection, investigation,
                        integrations, automation and reporting
collectors/             Windows collector and file shipper
static/                 Console HTML, css/, js/ and data/
pages/                  Standalone public demo
tests/                  Python regressions and browser/ checks
tools/                  Local demo and Pages validation
docs/                   Guides, portfolio, reports and screenshots
.github/workflows/      Manual Pages deployment
```

[Module map and runtime contracts](docs/architecture.md) · [Collector setup](collectors/README.md) · [Local setup](docs/operations.md#local-setup)

## Verification and scope

| Evidence | What was verified |
| --- | --- |
| Windows telemetry | The operator previously confirmed five real events on the hosted dashboard. No private records are published. The [replay test](tests/test_telemetry.py) uses synthetic Windows records. |
| Database and API | 86 tests passed with SQLite and 86 with local PostgreSQL selected. File-format tests still use SQLite. [Reproduce the checks](docs/engineering.md#verification). |
| Browser | Desktop and mobile Chromium checks passed, including an encrypted backup and restore exercise. The local walkthrough also produced the downloadable report. |
| External services | Gemini, OpenAI, VirusTotal, AbuseIPDB and notifications have integration code. This review used local tests or mocks. It did not verify provider accounts, Slack delivery or hosted database health. |

Designed for a small team using one application worker. Sessions and rate limits are in memory. The UI polls for updates. There is no automatic data retention or published throughput benchmark.

[Case study and interview questions](docs/case-study.md) · [Windows setup](docs/operations.md#windows-live-telemetry) · [Render and Neon](docs/operations.md#deployment-and-accounts) · [Backup and restore](docs/operations.md#backup-and-restore) · [One-page PDF](docs/reports/short.pdf) · [86-event PDF](docs/reports/large.pdf)
