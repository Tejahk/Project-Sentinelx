# Five minutes on the SOC console

[Overview](../README.md) · [Case study](case-study.md) · [Recorded outcome](reports/investigation.pdf)

**Just looking?** Follow the screenshots below. They come from one local Chromium session. The report was exported by that session. All published records are synthetic. Timestamps in the automated capture are unsuitable for measuring analyst speed.

## Before the clock starts

On Linux with Python 3.12 and Git, start the [local launcher](../tools/demo.py) in a private terminal. For pre-merge review, add `--branch docs/recruiter-portfolio` immediately after `git clone` below.

```bash
git clone https://github.com/Tejahk/Project-Sentinelx.git
cd Project-Sentinelx
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/demo.py
```

Choose a new temporary password at the hidden prompt. After Gunicorn boots successfully, open **http://127.0.0.1:8591** and sign in as **reviewer**. If the port is occupied, stop and resolve the conflict before signing in.

This is a disposable local admin account so you can save rules. The launcher supplies fresh role secrets, named-only login and a temporary SQLite database. It starts the existing app with a fresh child environment, without inherited database URLs, AI keys or notification targets. Keep it on loopback, use only the included scenarios and decline browser password saving. **Never give a recruiter a production viewer token.** Viewers can read live investigations.

## 0:00–0:40 · Verify the signal

**Public demo.** In a second terminal at the repository root, run this isolated Windows collector replay test.

```bash
env -u SX_TEST_POSTGRES .venv/bin/python -m unittest -v tests.test_telemetry.Windows.test_replay_restart_and_detection
```

Read the [assertions](../tests/test_telemetry.py#L53-L66). Five masked Security 4625 fixtures are accepted. After restart, resubmitting the batch yields five duplicates and no new events. The test uses its own database and leaves the demo empty.

**Private operator alternative.** Only with permission, use an already enrolled Windows machine and a separate authenticated console. Follow [Windows setup](operations.md#windows-live-telemetry) ahead of time. In Live → System health check the heartbeat. Lock and unlock your own session, then search **Threat Hunting → Windows ID 4624** for the matching time and registered host. Verify the event record and masked identifiers. A heartbeat alone cannot confirm event delivery. If auditing is unavailable, report the gap. Never screen-share live records. Return to the disposable demo.

## 0:40–1:35 · Test a rule before enabling it

1. In **Simulated events → Command center**, select **Load sample logs** once. Expect [12 events and five alerts](portfolio/command.png) on a fresh database.
2. Open **Rule builder**. Name the fresh draft **Account burst**. Keep `kind is failure`, correlation by account and the 300-second window. Set threshold **4**, High, risk **70**, technique **T1110**.
3. Select **Preview matches**. Expect zero hits. The bundled failures share an IP but no account fails four times. Choose **Create rule**. Saving affects future ingestion.

## 1:35–2:35 · Investigate overlapping alerts

In **Simulation lab → Brute force**, click **Run simulation** once. Compare expected and observed detections. The recorded run produced Repeated failures, Custom · Account burst v1 and Brute force. Record the Brute force case ID. IDs can differ.

[![Three incidents observed after the five-event training run](portfolio/scenario.png)](portfolio/scenario.png)

Select **ThreatGraph →** on the run, then select an event node or press Enter. Check which incidents reference the event. The graph is scoped to this run while the metrics cover the entire simulated stream. Return to **Simulation lab** and open the Brute force case. Confirm five events in the timeline.

[Run graph](portfolio/graph.png) · [Investigation workspace](portfolio/incident.png)

## 2:35–3:20 · Separate evidence from advice

Open **AI Copilot**, select the same case and choose **Analyze incident**. Read the local counts, citations and suggested mitigation. This path works offline and uses deterministic logic. Ask whether the failed logins were followed by success. There is no success in this run.

**Optional operator demonstration.** In an authorized, separately configured sandbox with synthetic events, request AI guidance and check the named provider and status. Compare its advice with the evidence. If unavailable, describe the local result as such. The public launcher intentionally excludes provider credentials. [Provider privacy and configuration](operations.md#optional-integrations)

## 3:20–4:10 · Approve a bounded response

Open **SOAR**, choose the same incident and **Start investigation and append an evidence summary**. Click **Dry run**, inspect the preview, then **Approve and execute** and confirm once. Verify [Executed](portfolio/approval.png). This changes case state and notes only. A stale preview requires a new dry run.

## 4:10–5:00 · Close and defend the decision

Open **Incidents**, select the case, assign **reviewer**, set **Resolved** and enter a factual note such as “Five failed sign-ins in one isolated training run. No endpoint action taken.” Select **Save update**, then **PDF**. Confirm the SIMULATED label, event IDs, SLA, analyst and approval history. Compare with the [captured report](reports/investigation.pdf).

Sign out and press **Ctrl+C** in the launcher terminal. Normal shutdown removes the temporary database. Downloaded reports remain on disk.

**Closing question** · What would justify escalation in a live case? Look for corroboration such as a successful login from the same source after the failures, then check device context and account-owner confirmation. A threshold crossing alone is insufficient.
