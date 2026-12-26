# Case study · Five failures, three detections

[Portfolio](../README.md) · [Reproduce the investigation](demo.md) · [Engineering notes](engineering.md)

## The decision

A SOC analyst sees three alerts appear together. Should they open three investigations, escalate a compromise or resolve a training exercise? The answer depends on whether the records overlap, where they came from and what happened after authentication failed.

This exercise uses a fresh local database. The initial 12 sample events establish a negative control for a custom detection. Then the simulation lab adds five failures for a single training account and source. The published examples contain no operator telemetry.

[![ThreatGraph scoped to the five simulated sign-ins, with three incidents connected to the same event set](portfolio/graph.png)](portfolio/graph.png)

## Reconstruct the evidence

| Observation in the recorded run | Interpretation |
| --- | --- |
| Zero preview hits for four failures per account | The initial sample contained failures spread across accounts. Grouping by source would answer a different question. |
| Third failure → #6 Repeated failures | The built-in account threshold was reached. |
| Fourth failure → #7 Account burst v1 | The custom rule fired. Retaining its version identifies which definition applied. |
| Fifth failure → #8 Brute force | A separate source-based threshold was met. Five linked records, #13–17, appear on the [report](reports/investigation.pdf). |
| Five events in the graph, 17 in the stream | The graph is scoped to this run. Dashboard totals include the earlier sample. |

**Disposition.** The source was the simulation lab. The records document failed sign-ins and do not prove a successful intrusion. The analyst used local guidance, approved a triage note, assigned the case and closed #8 as an exercise. The other detections remain separate records. No machine was blocked. The approval and status change appear on page 2.

**Live handling would differ.** Check the original event times and logon types, look for later successes, compare with maintenance windows and verify with the owner. A stale service credential is a plausible alternative explanation. If corroborating evidence suggests compromise, escalate with the evidence IDs. Never send a masked address to an external reputation service.

## What changed during engineering review

- **Lost acknowledgment.** A client can time out after a successful commit. A persistent checkpoint alone would resend records. A server-side event identity makes those retries safe. The [restart test](../tests/test_telemetry.py) exercises both sides of that failure.
- **Approval compatibility.** Adding the stream to a shared query changed the fingerprint of pending playbooks. The [review fix](https://github.com/Tejahk/Project-Sentinelx/commit/86fe4f5206384697b2174283d59bbf0e5754567f) passed stream identity directly to the guidance cache and preserved existing approval inputs.
- **Trust on continuation pages.** Long advisory text could flow onto a page without its warning. The report now repeats the unverified label and provider in the table header. [Regression tests](../tests/test_reports.py) cover pagination, expiry and changed evidence.

## Interview prompts

**How would you reduce alert fatigue without losing evidence?** Compare overlapping event IDs and correlation subjects before changing a threshold. Link related cases, preview a revision against historical examples, then test both benign and suspicious patterns. The implementation groups repeated hits for one rule while preserving different rule outcomes.

**Why store an evidence join table?** One event can support several detections and one detection can depend on many events. A composite primary key prevents duplicate links. Keeping the trigger separately explains which arrival crossed the threshold.

**What prevents a viewer from executing a playbook?** Server-side authorization checks the authenticated role before the response route. A valid analyst still needs a pending, unexpired preview for the selected stream. The write transaction prevents two approvals from applying the same update.

**Can you correlate a user across two Windows devices?** Device-specific masking intentionally gives the same user different aliases. For a broader investigation, request authorized local verification. A graph edge connects recorded evidence and cannot establish causality.

**What breaks if you add a second worker?** Login sessions, quotas and provider caches are process-local. Requests may reach a worker that cannot recognize the session. Shared session and rate-limit storage would be a prerequisite for scaling this design.

## Resume highlights

- **SOC analyst** · Investigated overlapping MITRE ATT&CK T1110 detections in a controlled lab, traced alerts to source events and documented triage and resolution in an audited PDF.
- **Security engineer** · Implemented keyed telemetry masking, replay-safe Windows ingestion, role-based access and time-limited approval checks for case automation.
- **Software engineer** · Built Flask APIs with transactional SQLite and PostgreSQL storage, versioned detection rules and cross-backend recovery. Verified an 80-test suite under both database configurations.
- **Cybersecurity analyst** · Developed and tested seven synthetic scenarios covering authentication, PowerShell, privilege, web and port activity with evidence-based detection review.
