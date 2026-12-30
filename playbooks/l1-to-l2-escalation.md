# L1-to-L2 phishing escalation playbook

1. Log case ID, reporter, mailbox, received UTC, message ID and SHA-256. Preserve original mail and trusted gateway metadata.
2. Ask through the approved internal channel whether the user clicked, submitted credentials, opened a file, allowed macros, or approved a payment. Record the user's account and device securely.
3. Search approved mail telemetry using the message ID, subject, sender/domain and normalized indicators. Record delivered, quarantined, opened and clicked evidence separately.
4. Escalate urgently for credential submission, attachment execution, payment change or multi-user exposure. Hand over the timeline, evidence locations, affected users, verdict, confidence and actions already taken. Request relevant identity, mail and endpoint pivots.
5. Propose mailbox purge, scoped block, session revocation or endpoint isolation based on observed impact. Apply response actions only through authorized owners and change procedures.
6. Close or transfer with documented ownership, next update time and evidence retention reference. Record the reason if classified benign or inconclusive.

**Handoff:** Case ID | UTC window | exposure | evidence | verdict and confidence | scope | actions taken | requested actions | owner
