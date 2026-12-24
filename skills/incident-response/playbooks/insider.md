# Playbook: insider threat

Plan type: `insider`. It pulls in the data-exfil steps. This covers an authorized employee, contractor or partner misusing legitimate access: data theft, sabotage, or self-granted access. Sources: CISA *Insider Threat Mitigation Guide*, the aws-samples `IRP-InsiderThreat` playbook, and the CERT *Common Sense Guide to Mitigating Insider Threats*.

If the "insider" is really an outsider using stolen credentials, use the credential-compromise playbook instead. The sweep can't tell the two apart; context from HR and the person's manager can.

## What's different

| External attacker | Insider |
| --- | --- |
| Block access fast | Often **monitor first** to establish scope before the subject knows |
| The IR team decides containment | **Legal authorizes every phase**, with HR |
| Evidence supports the fix | Evidence may end up **in court**: chain of custody, legal hold |
| Wide communication is fine | **Strict need-to-know**: the subject, their team and their manager must not learn of it through IR channels |
| The IR team does everything | The IR team supplies **technical evidence only**. HR and Legal handle interviews, discipline and referral. |

## The gate

`insider-legal-auth` comes first and can't be skipped. The tool refuses every step past triage in an insider case, including the pulled-in data-exfil steps, until it's recorded with counsel as the approver. Counsel decides:
- whether to investigate at all, and the scope (systems and time window)
- the tier: **monitor only**, **reduce access** without alerting the subject, or **full revocation**
- whether the monitoring is lawful where the person works, under employment, privacy and works-council rules
- whether the person may be a **whistleblower** making a protected report. Investigating one can be unlawful retaliation.

Safety comes before all of this. Any threat of violence or self-harm goes to security, HR's threat management team and, if imminent, emergency services (`insider-safety`).

## Tiers

- **Monitor only.** Add data-event logging and alerts on the subject's identities without changing their access (`aws-insider-monitor`). Report back to Legal with what's found.
- **Reduce access.** Normal work continues while sensitive stores and transfer paths are closed: a permissions boundary, bucket-policy denies, and a VPC endpoint policy blocking transfers to other accounts (`aws-insider-reduce`).
- **Revoke.** Usually used for active sabotage or on the person's last day, timed with HR. Disable every identity at once, then rotate every shared secret the person knew, and look for access they set up for later (`aws-insider-revoke`, `insider-offboard`).

## Investigate activity, not the person

Look at what the subject's identities did in the authorized window, compared with their job (`insider-scope` and the per-environment `*-insider-scope` steps):
- bulk reads of sensitive data, especially around a resignation or termination
- access outside their role
- permissions or keys granted to themselves (the sweep's `aws-self-grant` finding)
- external sharing and transfers to personal accounts
- clones and forks of source repositories
- new tokens, OAuth apps, forwarding rules, SSH keys and scheduled jobs

Personal characteristics and lawful off-work behaviour are out of scope.

Preserve under legal hold, with checksums, in an evidence store the subject can't reach (`insider-hold`). Hand Legal and HR a factual report with log references (`insider-evidence-only`). Don't interview or confront the subject, and don't recommend discipline.

## Priority

| Priority | When |
| --- | --- |
| P1 | Bulk exfiltration of trade secrets or restricted data, especially by someone leaving; active sabotage; self-created backdoor access in use |
| P2 | Anomalous access to sensitive data with intent unclear; confirmed self-escalation; unauthorized resources |
| P4 | HR flag with no technical anomaly; minor policy violation |

## After

Feed the gaps back into the controls: least privilege, separation of duties, data-loss monitoring on sensitive stores, a joint HR and IT offboarding checklist that revokes every identity on the last day, and a standing multidisciplinary insider-risk team covering HR, Legal, security and IT.
