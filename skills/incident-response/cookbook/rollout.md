# Rollout tracker (holding company)

For the holding company's security lead, rolling the skill out to each portfolio company. One row per company. Ask for the evidence in the last column; don't take a verbal yes.

| Milestone | Done when | Evidence to send you |
| --- | --- | --- |
| **Day 0: profile** | `IR profile check` says `ready`. The contact card is printed and with the IC and backup IC. The out-of-band chat group exists. | `profile check` output (it holds no secrets) |
| **Day 30: logs exist** | Log retention is confirmed for what they run: Entra sign-ins (7 days on Free, so they need P1/P2 or export to Log Analytics), CloudTrail to S3 in every region, Okta System Log export, web access logs kept 90+ days. Someone has exported each one once and swept it. | One `IR sweep` summary per log source, from a throwaway case |
| **Day 60: first drill** | A 30-minute `IR drill` was run with the IC, backup IC and a scribe, and the MSP hotline was called as "this is a drill". | The drill's `HANDOFF.md`, `sitrep-*.md` and the debrief notes |
| **Day 90: readiness** | The `iac/` templates were reviewed and the useful parts applied through their own change control: evidence storage, read-only responder roles, log archive, alerts. | The PR or change ticket, or a written decision not to |
| **Every year** | Profile reviewed (`last_reviewed` updated), drill repeated with a different scenario, and the MSP and insurer details re-checked. | Same as Day 0 and Day 60 |

Signs a company isn't ready, whatever the checklist says:
- **The drill's sitrep still has the placeholder text:** nobody filled in the status, facts and unknowns.
- **The handoff shows no decisions:** they didn't use `update` or `log`.
- **A HOLD FOR MSP step was overridden in a drill without a convincing reason.**
- **`profile check` lists the MSP hotline or the bank fraud desk as missing.**
