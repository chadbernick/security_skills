# Post-incident review

Hold the review within two weeks, while memory is fresh. Keep it blameless: the question is what let this happen and what will stop it next time, not who to blame.

## Agenda

1. **Timeline:** from `IR report`. Mark first attacker activity, first detection, declaration, MSP engagement, first containment, eradication and recovery.
2. **Metrics:** time to detect (first activity to first alert), time to declare, time to MSP engagement, time to contain, and time to recover. For an automated or agentic intrusion, compare time-to-contain against the attacker's time to privileged access. That gap is the finding.
3. **Root cause:** the specific bug or exposure, and the class it belongs to.
4. **Detection gaps:** what should have fired and didn't, what fired and was ignored, and which logs you needed and didn't have.
5. **Response friction:** missing access, numbers nobody could find, unclear owners, slow approvals, tooling gaps. Fix the Day-0 profile (`ir-profile.toml`) the same week.
6. **Actions:** each one with an owner and a date.

## Where the fixes go

| Gap | Fix |
| --- | --- |
| The bug class that let them in | Scan every repo for the same class, not only the one that was hit, with your SAST and secret scanners. Attackers, and agents especially, find the sibling bug. |
| A vulnerable dependency or edge device | Patch, then watch CISA KEV for the products you run |
| A detection that didn't fire | Add the rule to your SIEM or EDR, reproduce the technique in a test environment, and confirm it fires |
| A sweep rule that missed it | Add the pattern to `scripts/sweep.py` with a test fixture |
| A step the plan didn't have | Add it to `scripts/runbooks.py` with the right effect tag, stage and `needs` |
| Missing roles, evidence storage, isolation groups or log retention | The `iac/` templates (`IR iac`), applied through your own change control |
| New IOCs | Add them to `data/artex-iocs.json` with source and date |
| Contacts or approvals that slowed the bridge | Update `ir-profile.toml` and re-run the tabletop ([tabletop](tabletop.md)) |

If your organization also uses the optional companion skills (`incident-triage`, `web-app-hardening`, `llm-app-hardening`, `container-hardening`, `cve-triage`), run them across the affected repos as part of this step.
