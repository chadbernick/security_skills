# Running the bridge

Use this when the people on the call are not full-time incident responders and the holding company's security lead may not be on the bridge. The roles keep one person deciding, one person writing, and the technical work separate from executive updates.

## Four roles

| Role | Does | Doesn't |
| --- | --- | --- |
| **Incident commander (IC)** | Decides and approves every step that changes anything (`--approved-by`). Sets severity. Runs the bridge agenda. Hands over explicitly at shift change. | Type commands. An IC with hands on a keyboard stops seeing the whole incident. |
| **Scribe** | Keeps the timeline in UTC with `IR log` and `IR step`: what was seen, decided and done, by whom. Writes the sitrep every 30 minutes (`IR sitrep`). | Filter. Write it all down; the report sorts it later. |
| **Tech lead** | Runs the DO NOW steps with the responders, reports results to the IC, and says plainly what's unknown. | Approve their own irreversible changes. |
| **Liaison** (exec / MSP / holding company) | Takes the sitrep to executives and the holding company, and is the MSP's and counsel's point of contact. Keeps them off the technical bridge. | Make technical promises the tech lead hasn't confirmed. |

In a small team one person can be scribe and liaison. Never combine IC and tech lead. Printable cards for the exec sponsor and the scribe are in [cards](cards.md).

## Bridge rhythm

- **Every 30 minutes:** a 5-minute checkpoint. The tech lead reports, the IC decides the next 30 minutes, the scribe runs `IR sitrep --id <CASE>` and the liaison sends it.
- **Everything else** happens in the working channel, not on the full bridge.
- **Severity changes, new environments or new incident types:** `IR update --id <CASE> --by <IC> --reason "..." [--severity P1] [--add-env ...] [--add-type ...]`. The update is logged as a decision and re-checks the escalation rule.

## The 30-minute sitrep

`IR sitrep --id <CASE>` fills in what the case file knows and leaves the rest marked for the scribe. Its sections:

1. **Current status:** one sentence the IC agrees with.
2. **Confirmed facts:** what is known for certain, with times.
3. **Unknowns:** how they got in, what they took, whether they still have access. Saying "unknown" is fine. Guessing isn't.
4. **Actions taken** in the last 30 minutes.
5. **Containment in place.**
6. **Next 30 minutes.**
7. **Decisions needed, and from whom:** approvals for gated steps, spend, business impact, notifications.

Send it only over the out-of-band channel.

## Shift handover and MSP takeover

When the IC changes, or the MSP / IR firm takes over, go through this out loud and record it:

- [ ] **Who is IC now?** Record it: `IR update --id <CASE> --commander <NAME> --by <OLD_IC> --reason "shift change"`.
- [ ] **Who approves HOLD FOR MSP steps from here?** Usually the MSP lead with the company IC.
- [ ] **What is isolated, disabled or blocked right now**, and what would reverse each one? (`IR handoff` lists it under *Containment in place now*.)
- [ ] **What is still uncontained** or unknown?
- [ ] **Which approvals are pending**, and which steps are blocked and why?
- [ ] **Which steps were done before their preservation step**, so evidence may be incomplete?
- [ ] **Which evidence has been handed over, to whom** (`IR evidence transfer`), and does `IR evidence verify` still pass?
- [ ] **Notification clocks:** which deadlines counsel is tracking, and when the next one falls.
- [ ] **Next sitrep time** and who sends it.

Then run `IR handoff --id <CASE>` and share `HANDOFF.md` over the agreed channel. Rebuild it at every shift change.
