# Role cards

Print these. Each fits on half a page.

## Exec sponsor / CEO

**What you'll get.** A sitrep every 30 minutes from the liaison, over the out-of-band channel. It covers current status, confirmed facts, unknowns, actions taken, what's contained, the next 30 minutes, and the decisions needed from you.

**Decisions only you can make:**
- Taking systems down, or keeping them down, when that stops the business.
- Spend: the IR firm, overtime, emergency licences.
- What customers, staff and the board are told, and when. Do this with counsel.
- Anything to do with a ransom or extortion demand. Do this with counsel and the insurer, after a sanctions check.
- Whether to notify the insurer and regulators. Counsel tracks the deadlines from hour one.

**Please don't:**
- Join the technical bridge for updates. Every question there slows the people fixing it. Ask the liaison.
- Email or message about the incident on corporate systems. Use the out-of-band channel.
- Promise customers or the press anything about cause or scope until the IC and counsel agree.
- Contact the attacker, or reply to their email.

## Scribe

You keep the record. It's what the MSP, counsel, the insurer and the post-incident review will rely on.

**The four commands you'll type:**

| When | Command |
| --- | --- |
| Something is seen or decided | `IR log --id <CASE> --kind event\|decision --text "..." --by <WHO>` |
| An action is done | `IR step --id <CASE> --step <STEP> --status done --by <WHO> --approved-by <IC> [--note "..."]` |
| Every 30 minutes | `IR sitrep --id <CASE>`, then fill in *Current status*, *Confirmed facts* and *Unknowns* |
| MSP joins, or a shift changes | `IR handoff --id <CASE>` |

**Capture word for word:** times in UTC; who approved what; exact ids (instance ids, user names, app ids, ticket and bank case numbers); what was isolated or disabled, and how to undo it.

**Never write down:** passwords, keys, tokens or other secret values. Write "the prod DB password in Secrets Manager", not the password.

`--note` is for comments. If the IC overrides a safety gate, use `--override-reason` and write down their reason.
