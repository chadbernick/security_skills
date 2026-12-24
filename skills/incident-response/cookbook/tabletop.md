# Day-0 onboarding and the 10-minute dry run

Do this when a company adopts the skill, then every quarter and after any change of MSP, insurer or IC. It proves the numbers work and the team can run the first hour without help.

## Onboarding (about an hour, once)

1. `IR profile init --out ir-profile.toml`, then fill it in: IC and backup, exec sponsor, holding-company escalation and its paging rule, MSP hotline and client id, IR retainer, insurer hotline, policy number and panel rule, breach counsel, the bank's fraud desk, and the out-of-band bridge and chat group. Add cloud account ids, tenant ids and evidence bucket names.
2. `IR profile check --profile ir-profile.toml` until it says `ready`. It also warns about values that look like secrets: the profile holds phone numbers and ids, never passwords or tokens.
3. Store the profile where responders can reach it when email and chat are down: a printed copy with the IC and backup, and a copy on each responder's laptop. Set `IR_PROFILE` to its path, or keep it as `./ir-profile.toml` where cases are opened.
4. Set up the out-of-band chat group and test the bridge number.
5. Consider the readiness templates (`IR iac`) so evidence storage, read-only responder roles and log retention exist before they're needed. Entra sign-in logs on the Free tier keep only 7 days.

## The 30-minute drill

Once the dry run below works, practise a whole incident: `IR drill --scenario bec|ransomware|cloud-compromise --out ./drill-practice` writes synthetic logs and an inject sheet (`INJECTS.md`) for a facilitator. The team opens a case, sweeps, hits the gates, updates scope, registers evidence, writes a sitrep and builds the handoff, all offline on one laptop. Or ask the AI assistant to "run a drill", and it facilitates. Send the drill's `HANDOFF.md` and sitreps to the holding company afterwards ([rollout](rollout.md)).

## The 10-minute dry run

Run it with the IC, the backup IC and whoever would be scribe. Use a test case id; delete the case folder afterwards.

1. **Minute 0:** `IR open --id DRILL-<DATE> --company "<CO>" --env <YOUR_ENVS> --type bec --severity P2 --commander <IC>`. Did it print an escalation line? Is that what your holding company expects for a P2 BEC?
2. **Minute 1:** `IR first-hour --id DRILL-<DATE>`. Read the contact card out loud. Is anything marked *not filled in*?
3. **Minute 3:** Call the MSP hotline and say it's a drill. Did a person answer? Did they recognise the client id? How long until a callback?
4. **Minute 5:** Dial the out-of-band bridge and post in the chat group. Can everyone join from a personal phone?
5. **Minute 6:** `IR plan --id DRILL-<DATE> --mode now`. Pick one READ-ONLY step and have the tech lead say exactly where they'd run it (the *run in* line) and with which account. Do they have that access today?
6. **Minute 8:** `IR update --id DRILL-<DATE> --by <IC> --reason "drill: payment sent" --severity P1`, then `IR sitrep --id DRILL-<DATE>`. Would your executives understand it?
7. **Minute 10:** Write down every gap: a wrong number, missing access, an unclear approver. Fix the profile the same day.

Then delete the drill case: `rm -r incidents/DRILL-<DATE>`.
