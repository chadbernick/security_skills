# The first hour

Read this to a team that has just found out. It fits on one screen. `IR first-hour --id <CASE>` prints it with your company's contacts above it.

1. **Name one incident commander (IC).** One person decides. Everyone else does and reports back. Assign the other bridge roles too ([bridge](bridge.md)): scribe, tech lead, liaison.
2. **Move the conversation out of band** if identity, email or chat might be involved. Use the bridge number and chat group from the contact card.
3. **Call the MSP / IR retainer hotline now** with the client id from the card, and get a named lead and a date when a team will actually work your case, not just a callback time. If that's days or weeks away, ask the holding company and the insurer for another firm now. Check the insurer's panel requirement first if the card says panel firms are required.
4. **Call breach counsel and the insurer** in this first hour. Policies have short notice windows. Counsel can put the investigation under privilege.
5. **Page the holding company** if the card's escalation rule matches. `IR open` tells you when it does.
6. **If money left in a fraudulent payment, call the bank's fraud desk now** to request a recall, then file at ic3.gov. Hours matter.
7. **Write down what you know, with times (UTC):** who noticed what, when, on which system. `IR open` and `IR log` start the timeline.
8. **Start the log exports now.** Entra sign-ins can be as short as 7 days, Okta about 90, CloudTrail lookup 90, and web logs rotate. Export in parallel with containment, not before it.
9. **If this looks automated or agentic** (thousands of varied requests in bursts, every variation retried, changes chained minutes apart), assume it moves in minutes. Cut off the credential it's using and the app it's attacking now, while you keep investigating.
10. **Work the DO NOW steps only** until the MSP is on the bridge: `IR plan --id <CASE> --mode now`. HOLD FOR MSP steps wait unless active damage forces it.

## Do not

- **Don't power off, reboot, reimage, wipe or "clean up"** anything yet. Isolate instead. The exception is data being encrypted or deleted right now: then isolate first and record why.
- **Don't log in to a suspect server with Domain Admin or Global Admin credentials.** An implant can harvest them. Use a separate admin account from a clean device.
- **Don't delete compromised users, apps, keys or VMs.** Disable, deactivate or isolate. Deleting destroys the evidence of what they did.
- **Don't reboot a suspect firewall, VPN gateway or router.** Implants there often live only in memory.
- **Don't upload samples or suspicious files to VirusTotal** or other public services. The attacker can see uploads.
- **Don't reply to the attacker, the ransom note or the fraudulent email thread.** Counsel and the IR firm handle any contact.
- **Don't tip off a suspected insider.** No changes to their access and no questions until Legal says so.
- **Don't discuss the incident on corporate email or chat** if identity is in scope, and don't post about it publicly.
- **Don't restore from backup yet.** First confirm the backups are clean and that the way in is closed.
