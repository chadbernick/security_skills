# Sources and licences

All playbook text in this skill is our own writing. Where a fact or recommendation comes from a source, the text names it. No third-party text is vendored or copied.

## Frameworks

- NIST SP 800-61r3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (CSF 2.0 aligned). The lifecycle phases follow it. https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST SP 800-83r1, *Guide to Malware Incident Prevention and Handling for Desktops and Laptops*. Used for the malware containment options. https://csrc.nist.gov/pubs/sp/800/83/r1/final
- NIST ransomware protection and response (NIST IR 8374, the CSF ransomware profile). https://csrc.nist.gov/Projects/ransomware-protection-and-response
- CISA, *Federal Government Cybersecurity Incident and Vulnerability Response Playbooks*. Used for the phase structure and the coordination and notification steps. https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf

## Environment playbooks referenced

- aws-samples/aws-incident-response-playbooks. Docs are CC BY-SA 4.0 and code is MIT-0. Referenced, not copied: the scenario list, the triage-guide approach, and the AgentCore scenarios. https://github.com/aws-samples/aws-incident-response-playbooks
- aws-samples/aws-incident-response-playbooks `ai-playbooks/` (core router, template and the 8 scenario playbooks: API security breach, credential compromise, cryptomining, data access, EC2 compromise, ransomware, root takeover, STS token abuse), harvested 22 Dec 2026 with the kiro-chrome-extension skill to the gitignored `reports/aws-ir-playbooks/`. The source for the `aws-ir-role`, `aws-root-*`, `aws-sts-trace`, `aws-imds-check`, `aws-trust-restrict`, `aws-asg-detach`, `aws-ssm-lateral`, `aws-api-*`, `aws-waf-block`, `aws-ransom-scp`, `aws-snapshot-lock`, `aws-s3-versions`, `aws-miners-*` and `aws-cost-relief` steps, the cryptomining playbook, the close-out requirement, and the IAM-denial handling. The shape is paraphrased and the commands are standard AWS CLI. MIT-0 (code) / CC BY-SA 4.0 (docs).
- AWS Security Incident Response user guide. https://docs.aws.amazon.com/security-ir/latest/userguide/what-is.html
- AWS Builder Center, *Practical AWS incident response playbook*. https://builder.aws.com/content/3Feb5jtCxoIy7cv4W44YxE46bP7/practical-aws-incident-response-playbook-detect-investigate-contain-and-recover
- Microsoft Learn, *Compromised and malicious applications investigation*. Used for the investigation order in malicious-app.md. https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-compromised-malicious-app
- Google Cloud, *Data incident response process*. Used for the phase and role structure of `gcp-support` and the Essential Contacts note. https://docs.cloud.google.com/docs/security/incident-response
- Google Cloud, *Respond to compromised Google Cloud credentials*. The source for the GCP containment order: deny policy before disable or delete, the 60-minute wait, gcloud token revocation, federated tokens, and post-revocation hunting. https://docs.cloud.google.com/docs/security/compromised-credentials
- Google Cloud, *Revoking user access* (best practices). Used for blast-radius mapping, OS Login, member-domain restriction, API key and OAuth secret rotation, database access, and redeploying App Engine. https://docs.cloud.google.com/docs/security/data-loss-prevention/revoking-user-access
- Google Cloud security guides harvested on 22 Dec 2026 with the kiro-chrome-extension skill (39 pages linked from *Revoking user access*; local copies in the gitignored `reports/gcp-security-docs/`). Used for abuse notices and the automatic disabling of exposed keys (*Respond to abuse notifications*, enterprise foundations catalog), cryptomining response (*Mitigate cryptocurrency mining attacks*), Bucket Lock (*Mitigate ransomware attacks*), workforce session revocation, and deny-policy inheritance and limits (*Deny policies*).
- Google Cloud Well-Architected Framework, *Manage incidents and problems*. https://docs.cloud.google.com/architecture/framework/operational-excellence/manage-incidents-and-problems
- Google Cloud / Mandiant Incident Response services. https://cloud.google.com/security/consulting/mandiant-incident-response-services
- Noah McDonald and Wes Guerra, *Google Cloud Platform Forensics* poster. The source for the log inventory and retention, audit-field interpretation, status codes, impersonation detection, service account types, and the GCP attack matrix in `environments/gcp.md` and the `gcp-audit` sweep rules. Local copy; not redistributed.
- Daniel Rodriguez, *Incident Response in Google Cloud Platform*, 2600 Malmö, December 2022. Used for VM evidence sources, the Ops Agent, VPC Flow Logs, Packet Mirroring and the snapshot workflow. https://malmo.2600.se/slides/December2022/
- Sygnia, *Incident response to cloud security incidents: AWS, Azure and GCP best practices*. Used for SCC/SecOps wiring, snapshot-then-redeploy, and multi-project monitoring. https://www.sygnia.co/blog/incident-response-to-cloud-security-incidents-aws-azure-and-gcp-best-practices/
- Azure/Azure-Sentinel Playbooks (Logic Apps automation). These are SOAR automations a company can wire to the `contain` steps. https://github.com/Azure/Azure-Sentinel/tree/master/Playbooks
- Splunk SOAR playbooks. https://research.splunk.com/playbooks/

## Skill-format references

- mukul975/Anthropic-Cybersecurity-Skills `building-incident-response-playbook` (Apache-2.0). Used for the playbook template elements: triggers, severity and escalation criteria, and automation boundaries.
- thomasmoreai incident-response-playbook (skillsdirectory.com). Used for the governance, privilege and notification-tracking elements.

## DDoS and insider threat

These were found through web search and saved with the kiro-chrome-extension skill to the gitignored `reports/ddos-insider/` on 22 Dec 2026. Everything here is paraphrased.

- CISA, FBI and MS-ISAC, *Understanding and Responding to Distributed Denial-of-Service Attacks* (updated March 2024). The source for vector types, ISP coordination, reflection caveats and the reporting contacts. https://www.cisa.gov/resources-tools/resources/understanding-and-responding-distributed-denial-service-attacks
- aws-samples `playbooks/IRP-DoS.md`. The source for priority criteria, the Shield, SRT, WAF, NACL and scaling steps, the metrics, evidence alongside containment, and diversion checks.
- Microsoft Learn, *Components of a DDoS response strategy* and *Azure DDoS Rapid Response*. https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-rapid-response
- Google Cloud, *Best practices for Cloud Armor* (Adaptive Protection, preview mode, rule priorities). https://docs.cloud.google.com/armor/docs/best-practices
- aws-samples `playbooks/IRP-InsiderThreat.md`. The source for Legal-authorized tiers (monitor, reduce, revoke), need-to-know, legal hold, the technical-evidence-only boundary, priority criteria and the per-tier AWS commands.
- CISA, *Insider Threat Mitigation Guide* (2026 edition page; text from the 2020 PDF). Used for the multidisciplinary team, threat management and safety-first handling. https://www.cisa.gov/resources-tools/resources/insider-threat-mitigation-guide
- CMU SEI CERT, *Common Sense Guide to Mitigating Insider Threats*, 7th edition. Referenced for the controls in the post-incident section. https://www.sei.cmu.edu/library/common-sense-guide-to-mitigating-insider-threats-seventh-edition/

## Network appliances and IR as code

These were saved with the kiro-chrome-extension skill to the gitignored `reports/network-iac/` on 22 Dec 2026. Commands are vendor CLI; procedure text is paraphrased.

- Cisco, *Incident Response Escalation Guidance*, and its forensic data collection procedures for IOS, IOS XE, IOS XR, NX-OS, ASA, FTD, Firepower 4100/9300 and FMC, plus the IOS hardening guide. https://sec.cloudapps.cisco.com/security/center/resources/ir_escalation_guidance
- Palo Alto Networks, *How to Perform Remediation of Compromised NGFW and Panorama Devices* (KB kA14u000000CrO6CAK), *How to Generate and Upload a Tech Support File*, and *Export Technical Support Data* (XML API).
- Juniper, *request support information*, *Verified Exec (Veriexec)* and *Remote Integrity Verification* (Junos documentation).
- Fortinet, *Recommended steps to execute in case of a compromised host* (Community KB 118585) and *Engaging FortiGuard Incident Response Services*.
- Firefly, *Building incident response playbooks-as-code with Terraform*. The variable-driven containment pattern.
- AWS Security Incident Response User Guide, *Deploy containment and EC2 Triage roles* and *Deploy the IAM roles with a StackSet*. Referenced, not copied. https://docs.aws.amazon.com/security-ir/latest/userguide/working-with-stacksets.html

## ARTEX threat intelligence

- FBI FLASH-20261113-001, *Threat Overview of ARTEX Autonomous Penetration Testing Framework*, 13 Nov 2026, TLP:CLEAR (may be shared without restriction). The source for the TTP table, IPs and domains, the recommendations, and the "information requested" checklist in `ir.py`.
- Microsoft Threat Intelligence, *What defenders need to know about ARTEX, the agentic AI framework threat actors abuse*, 25 Nov 2026. The source for the architecture, the tool list, the `artex-enrich/` and `norma/` user agents, the system-activity indicators and the mitigations. https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Cyderes Howler Cell, *ARTEX Unpacked*. The source for the FleetAgent V8 and Sorry ransomware host artifacts and the timeline. https://www.cyderes.com/howler-cell/artex

IOCs are historical. Re-check these sources for updates before relying on `data/artex-iocs.json` in a live incident.

## BEC, Okta, macOS and backups

Read on 23 Dec 2026 with the kiro-chrome-extension skill (pages that render client-side) and saved to the gitignored `reports/bec-okta-macos/`. Everything here is paraphrased.

- Microsoft Learn, *Respond to a compromised email account in Microsoft 365*. The source for the BEC symptom list (forwarding rules, rules moving mail to Notes, Junk or RSS Subscriptions, suspicious Sent and Deleted Items, address-list changes) and the containment order in `playbooks/bec.md` and `az-bec-*`. https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account
- FBI IC3, *Business Email Compromise: The $55 Billion Scam* (PSA240911). https://www.ic3.gov/PSA/2024/PSA240911
- FBI IC3, *Domestic Financial Fraud Kill Chain (D-FFKC) Process* and *International Kill Chain Process* brochures. The source for the victim guidance (recall and Hold Harmless Letter from the originating bank, a complete ic3.gov complaint), the RAT and FinCEN RRT routing, and the 2025 freeze rate. https://www.ic3.gov/Outreach/Brochures/IC3-FFKC_Domestic.pdf and https://www.ic3.gov/Outreach/Brochures/IC3-FFKC_International.pdf
- Okta Developer, *Revoke all user sessions* (`DELETE /api/v1/users/{userId}/sessions`, `oauthTokens`, `forgetDevices`, and the note that app-created sessions aren't cleared). https://developer.okta.com/docs/api/openapi/okta-management/management/tags/usersessions/other/revokeusersessions
- Okta Support, *Okta End All Sessions Function Revokes OAuth and OIDC Tokens*. https://support.okta.com/help/s/article/end-all-sessions-function-revokes-oauth-and-oidc-tokens
- Apple Platform Deployment, *Manage login items and background tasks on Mac* (`sfltool dumpbtm`). https://support.apple.com/guide/deployment/manage-login-items-background-tasks-mac-depdca572563/web
- Veeam, *6-Step Ransomware Response Plan*. Background for the backup-protection step; the step's specific advice is our own. https://www.veeam.com/blog/ransomware-response-plan.html

A search result for `ic3rat.org`, presenting itself as the IC3 Recovery Asset Team, was not used: it isn't an `ic3.gov` or `fbi.gov` domain, and IC3 warns about sites impersonating the RAT. The kill-chain facts above come from the `ic3.gov` brochures.
