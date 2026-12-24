# Playbook: DDoS and denial of service

Plan type: `ddos`. Sources: CISA/FBI/MS-ISAC *Understanding and Responding to Distributed Denial-of-Service Attacks* (2024), the aws-samples `IRP-DoS` playbook, Microsoft's *Components of a DDoS response strategy* and *Azure DDoS Rapid Response*, and Google's *Best practices for Cloud Armor*.

DDoS inverts the usual order. Restoring availability comes first, and evidence is collected alongside containment, never before it. Containment may block some legitimate users, so the account owner authorizes how aggressive to be.

## Triage

1. **Is it really an attack?** Product launches, marketing campaigns, partner integrations and media coverage all look like floods. Check with the app owner first (`ddos-triage`). The sweep's `ddos-flood` finding (a high total rate across many sources) flags the pattern but can't tell which it is.
2. **What kind?**
   - **Volumetric L3/4:** saturates bandwidth. The fix is upstream (provider or ISP).
   - **Protocol:** SYN floods and state exhaustion, which hit load balancers and firewalls.
   - **Application L7:** HTTP floods against expensive routes such as search, login and APIs. The fix is a WAF or rate limits.
3. **What's the target?** A CDN, a load balancer, an API gateway, DNS, or an origin that is exposed directly and bypasses the edge.
4. **Is it a diversion?** Floods can cover an intrusion. Check for credential, data or persistence findings in the same window (`ddos-diversion`).
5. **Is it extortion?** For ransom DDoS, don't pay or engage. Preserve the demand and bring in counsel (`ddos-extortion`).
6. **Are you the source?** If your hosts are sending the flood, this is a host compromise, so use the malware playbook (`ddos-outbound`).

| Priority | When |
| --- | --- |
| P1 | Production down or revenue-impacting, and the attack is beating your mitigations |
| P2 | Significant degradation, or an L7 attack bypassing WAF rules |
| P3 | Rate rules triggering, minor latency, autoscaling absorbing it while cost climbs |
| P4 | Auto-mitigated with no visible impact |

## Contain, cheapest lever first

1. **Provider protection.** Check that it's active and mitigating: Shield Advanced (`aws-shield-event`), Azure DDoS Network Protection telemetry, Cloud Armor Adaptive Protection alerts.
2. **L7 controls.** Add an emergency rate-based rule, geographic or IP-set rules for concentrated sources, bot control and IP-reputation lists (`aws-ddos-waf`, `az-ddos-waf`, `gcp-ddos-armor`). Use preview or count mode only if service is still up.
3. **Direct-to-origin attacks.** Use network ACL denies and lock the origin to the CDN or load balancer's address ranges (`aws-ddos-nacl`).
4. **Cost.** Cap autoscaling so the attack doesn't become a bill, and fail over to a static page if the origin is saturated (`aws-ddos-scaling`).
5. **Upstream.** For volumetric attacks, have your ISP or mitigation provider filter, scrub or blackhole the traffic (`ddos-isp`). Reflection attacks come from legitimate servers, so IP blocks there are temporary.
6. **Provider response teams.** AWS Shield Response Team (`aws-srt`; needs Shield Advanced and a Business or Enterprise support plan), Azure DDoS Rapid Response (`az-ddos-drr`; needs DDoS Network Protection), and Google Cloud Armor Managed Protection Plus. Without those, open a provider support case: AWS CIRT takes cases on any support plan.

Watch for the attacker switching vectors once one is blocked.

## After

- Preserve the attack record (`ddos-evidence`) for SLA credits, the provider's post-attack report, cost-protection claims and law enforcement.
- Report to the FBI or CISA, or to MS-ISAC for state and local government (`ddos-report`). Customer status updates go out every 15 minutes at P1 and every 30 at P2.
- Harden (`ddos-harden`):
  - Origins accept traffic only from the edge.
  - Emergency rules stay ready as templates.
  - Autoscaling has ceilings.
  - Health checks drive proactive engagement from the provider.
  - Run a scheduled DDoS simulation with an approved test vendor. Never test against anyone else's infrastructure.
