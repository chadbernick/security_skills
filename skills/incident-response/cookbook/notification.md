# Notification and reporting

Counsel makes every notification decision. The skill lists the common clocks, tracks the decisions in the timeline, and makes sure nobody forgets one. **Every deadline below is marked [VERIFY]**: it depends on the company's facts, sector and jurisdictions, and laws change. Never present one as settled.

## Who and when (common cases)

| Who | Trigger and clock [VERIFY] | Notes |
| --- | --- | --- |
| Cyber insurer | Per policy, often "as soon as practicable". Some policies set hours. | Before you engage vendors the policy may not cover |
| SEC (US public companies) | Form 8-K Item 1.05 within four business days of determining the incident is material | The materiality determination itself must not be unreasonably delayed |
| EU/UK GDPR supervisory authority | Within 72 hours of becoming aware of a personal data breach, unless it's unlikely to result in risk | Individuals too, if high risk |
| NYDFS (23 NYCRR 500.17) | 72 hours from determining a reportable cybersecurity incident; 24 hours for an extortion payment | Covered financial entities |
| HIPAA (HHS OCR) | Without unreasonable delay, at most 60 days from discovery; media too if over 500 residents of a state | Business associates notify the covered entity |
| US state breach laws | Vary by state: content, timing and AG notice thresholds | Map by affected residents' states |
| CIRCIA (CISA) | 72 hours for covered incidents, 24 hours for ransom payments, once the final rule is in force | Covered critical-infrastructure entities |
| Downstream customers/tenants | Contracts and DPAs often set 24 to 72 hours | Supplier and MSP incidents especially |
| Law enforcement | Voluntary in most cases, but strongly advised | FBI field office or IC3; CISA. For ARTEX, the report's FBI checklist. |
| Card brands / acquirer | PCI DSS incident response obligations | If cardholder data could be involved |

## Record each decision

```bash
IR log --id <CASE> --kind decision --phase notify --by counsel \
  --text "GDPR: notifiable (contact data, ~4,000 EU residents). Aware 2026-12-20T05:00Z, deadline 2026-12-23T05:00Z."
```

Record "not notifiable" decisions too, with the reason. The post-incident review and any regulator will ask.

## Writing notices

Counsel drafts or approves every external word. Facts the drafts will need, from the case: what happened, when, what data, how many people, what you've done, and what recipients should do. Don't admit liability, speculate about attribution, or promise outcomes. A notice that names "ARTEX" or an AI attack needs the same evidence standard as any other attribution.
