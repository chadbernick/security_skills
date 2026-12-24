# Playbook: vendor, MSP, integration or CI/CD supply-chain compromise

Plan type: `supply-chain`. It pulls in the credential-compromise steps. There are two directions: you're the downstream victim of a vendor's compromise, or you're the vendor and your customers are downstream.

## You're downstream (a vendor was compromised)

- **Find every trust you gave them:** multi-tenant apps and consent grants (search by appId), cross-account IAM roles and external IDs, B2B guest accounts and federation, API keys you issued them, VPN or remote-access accounts, and RMM agents on your hosts.
- **Review their identities' activity** from the vendor's disclosure window or earlier (the FBI said at least from 1 October 2026 for ConnectWise), including failed sign-ins (`az-sp-hunt`, `aws-access-analyzer`).
- **Contain:** disable their app's service principal (don't delete it), restrict their cross-account role with a deny policy, and disable their accounts. Keep these in place until the vendor provides formal restoration guidance.
- Ask the vendor for IOCs, the affected-customer list and the timeline. Record what they say and when.

## You're the vendor (or MSP)

- Assume every customer tenant your compromised identity could reach is in scope. Notify customers early, with concrete hunting guidance: app IDs, IPs, time window and what to disable (`any-customers`).
- Rotate the multi-tenant app's credentials, tighten its permissions to the minimum, and review every tenant it's installed in.

## CI/CD and packages

- Pipeline compromise: disable suspect workflows and runners (`gh-disable-workflows`), review workflow file changes and new secrets or deploy keys (`gh-audit`), and rebuild artifacts from a verified commit (`gh-clean`). Treat everything the pipeline's credentials could publish (packages, images, app-store builds) as suspect. The FBI saw agents modify iOS app distribution infrastructure through exposed cloud credentials.
- Malicious dependency: find every repo, lockfile and build that pulled the bad version, and every secret those builds could read. The fix is to remove the dependency, pin a known-good version and rotate credentials, never just to upgrade it. (The optional `incident-triage` companion skill has a malicious-package checklist.)
