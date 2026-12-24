# Playbook: business email compromise (BEC), phishing and payment fraud

Plan type: `bec` (pulls in `credential-compromise`). Use it when a mailbox has been taken over, or a lookalike or spoofed address has been used, to redirect a payment, change bank details, divert payroll, or phish customers and vendors from a trusted address. It is one of the most common incidents at mid-sized companies, and the one where hours decide whether the money comes back.

Run it with the environment that hosts the mail: `azure` for Microsoft 365, `gcp` for Google Workspace, plus `okta` if Okta is the identity provider and `macos` or `windows` if an info-stealer on a laptop is the likely source.

## First 30 minutes: the money

- **If a payment went out, call the sending bank's fraud desk before anything else** (`bec-wire-recall`). Ask for a recall for fraud (SWIFT or Fedwire recall) and a Hold Harmless Letter or Letter of Indemnity. The bank's number is on the Day-0 contact card.
- **File at ic3.gov right after the bank call,** with every banking field filled in. Complete complaints go to the FBI IC3 Recovery Asset Team, which runs the Financial Fraud Kill Chain: it contacts the receiving bank and asks it to freeze the funds. International wires go through FinCEN's Rapid Response Team and the FBI's legal attachés. For a large wire, also call the local FBI field office. The IC3 RAT reported freezing about 61% of reported losses in 2025 (IC3 D-FFKC brochure). The time window that applies depends on the case: ask the bank and the FBI [VERIFY].
- Have these ready: sending and receiving bank names, SWIFT/BIC and ABA routing numbers, beneficiary account number and name, amount, transaction reference, and the exact time.
- **Freeze payment changes** (`bec-payment-freeze`). Accounts payable, payroll and treasury hold every pending wire and every bank-detail change from the last 30 days until it's confirmed by phone to a number already on file. Tell them by phone or the out-of-band channel, not by email.

The IC approves the bank call. Don't wait for counsel to call your own bank; bring counsel in at the same time.

## Triage: takeover or impersonation?

`bec-lookalike`: read the full headers of the fraudulent message.

- **Sent from the real mailbox:** account takeover. Contain the account (below) and look for an info-stealer or phishing kit as the source.
- **Sent from a lookalike domain** (`acme-inc.co` for `acme.com`) **or a spoofed display name:** no takeover is needed for the fraud. Block the domain, start takedown, and warn the targets. Check whether the attacker learned the conversation from a vendor's compromised mailbox: then the vendor has the incident, and you tell them.

Severity: P1 if money left or the mailbox belongs to finance, an executive or an admin; P2 for a confirmed takeover with no payment; P3 for impersonation that nobody acted on.

## Scope: what the attacker set up and sent

- **Microsoft 365** (`az-bec-hunt`, `az-mail-hunt`): inbox rules including hidden ones, mailbox forwarding, delegates and SendAs grants, transport rules, message trace of what the user sent, and the Unified Audit Log for rule changes, sends and `MailItemsAccessed`. Microsoft lists the tells: rules that forward to unknown addresses or move mail to Notes, Junk or RSS Subscriptions, suspicious messages in Sent or Deleted Items, recently added external forwarding, and changes to the user's details in the address list.
- **Google Workspace** (`gcp-bec-hunt`): Gmail forwarding, filters, delegates, send-as addresses and OAuth tokens; Gmail, Admin, User and Drive log events in the Admin console's audit and investigation pages; and org-level Gmail routing rules.
- **Both:** new MFA methods and OAuth consents on the account (`az-audit-hunt`, `az-app-review`, `gcp-workspace-hunt`, `okta-hunt`), sign-ins from new countries or hosting providers, and what was read: invoices, contracts, payroll and customer lists tell you who else will be targeted.
- **The recipients:** build the list of customers and vendors who received fraudulent instructions from message trace or Gmail log events. They are the ones who can still lose money.

Save every hunt output to the evidence folder (`IR evidence add`) before anyone deletes a rule.

## Contain (reversible first)

1. Revoke sessions and block sign-in: `az-revoke-user`, `okta-clear-sessions`, `gcp-user-tokens`. A password reset alone doesn't end a stolen session cookie.
2. Disable the rules and forwarding (`az-inbox-disable`), remove unapproved delegates and SendAs grants, disable rogue transport rules (`az-bec-contain`, `gcp-bec-contain`).
3. Revoke OAuth consents for apps you don't recognise (`az-disable-sp` for the app).
4. If an info-stealer is suspected, contain the laptop (`mac-isolate`, `win-isolate`) and treat every session and credential on it as stolen (`mac-stealer-scope`).

## Eradicate and recover

Reset the password and MFA after verifying the person out of band, remove attacker-added methods and apps, and rotate anything the mailbox exposed ([credential rotation](../cookbook/credential-rotation.md)). Then `bec-harden`: call-back verification for every payment or bank-detail change, external auto-forwarding blocked by default, DMARC at `p=reject`, external-sender banners, phishing-resistant MFA for finance and executives, and lookalike-domain monitoring.

## Notify

- Warn customers and vendors who got fraudulent instructions by phone, to known numbers (`bec-warn-contacts`).
- Counsel decides whether mailbox access is a reportable breach: mailboxes usually hold personal data.
- The insurer: many cyber policies cover social-engineering fraud only with prompt notice and specific endorsements.

Sources: Microsoft Learn, *Respond to a compromised email account in Microsoft 365*; FBI IC3, *Business Email Compromise: The $55 Billion Scam* (PSA240911) and the Domestic and International Financial Fraud Kill Chain brochures. See [SOURCES.md](../SOURCES.md).
