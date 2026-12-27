# Report format

As of: 2026-12-27
Bucket: varies

Local addition: the record, scorecard, breakdown and report layout that used to live in SKILL.md. `report.py` writes this layout for repo findings and probe records; the agent follows it for anything it checks by hand (a technology with no script coverage, a cloud account, a host the user names).

## Record format

One JSON object per finding. Keep them for the whole run.

```json
{"technology": "nginx", "item": "nginx :443", "status": "classical", "owner": "you", "problem": "X25519", "solution": "X25519MLKEM768", "evidence": "built with OpenSSL 3.0.13", "bucket": "key-exchange", "change": "local", "fix": "cookbook/nginx.md#fix"}
```

- `owner`: `you` or `vendor`. Only on `classical` findings.
- `problem`: the algorithm in use now, as observed. `solution`: the algorithm the cookbook moves it to. Leave both out on `pq` findings.
- `unknown` findings add `"blocked_by"`: what stopped the check.

## Scorecard

One row per technology that has at least one finding.

```
   TECHNOLOGY   BUCKET        🟢 GOOD  🔴 BAD  🟡 NO CONTROL  ⚪ UNKNOWN  WORST ITEM                                    REQUIRES ACTION
🔴 openssh      key-exchange     2        1          0            1       apple.conf puts ecdh-sha2-nistp256 first      YES
🔴 python       key-exchange     0        1          0            0       python3 links OpenSSL 3.0.15, kex=X25519      YES
🔴 tailscale    key-exchange     0        1          0            1       v1.98.8 is below 1.106                        YES
🔴 jwt-jose     auth-cert        0        2          0            0       RS256 in services/auth/verify.ts:41           YES
🟡 azure        key-exchange     1        0          2            0       Blob Storage negotiates secp384r1             NO
🟢 nodejs       key-exchange     1        0          0            0       -                                             NO

🟢 secured, verified on the wire   🔴 needs attention, you can fix it   🟡 out of your control, the vendor must fix it   ⚪ unknown, the check could not finish
Not in use: rust (no Cargo.toml in scope), gpg (zero keys), gcp-kms (KMS API disabled)
```

Rules:

- **Counts.** Each column counts findings with that label. Every finding lands in exactly one column.
- **Row status**, the emoji that starts the row. First match wins:
  1. 🔴 when the row has any 🔴 or ⚪ finding.
  2. 🟡 when it has any 🟡 finding.
  3. 🟢 when every finding is 🟢.
- **WORST ITEM.** The worst 🔴 finding. With no 🔴, the worst ⚪. With neither, the worst 🟡. Write `-` when the row is all 🟢. Never put good news in this column. Keep it under 50 characters.
- **REQUIRES ACTION.** `YES` when the row status is 🔴. `NO` otherwise.
- **Order.** 🔴 rows, then 🟡, then 🟢. Inside each group sort by bucket priority, then by 🔴 count.
- **Legend.** Always print the legend line. Print the `Not in use` line only when there is something to list.

## Breakdown

Print it right after the scorecard. Every technology on the scorecard appears once, under its row status, in scorecard order. Leave out a heading that has no entries.

```
🔴 NEEDS ATTENTION

openssh (key-exchange)
  Problem algorithm:   ecdh-sha2-nistp256, an elliptic curve key exchange
  Solution algorithm:  mlkem768x25519-sha256, hybrid ML-KEM-768 plus X25519
  Where:               your SSH client. /etc/ssh/crypto/apple.conf line 9 puts the classical algorithm first
  Next steps:          1. [local] Add `KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512` under `Host *` in ~/.ssh/config
                       2. Verify: ssh -v git@github.com 2>&1 | grep 'kex: algorithm'
  Unknown:             build.internal was unreachable. Rerun on the VPN.
  Guide:               cookbook/openssh.md#fix, https://www.openssh.com/pq.html

🟡 OUT OF YOUR CONTROL

azure (key-exchange)
  Problem algorithm:   secp384r1 on Blob Storage and Key Vault
  Owner:               Microsoft. No customer setting exists
  Proof:               offered only X25519MLKEM768, handshake refused
  Until it changes:    encrypt sensitive payloads before upload (cookbook/age.md)

🟢 SUCCESSFULLY SECURED

nodejs (key-exchange)   v24.14.1 negotiates X25519MLKEM768
```

Rules:

- **🔴 entries.**
  - `Problem algorithm` and `Solution algorithm` come from the records' `problem` and `solution`, each with a plain description of five words or fewer.
  - `Where` names the file, version or host that decides it.
  - `Next steps` are numbered, come from the cookbook's Fix section, carry the change class tag, and end with the Verify command.
  - `Unknown` appears only when the row has ⚪ findings. It states what blocked each check and what resolves it.
  - `Guide` is the cookbook section, plus the most relevant link from the cookbook's Sources.
- **🟡 entries.** Name the owner, state the proof, and give the cookbook's workaround or `none` under `Until it changes`. Give no next steps the user cannot take.
- **🟢 entries.** One line each: what was verified and the algorithm negotiated.
- A row with several 🔴 findings lists each problem algorithm on its own `Problem algorithm` line.

## Report Format

The content of every report output in SKILL.md Workflow step 6: the chat, `.md`, `.html` and `.yaml` all carry these fields.

```
pq-migrate: <sweep | technologies named | report for REPO>
Date:       <YYYY-MM-DD HH:MM>
Scope:      <machine | repo path | hosts | cloud>
Device:     <OS and version> | detection by <script | script and agent | agent>, and why
Scorecard:  <the Scorecard>
Breakdown:  <the Breakdown>
Fix plan:   <every fix step from step 6, grouped by technology, with change class tags and Verify commands>
Verified:   <checks that passed on the wire in this run> | <not verified, and why>
Stale:      <cookbooks past STALE_AFTER_DAYS that decided an action>
Next:       <the highest-priority finding still open>
```

Never report a finding as `pq` unless its Verify step passed in this run.
