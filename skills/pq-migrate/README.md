# pq-migrate

An agent skill that finds the classical cryptography (RSA and elliptic curves) a repo, a machine and its services still depend on, ranks it by what harvest-now-decrypt-later exposes today, proves what goes over the wire, and hands a person or an auto-remediation tool an ordered plan with the exact edits a person approves.

**[Open the interactive explainer](https://chadbernick.github.io/security_skills/pq-migrate/)**: a five-minute interactive walkthrough in your browser. From a clone it's `explainer/index.html`.

Standard-library Python 3.11+. The 197 technology cookbooks are vendored from [disler/post-quantum-cryptography-migrator](https://github.com/disler/post-quantum-cryptography-migrator) (MIT, see UPSTREAM.md); the engine around them is this suite's.

![The explainer's opening: the math that protects the internet is running out of time](images/01_pq_migrate_hero.png)

## What it does

1. **Scan** (`scripts/scan.py`): structured rules for the places a repo decides its own cryptography. Dockerfiles and image tags, compose and Kubernetes YAML, Terraform and CloudFormation load-balancer and CDN policies, nginx / HAProxy / Caddy / Traefik / Envoy / Istio / ingress-nginx / PostgreSQL / Postfix / SSH configs, go.mod and Go TLS configs, Node version files and TLS options, Python and Rust manifests, SOPS and age files, SealedSecrets, JWT, JWE and WebAuthn code, Ollama and PostgreSQL connection strings, and committed private keys. Every version and threshold comes from `pq_facts.json`, where each entry quotes the cookbook sentence it rests on and that cookbook's `As of` date; a finding using a fact older than 60 days is marked `stale`. The 560 `signals.tsv` rows run as inventory, so the agent knows which cookbooks to open.
2. **Probe** (`scripts/probe.py`): three separate modes. `--local` checks this machine's openssl (OpenSSL 3.5+, 4.x or LibreSSL), the SSH client's effective key exchange, Node and Python. `--client-check` listens on 127.0.0.1 and reads the ClientHello a runtime sends, so it shows whether the first key share is the hybrid, without any network. `--probe` runs the control, hybrid-only and hybrid-plus-X25519 handshakes from cookbook/openssl.md (and STARTTLS, QUIC and SSH variants) against hosts the user names. A timeout, reset or missing line is `unknown`, never `classical`, and `vendor` needs an explicit refusal of the hybrid-only offer.
3. **Surface** (`scripts/surface.py`): exposure classes (`internet_long_lived`, `internet_ephemeral`, `internal_network`, `dev_only`, `loopback_only`) and end-to-end hop chains: viewer to edge, edge to origin, app to database, model server and outside APIs, developer and CI to the git host, and ciphertext stored in git. A chain stays open while any hop is classical.
4. **Report** (`scripts/report.py`): P0–P3 computed from bucket, severity and exposure; the 🟢 🔴 🟡 ⚪ scorecard; triage that lowers a priority or claims `vendor` is rejected without evidence; SARIF 2.1.0; the remediation plan; the incident handoff; the fleet board.

![Four stages: scan, probe, surface, report](images/02_four_stages.png)

Key exchange ranks first: traffic and ciphertext recorded today can be decrypted later. Signatures rank lower: forging one needs a quantum computer at the time of the attack.

![Priority simulator from the explainer, using surface.py's tables](images/03_priority_simulator.png)

![Hop chain simulator: every classical hop has to close](images/04_hop_chain_simulator.png)

## Modes

- **sweep**: the whole repo, and this machine when the scope includes it.
- **urgent**: committed keys, ciphertext in git, key exchange set in server and load-balancer config, and cleartext, high and critical only, with `report.py --incident-handoff` and cookbook/under-attack.md.
- **pr**: `--diff`, `--baseline`, expiring owned suppressions (`.pq-migrate-ignore.json`), and exit 2 on a new high finding; an edited suppression file is a finding of its own.

![Fleet board: repos ranked by status, open HNDL chains, P0 count and classical pins](images/05_fleet_board.png)

## Quick start

```
python3 scripts/tools.py doctor
python3 scripts/scan.py --repo . --out reports/pq-scan.jsonl --inventory reports/pq-inventory.jsonl
python3 scripts/probe.py --local --out reports/pq-probe.jsonl
python3 scripts/probe.py --host api.example.com --host git.example.com --protocol ssh       # lists, contacts nothing
python3 scripts/surface.py --repo . --scan reports/pq-scan.jsonl --probe reports/pq-probe.jsonl --out reports/pq-surface.json
python3 scripts/report.py --scan reports/pq-scan.jsonl --surface reports/pq-surface.json --probe reports/pq-probe.jsonl \
    --repo . --out reports/pq-report.md --plan reports/pq-plan.json --sarif reports/pq.sarif
python3 scripts/mkpatch.py --repo . --edits reports/edits.json --out reports/pq.patch --verify
```

Nothing leaves the machine except `probe.py --probe` (which prints every target first, refuses private and metadata addresses, and needs `--allow-repo-hosts` for hosts read from the repo) and `tools.py doctor --osv`. Secrets are never printed: outputs show file, line and kind, URL userinfo and query values are redacted, and a line that holds a credential gets no exact edit in the plan.

## Handoff to an auto-remediation tool

`--plan` writes `security-skills/remediation-plan/v1`. Only deleting Unicode Tag characters is auto-safe. Everything else that has an exact one-line edit is the review lane (`human` + `deterministic` + a `review_risk` sentence), which a person approves one at a time, each approval bound to the fix's hash: curve and group lists, SSH `KexAlgorithms`, TLS 1.3 turned back on, `GODEBUG=tlsmlkem=0`, the `go` line, the ALB PQ policy, GCP `DEFERRED`, Fastly `ssl_enable_pq_kex`, base-image and Node bumps, `sslmode`, Ollama bound to loopback. Key rotation, re-encryption, OS changes and vendor-owned hops are never drafted. Text aimed at an AI in the repo closes the gate for drafted changes. pq-migrate itself writes nothing to the repo; the plan is for a person or an auto-remediation tool.

## Joins with the other security skills

| Input | From | What it changes |
| --- | --- | --- |
| `surface.py --container-surface F` | container-hardening `surface.json` | each finding gets its workload; proxies, databases and sshd take the workload's inbound exposure; a compose service with `network_mode: none` sends nothing out; a database host that is a compose service is internal; workloads go into the incident handoff. |
| `surface.py --web-surface F` | web-app-hardening `surface.json` | its services group the chains; a JWT or WebAuthn check in a service with a public route is `internet_ephemeral` on that evidence. |
| `surface.py --llm-surface F` | llm-app-hardening `surface.json` | a model endpoint used by an agent that reads private data ranks higher; a dev-only agent's findings go to `dev_only`. |
| `scan.py --cve-triage F` | cve-triage `inventory` or `scan --format jsonl` | lockfile-resolved grpcio, psycopg-binary, psycopg2-binary, confluent-kafka, rustls and x/crypto versions, and the OpenSSL in scanned images. |
| `report.py --incident-handoff F` | for incident-response | committed keys and identities, secrets behind classical wraps, credentials on cleartext connections, P0/P1 chains, workloads, log sources; `ir.py open --from-handoff F` records it. |

## Tests and benchmark

```
python3 -m unittest discover -s tests
python3 scripts/bench.py
```

The synthetic fixture (`bench/pqc_fixture.py`, written at run time) puts every weakness next to a safe twin: 33 of 33 found, 0 findings on the 28 twins, 12 of 12 lanes right. On the bench repos (crAPI, NodeGoat, kubernetes-goat, VAmPI) every finding was checked by hand and was real. The tests and the fixture generate their inputs at run time, so no stored file looks like a credential.

`explainer/index.html` is an interactive walkthrough: the attacks, the hybrid combiner, and priority and chain simulators that `tests/test_explainer.py` keeps in step with `surface.py` and `report.py`.
