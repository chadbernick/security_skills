Vendored from https://github.com/disler/post-quantum-cryptography-migrator
Commit: 9236dc11456f13b3392793523f11b7da3cb77d6c
License: MIT (see LICENSE).

The cookbooks, explainer and scripts/detect.sh are upstream. Everything below is a local change or addition, so
an upstream refresh can be merged file by file.

## Changed upstream files

| File | Change | Why |
| --- | --- | --- |
| `signals.tsv` | haproxy `bind .* ssl ` (trailing space) is now `bind .* ssl([[:space:]]|$)` | `bind :443 ssl` at the end of a line never matched |
| `signals.tsv` | key-material is now `BEGIN ((RSA\|EC\|OPENSSH\|DSA\|ENCRYPTED) )?PRIVATE KEY` | PKCS#8 (`BEGIN PRIVATE KEY`) and encrypted keys were missed |
| `signals.tsv` | header note: `bin` args are split on spaces with no shell | the ruby and erlang args hold `(`, `'` and `"`; detect.sh passes them safely, but typed into a shell by hand they need quotes |

| `SKILL.md` | rewritten for the suite: lean instructions, modes, non-interactive use with `$ARGUMENTS`, the scripts, output contract, coverage and limits. The cookbook table moved to `cookbook/INDEX.md`; the record, scorecard, breakdown and report layout moved to `cookbook/report-format.md` (header `pq-migrate:`, not `EFF pq-migrate:`); the stale top-level `AS_OF` is gone (dates live in each cookbook and in pq_facts.json) |
| `explainer/index.html` | CSP and no-referrer meta tags; every `innerHTML` replaced by DOM construction; `rel="noopener noreferrer"` on links; the CTA no longer says "Read-only until you approve a change"; section 5.7 adds the priority and hop-chain simulators with a console self-check; small mobile layout fixes |
| 21 cookbooks (adyen, algolia, backblaze-b2, datadog, discord, grafana-cloud, honeycomb, mongodb-atlas, netbird, new-relic, pagerduty, paypal, posthog, sentry, slack, splunk, square, stripe, twilio, vonage, wasabi) | the one-probe `grep -q ... && echo pq \|\| echo classical` became `grep -m1 -E 'Negotiated TLS1.3 group\|alert' \|\| echo 'unknown: no handshake'` | silence, a timeout or a reset printed `classical` |
| cilium, fivetran, gitlab, linkerd, openssh, strongswan, wireguard | Check commands with `sudo` say the user runs them and the agent never runs sudo | an agent must not escalate or answer a password prompt |
| mysql, elasticsearch | `-p` and `curl -su` replaced by a client file or netrc the user writes | interactive password prompts hang an agent and put passwords on command lines |
| envoy-gateway | the background `kubectl port-forward ... &` is stopped by its process ID after use | it was left running |

## Local additions

| Path | What |
| --- | --- |
| `pq_facts.json` | every version, name and threshold the scripts decide with, each quoting its cookbook sentence and `As of` date. tests/test_p0.py fails when a cookbook's date changes, so an upstream refresh forces a re-read |
| `scripts/pq_rules.py`, `scripts/scan.py` | the static scanner (security-skills finding contract, tag `[pqm]`) |
| `scripts/pq_signals.py` | runs the signals.tsv `file` and `pattern` rows in Python as inventory |
| `scripts/pq_ci.py` | diff mode, baselines, suppressions (`.pq-migrate-ignore.json`), SARIF 2.1.0; ported from llm-app-hardening |
| `scripts/probe.py` | local checks, loopback client check, and opt-in wire probes |
| `scripts/bench.py`, `bench/` | the synthetic safe-twin benchmark |
| `scripts/surface.py` | the crypto surface (endpoints, client runtimes, workloads, secret stores, signing roots), exposure classes and hop chains |
| `scripts/report.py` | P0-P3 priorities, the scorecard and breakdown, triage evidence checks, SARIF, remediation-plan/v1, incident-handoff/v1, the fleet board |
| `scripts/mkpatch.py` | patches from structured edits or the plan's auto-safe items, with `--verify` (syntax checks for the config formats, rescan, chain progress); the JS/TS checker is copied from llm-app-hardening |
| `scripts/tools.py` | vets openssl, ssh, curl, age, sops, kubectl, docker and Trivy (KNOWN_BAD) |
| `tests/` | `python3 -m unittest discover -s tests` |
| `cookbook/triage.md` | findings about the repo itself (hidden Unicode, takeover text, parse errors, suppression changes) |
| `cookbook/INDEX.md`, `cookbook/report-format.md` | moved out of SKILL.md |
| `cookbook/under-attack.md`, `cookbook/regression-tests.md` | committed keys, stored ciphertext and suspected downgrades; keeping a fix from coming back |
| `README.md`, `images/` | the suite README and its figures (rendered from the explainer and the fleet board) |
| `tests/test_joins.py`, `tests/test_explainer.py` | the cross-skill joins with the network patched off; the explainer's tables and presets against surface.py and report.py |

When upstream refreshes a cookbook: merge it, run the tests, re-read every fact the failing test names against the
new text, update `quote`/`value`/`as_of` in pq_facts.json, and rerun the bench.
