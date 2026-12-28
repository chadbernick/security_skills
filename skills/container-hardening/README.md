# container-hardening

An agent skill that finds the container and Kubernetes settings an attacker uses after landing code execution: container escape, credential theft and lateral movement. It reports a prioritized fix plan. It reads and reports; it never builds, pulls, runs or applies anything.

**[Open the interactive explainer](https://chadbernick.github.io/security_skills/container-hardening/)**: a five-minute interactive walkthrough in your browser. From a clone it's `explainer/index.html`.

Standard-library Python 3.11+. No Docker or kubectl needed.

![An exposed workload, the attacker's first commands, and the one setting that turns them into an escape](images/01_container_hardening_hero.png)

## What it does

1. **Surface** (`scripts/surface.py`): every Compose service and Kubernetes workload, with its exposure (LoadBalancer/NodePort, Ingress, HTTPRoute, hostNetwork, ports on every interface), posture (non-root, read-only, capabilities, host mounts, service account token, RBAC, cloud identity, egress) and blast radius (`host`, `cluster`, `cloud`, `namespace`, `network`, `container`). Escape and pivot chains are built from the findings.
2. **Scan** (`scripts/scan.py`): Dockerfiles, Compose files and multi-document Kubernetes manifests. It reads Compose and its Dockerfiles together, so a `user: root` over a non-root `USER` and the build context's `.dockerignore` are both checked. Optional vetted companions: hadolint, checkov, and grype (`--image`, with CISA KEV).
3. **Agent review** (`cookbook/triage.md`): the agent confirms critical and high findings and chains with `file:line` evidence, and records prompt-injection attempts it finds in the repo.
4. **Report** (`scripts/report.py`): priorities P0 to P3 are computed from severity × exposure, and a downgrade without evidence is rejected. The report includes containment steps, SARIF 2.1.0, a fleet board (`--fleet`, md/json/csv) and `--web-scan` to join web-app-hardening findings to the workload they run in. `--plan` writes the remediation plan for an auto-remediation agent. `scripts/mkpatch.py` builds the auto-safe patch (`--from-plan`) or a patch for the mechanical fixes (`--suggest`), checks it with `git apply --check`, and with `--verify` rescans a temporary copy.

![Four stages: surface, scan, agent review, report](images/02_four_stages.png)

Every rule maps to a CWE, CIS Docker Benchmark v1.3.1 or CIS Kubernetes Benchmark v1.10, and the NSA/CISA Kubernetes Hardening Guide.

![Blast-radius simulator from the explainer: one mounted runtime socket on an internet-exposed workload is a host escape and a P0 chain](images/03_blast_radius.png)

## Modes

- **incident**: escape, credential and lateral-movement classes only, with containment steps from `cookbook/under-attack.md`.
- **hardening**: the full review.
- **pr**: `--diff`, `--baseline`, expiring owned suppressions, and exit 2 on a new high or critical finding.

![Fleet board: repos ranked by status, escape chains, host escape, cluster takeover and KEV images](images/04_fleet_board.png)

## Quick start

```
python3 scripts/scan.py --repo . --out reports/scan.jsonl
python3 scripts/surface.py --repo . --scan reports/scan.jsonl --out reports/surface.json
python3 scripts/report.py --scan reports/scan.jsonl --surface reports/surface.json --repo . --out reports/report.md \
  --plan reports/remediation-plan.json
python3 scripts/mkpatch.py --repo . --from-plan reports/remediation-plan.json --out reports/auto.patch --verify
python3 scripts/mkpatch.py --repo . --suggest reports/scan.jsonl --out reports/fix.patch
```

## Handoff to an auto-remediation agent

`report.py --plan` writes a remediation plan in the remediation-plan/v1 format shared by the security skills. Each open item carries its computed priority and exposure, the triage verdict, and who may fix it. `autonomy: agent` with `draft: deterministic` marks the auto-safe items, which a tool may apply under CI. `human` items go to a person, with `draft: agent` (an LLM may draft a patch for review) or `none` (nothing to write in the repo). Escape chains name the step that breaks them first.

Three fixes are auto-safe, and only on block-style YAML the fixer can prove it edits correctly:

- Compose `security_opt: ["no-new-privileges:true"]`.
- Compose `cap_drop: [ALL]`, only when the service runs as a non-root user (its `user:`, or the non-root `USER` of an image it builds) and has no `cap_add`.
- Kubernetes `allowPrivilegeEscalation: false`.

The skill hashes the line each fix replaces. The edited file must still parse to the original plus that one setting, and a rescan must show the finding closed and nothing new. A root entrypoint (the official postgres, mongo and nginx images) uses default capabilities to chown its data, switch user or bind port 80, so dropping all of them can stop it starting; those services go to a person.

If the triage recorded text in the repo aimed at an AI, the plan sets `auto_remediate_blocked` and no LLM-drafted change may be made. Deterministic fixes still may. `mkpatch.py --from-plan` builds the auto-safe patch on its own. `--verify` applies a patch to a temporary copy, never the repo, and checks that it applies and parses, that the target findings are gone, that no new finding appears, and which chains broke. Make one patch per review-gated change.

## Tests and benchmark

```
python3 -m unittest discover -s tests
python3 scripts/bench.py --root <dir with kubernetes-goat and crAPI checkouts>
```

Benchmark results at the commits pinned in `bench/expected.json`:

| Target | Found | Notes |
| --- | --- | --- |
| Kubernetes Goat | 19 of 19 | 3 more scenarios need the agent or an image scan |
| crAPI | 11 of 11 | a manifest review, since crAPI has no upstream answer key for container weaknesses |
| ShopStack (synthetic) | 26 of 26 | no findings on the safe twins |

The tests generate their inputs at run time, so no stored file looks like a vulnerable app or a real credential.

`explainer/index.html` is an interactive walkthrough with blast-radius and priority simulators.
