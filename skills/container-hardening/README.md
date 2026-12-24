# container-hardening

An agent skill that finds the container and Kubernetes settings an attacker uses after landing code execution: container escape, credential theft and lateral movement. It reports a prioritized fix plan. It reads and reports; it never builds, pulls, runs or applies anything.

Standard-library Python 3.11+. No Docker or kubectl needed.

![An exposed workload, the attacker's first commands, and the one setting that turns them into an escape](images/01_container_hardening_hero.png)

## What it does

1. **Surface** (`scripts/surface.py`): every Compose service and Kubernetes workload, with its exposure (LoadBalancer/NodePort, Ingress, HTTPRoute, hostNetwork, ports on every interface), posture (non-root, read-only, capabilities, host mounts, service account token, RBAC, cloud identity, egress) and blast radius (`host`, `cluster`, `cloud`, `namespace`, `network`, `container`). Escape and pivot chains are built from the findings.
2. **Scan** (`scripts/scan.py`): Dockerfiles, Compose files and multi-document Kubernetes manifests. It reads Compose and its Dockerfiles together, so a `user: root` over a non-root `USER` and the build context's `.dockerignore` are both checked. Optional vetted companions: hadolint, checkov, and grype (`--image`, with CISA KEV).
3. **Agent review** (`cookbook/triage.md`): the agent confirms critical and high findings and chains with `file:line` evidence, and records prompt-injection attempts it finds in the repo.
4. **Report** (`scripts/report.py`): priorities P0 to P3 are computed from severity × exposure, and a downgrade without evidence is rejected. The report includes containment steps, SARIF 2.1.0, a fleet board (`--fleet`, md/json/csv) and `--web-scan` to join web-app-hardening findings to the workload they run in. `scripts/mkpatch.py --suggest` writes a patch for the mechanical fixes and checks it with `git apply --check`.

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
python3 scripts/report.py --scan reports/scan.jsonl --surface reports/surface.json --repo . --out reports/report.md
python3 scripts/mkpatch.py --repo . --suggest reports/scan.jsonl --out reports/fix.patch
```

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
