# auto-remediate

An agent skill that applies the security fixes the other skills hand off, and nothing it computes itself. Each of its four lanes has its own rule for who says yes. It is the only part of the suite that writes to a scanned repo, and it does that on a local branch: one commit per fix, an audit log and a PR description. It never pushes.

**[Open the interactive explainer](https://chadbernick.github.io/security_skills/auto-remediate/)**: what it did on four public vulnerable repos, one fix followed step by step, and the approval lanes. From a clone it's `explainer/index.html`.

Standard-library Python 3.11+. It runs [`pipeline/scripts/remediate.py`](../../pipeline/scripts/remediate.py), which loads the scanning skills from this repo, so use it from a clone of the whole repo.

![auto-remediate: remediation plans, verified patches and incident handoffs in; four lanes, each with its own approval rule; a local branch, an audit log and a PR description out](images/01_auto_remediate_hero.svg)

## The four lanes

| Lane | What it applies | Who says yes | Command |
| --- | --- | --- | --- |
| auto-safe | the skill's exact change, marked `autonomy: agent` (a debug or cookie flag, a Compose or Kubernetes hardening line, hidden Unicode, an exact dependency pin) | the user, once for the batch | `apply --yes` |
| review | the skill's exact change marked `human` with a `review_risk` (TLS verification back on, `yaml.safe_load`, a read-only root filesystem, a major upgrade, a post-quantum group pin) | a person, per fix, bound to the fix's hash | `apply-approved --approve ID=SHA` |
| drafted patch | a patch an agent drafted and the producing skill's `mkpatch.py --verify` passed for those exact bytes | a person, per patch | `apply-patch --yes` |
| containment | a tool's handler made to fail closed, or an MCP server removed from a client config, from an incident handoff | the incident commander, per target | `contain --yes` |

## What it checks before it writes

- **A fresh scan, right before the write.** The tool recomputes autonomy, and it edits a line only if the line still hashes to what the skill saw. If the line moved or changed, the fix is skipped and the reason logged.
- **The gates.** A malicious-package finding blocks every lane except containment in that repo. Text aimed at an AI in the repo (planted instructions, hidden Unicode, tool poisoning) blocks drafted patches. Exact fixes still run, because no model wrote them.
- **The work tree.** It refuses a repo with uncommitted changes to tracked files, never lets the repo's git hooks run, and runs package managers with install scripts and plugins off and without a shell.
- **Protected paths.** A patch that touches CI workflows, hooks or suppression files is refused unless the person names those paths.
- **After the write.** A fix a person approved and a drafted patch are rescanned: if a target is still open or something new appears, the change is put back. A step that fails (an edit, then a failed lockfile refresh) has its files put back too.

The full model is in [cookbook/safety-model.md](cookbook/safety-model.md). [cookbook/manual-handoff.md](cookbook/manual-handoff.md) covers what goes to a person instead.

## Quick start

From the repo root, on the demo company (`python3 pipeline/scripts/make_demo.py` writes its repos):

```bash
python3 pipeline/scripts/pipeline.py scan --company portfolio/example-company.yaml --offline   # writes each skill's plan
python3 pipeline/scripts/remediate.py plan --company portfolio/example-company.yaml --offline   # what can be applied, and why not
```

On your own company config, once you have read the plan:

```bash
python3 pipeline/scripts/remediate.py apply --company acme.yaml --offline --yes                        # lane 1
python3 pipeline/scripts/remediate.py apply-approved --company acme.yaml --offline \
    --approve 3f2a9c0d1e=<its fix_sha256> --yes                                                       # lane 2
python3 pipeline/scripts/remediate.py apply-patch --company acme.yaml --system /path/to/repo \
    --patch reports/fix.patch --plan reports/remediation-plan.json --offline --yes                     # lane 3
python3 pipeline/scripts/remediate.py contain --company acme.yaml --system /path/to/repo \
    --handoff reports/incident-handoff.json --case ACME-002 --disable-tool run_diag                    # lane 4: the plan
python3 pipeline/scripts/remediate.py contain ... --disable-tool run_diag --yes                        # then on the IC's yes
```

Without `--offline`, cve-triage's lookups send package names and versions to OSV.dev, CVE IDs to FIRST EPSS, and fetch the CISA KEV feed.

## What it writes

- A branch per run in each repo it changes (`sec/auto-remediate-<run-id>`), one commit per fix, and the push command for you to run.
- An audit log: `pipeline/state/<company>/remediations/<run-id>.jsonl` holds every edit's file, line and hash, every command as run, and the result and reason for each.
- A PR description per repo: the commits, the findings, the review risks and a checklist.
- For containment, a `containment-result/v1` file that incident-response records with `ir.py update --from-containment`. The dashboard shows the target as contained until the real fix ships.

## The contract with the scanning skills

A skill marks a fix auto-safe or review-lane by following [docs/REMEDIATION-HANDOFF.md](../../docs/REMEDIATION-HANDOFF.md). The skill computes the exact change, with the hash of the line it replaces, and auto-remediate applies it. Nothing in this skill writes a fix of its own.

## Tests and evals

```bash
python3 -m unittest discover -s pipeline/tests      # remediate.py, containment, the pipeline and the dashboard
```

[evals/full-loop/](../../evals/full-loop/README.md) drives an agent through all four lanes on four pinned, deliberately vulnerable repos and grades what it actually did from disk. The [factory](../../factory/README.md) runs the same loop as code-sequenced phases.
