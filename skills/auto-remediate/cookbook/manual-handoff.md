# Manual handoff: when this skill won't apply a fix

As of: 2026-12-26.

`remediate.py plan` reports a finding it won't apply with a `why_not`. Route it by the reason.

## "The skill gave no exact change for this finding"

The skill marked it `human`: the fix touches security logic, a trust decision, or behavior users depend on
(injection, XSS, authorization, SSRF, secrets, confused-deputy tools, `runs-as-root`, `privileged`, host
namespaces, the Docker socket, a transitive dependency, an end-of-life upgrade), or this instance is one the
skill's fixer won't edit safely (a debug flag inside an `if`, `cap_drop: [ALL]` on a root service). Hand it to the
skill that found it; its Stage 4 drafts the change as a patch, checks it with `mkpatch.py --verify`, and a person
reviews it. A verified, approved patch can then come back here for `apply-patch`.

| Finding's skill | Where the fix is described |
| --- | --- |
| `web-app-hardening` | `skills/web-app-hardening/cookbook/<the finding's cookbook>.md` |
| `llm-app-hardening` | `skills/llm-app-hardening/cookbook/<the finding's cookbook>.md` |
| `container-hardening` | `skills/container-hardening/cookbook/<the finding's cookbook>.md` |
| `cve-triage` (no fixed version, transitive, or malicious) | `skills/cve-triage/cookbook/remediation.md`, or the incident-triage skill's `cookbook/malicious-package.md` if `malicious: true` |

## In the review lane, but not approved

The skill computed the exact edit, and its `review_risk` says what it can break. If the person isn't sure, the
answer is a check, not a guess: try the change on the fix branch and run the project's tests, or ask the code's
owner about the risk (does this checkpoint store custom classes? does this fetch rely on redirects?). Approve it
later by its id and hash from a fresh `plan`; a hash that changed means the line did.

## "Would run the repo's own code"

The command (Yarn from a release checked into the repo, `uv` or `poetry` on a project that builds itself to
resolve) would execute repo code even with scripts off. Run it yourself where you can watch it, in a container or a
throwaway checkout if you don't trust the repo, and rescan.

## Containment refused a target

A dispatcher that runs every tool needs a name check in it; an expression arrow function needs a block body first;
a JSONC config needs a person's edit; an MCP server that lives in this repo is contained by disabling its tools, or
by stopping its deployment. Do it by hand, record it with `ir.py log --kind action`, and leave the hardening fix to
its skill.

## "Not on PATH" or "no local digest"

The fix is known and safe; there's nothing to run it with here (the package manager isn't installed, Docker isn't
available, the image isn't pulled). The `why_not` gives the exact command and folder. Run it yourself; a rescan
confirms it.

## "Malicious package" or "text aimed at an AI"

Don't work around these. A malicious package means the incident skills take over before anything else changes in
that repo. Text aimed at an AI (planted instructions, hidden Unicode, tool poisoning) means find out who added it,
and keep LLM-drafted changes out of the repo until it's gone; the hardening skill's deterministic `hidden-unicode`
fix removes the hidden characters.

## After a manual fix

Rerun `pipeline.py scan` for that company. The dashboard's "✅ Remediated" section picks up anything that's gone,
whoever fixed it.
