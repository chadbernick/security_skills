# Remediation handoff: the pattern every hardening skill follows

As of: 2026-12-26. Implemented in llm-app-hardening 0.7.0 (reference), web-app-hardening 0.6.0,
container-hardening 0.7.0 and cve-triage 1.2.0. Every new hardening skill follows it.

The hardening skills read and report. The fixes are applied by people, or by the auto-remediate skill
(`pipeline/scripts/remediate.py`) for the narrow set of changes that are safe to apply without a person reviewing
the change itself. This document is the contract between the two, so a skill's findings can be handed to an
auto-remediation agent without that agent guessing.

## 1. Vocabulary

Every rule declares three things in its `RULES` entry (`fix` metadata):

| Field | Values | Meaning |
| --- | --- | --- |
| `autonomy` | `agent`, `human` | The pipeline's existing vocabulary. `agent`: the change is mechanical and behavior-preserving for legitimate use, an automated tool may apply it under CI, and a rescan proves it worked. `human`: a person reviews the change before it ships. Default `human`. |
| `draft` | `deterministic`, `agent`, `none` | Who can write the change. `deterministic`: the skill itself computes the exact edit (`fix: {file, old, new}`) with no model involved. `agent`: an LLM agent may draft a patch for a person to review (local code change that alters a contract or needs wiring). `none`: nothing to draft in the repo (rotate a key, change infrastructure, split an agent, make a product decision). |
| `change_class` | `local`, `key`, `remote`, `dependency`, `architecture` (combined with `+`) | What the fix touches, as the cookbooks already say: code in the repo, a credential to rotate, deployed infrastructure, a package version, or the system's design. |
| `review_risk` | one sentence, written by the skill (never repo text) | On `autonomy: human` + `draft: deterministic` items: the exact `fix` exists, but it can break something legitimate, and this says what, so a person can approve it in seconds. auto-remediate's `apply-approved` applies one only with the person's approval bound to its `fix_sha256` (the hash of the canonical JSON of its steps), after a fresh scan recomputes the same fix; a company policy can't turn it into `agent`. |

`autonomy: agent` requires `draft: deterministic`. Deterministic means the skill emitted the exact change: a `fix`
edit, or for dependencies an exact `fix_command` (section 2). A rule only becomes `agent` when its deterministic fixer exists
and is tested, and only for the instances the fixer can handle (an instance it can't fix carries no `fix` and is
`human`). Rules never become `agent` by policy alone.

Tiers in plain words: **auto-safe** = `agent` + `deterministic`; **draft for review** = `human` + `agent`;
**human only** = `human` + `none`.

## 2. Per-finding fields (scan JSONL)

Added to every finding, never renaming existing keys:

- `autonomy`, `autonomy_reason`, `draft`, `change_class`: from the rule, narrowed per instance.
- `fix` (only when the deterministic fixer handled this instance): `{"file", "line", "old_sha256", "new"}`. The
  current line travels as its SHA-256, never as text: it is repo content, and for hidden-Unicode findings it *is*
  the attack. The applier hashes the line on disk and writes nothing if it differs (the staleness guard). `new` is
  computed by the skill; the skill checks the whole file still parses (Python `ast.parse`, JSON `json.loads`) and
  that `new` has no hidden characters before emitting it. `new` may contain newlines to insert lines; then it must
  start with the old line, unchanged, followed by a newline (container-hardening adds `security_opt:` under
  `  web:` this way, and two fixes on the same line combine). Skills refuse files with unusual line breaks (CRLF
  mixes, form feeds, U+2028) so every applier numbers lines the same way.
- Dependencies (cve-triage): `fix_command` (the ecosystem command that moves the package to the target version,
  for the lockfile actually present), `fix_cwd` (the manifest's folder, for monorepos), and `lockfile{file,
  refresh}` (what to run after a `fix` edit). A record found in several manifests carries these per manifest in
  `places[]`.
- `related`: other locations that must change together, `[{"role", "where": "file:line"}]`. Example: a
  confused-deputy tool lists its schema or registration, its handler, and where it's bound to the agent, so a fix
  doesn't change one and break dispatch.

## 3. The remediation plan (`report.py --plan FILE`)

One JSON document per repo, `schema: "security-skills/remediation-plan/v1"`:

```
{ "schema", "skill", "version", "repo", "generated",
  "auto_remediate_blocked": bool, "blocked_reason": str|null,
  "items": [{ "fingerprint", "rule", "severity", "priority", "exposure", "verdict", "evidence",
              "autonomy", "autonomy_reason", "draft", "change_class", "cookbook",
              "file", "line", "tool", "fix", "related", "chain_ids", "regression_test" }],
  "chains": [{ "chain_id", "agent", "blast_radius", "priority", "steps": [fingerprint],
               "break_first": fingerprint, "break_first_why" }] }
```

- `priority` and `exposure` are the computed ones (the same values the Markdown report shows), and `verdict` is
  the agent's triage verdict or `untriaged`. Closed items (false positive, mitigated, suppressed) are left out.
- `break_first` names the step that breaks the chain soonest: an auto-safe step first, then one with a
  deterministic draft, then a `local` change, then the first step.
- `draft_allowed`: false for `draft: agent` items when the gate (section 4) is closed.
- **No repo prose.** Messages are the skill's own text. Snippets, docstrings and comments from the repo are not
  copied in; the only repo-derived text is `fix.new`, and the plan says so in `untrusted_fields`.

SARIF results carry the same `priority`, `exposure`, `verdict` and `autonomy` in `properties`.

## 4. The prompt-injection gate

An auto-remediation agent writes code, commits and runs tests, so text planted in the repo is aimed at it. If the
repo has any of: planted instructions in code, prompts, documents or agent instruction files, hidden Unicode, tool
poisoning, or a `prompt-injection-in-repo` triage record, the plan sets `auto_remediate_blocked: true` with the
reason and file list. Then:

- No LLM-drafted changes (`draft: agent`). Route to a person.
- Deterministic fixes may still run: they don't read the repo as instructions. Removing the hidden characters is
  itself one of them.
- An orchestrator that ignores the flag is out of contract.
- `blocked_scope`: absent or `"drafts"` means the above. `"all"` means nothing automated runs in that repo, not even
  deterministic fixes. cve-triage sets it for a known-malicious package: the machine and its credentials may be
  compromised, and a package manager run there executes install scripts. The pipeline enforces this for any repo
  with a malicious-package finding.

## 5. Verifying a patch (`mkpatch.py --verify`)

Before anything opens a PR, the patch is checked in a temporary copy of the repo:

1. The patch applies (`git apply` in the copy; the real repo is never touched).
2. Changed Python files parse, changed JSON files load.
3. Every target fingerprint (from the edits' `fingerprints`) is gone, and no finding of the same rule, file and tool
   replaces it.
4. No new finding appears anywhere (fingerprints after minus before). This catches the classic mistake: deleting
   `customer_id` from a tool without injecting the caller turns `tool-identity-from-model` into `tool-no-authz`.
5. The surface is recomputed and every chain that the targets belonged to is reported as broken or still open.

`--verify` writes a JSON verdict and exits non-zero on any failure. It never runs the repo's own code or tests;
the regression tests the patch adds run in CI.

`mkpatch.py --from-plan PLAN` builds the auto-safe patch from the plan's deterministic fixes, so those changes go
through the same `git apply --check` and `--verify` as drafted ones. The plan is only a selection: each fix must
equal the one a fresh scan computes now (a stale or edited plan can't carry a different `new` past the hash
check), each line must still hash to `old_sha256`, and fixes in one file become one edit so neighbouring lines
don't collide.

## 6. Edits (`edits.json`)

```
{"file", "old", "new", "why", "fingerprints": [...], "autonomy": "agent"|"human",
 "breaking_change": bool, "regression_test": "tests/test_x.py"}
```

`mkpatch` refuses an edit that claims `autonomy: agent` for a fingerprint whose rule is `human`, so a drafting
agent can't widen its own scope. Separate patches per tier: one for auto-safe fixes, one per review-gated change.

## 7. The pipeline side

- `pipeline.classify_autonomy` follows the skills: `agent` only when the skill marked the instance `agent` and gave
  the exact change (`fix`, or `fix_command` for a dependency, for every manifest). The one rule it classifies
  itself is container-hardening's `image-unpinned`. Company overrides can force `human`; forcing `agent` creates
  no change to apply.
- `remediate.py` (the auto-remediate skill) is the only applier. It has no fixers of its own except the image
  pin. It skips every automated change in a repo with a malicious-package finding.
- `remediate.py apply-patch` applies one drafted patch after a person approved it: the skill's `--verify` verdict
  must have passed and carry the patch's `patch_sha256`, the plan's gate must be open, a fresh scan must find no
  malicious package and no text aimed at an AI, every target must still be open, and a rescan after applying must
  show the targets closed and nothing new (otherwise it reverses the patch).
- `remediate.py` applies a skill's `fix` (`plan_skill_fix`) under the layers in
  skills/auto-remediate/cookbook/safety-model.md: fresh scan, staleness guard (the line on disk must hash to
  `old_sha256`, no symlink on the path, edits in a file bottom to top), no repo code (package-manager scripts and
  plugins off, git hooks off), dry-run by default, audit log (with `git blame` evidence for hidden text), and its
  own branch with one local commit per fix, never pushed.
- `remediate.py apply-approved` is the review lane: `human` + `deterministic` items with a `review_risk`, each
  applied only with `--approve <select_id>=<fix_sha256>`, recomputed from a fresh scan and rechecked by a rescan.
- `remediate.py contain` is incident containment, outside this contract's findings: from an incident handoff, the
  tools and MCP servers the incident commander names get a fail-closed guard or are removed from a client config,
  on a `sec/contain-<case>` branch, and `security-skills/containment-result/v1` goes back to incident-response.
- `mkpatch.py --verify` writes the verdict to `<patch>.verify.json` unless `--verify-out` says otherwise, so the
  patch and its verdict travel together to `apply-patch`, which also refuses a patch touching CI, hooks, git
  metadata or a suppression file unless the person names the path (`--allow-path`).

## 7a. Status

| Skill | Rule metadata | Per-finding fix | Plan + gate | --verify | Pipeline |
| --- | --- | --- | --- | --- | --- |
| llm-app-hardening 0.7.0 | done | mcp-auto-approve, hidden-unicode (Tag), one-line torch.load | done | done | via raw.fix |
| web-app-hardening 0.6.0 | done | debug-enabled, cookie-insecure (narrower than remediate.py's FLAG_FLIP) | done | done | table, narrowed by skill |
| container-hardening 0.7.0 | done | Compose no-new-privileges, cap_drop (non-root services only), K8s allowPrivilegeEscalation | done | done | table, narrowed by skill |
| cve-triage 1.2.0 | done | exact-pin manifest edits; fix_command otherwise | done, gate = malicious package, scope all | n/a (rescan) | fixed version, narrowed by skill |
| pq-migrate 0.3.0 | done (cited facts, pq_facts.json) | hidden-unicode (Tag) only; everything else is the review lane (curve pins, GODEBUG, go line, LB policies, base images, sslmode, Ollama bind) | done | done (config-format syntax checks) | via raw.fix |

Done 2026-12-26: remediate.py applies the skills' `fix` / `fix_command` / `fix_cwd` and retired its own fixers
(FLAG_FLIP, COMPOSE_FLAG_FIX, ECO_COMMAND, the AUTONOMY_RULES table); `--verify` verdicts carry `skill` and
`patch_sha256` so `apply-patch` can bind a verdict to a patch.

## 8. Checklist to apply this to a skill

1. Add `fix` metadata (`autonomy`, `draft`, `change_class`, `why`) to every rule; default `human`/`agent`/`local`.
2. Pick the auto-safe rules (few; behavior-preserving, deterministic, verifiable by rescan) and write a fixer for
   each that emits `fix` and validates the result parses. Test the fixer and its refusals.
3. Emit `related` for rules whose fix spans files.
4. `report.py --plan`, with the gate rules for that skill, and the SARIF properties.
5. `mkpatch.py --verify` with that skill's scanner.
6. Check the pipeline's existing `AUTONOMY_RULES` entries for the skill still match (rule ids unchanged), and run
   `pipeline/tests`.
7. Document it in SKILL.md (Output contract) and the README.

Existing deterministic fixers in `remediate.py` (compose flags, image pins, debug/cookie flags, dependency bumps)
stay where they are; moving them into the skills is optional and can happen skill by skill.
