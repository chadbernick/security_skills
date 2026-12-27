# Safety model

As of: 2026-12-26 (remediate.py 0.3.1).

## Who does what

The hardening skills find and decide; this skill applies. The split is the remediation handoff contract every
hardening skill follows (`docs/REMEDIATION-HANDOFF.md` in this repo):

- **A hardening skill** marks each finding `autonomy: agent` or `human`, per instance, and for the agent ones
  gives the exact change: `fix` (`{file, line, old_sha256, new}`, the replacement guarded by the hash of the line
  it replaces) or, for a dependency, `fix_command` and `fix_cwd`. It drafts review-gated fixes as patches and
  checks them with `mkpatch.py --verify`. It never applies anything.
- **This skill** applies the skills' exact changes, and a verified drafted patch after a person approved it. It
  never writes or edits a fix.

So the rules this skill applies are the skills' rules. Before 2026-12-26 this tool had its own fixers for a short
list of rules (Compose flags, debug and cookie flags, one package-manager command per ecosystem). They were
replaced by the skills' fixes: the skills know when an instance is safe (a debug flag inside an `if`, `cap_drop:
[ALL]` on a root service, a transitive dependency are not), and the old dependency commands were wrong in places
(Go versions without `v`, `pip install` that edits no manifest, `npm install` in Yarn and pnpm repos, always the
repo root). The one native fixer left is `image-unpinned`: no skill can know a digest, but the local Docker daemon
can.

## The layers

1. **Scope.** Only findings whose skill marked them `agent` and gave the exact change are touched by `apply`,
   recomputed from a fresh scan right before every apply, never from a cached snapshot or an earlier `plan` run. A
   bare `agent` claim without the exact change is `human`. A company's policy can force a rule to `human`; forcing
   it to `agent` doesn't create a change to apply, and can't override an instance the skill marked `human` (a
   review-lane fix would otherwise be applied with nobody looking at it).
2. **Staleness guard.** An edit is written only if the line on disk hashes to the `old_sha256` the skill saw. The
   old line itself is never stored or printed: for a hidden-Unicode finding it is the attack text. A multi-line
   `new` must start with the old line unchanged (an insert under it), so several inserts under one line each
   still find their line, and the edits in one file are applied bottom to top, so an insert never moves a line
   another edit still has to find (a Compose insert under one service and the image pin on the next). The path
   must be inside the repo with no symlink on the way: a tracked symlink could point an edit at `~/.bashrc` or
   another repo. A command runs only if its binary is an allowlisted package manager on PATH, it has no shell
   characters, it is run without a shell, and its folder is inside the repo (no symlink either).
3. **No repo code runs.** A repo with a vulnerable dependency can hold a compromised one nobody has catalogued
   yet, and the repo itself is untrusted. So every package-manager command runs with install scripts and plugins
   off: `--ignore-scripts` for npm, pnpm (also `--ignore-pnpmfile`) and Yarn classic, `YARN_ENABLE_SCRIPTS=false`
   for Yarn Berry, `--no-scripts --no-plugins` for Composer, `--lock` for `poetry add` (nothing installed),
   `--no-build` for `uv lock` (no build backend runs). `cargo update` and `go get` run no package code. A command
   that would still run repo code is refused and shown for a person to run: Yarn from a release or plugins
   checked into the repo (`.yarnrc.yml` `yarnPath` / `plugins`), and `uv` or `poetry` on a project with dynamic
   metadata or an in-tree build backend. Every `git` call runs with the repo's hooks, fsmonitor, pager and external
   diff turned off (`core.hooksPath=/dev/null` and the same overrides the skills use), so a `.husky/` hook, a
   `core.hooksPath` set by `npm install`, or an fsmonitor command doesn't run when this tool commits.
4. **Dry-run by default.** `plan` only reads. `apply` and `apply-patch` need `--yes` every time.
5. **Full audit trail.** Every attempt, applied, failed, skipped or refused, and why, goes to
   `pipeline/state/<company>/remediations/<run-id>.jsonl`, with each edit's hash and replacement or each
   command's output. Hidden Unicode in a repo is a sign of tampering, so before that fix removes it, the record
   keeps who last changed the line (`git blame`: commit, author, date; the commit message is repo text and isn't
   copied), and the PR description asks for an investigation.
6. **Its own branch, local commits only.** In a git work tree, the tracked files must be clean before anything
   changes; otherwise the repo is refused (commit or stash first), so a commit never sweeps up someone's work and
   a reversal never eats it. The first fix moves the work tree to a new branch from the current HEAD
   (`sec/auto-remediate-<run-id>`, or `--branch`; `--on-current-branch` to stay), and each fix or patch is one
   commit with only the files it changed (plus a lockfile a package manager created). A step that fails halfway
   (an edit, then a failed lockfile refresh) has its tracked files put back and the files it created deleted;
   untracked files that were there before the step stay. Nothing is pushed and no PR is opened: the run prints the
   push command and writes a PR description next to the audit log.

## The review lane (`apply-approved`)

Some fixes are exact but can break something legitimate: `weights_only=True` on a checkpoint that stores custom
classes, `trust_remote_code=False` on a model that needs its own code, a step limit on a long agent run. The skill
marks those instances `autonomy: human`, `draft: deterministic`, gives the exact `fix`, and writes one `review_risk`
sentence of its own (never repo text) saying what can break. `plan` lists them separately with their `fix_sha256`
(the SHA-256 of the canonical JSON of every step of the change). `apply-approved` applies one only when:

1. The person approved it by `--approve <select_id>=<fix_sha256>`, one pair per fix. There is no wildcard and no
   "approve everything".
2. A fresh scan still has the finding in this lane, and the fix it computes hashes to the approved value: the
   person's yes is bound to the change they saw, not to a finding id.
3. The repo has no malicious package. Text aimed at an AI doesn't block it: no model wrote the change.
4. The tracked tree is clean. After the change, a rescan with the skill's own scanner must show the finding gone and
   nothing new in its place; otherwise the change is put back.

Each commit carries `Approved-fix-sha256:` and `Review-risk:`, and the PR description lists the risks under "Check
before merging".

## Containment (`contain`)

Containment is not a fix. During an incident it stops a tool or an MCP server in minutes, on purpose breaking what
it does, until the real fix ships. Its rules differ from the other lanes:

1. **The incident commander names each target.** `--case <ID>`, `--handoff <incident-handoff.json>` and one
   `--disable-tool NAME` or `--disable-mcp SERVER` per target, each of which must be listed in the handoff. Without
   `--yes` it only plans. It never disables everything the handoff lists.
2. **Deterministic edits only, and no repo code.** A tool's handler gets a fail-closed first statement after its
   docstring (Python `raise PermissionError(...)`, JS/TS `throw new Error(...)`), so signatures, imports,
   registration and descriptions stay as they are; an MCP server's entry is removed from a plain-JSON client config
   in the repo, with every other byte unchanged and the result parsed to check it. Nothing runs: no package
   manager, no test, nothing from the repo. That's why it works in a repo with a malicious package or text aimed at
   an AI, where the other lanes stop.
3. **Re-resolved from a fresh scan.** The handler is found again by the skill's own index (not from the handoff's
   line numbers), the edited line is hash-checked, and the path must be inside the repo with no symlink. A tool's
   file in a protected path is refused; an MCP client config is a protected path for drafted patches, but removing a
   server the commander named is exactly the containment. After each edit the file must parse (Python `ast`, the
   JS/TS structure check, JSON), the guard must be the handler's first statement (or the server gone), and a rescan
   must show nothing new; otherwise the edit is put back. The sink below the guard stays in the code, so the scans
   keep reporting the weakness.
4. **It never counts as remediated.** Commits go on `sec/contain-<case>-<run-id>` with `Incident-Case`,
   `Containment-Target`, `Temporary-Containment: true` and `Rollback` trailers. A marker per contained file goes to
   `pipeline/state/<company>/containments/<case>.jsonl`; the dashboard shows it as "Contained (temporary, not
   fixed)" while the guard or the removal is still in the work tree, and keeps a finding that went away only
   because its MCP server was removed out of "Remediated".
5. **The plan says what it costs.** What stops working, every other tool that shares the handler (the guard stops
   them too), which P0/P1 chains break, the log sources to export first (a redeploy to ship the containment can wipe
   container logs), the credentials still to rotate out of band, and for an MCP server the user-level configs on
   developers' machines the repo change doesn't reach. A second run is idempotent: a handler whose first statement
   is already a guard (any case), or a server already gone, is skipped, never stacked; a handler on its own `def`
   line is refused. A containment older than 7 days is overdue on the board.
6. **It hands back to incident-response.** The result file (`security-skills/containment-result/v1`: branch, each
   commit and its `git revert` rollback, what couldn't be contained) goes into the case with `ir.py update --id <ID>
   --from-containment <file>`, as contain actions on the timeline. Nothing in the case is marked done; the branch
   still has to be deployed.

What it can't do: a single dispatcher handler that runs every tool (a name check is a person's edit), an
expression-bodied arrow function, a config with comments (JSONC), an MCP server that lives in this repo (disable its
tools instead), copies of a config outside the repo, credentials, cloud IAM, network policy, data deletion and
deploys. Those stay with the incident-response skill and the people running the incident.

Two blocks sit above the layers:

- **A malicious package blocks the repo.** Any malicious-package finding (cve-triage, MAL- advisories) skips every
  automated change in that repo, deterministic and approved ones included: its machine and credentials may be
  compromised, and a package manager run there executes install scripts. The incident skills take over; the one
  lane left is containment, which runs nothing.
- **Text aimed at an AI blocks drafted patches.** If the skill's plan says `auto_remediate_blocked`, or a fresh
  scan finds planted instructions, hidden Unicode or tool poisoning in the repo, `apply-patch` refuses: a drafted
  patch came from an LLM agent that read the repo, and that text was written for it. Deterministic fixes still
  run, because no model wrote them (deleting the hidden characters is one of them).

## Drafted patches (`apply-patch`)

A drafted patch is a change an LLM agent wrote for review (a confused-deputy tool, an authorization check, a
tenant filter). It's applied only when all of these hold, each rechecked here rather than trusted:

1. A person approved this patch in this conversation (`--yes`).
2. The producing skill's `mkpatch.py --verify` passed, and its verdict's `patch_sha256` is the hash of these exact
   bytes (an edit after verification is refused).
3. The skill's plan for the repo has the gate open, and the repo is the one in the company config.
4. No malicious package and no text aimed at an AI in a fresh scan of the repo.
5. Every target finding in the verdict is still open in a fresh scan.
6. The tracked tree is clean.
7. The patch touches no protected path unless the person named it with `--allow-path`: CI (`.github/workflows/`,
   `.github/actions/`, `.gitlab-ci.yml`, `.circleci/`, Jenkinsfile and the like, which run with the repo's secrets
   on the next push), hooks (`.husky/`, `.pre-commit-config.yaml`), git metadata (`.git/`, `.gitattributes`,
   `.gitmodules`), suppression or decision files (`.llm-hardening-ignore.json`, `.web-hardening-ignore.json`,
   `.container-hardening-ignore.json`, `cve-decisions.jsonl`, `*.vex.json`, `.trivyignore`, `.grype.yaml`), which
   hide findings, and what coding agents and IDEs on a developer's machine read or run: instruction files
   (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.clinerules`,
   `copilot-instructions.md`, `*.instructions.md`, `.kiro/`, `.claude/`), MCP client configs (`.cursor/mcp.json`,
   `.mcp.json`, `.vscode/mcp.json`), editor settings and tasks (`.vscode/`, `.idea/`, `.zed/`), dev containers and
   `.envrc`. A poisoned drafted patch to any of those persists on every machine that opens the repo. It creates no
   symlink and makes no file executable. The paths come from git's own parse of the patch.
8. `git apply --check` passes. After applying, a rescan must show every target closed and nothing new; otherwise
   the patch is reversed (`git apply -R`) and reported as failed (and loudly, if the reversal itself fails).

The verdict is found next to the patch (`<patch>.verify.json`, where the skills' `mkpatch --verify` writes it) or
passed with `--verify`.

## Today's limits (say these plainly when they apply)

- **Coverage is whatever the skills mark auto-safe.** Today: web-app-hardening's `debug-enabled` and
  `cookie-insecure` (narrow instances), container-hardening's Compose `no-new-privileges` and `cap_drop: [ALL]`
  (non-root services only) and Kubernetes `allowPrivilegeEscalation: false`, llm-app-hardening's `mcp-auto-approve`,
  `hidden-unicode` Tag characters and one-line `torch.load` without `weights_only`, cve-triage's exact-pin manifest
  edits and package-manager commands for direct dependencies, and the native image pin.
- **`image-unpinned` only resolves a digest already present locally** (`docker inspect`). It doesn't pull or query
  a registry.
- **Commands run only if the package manager is already on PATH** (npm, yarn, pnpm, cargo, composer, go, uv,
  poetry). Otherwise the plan shows the command for a person to run.
- **A behavior change is still possible.** The skills choose auto-safe fixes that preserve legitimate behavior, and
  the staleness guard and fresh-scan recompute keep them current, but an unusual setup can still break (a dev
  environment that runs with debug on, a service that needs a capability a non-root user wouldn't). Each fix is
  its own commit, one `git revert` away.
- **`apply-patch` checks findings, not behavior.** It proves the patch closes its targets and opens nothing the
  scanners see; it doesn't run the app's tests. The regression tests the skill put in the patch run in CI once a
  person pushes the branch.
- **The work tree stays on the fix branch.** The dashboard then counts what that branch fixes before it's merged;
  `git switch <the branch it started on>` goes back. Commits are unsigned (`commit.gpgsign=false`, so a signing
  program from the repo's config can't run); sign them when you push if the project requires it.
- **Scripts off is not a sandbox.** Commands run with this machine's environment and network (a private registry
  needs its token). `poetry add --lock` can still build a dependency's source distribution to read its metadata;
  prefer `uv` or a person-run command for a repo you don't trust. Dependency findings are also checked for a
  malicious package first (the block above).
- **Plan order uses the skills' plans when they exist.** `pipeline.py scan` writes each hardening skill's
  `report.py --plan` for repos with a high or critical finding from it, and `plan` ranks by KEV, chain breakers,
  then the skill's exposure-adjusted priority. A repo with only medium and low findings, or a skill whose report
  failed (the scan prints a warning), ranks by KEV, cve-triage's priority and severity. The plans rank; they never
  decide what can be applied, which is always a fresh scan.
- **The work tree is used in place.** There is no `--worktree` mode yet: the fix branch is checked out where the
  developer works.
- **The review lane covers four skills.** llm-app-hardening, web-app-hardening, container-hardening and cve-triage (major upgrades). A cve-triage fix is verified by a cve-triage rescan: the advisory for that package, version and manifest must be gone and no new advisory may appear.
