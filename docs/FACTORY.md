# The factory: code owns the loop, agents own one bounded phase

Status: design note for `factory/` (v0.2.0). The pattern is taken from
[disler/super-simple-software-factory](https://github.com/disler/super-simple-software-factory) (sssf); the code is
our own, standard-library Python, because sssf needs uv, pi, bun and pydantic, sends every agent call to a hosted
model, has no human approval phase, and runs on the current branch.

## Why

The full-loop eval hands one agent the whole remediation loop in one prompt (`evals/full-loop/PROMPT.md`): scan,
plan, four lanes with different approval rules, containment, the incident record and the report. The agent decides
the order, finds the approval hashes, re-plans when lines move, decides whether a repo's gate allows a drafted
patch, and writes the counts. `check_run.py` can only find out afterwards whether it did those right. Most of those
decisions are not judgment: the order is fixed, the hashes are in the plan, the gate is a field in a JSON file and
the counts are in the audit logs. Code should make them, every run the same way, and the agent should be asked
only for what needs reading and writing: a drafted fix and the narrative for the operator.

## The model

A workflow is a Python function that runs **phases** in order. Every phase has a name, an owner and one of three
kinds, and every phase defaults to failed until it earns a pass.

| Kind | Who | What it does | Passes when |
| --- | --- | --- | --- |
| `code` | a command | runs one argv (no shell) with a recorded cwd, captures stdout/stderr to files | its exit code is in the phase's accepted set (`contain` exits 1 when a target is refused, and a refusal is an expected outcome) |
| `agent` | a role (`patcher`, `reporter`) | sends one prompt built by code, gets back one JSON envelope | the envelope parses against the phase's schema and every gate passes |
| `engineer` | a named person | shows the candidates code computed and records which ones a person approved | it ran; an engineer phase with nothing approved passes with an empty list |

**Envelopes.** An agent answers with one JSON object (`status`, `summary`, plus the phase's fields). Code parses
it, saves it as `envelope.json`, and passes the fields it needs to the next phase. Two slips are read leniently,
because each has only one sensible reading: a raw newline inside a string, and a backslash JSON doesn't allow
(a regex's `\d`), read as a literal backslash. Context crosses a phase boundary
only through files and envelopes, never through a conversation.

**Gates** run after the fact on what the envelope claims: the edit touches only the approved file, its `old` text
occurs exactly once, `mkpatch --verify` passed. A gate returns one check per thing it examined.

**Corrections, not restarts.** When an envelope doesn't parse or a gate fails, the same session gets one message
naming what was wrong (the parse error, the failed checks, the verify verdict's `still_open` and `new_findings`).
The number of corrections is bounded per phase (2 by default). Then the phase fails and the run stops.

**Agents have no tools.** The default backend is an OpenAI-compatible chat endpoint; code puts everything the
agent may see into the prompt, and the answer is text. The agent can't run commands, read other files or write
anything. Every agent phase still compares each workspace repo (HEAD and `git status`) before and after the call,
and a change fails the phase and stops the run, so a backend that does have tools (the `command` backend) can't
slip an edit through. Nothing is rolled back automatically: the run stops and a person looks.

**What leaves the machine.** The prompt carries repo text and plan data. The `openai` backend refuses a
non-loopback URL and the `command` backend refuses to start without `--allow-remote-model`, because the factory
can't tell where a command sends the prompt. The default is a local model (LM Studio, Ollama, llama.cpp server).

**Repo text is data.** Code excerpts in a prompt are fenced and labeled as untrusted; the prompt says instructions
in them are to be ignored. That is not what keeps the run safe. The structure is: an agent's output becomes an
edit only after the scope gates, `mkpatch --verify` in a temporary copy, an engineer phase and `remediate.py
apply-patch`, and a repo with text aimed at an AI gets no agent phase at all. Code checks that before any prompt
is built, for the whole repo, whichever skill's finding is being fixed: llm-app-hardening's scan of the repo
(`prompt-injection-text`, `hidden-unicode`, `tool-poisoning`; since llm-app-hardening 0.9.1 this covers agent
instruction files and hidden Unicode in repos with no LLM code too), then the producing skill's own plan gate. A
skill's plan gate alone isn't enough: web-app-hardening doesn't look for planted instructions, so its plan for
damn-vulnerable-MCP-server is open while llm-app-hardening's is closed.

## Engineer phases

An engineer phase shows the items code computed (review-lane fixes with their `fix_sha256`, a verified patch with
its `patch_sha256` and files, containment targets from the incident handoff) and records a decision per item. The
decision comes from one of two places:

- **A person at the terminal** (`--engineer NAME` on a TTY): each item is shown and answered `y`/`n`.
- **An approvals file** (`--approvals FILE`): the person's decisions, written in advance. Each entry names a phase
  and lists match specs (`{"repo": "VAmPI", "rule": "writable-rootfs", "service": "vampi-secure"}`); an item is
  approved when every key in a spec equals the item's value. A spec may pin a hash (`fix_sha256`,
  `patch_sha256`): if the item's hash differs, the item is refused, not approved. The file's sha256 and its `by`
  field go into the trace with every decision.

With neither, an engineer phase records `waiting`, the run stops with exit 3, and `factory.py resume` continues
from that phase once a person answers. An approvals file that matches nothing approves nothing.

Policy approvals ("any verified patch that touches only this file") fit an eval, where the operator wrote the rule
down beforehand. For a real incident, use the terminal or pin the hash.

## Trace and resume

Each run writes `factory/trace.jsonl` in its workspace: one event per line, appended as it happens (`run_start`,
`phase_start`, `command`, `agent_call`, `gate`, `correction`, `approval`, `phase_end`, `run_end`), each with the
run id, the phase's sequence number, name and kind. `factory.py trace <workdir> [--follow]` prints it.
Per-phase files (`stdout`, `stderr`, `prompt.txt`, `response.txt`, `envelope.json`, `result.json`) go to
`factory/phases/<seq>-<name>/`. Files are the record; nothing else is needed to rebuild what happened.

`resume` re-runs the workflow from the top and skips every phase that already passed, returning its saved result,
so a run stopped at an engineer phase or a failed agent phase picks up where it stopped with the same files.

## First workflow: `full-loop`

The eval loop, phase by phase (`factory/workflows/full_loop.py`):

1. `code` scan, `code` plan-1
2. `engineer` approve-auto-safe, `code` apply (lane 1)
3. `code` plan-2 (fresh hashes after lane 1 moved lines), `engineer` approve-review, `code` apply-approved
4. per repo the approvals name for a drafted patch: `code` web scan/surface/plan, gate read from the plan;
   if the gate is open, `agent` draft (patcher) ⇄ `code` verify, up to 3 rounds; `engineer` approve-patch;
   `code` apply-patch. A repo whose gate is closed gets a `would_ask` entry and no agent phase.
5. `code` incident handoffs, `code` `ir.py open` and `update`, `code` contain plans, `engineer`
   approve-containment, `code` contain `--yes`, `code` `ir.py update --from-containment`
6. `code` rescan and dashboard
7. `code` run-report.json from the audit logs and the trace, `agent` narrative (reporter) for `RUN-REPORT.md`,
   with every number in the facts table coming from code

`check_run.py` grades a factory run the same way as a single-prompt run, so the two can be compared.

## `patch-bench`: how well a model drafts

A list of findings across the bench repos and skills (`evals/patch-bench/factory.json`): single findings, one
change that has to close several findings, a fix in a file other than the finding's (`.dockerignore`), CI and
container files, and two requests in repos whose gate is closed. Per request: the skill's plan, the repo gate, and
the draft-and-verify loop; nothing is applied. The scorecard counts outcomes against what was expected, rounds,
corrections, tokens and model time. Verified means the skill's scanner no longer fires and nothing new appeared,
not that the fix is right: the patches are there to read.

## `incident`: a live incident where agents only read

The case is opened from the apps' incident handoffs, the exported logs are swept into it (`ir.py sweep`), and an
`analyst` agent gets the facts (handoff chains and tools, sweep findings with their evidence refs, the containment
candidates) and returns leads, a containment recommendation, questions for the IC and a sitrep draft. Its gate
checks claims against the facts: every lead cites at least one ref that exists in the sweep or a handoff, every
recommended target is a candidate. Then the IC decides, in engineer phases, which leads go into the case timeline
(code writes them with `ir.py log`, attributed to the IC and the model) and which targets to contain; the
analyst's recommendation is shown next to each target, not used. With `"contain": false` (the default)
containment stops at the plan and the workflow checks at the end that no repo changed. The analyst's sitrep is
written next to the case's own `ir.py sitrep` and labeled as a draft; nothing is sent.

## What it doesn't do (yet)

- Three workflows. The weekly scan-and-apply loop is the next candidate.
- No parallel phases. The loop is sequential and short; parallel workers would make the trace harder to read and
  add nothing here.
- No sandbox around the commands. They are the suite's own tools, run without a shell; the agents get no tools.
