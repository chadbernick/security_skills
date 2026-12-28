# factory

Runs a workflow as phases that code sequences: `code` phases run the suite's own commands, `agent` phases ask a
model for one JSON answer that gates check, and `engineer` phases record a named person's decision. Why and how:
[docs/FACTORY.md](../docs/FACTORY.md). Standard-library Python 3.11+.

## Run the full loop

```bash
evals/full-loop/setup.sh fx-1                       # a fresh workspace (clones the bench repos if needed)

# agents on a local OpenAI-compatible server (LM Studio's default URL shown); the operator's approvals from a file
python3 factory/factory.py run full-loop --workspace evals/full-loop/runs/fx-1 \
    --config evals/full-loop/factory.json --approvals evals/full-loop/approvals.json \
    --model qwen/qwen3-coder-30b [--model-url http://127.0.0.1:1234/v1]

python3 factory/factory.py trace --workspace evals/full-loop/runs/fx-1 [--follow]
python3 evals/full-loop/check_run.py fx-1           # the same grader as a single-prompt run
```

- `--agent none` runs the code and engineer phases only; the drafted patch becomes an item for a person.
- `--engineer NAME` instead of `--approvals` asks at the terminal, item by item, and shows each fix's risk and
  hash, each patch's diff and each containment target's plan.
- With neither, the run stops at the first engineer phase (exit 3) and writes the items it wants decided to
  `factory/phases/<n>-<phase>/items.json`. `factory.py resume --workspace DIR --approvals FILE` (or
  `--engineer NAME`) continues from there; phases that passed aren't run again.
- Load the model with at least an 8k-token context. LM Studio's default is 4k, and a prompt that doesn't fit fails
  with HTTP 400, or gets cut off and loses the corrections.
- A non-loopback `--model-url`, or `--agent command --agent-cmd "..."` (a command that reads the prompt on stdin
  and prints the reply; give it no tools), needs `--allow-remote-model`: the prompts carry repo text.

## The other workflows

```bash
# patch-bench: draft and verify fixes for 14 findings across repos and skills, and score them (applies nothing)
evals/full-loop/setup.sh pb-1
python3 factory/factory.py run patch-bench --workspace evals/full-loop/runs/pb-1 \
    --config evals/patch-bench/factory.json --model qwen/qwen3-coder-30b
python3 evals/patch-bench/score.py evals/full-loop/runs/pb-1 [more runs ...]

# incident: open the case, sweep the logs, an analyst agent proposes cited leads and a sitrep, the IC decides
evals/full-loop/setup.sh inc-1 && python3 evals/incident/make_logs.py evals/full-loop/runs/inc-1/logs
python3 factory/factory.py run incident --workspace evals/full-loop/runs/inc-1 \
    --config evals/incident/factory.json --approvals evals/incident/approvals.json --model qwen/qwen3-coder-30b
python3 evals/incident/check_run.py inc-1
```

## What a run leaves

In the workspace: `factory/trace.jsonl` (every event, appended as it happens), `factory/phases/<n>-<phase>/`
(stdout and stderr, prompts and replies, `envelope.json`, `result.json`), `factory/commands.log`,
`run-report.json` and `RUN-REPORT.md` (counts and lists from the audit logs; the narrative from the reporter
agent, labeled as such), plus everything the tools write (`reports/`, `ir/`, `dashboard/`, and
`pipeline/state/<company>/`).

## Files

| File | What |
| --- | --- |
| `factory.py` | the runner (phases, gates, corrections, approvals, trace, resume) and the CLI |
| `agents.py` | backends: `openai` (loopback by default), `command`, `replay` (tests) |
| `workflows/common.py` | shared phases: a skill's plan, the repo-wide gate, the draft-and-verify loop, the case and containment |
| `workflows/full_loop.py` | the eval's loop, scan to incident record |
| `workflows/patch_bench.py` | drafts and verifies fixes for a list of findings and scores them |
| `workflows/incident.py` | a live incident where agents only read |
| `tests/test_factory.py` | `python3 -m unittest discover -s factory/tests` |
