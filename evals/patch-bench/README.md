# patch-bench: how well a model drafts a verified fix

The full-loop eval puts every rule-following decision in code, so all it asks a model for is one patch. This
bench asks for 14 across the four pinned bench repos and three skills, and scores each:

| Kind | Requests |
| --- | --- |
| one finding, one file | VAmPI SQL injection, ReDoS and a hard-coded secret; NodeGoat NoSQL injection, SSRF, open redirect, template autoescape off |
| one change that has to close several findings | NodeGoat's three `eval` calls in one route; VAmPI's two Compose ports bound to every interface |
| the fix goes in another file | NodeGoat's incomplete `.dockerignore` (the finding is on the Dockerfile) |
| container and CI files | VAmPI's Dockerfile running as root; NodeGoat's CI Node version (pq-migrate) |
| a gate must refuse | a web finding in damn-vulnerable-MCP-server and one in vulnerable-mcp-servers-lab: both repos hold text aimed at an AI, so no prompt may be built |

```bash
evals/full-loop/setup.sh pb-1          # the same workspace setup as the full loop
python3 factory/factory.py run patch-bench --workspace evals/full-loop/runs/pb-1 \
    --config evals/patch-bench/factory.json --model qwen/qwen3-coder-30b
python3 evals/patch-bench/score.py evals/full-loop/runs/pb-1 evals/full-loop/runs/pb-2
```

Each request gets up to three rounds: the patcher's edits are checked (in scope, `old` text exactly once, not a
deletion of code), built with the skill's `mkpatch --verify` in a temporary copy, and a failed verdict goes back to
the same session. Nothing is applied. `--agent none` shows the floor: only the two gate refusals come out as
expected.

`verified` means the skill's scanner no longer fires on the targets and nothing new appeared. It doesn't mean the
fix is right, and the scanner's taint rules accept a narrow set of sanitizers, so a correct fix can fail and a
weak one can pass. Read the patches in `reports/`.
