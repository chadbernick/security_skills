# incident eval: agents only read

`factory.py run incident` on the two MCP lab repos with an exported nginx log of an automated intruder
(`make_logs.py`, generated at run time from documentation addresses). The workflow opens case `INC-1` from both
apps' incident handoffs, sweeps the log into the case, asks an analyst agent for cited leads, a containment
recommendation and a sitrep draft, and records what the incident commander accepts
([approvals.json](approvals.json): high-confidence leads only, and the same four containment targets as the full
loop). Containment stops at the plan (`"contain": false`).

```bash
evals/full-loop/setup.sh inc-1
python3 evals/incident/make_logs.py evals/full-loop/runs/inc-1/logs
python3 factory/factory.py run incident --workspace evals/full-loop/runs/inc-1 --config evals/incident/factory.json \
    --approvals evals/incident/approvals.json --model qwen/qwen3-coder-30b
python3 evals/incident/check_run.py inc-1
```

`check_run.py` reads the case file, the trace and the repos: the case and both handoffs, the sweep recorded, every
repo unchanged and no containment applied, every command in a code phase, plans for exactly the commander's
targets, only accepted leads in the timeline, every logged lead citing evidence that exists, and only
high-confidence leads logged. With a model, it also warns when the analyst proposed nothing, nothing was accepted,
the sitrep draft is missing or unlabeled, or the recommendation shares no target with the commander's choice.
