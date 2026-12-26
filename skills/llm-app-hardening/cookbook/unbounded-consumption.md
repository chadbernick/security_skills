# unbounded-consumption (agent-loop-unbounded, llm-call-unbounded)

As of: 2026-12-24. OWASP LLM10:2025 Unbounded Consumption; Agentic ASI08:2026 Cascading Failures.

## What it is
- **agent-loop-unbounded (medium):** the agent loop has no step, turn or budget limit. A tool that keeps failing, two agents talking to each other, or an injected "keep going until you find it" runs until someone notices the bill (denial of wallet) or the rate limit takes everyone down. SCAN reports:
  - a `while True` loop that calls the model with no step counter;
  - a framework limit switched off or set very high (`max_iterations=None`, `max_iter`, `max_turns`, `recursion_limit`, `max_steps`, `max_rounds`, `max_consecutive_auto_reply` set to None or over 200);
  - frameworks whose default is unbounded, used with no limit: a Python LangGraph graph or prebuilt agent invoked with no `recursion_limit` (the default is 10,007 super-steps), an AutoGen AgentChat team with neither `max_turns` nor `termination_condition`, `ClaudeAgentOptions` with no `max_turns` or `max_budget_usd`.

  Frameworks with a bounded default aren't reported when you leave the argument out: OpenAI Agents SDK (`max_turns` 10), LangChain `AgentExecutor` (`max_iterations` 15), CrewAI (`max_iter` 20–25), smolagents (`max_steps` 20), LangGraph.js (25).
- **llm-call-unbounded (low, per file):** model calls set no `max_tokens` (or `max_output_tokens`, `num_predict`...). One request can produce a very long, expensive completion.

## Fix (change class: local + remote)
```python
for step in range(MAX_STEPS):                       # 8–20 is typical
    r = client.chat.completions.create(model=M, messages=msgs, tools=TOOLS, max_tokens=800, timeout=30)
    if not r.choices[0].message.tool_calls:
        break
else:
    return "stopped: step limit reached"
```
Framework settings: LangGraph `recursion_limit`, LangChain `max_iterations` / `max_execution_time`, OpenAI Agents SDK `max_turns`, CrewAI `max_iter` / `max_rpm`, AutoGen `max_turns` / `max_consecutive_auto_reply`.
- At the gateway: per-user and per-tenant rate limits and a spend cap, request size limits, and alerts on token use per conversation.
- Cap tool result sizes before they go back into the context.

## Verify
Rerun SCAN. Regression test: a stubbed model that always returns a tool call; assert the loop stops at the limit.
