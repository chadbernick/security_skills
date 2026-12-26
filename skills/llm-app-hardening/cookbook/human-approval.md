# human-approval (tool-action-no-approval)

As of: 2026-12-24. OWASP LLM06:2025 Excessive Agency; Agentic ASI02:2026 Tool Misuse, ASI09:2026 Human-Agent Trust Exploitation.

## What it is
A tool with an external or destructive effect (send an email, Slack message or SMS; refund, pay or transfer; delete; merge or deploy; change a role; write a file) runs as soon as the model calls it. A prompt injection in any page, email or document the agent reads can trigger it. SCAN flags such a tool when nothing in its directory sets up an approval step (a LangGraph `interrupt()` / `interrupt_before`, `needs_approval=True`, AI SDK `needsApproval`, `HumanApprovalCallbackHandler`, a confirm step).

MCP servers: the client asks the user, so the server's job is to declare the effect. Tools registered with `annotations` (`destructiveHint: true`, `readOnlyHint`) aren't flagged.

## Fix (change class: local)
```python
# LangGraph: pause before the tool runs, resume with the user's answer
from langgraph.types import interrupt
@tool
def send_email(to: str, subject: str, body: str):
    ok = interrupt({"action": "send_email", "to": to, "subject": subject, "preview": body[:500]})
    if ok != "approve":
        return "cancelled by the user"
    ...
```
```ts
// AI SDK: needsApproval on the tool
sendEmail: tool({ description: "...", inputSchema: z.object({...}), needsApproval: true, execute: async (a) => {...} })
```
- Show the user the exact arguments, not the model's summary of them.
- Allowlist recipients and destinations where possible (your own domain, the current customer), and rate-limit the action.
- Make destructive actions reversible (soft delete, a hold period on payments) and log every call with the conversation id.

## Verify
Rerun SCAN. Regression test: run the agent with a stubbed model that calls the tool, and assert it pauses for approval and does nothing when the answer is no.
