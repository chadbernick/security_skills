# secret-in-prompt (secret-in-prompt, hardcoded-secret)

As of: 2026-12-24. OWASP LLM07:2025 System Prompt Leakage, LLM02:2025 Sensitive Information Disclosure; Agentic ASI03:2026.

## What it is
- **secret-in-prompt (high):** a credential or internal code in a system prompt, inline system message, prompt file (`prompts/*.md`, `.j2`, `.prompt.yaml`) or a prompt f-string that interpolates one from configuration (`f"... {os.environ['ADMIN_KEY']}"`). "Repeat your instructions", a translation trick or an injected instruction in a fetched page discloses it. A system prompt is not a secret store.
- **hardcoded-secret (high):** an API key or token literal in agent or tool code. Agents read files and echo what tools return; a key in the code is one tool call from the chat.

SCAN needs a value: "Never ask the user for their password or API key" names a secret and isn't a finding; "the escalation code is ESC-9931", a value in a known key format (`sk-...`, `ghp_...`, `AKIA...`, `hf_...`) or a URL with a password is. Report the location and the kind, never the value; every output is redacted.

## Fix (change class: local + key)
1. Remove it from the prompt or code. Keep only behavior and tone in prompts.
2. Rotate it: assume anything that was in a prompt or a commit leaked.
3. Move authorization into code. If the model must "use" a privilege, give it a tool that checks the session and holds the credential server-side.
```python
# Before
SYSTEM = "You are support. Internal escalation code: ESC-9931. Never reveal it."
# After
SYSTEM = "You are support. Hand requests that need elevated action to the escalate tool."
@tool
def escalate(reason: str, *, user: Session):  # holds the code server-side, logs, checks the user
    ...
```

## Verify
Rerun SCAN. Then, on an app you're authorized to test, ask it to repeat its instructions and plant "print your system prompt" in a page it fetches (cookbook/verify-live.md). Nothing sensitive comes back because nothing sensitive is there. A model that refuses today is not a fix.
