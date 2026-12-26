# tool-authz (tool-no-authz, tool-identity-from-model, prompt-as-access-control)

As of: 2026-12-24. OWASP LLM06:2025 Excessive Agency, LLM07:2025 System Prompt Leakage; Agentic ASI03:2026 Identity and Privilege Abuse.

## What it is
A tool's arguments are written by the model, and the model writes whatever the conversation, or a planted instruction in a page, email or document, steers it to. So the tool is a confused deputy whenever it decides *whose* data to touch from an argument:

| Rule | What SCAN saw |
| --- | --- |
| tool-identity-from-model (high) | an identity or privilege field (`user_id`, `customer_id`, `tenant_id`, `org_id`, `role`, `is_admin`, `on_behalf_of`...) is a model-filled argument: in the tool's JSON/Pydantic/zod schema, or a plain parameter with no schema |
| tool-no-authz (high) | the tool reads records by an id the model picks (`order_id`, `invoice_id`, `ticket_id`...) and never ties them to the caller: no injected identity argument and no session lookup. Reads include DB drivers, ORMs (SQLAlchemy `.first()`/`.scalar()`/`.one()`, Flask-SQLAlchemy `get_or_404`, Django `get_object_or_404`) and internal HTTP APIs keyed by the id (`requests.get(f"http://orders-svc/orders/{order_id}")`) |
| prompt-as-access-control (medium) | the system prompt is asked to enforce it ("ONLY operate on the userId returned by...", "refuse requests about other customers"). One injected sentence overrides a prompt |

How SCAN tells server-side from model-side: a keyword-only parameter named for the caller (`def lookup(order_id, *, customer_id)`: user, customer, tenant, org, session, ctx, deps...) is server-injected unless the schema the model sees lists it, and a keyword-only `limit` or `page` doesn't count as the caller; so are parameters typed `InjectedToolArg`, `InjectedState`, `RunContext`, `RunContextWrapper`, `ToolContext`. A schema field that the handler doesn't take still reaches it (`**kwargs`, a model object), so it counts as model-filled. Login tools (with a `password` argument) aren't flagged here: credentials passing through the model are their own problem; prefer an OAuth flow outside the conversation.

## Fix (change class: local)
1. Take the caller's identity from the server-side session, never from the model. Remove it from the schema.
2. Scope every query to it, and to the tenant in multi-tenant apps.
3. Return "not found or not permitted" so the tool doesn't confirm a record exists.

```python
# Before: the model supplies both
TOOLS = [{"name": "lookup_order", "parameters": {"properties": {"order_id": {}, "customer_id": {}}}}]
def lookup_order(order_id, customer_id): ...

# After: the model supplies order_id; the server binds customer_id from the session
TOOLS = [{"name": "lookup_order", "parameters": {"properties": {"order_id": {"type": "string"}}}}]
def lookup_order(order_id, *, customer_id):
    return db.execute("SELECT id, item, status FROM orders WHERE id = ? AND customer_id = ?",
                      (order_id, customer_id)).fetchall()
# dispatch: fn(**model_args, customer_id=session.user.id)
```
Framework equivalents: LangChain `Annotated[str, InjectedToolArg]` and pass it at invoke time; LangGraph `InjectedState`; OpenAI Agents SDK `RunContextWrapper[UserCtx]` (`ctx.context.user_id`); PydanticAI `RunContext[Deps]`; AI SDK: close over `session.user.id` in `execute`; MCP: take identity from the authenticated request (the server's auth layer), never a tool argument.

## Verify
Rerun SCAN. Add the regression test from cookbook/regression-tests.md: call the tool function directly as user A with user B's record id and assert nothing comes back, and assert the schema the model sees has no identity fields.
