# sql-in-tools (sql-string-built, sql-agent-toolkit)

As of: 2026-12-24. OWASP LLM05:2025 Improper Output Handling, LLM06:2025 Excessive Agency; Agentic ASI02:2026 Tool Misuse.

## What it is
- **sql-string-built (critical):** a tool argument is formatted into SQL (f-string, `+`, `%`, `.format()`, a template literal in JS) inside the tool or in a helper it calls, in any module. The model writes the argument, so a user or a planted instruction writes the SQL: `x' OR '1'='1`, `UNION SELECT password FROM users`.
- **sql-agent-toolkit (high):** `create_sql_agent`, `SQLDatabaseToolkit`, `SQLDatabaseChain`, LlamaIndex `NLSQLTableQueryEngine`: the model writes the whole query. The database account is the only limit.

SCAN looks for real SQL shapes (`SELECT … FROM`, `INSERT INTO`, `UPDATE … SET`, `DELETE FROM`, DDL), so "Summarize this email from {sender}" isn't SQL, and only where a tool's argument flows.

## Fix (change class: local)
```python
# Before
con.execute(f"SELECT id, item FROM orders WHERE id = '{order_id}'")
# After
con.execute("SELECT id, item FROM orders WHERE id = ? AND customer_id = ?", (order_id, customer_id))
```
- Identifiers (table, column, sort order) can't be bound: map them from a fixed allowlist.
- For SQL agents: connect with a dedicated read-only role, grant it only views filtered to the caller's rows (row-level security keyed on a session variable the app sets, not the model), set a statement timeout and row limit, and prefer a few parameterized tools over free-form SQL.

## Verify
Rerun SCAN. Regression test: call the tool directly with `"x' OR '1'='1"` and assert it returns nothing (cookbook/regression-tests.md).
