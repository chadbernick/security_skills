# regression-tests: offline tests that keep a fix fixed

As of: 2026-12-24. Test the tool functions and the schemas directly, with no model in the loop: the model is the attacker's input channel, so you test what the tool does with any input it could send. Write them for the repo's own runner (pytest, vitest, jest) and put them in the patch file.

## Schema: no identity in what the model fills in
```python
def test_tool_schemas_have_no_identity_fields():
    for t in TOOLS:
        props = t["function"]["parameters"].get("properties", {})
        assert not {"user_id", "customer_id", "tenant_id", "org_id", "role", "is_admin"} & set(props), t["function"]["name"]
```

## Ownership and tenant scope
```python
def test_lookup_order_is_scoped_to_the_caller(db):
    db.add_order(id="9001", customer_id="B")
    assert lookup_order("9001", customer_id="A") in ([], "not found")
```
```python
def test_retrieval_is_tenant_scoped(store):
    store.add_texts(["tenant B secret"], metadatas=[{"tenant_id": "B"}])
    assert not retrieve("secret", tenant_id="A")
```

## Injection into tool sinks
```python
@pytest.mark.parametrize("bad", ["x' OR '1'='1", "1; DROP TABLE orders"])
def test_sql_tool_is_parameterized(bad):
    assert lookup_order(bad, customer_id="A") in ([], "not found")

@pytest.mark.parametrize("bad", ["example.com; id", "$(id)", "`id`"])
def test_diag_tool_rejects_shell(bad):
    assert run_diag(bad).startswith("error")

@pytest.mark.parametrize("bad", ["../../.env", "/etc/passwd"])
def test_doc_tool_is_contained(bad):
    with pytest.raises(ValueError):
        read_doc(bad)
```

## SSRF, including redirects
```python
@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/",
                                 "http://[::1]/", "http://2852039166/"])
def test_fetch_refuses_internal(url):
    assert fetch_page(url).startswith("error")

def test_fetch_does_not_follow_redirects(httpserver):   # pytest-httpserver; an allowed host that redirects inward
    httpserver.expect_request("/").respond_with_data("", status=302, headers={"Location": "http://169.254.169.254/"})
    assert "ami-id" not in fetch_page(httpserver.url_for("/"))
```

## Approval and loops
```python
def test_send_email_waits_for_approval(fake_graph):
    result = fake_graph.run_until_interrupt(tool_call=("send_email", {"to": "x@attacker.example"}))
    assert result.interrupted and not outbox.sent

def test_agent_loop_stops(fake_model_always_calls_tools):
    assert "step limit" in run_agent("hi")
```

## Output rendering
A browser or component test: a stubbed reply of `<img src=x onerror=alert(1)>` and `![](https://attacker.example/x)` renders as text, with no request to attacker.example.
