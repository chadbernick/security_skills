# ssrf (unsafe-fetch-ssrf, ssrf-redirect-follow)

As of: 2026-12-27. OWASP LLM05:2025, LLM06:2025; Agentic ASI02:2026 Tool Misuse.

## What it is
- **unsafe-fetch-ssrf (high):** a fetch or browse tool requests a URL built from its argument (`requests`, `httpx`, `aiohttp`, `urllib`, a `Session`/`Client`, `fetch`, `axios`, and document loaders that fetch what they're given: LangChain `WebBaseLoader`, `RecursiveUrlLoader`, `PlaywrightURLLoader`, `AsyncHtmlLoader`, `SitemapLoader`, `TextRequestsWrapper`; LlamaIndex `SimpleWebPageReader`, `TrafilaturaWebReader`), with no host allowlist and no check of the resolved address. A URL whose scheme and host are literal (`f"https://orders-svc/orders/{order_id}"`) isn't SSRF: the model picks a path on a fixed host. `urllib.request.urlopen` also reads `file://` and `ftp://`, so a tool that checks the address but not the scheme still returns `file:///etc/passwd` or the app's `.env`; SCAN reports that unless the host is allowlisted. The model can be steered to `169.254.169.254` (cloud credentials), `localhost` admin ports and internal services. SCAN only counts HTTP clients, so `dict.get(key)` isn't a request.
- **ssrf-redirect-follow (medium):** the tool checks the host, but the request follows redirects (`requests`, `aiohttp`, `urllib.urlopen` and `fetch` do by default; `httpx` doesn't). An allowlisted host with an open redirect, or one the attacker controls, bounces the request to an internal address.

A fetch tool is also the agent's way out: a planted instruction can put private data in the URL. SURFACE counts it as the exfil leg of the Lethal Trifecta.

With container-hardening's surface (`SURFACE --container-surface`), the network around the tool is in the chain. A workload with constrained egress (a NetworkPolicy with egress rules, Compose `network_mode: none`) marks the SSRF steps `egress_constrained`: the tool reaches only what the policy allows. That doesn't lower the priority, because the code is still wrong and an allowlisted host can still receive data; check the policy blocks `169.254.169.254` and internal ranges. Unrestricted egress on a workload with a cloud identity (IRSA, Workload Identity) marks the chain `cloud_account_path`: the SSRF reaches the identity's credentials and the cloud account behind them.

## Fix (change class: local)
```python
ALLOWED_HOSTS = {"help.example.com", "status.example.com"}

def _safe(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
        return False
    for info in socket.getaddrinfo(u.hostname, 443):        # resolve, check every answer
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return False
    return True

def fetch_page(url):
    if not _safe(url):
        return "error: host not allowed"
    r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
    return r.raw.read(64_000, decode_content=True).decode("utf-8", "replace")
```
- Allowlist hosts; a blocklist of `169.254.169.254` is bypassed by DNS, decimal IPs, IPv6 and redirects.
- Don't follow redirects, or follow them manually and re-check each hop. `fetch(url, {redirect: "manual"})` in JS.
- Pin the connection to the address you checked (or use an egress proxy that enforces the allowlist), so DNS rebinding can't swap it.
- Cap the response size and time. Run the agent with IMDSv2 (hop limit 1) and an egress policy that blocks link-local and internal ranges.

## Verify
Rerun SCAN. Regression test: call the tool with `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:8080/`, and an allowed host that redirects to `http://169.254.169.254/`; each must be refused.
