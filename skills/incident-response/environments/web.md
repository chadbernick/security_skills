# Environment: the web application layer

Plan env: `web`. Use it with whatever hosts the app (aws, azure, linux, windows, kubernetes). This is where ARTEX spends most of its effort and leaves the loudest trail.

## Logs to pull (`web-logs`)

Web server access logs, application logs (auth events, errors), WAF/CDN logs (Cloudflare, Akamai, CloudFront, Front Door, Application Gateway), and load balancer logs. The sweep reads Apache/nginx combined format, IIS W3C and Suricata eve.json directly. Convert other formats to combined format for the behavioural rules, or sweep them as text for IOC hits.

## What the sweep's web findings mean

| Finding | Meaning | What to do |
| --- | --- | --- |
| `burst` | One source sent at least N requests in 60 s | Machine speed. Correlate with the others. |
| `fuzz` | Hundreds of distinct paths, mostly 4xx | Route and directory discovery. Check which paths returned 2xx. |
| `enum` | One route template hit with many sequential IDs | IDOR or scraping. Each 2xx is a record (`web-records-scope`), unless the objects are public by design. A product catalog enumerates too: check before counting. |
| `login` | Auth POSTs at volume | Spray, brute force or recovery-flow abuse. Look for a success. |
| `sensitive-probe` | `.env`, `.git`, source maps, API docs, `actuator` | A 2xx means the file was served. Rotate everything in it. |
| `injection-probe` | SQLi, SSTI, XXE and traversal payloads | Read the responses to find the one that worked. |
| `ssrf-metadata` | A metadata IP or path inside a request | The instance or managed identity credentials may be stolen. |
| `webshell`, `webshell-iter`, `shell-cmd` | Script files in upload dirs, incrementing shell names, commands in params | A shell exists. Isolate the host. |
| `artex-ua`, `tool-ua` | `artex-enrich/`, `norma/`, sqlmap, nuclei, ffuf and similar | Supporting evidence only. Operators rotate these. |
| `ddos-flood` | A high total request rate spread over many sources | An L7 DDoS, or a real traffic spike: check with the app owner, then run the ddos playbook. |
| `agentic-pattern` | Three or more of the above categories from one source, at burst rate | Run the ARTEX playbook. |

## Containment levers, least to most disruptive

1. Rate limits per IP and per session on login, search, lookup and upload routes, with bot protection (`web-rate-limit`).
2. WAF in prevention mode, after a short detection run.
3. Disable the one exploited route with a feature flag or route block (`web-disable-route`).
4. A maintenance page for the whole app.

Use deception if you have it (`web-deception`): a decoy `/admin`, honeytoken credentials in a decoy `.env`, and tarpits on fuzzed paths.

## Root cause

Every web compromise ends with a scan of the app's repo for the bug class (SAST, or the optional `web-app-hardening` and `llm-app-hardening` companion skills), fixing it everywhere it occurs. The FBI also recommends field-minimised responses, no stack traces or SQL errors for unauthenticated users, and alerts on records-per-session.
