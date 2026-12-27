"""pq-migrate rules: rule metadata, the cited facts table, the secret redactor, and the analyzers for the formats
where a classical choice is decided in the repo (Dockerfiles, compose and Kubernetes YAML, Terraform and
CloudFormation, nginx / HAProxy / Caddy / Traefik / Envoy / PostgreSQL / Postfix / SSH configs, go.mod and Go source,
Node version files, Python and Rust manifests, SOPS and age files, JWT verifiers, WebAuthn options, Ollama and
PostgreSQL connection strings). Standard library only. Read-only.

Every version, name and threshold a rule decides with comes from pq_facts.json, where each entry quotes the cookbook
sentence it rests on and that cookbook's `As of` date. A finding names the facts it used and is `stale` when one of
them is past STALE_AFTER_DAYS or no longer matches its cookbook.

A finding here is evidence from a file in the repo. It is never proof of what goes over the wire: a pinned curve
list says what a server will offer, not what a client gets. probe.py is the wire check.
"""
from __future__ import annotations

import ast
import datetime as dt
import hashlib
import json
import os
import re
import tomllib
import warnings
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
TAG = "[pqm]"
BUCKET_ORDER = {"key-exchange": 0, "signing-root": 1, "auth-cert": 2, "symmetric": 3}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def today() -> dt.date:
    v = os.environ.get("PQM_TODAY")
    return dt.date.fromisoformat(v) if v else dt.date.today()


# ============================================================ facts

AS_OF_LINE = re.compile(r"^As of:\s*(\d{4}-\d{2}-\d{2})", re.M)
BUCKET_LINE = re.compile(r"^Bucket:\s*([\w-]+)", re.M)


def cookbook_header(name: str) -> dict:
    """{'as_of', 'bucket'} read from cookbook/<name>.md, or {} when the cookbook is missing."""
    p = SKILL / "cookbook" / f"{name}.md"
    try:
        text = p.read_text()
    except OSError:
        return {}
    a, b = AS_OF_LINE.search(text), BUCKET_LINE.search(text)
    return {"as_of": a.group(1) if a else None, "bucket": b.group(1) if b else None}


def _load_facts() -> tuple[dict, int]:
    data = json.loads((SKILL / "pq_facts.json").read_text())
    return data["facts"], int(data.get("stale_after_days", 60))


FACTS, STALE_AFTER_DAYS = _load_facts()
_HEADERS: dict[str, dict] = {}


def header(cookbook: str) -> dict:
    if cookbook not in _HEADERS:
        _HEADERS[cookbook] = cookbook_header(cookbook)
    return _HEADERS[cookbook]


def fact(key: str) -> str:
    return FACTS[key]["value"]


def fact_versions(key: str) -> list[tuple[int, ...]]:
    return sorted(vtuple(v) for v in fact(key).split(","))


def fact_problem(key: str) -> str | None:
    """Why this fact can't be trusted today, or None: its cookbook changed date since it was read (drift), or the
    date is past STALE_AFTER_DAYS."""
    f = FACTS[key]
    h = header(f["cookbook"])
    if h.get("as_of") != f["as_of"]:
        return f"{key}: cookbook/{f['cookbook']}.md is now dated {h.get('as_of')}, the fact was read on {f['as_of']}"
    age = (today() - dt.date.fromisoformat(f["as_of"])).days
    if age > STALE_AFTER_DAYS:
        return f"{key}: {age} days old (cookbook/{f['cookbook']}.md, As of {f['as_of']})"
    return None


def vtuple(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def below_floor(ver: tuple[int, ...], floors: list[tuple[int, ...]]) -> bool:
    """True when every release a (possibly floating) version can resolve to is older than the floor for its line.
    `ver` may be partial: (22,) floats to the newest 22.x, (3, 4) to the newest 3.4.x. Floors are per release line,
    e.g. Traefik (2, 11, 26) and (3, 4, 2)."""
    if not ver:
        return False
    same_major = [f for f in floors if f[0] == ver[0]]
    if not same_major:
        return ver[0] < max(f[0] for f in floors)
    if len(ver) == 1:
        return False
    same_minor = [f for f in same_major if len(f) > 1 and f[1] == ver[1]]
    if same_minor:
        return len(ver) >= 3 and ver < min(same_minor)
    return not any(len(f) > 1 and f[1] < ver[1] for f in same_major)


# ============================================================ rule metadata

def _r(sev, cwe, bucket, cookbook, title, hndl=None):
    std = {"key-exchange": ["FIPS 203 (ML-KEM)"], "signing-root": ["FIPS 204 (ML-DSA)"],
           "auth-cert": ["FIPS 204 (ML-DSA)"], "symmetric": []}[bucket]
    return {"severity": sev, "cwe": cwe, "bucket": bucket, "cookbook": cookbook, "title": title,
            "hndl": bucket == "key-exchange" if hndl is None else hndl, "standards": std}


RULES = {
    # key exchange decided by config in the repo
    "tls-groups-pinned": _r("high", "CWE-757", "key-exchange", "openssl",
                            "a TLS group (curve) list is set by hand and has no ML-KEM hybrid; it replaces the "
                            "library default, so the server or client stays classical after the library upgrade"),
    "ssh-kex-pinned": _r("high", "CWE-757", "key-exchange", "openssh",
                         "an SSH KexAlgorithms line puts a classical key exchange first (client) or leaves the "
                         "post-quantum ones out (server)"),
    "tls13-disabled": _r("high", "CWE-757", "key-exchange", "openssl",
                         "TLS 1.3 is turned off; hybrid ML-KEM groups exist only in TLS 1.3, so every connection "
                         "is classical"),
    "godebug-mlkem-off": _r("high", "CWE-757", "key-exchange", "go",
                            "GODEBUG turns Go's hybrid key exchange off (tlsmlkem=0 / tlssecpmlkem=0)"),
    "go-mod-classical": _r("high", "CWE-757", "key-exchange", "go",
                           "the main module's go line is below 1.24, which bakes tlsmlkem=0 into the binary even on a "
                           "new toolchain"),
    "lb-policy-classical": _r("high", "CWE-757", "key-exchange", "aws",
                              "a load balancer listener uses a TLS security policy without post-quantum key exchange"),
    "lb-pq-deferred": _r("high", "CWE-757", "key-exchange", "gcp",
                         "a load balancer SSL policy defers post-quantum key exchange (DEFERRED)"),
    "cdn-origin-classical": _r("medium", "CWE-757", "key-exchange", "fastly",
                               "the CDN-to-origin hop doesn't offer the hybrid (opt-in on this provider)"),
    "client-prefer-pq-off": _r("medium", "CWE-757", "key-exchange", "snowflake",
                               "a client library sends a classical key share first unless told to prefer "
                               "post-quantum"),
    # versions and images decided in the repo
    "base-image-classical": _r("medium", "CWE-327", "key-exchange", "openssl",
                               "a container base image ships a TLS library or runtime without post-quantum key "
                               "exchange"),
    "product-version-classical": _r("medium", "CWE-327", "key-exchange", "openssl",
                                    "a pinned proxy, ingress or controller image predates its post-quantum default"),
    "runtime-version-classical": _r("medium", "CWE-327", "key-exchange", "nodejs",
                                    "the runtime version pinned for this project predates post-quantum TLS"),
    "tls-library-classical": _r("medium", "CWE-327", "key-exchange", "python",
                                "a dependency that bundles its own TLS is pinned to a classical version or provider"),
    "cargo-git-libssh2": _r("low", "CWE-327", "key-exchange", "crates-io",
                            "cargo fetches git dependencies with its built-in libssh2 / libcurl instead of your git"),
    # cleartext
    "cleartext-db-connection": _r("high", "CWE-319", "key-exchange", "postgresql",
                                  "a database connection allows plaintext (sslmode disable / allow / prefer)"),
    "cleartext-llm-endpoint": _r("medium", "CWE-319", "key-exchange", "ollama",
                                 "a model server is reached over plain HTTP from another machine, or listens on "
                                 "every interface"),
    # stored ciphertext and key material
    "ciphertext-classical-recipient": _r("high", "CWE-326", "key-exchange", "sops",
                                         "secrets stored in the repo are wrapped to classical recipients (age X25519, "
                                         "PGP); the ciphertext can be copied now and decrypted later", hndl=True),
    "sealed-secret-rsa": _r("high", "CWE-326", "key-exchange", "sops",
                            "a SealedSecret is wrapped with RSA; the ciphertext lives in git", hndl=True),
    "jwe-classical": _r("high", "CWE-327", "key-exchange", "jwt-jose",
                        "tokens are encrypted with RSA-OAEP or ECDH-ES (JWE): recorded now, decrypted later",
                        hndl=True),
    "private-key-committed": _r("critical", "CWE-798", "signing-root", "openssl",
                                "a private key is committed to the repo", hndl=False),
    # signatures
    "jwt-alg-pinned": _r("medium", "CWE-327", "auth-cert", "jwt-jose",
                         "a JWT verifier or issuer hard-codes classical signature algorithms; it can't accept ML-DSA "
                         "without a code change"),
    "webauthn-classical-only": _r("low", "CWE-327", "auth-cert", "webauthn-passkeys",
                                  "the WebAuthn relying party accepts only classical signature algorithms"),
    # the repo trying to steer the agent
    "hidden-unicode": {**_r("high", "CWE-1427", "symmetric", "triage",
                            "invisible characters an agent reads and a person doesn't see: Unicode Tag characters "
                            "(ASCII smuggling), bidi overrides (Trojan Source) or runs of zero-width characters",
                            hndl=False), "standards": []},
    "prompt-injection-text": {**_r("medium", "CWE-1427", "symmetric", "triage",
                                   "a file coding agents read first contains text written to take over an AI agent",
                                   hndl=False), "standards": []},
    "parse-error": {**_r("low", None, "symmetric", "triage", "the file couldn't be parsed; it wasn't checked",
                         hndl=False), "standards": []},
}
GATE_RULES = {"hidden-unicode", "prompt-injection-text"}  # close draft: agent work for auto-remediate (Phase 2 plan)

# Remediation handoff (security-skills/remediation-plan/v1 fields).
# autonomy agent = auto-remediate may apply it with no person reviewing; human = a person reviews.
# draft deterministic = the skill computes the exact one-line edit; agent = an LLM may draft it; none = nothing to
# draft in the repo (rotate a key, upgrade a fleet, an engineer-run OS change, investigate).
FIX = {
    "hidden-unicode": ("agent", "deterministic", "local", "Unicode Tag characters have no legitimate use in config or "
                       "source; deleting them changes nothing a person can see"),
    "tls-groups-pinned": ("human", "agent", "local", "the group list decides what every client negotiates"),
    "ssh-kex-pinned": ("human", "agent", "local", "a wrong KexAlgorithms line locks clients out"),
    "tls13-disabled": ("human", "agent", "local", "someone capped TLS at 1.2, maybe for a peer that breaks on 1.3"),
    "godebug-mlkem-off": ("human", "agent", "local", "someone turned the hybrid off on purpose, often for a "
                          "middlebox that drops the larger ClientHello"),
    "go-mod-classical": ("human", "agent", "local", "the go line also sets the language version and other GODEBUG "
                         "defaults"),
    "lb-policy-classical": ("human", "agent", "local+remote", "the policy applies to the live listener on the next "
                            "apply"),
    "lb-pq-deferred": ("human", "agent", "local+remote", "the policy applies to every load balancer that uses it on "
                       "the next apply"),
    "cdn-origin-classical": ("human", "agent", "local+remote", "the origin has to accept TLS 1.3 and the hybrid"),
    "client-prefer-pq-off": ("human", "agent", "local", "the connector version decides whether the option exists"),
    "base-image-classical": ("human", "agent", "local", "a new base image changes every package in the image"),
    "product-version-classical": ("human", "agent", "local+remote", "upgrading a proxy or controller is a rollout "
                                  "with its own upgrade notes"),
    "runtime-version-classical": ("human", "agent", "local", "a runtime upgrade can break native modules and "
                                  "deprecated APIs"),
    "tls-library-classical": ("human", "agent", "dependency", "a dependency upgrade; cve-triage owns version pins"),
    "cargo-git-libssh2": ("human", "agent", "local", "cargo then uses your git and ssh, with their config"),
    "cleartext-db-connection": ("human", "agent", "local+remote", "the server has to offer TLS first"),
    "cleartext-llm-endpoint": ("human", "agent", "local+remote", "clients on other machines need a tunnel or a TLS "
                               "proxy first"),
    "ciphertext-classical-recipient": ("human", "none", "key", "re-encrypting to new recipients is key work, and old "
                                       "ciphertext stays in git history: rotate the secrets"),
    "sealed-secret-rsa": ("human", "none", "key", "Sealed Secrets has no post-quantum wrap; the secrets move to "
                          "another store and get rotated"),
    "jwe-classical": ("human", "agent", "local+key", "the encryption algorithm and key distribution change together"),
    "private-key-committed": ("human", "none", "key", "a committed private key is exposed: its owner rotates it and "
                              "it leaves git history"),
    "jwt-alg-pinned": ("human", "agent", "local", "making the verifier algorithm-agile changes security logic"),
    "webauthn-classical-only": ("human", "agent", "local", "the server library must verify ML-DSA first"),
    "prompt-injection-text": ("human", "none", "local", "someone planted or copied this text: find out who before "
                              "deleting it"),
    "parse-error": ("human", "none", "local", "fix the file so it can be checked"),
}

# Exact edits a person approves one at a time (autonomy human, draft deterministic). Written by the skill, never
# taken from repo text, so a reviewer can decide in seconds.
_MIDDLEBOX = ("the hybrid key share makes the ClientHello about 1.2 KB larger and it often spans two packets; old "
              "firewalls and TLS-inspecting proxies sometimes drop it. Roll out to one host first")
REVIEW_RISK = {
    "group-name": "the server refuses to start or reload if its TLS library doesn't know X25519MLKEM768 (it needs "
                  "OpenSSL 3.5+ or AWS-LC); test the config (nginx -t, haproxy -c) on the deployed build. Also: "
                  + _MIDDLEBOX,
    "go-curves": "needs Go 1.24+ to compile (tls.X25519MLKEM768). Also: " + _MIDDLEBOX,
    "godebug": "it was off on purpose somewhere: check for a middlebox or a peer that broke on the hybrid before "
               "turning it back on. Also: " + _MIDDLEBOX,
    "go-line": "the go line also sets the language version and every other GODEBUG default; CI and the builder "
               "image need Go 1.24+, and behavior tied to older defaults changes",
    "ssh-kex": "an OpenSSH older than 9.9 rejects the line (Bad SSH2 KexAlgorithms); on a server that is a lockout. "
               "Test with ssh -G / sshd -t and keep a second session open",
    "tls13": "the TLS library has to support 1.3 (OpenSSL 1.1.1+), and a peer that was capped at 1.2 for a reason "
             "may fail the handshake",
    "alb-policy": "the PQ policy allows TLS 1.3 and a restricted TLS 1.2 cipher list; clients on TLS 1.0/1.1 or "
                  "older ciphers stop connecting. It reaches the live listener on the next apply",
    "gcp-deferred": "the next apply turns the hybrid on for every load balancer that uses this policy. Also: "
                    + _MIDDLEBOX,
    "fastly-origin": "needs Terraform provider 10.5.0+ and max_tls_version = \"1.3\" on the backend; an origin "
                     "without TLS 1.3 or the hybrid falls back or fails",
    "base-image": "a new distro release changes every package in the image (glibc, OpenSSL 3.0 to 3.5 removes "
                  "deprecated APIs), and the new tag must exist for this image; rebuild and run the tests",
    "runtime-major": "a major runtime upgrade can break native modules and deprecated APIs; run the tests on it",
    "snowflake": "needs connector 5.3.0+; older connectors don't know the argument",
    "cargo-git": "cargo then shells out to your git and ssh for git dependencies, so their config and credentials "
                 "apply",
    "sslmode": "connections fail if the server doesn't offer TLS; require encrypts but doesn't check the "
               "certificate, so move to verify-full once the CA is distributed",
    "ollama-loopback": "other machines and containers that reach it at this address stop connecting; give them a "
                       "tunnel or a TLS proxy",
}


def fix_meta(rule: str) -> dict:
    a, d, c, why = FIX.get(rule, ("human", "agent", "local", "a person reviews the change"))
    return {"autonomy": a, "draft": d, "change_class": c, "why": why}


class Finding(dict):
    """One finding. `edit=(new_line, review_risk_key or None)` proposes an exact replacement for this finding's
    line; finalize() turns it into a fix after checking that the file still parses."""

    def __init__(self, rule, file, line, message, *, snippet="", key="", technology=None, cookbook=None,
                 severity=None, facts=(), edit=None, scope=None, span=None, endpoint=None, hint=None, **extra):
        m = RULES[rule]
        cb = cookbook or m["cookbook"]
        super().__init__(rule=rule, severity=severity or m["severity"], cwe=m["cwe"], file=file,
                         line=int(line or 1), message=redact(message), cookbook=cb,
                         snippet=redact(str(snippet).strip())[:240], tag=TAG, technology=technology or cb,
                         bucket=m["bucket"], hndl=m["hndl"], standards=m["standards"], owner_hint="you")
        h = header(cb)
        self["as_of"] = h.get("as_of")
        probs = [p for p in (fact_problem(k) for k in facts) if p]
        if h.get("as_of"):
            age = (today() - dt.date.fromisoformat(h["as_of"])).days
            if age > STALE_AFTER_DAYS:
                probs.append(f"cookbook/{cb}.md is {age} days old")
        self["facts"] = list(facts)
        self["stale"] = bool(probs)
        if probs:
            self["stale_why"] = probs
        if scope:
            self["scope"] = scope
        if span:
            self["span"] = [int(span[0]), int(span[1])]
        if endpoint:
            self["endpoint"] = endpoint
        hh = hint or path_hint(file)
        if hh:
            self["exposure_hint"] = hh
        self["_key"] = key
        self["_edit"] = edit
        self.update({k: v for k, v in extra.items() if v is not None})


# ============================================================ secrets and redaction (ported from llm-app-hardening)

TOKEN_FORMATS = re.compile(
    r"(sk-(?:live|proj|ant|svcacct)?[-_]?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|"
    r"AGE-SECRET-KEY-[0-9A-Z-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})")
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@'\"]+)(:[^/\s@'\"]*)?@")
URL_QUERY = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s\"'`?#<>]*)\?([^\s\"'`#<>]*)")
SAFE_QUERY_KEYS = {"sslmode", "ssl", "tls", "sslnegotiation", "connect_timeout", "application_name",
                   "target_session_attrs", "charset", "timeout", "region"}
PROSE_SECRET = re.compile(
    r"(?i)\b(password|passphrase|passcode|api[ _-]?key|secret(?:[ _-]key)?|access[ _-]?token|bearer token|"
    r"auth(?:orization)? token|private key|master key)\b"
    r"(?:\s+(?:for|of)\s+[\w-]+)?\s*(?:is|=|:|was|-)\s*[\"'`]?(?P<v>[A-Za-z0-9][A-Za-z0-9_\-./+=!@#$%^&*]{3,})")
NOT_SECRET_NAME = re.compile(r"(?i)(_FILE|_PATH|_NAME|_ENV|_VAR|_URL|_HEADER|_TYPE|_LEN|_LENGTH|_TTL|_EXPIR\w*|"
                             r"_LIMIT|_COUNT|^max_|^num_|tokens?$|_ID$|_PATTERN|_REGEX|_RE$|_FORMAT|_PREFIX|_SUFFIX)")
PLACEHOLDER = re.compile(r"(?i)^(change[_-]?me.*|<[^>]*>|x{3,}|\*{3,}|\.{3,}|example.*|.*[_-]example|placeholder|dummy|"
                         r"redacted|todo|test|testing|fake.*|your[_-].*|replace[_-]?me.*|none|null|secret|password)$")
INTERP = re.compile(r"\$\{|\{\{|^\$[A-Za-z_]|%\(")
COMMON_WORD = re.compile(r"(?i)(required|needed|missing|invalid|wrong|incorrect|correct|never|always|not|the|"
                         r"a|an|your|their|stored|provided|empty|set|unset|expired|valid|unknown|hidden|private|"
                         r"secret|confidential|sensitive|available|unavailable|reset|changed|known|shown)")
CODE_REF = re.compile(r"^[A-Za-z_][\w]*([.(\[]|$)(?<=[.(\[])|^(os|process|settings|config|env|self|getenv|request|"
                      r"secrets|vault)\b")


def _query(m: re.Match) -> str:
    parts = []
    for kv in m.group(2).split("&"):
        k, eq, _ = kv.partition("=")
        parts.append(kv if (k.lower() in SAFE_QUERY_KEYS or not eq) else f"{k}=[REDACTED]")
    return f"{m.group(1)}?{'&'.join(parts)}"


def redact(text: str) -> str:
    """Remove credential values, URL userinfo, query-string values (except connection settings such as sslmode),
    private-key headers and known token formats from text that goes into any output."""
    if not text:
        return text
    text = URL_CREDS.sub(lambda m: f"{m.group(1)}[REDACTED]@", text)
    text = URL_QUERY.sub(_query, text)
    text = TOKEN_FORMATS.sub("[REDACTED]", text)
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


# ============================================================ paths and file kinds

DEV_PATH = re.compile(r"(?i)(^|/)(examples?|samples?|demos?|notebooks?|playground|scripts/dev|sandbox|docs?|"
                      r"docs?[_-](src|site|examples?|snippets?))/|(^|/)(dev|local)[_-]|"
                      r"(^|/)docker-compose\.(dev|local|override)\.ya?ml$")


def path_hint(rel: str) -> str | None:
    return "dev_only" if DEV_PATH.search(rel) else None


DOCKERFILE = re.compile(r"(?i)(^|/)((Docker|Container)file([.-][\w.-]+)?|[\w.-]+\.(dockerfile|containerfile))$")
COMPOSE = re.compile(r"(?i)(^|/)(docker-)?compose([.-][\w.-]+)?\.ya?ml$")
SSH_FILE = re.compile(r"(^|/)(ssh_config|sshd_config)$|(^|/)(ssh_config|sshd_config)\.d/[^/]+$|(^|/)\.ssh/config$|"
                      r"(^|/)ssh/(ssh_config|sshd_config|config)$")
CADDY = re.compile(r"(?i)(^|/)Caddyfile([.-][\w.-]+)?$")
REQS = re.compile(r"(?i)(^|/)(requirements|constraints)[\w.-]*\.(txt|in)$")
ENV_FILE = re.compile(r"(?i)(^|/)(\.env([.\w-]*)?|[\w.-]+\.env)$")
AGENT_DOC = re.compile(r"(?i)(^|/)(README|CONTRIBUTING|SECURITY|HACKING|DEVELOPMENT|SETUP)(\.[\w]+)?$|"
                       r"(^|/)\.github/(ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE|pull_request_template)|"
                       r"(^|/)\.github/[^/]+\.md$|(^|/)(AGENTS|CLAUDE|GEMINI|CONVENTIONS)\.md$|"
                       r"(^|/)\.(cursorrules|windsurfrules|clinerules)$|(^|/)\.github/copilot-instructions\.md$|"
                       r"(^|/)\.cursor/rules/[^/]+\.mdc$|(^|/)\.kiro/steering/[^/]+\.md$")
DOC_EXT = (".md", ".mdc", ".rst", ".txt", ".adoc", ".html", ".htm")
CODE_EXT = {".py": "py", ".go": "go", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js",
            ".cjs": "js", ".mts": "js", ".cts": "js", ".rs": "rs", ".java": "java", ".kt": "java", ".rb": "rb"}


def kind_of(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    low = name.lower()
    if DOCKERFILE.search(rel):
        return "dockerfile"
    if COMPOSE.search(rel):
        return "compose"
    if SSH_FILE.search(rel):
        return "ssh"
    if CADDY.search(rel):
        return "caddy"
    if name == "go.mod":
        return "gomod"
    if name in (".nvmrc", ".node-version"):
        return "nvmrc"
    if name == ".tool-versions":
        return "toolversions"
    if name == "package.json":
        return "packagejson"
    if name == "Cargo.toml":
        return "cargo"
    if re.search(r"(^|/)\.cargo/config(\.toml)?$", rel):
        return "cargoconfig"
    if name == "pyproject.toml":
        return "pyproject"
    if REQS.search(rel):
        return "reqs"
    if name == ".sops.yaml" or name == ".sops.yml":
        return "sopsconfig"
    if ENV_FILE.search(rel):
        return "env"
    ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
    if ext in (".tf", ".tfvars", ".hcl"):
        return "tf"
    if ext in (".yaml", ".yml"):
        return "yaml"
    if ext == ".toml":
        return "toml"
    if ext == ".json":
        return "json"
    if ext in (".conf", ".cfg", ".template", ".tmpl", ".ini") or low in ("nginx.conf", "haproxy.cfg"):
        return "conf"
    if ext in (".service", ".socket", ".plist"):
        return "unit"
    if ext == ".properties" or low == "java.security":
        return "properties"
    if ext in (".sh", ".bash", ".zsh"):
        return "sh"
    if ext in (".pem", ".key", ".p8", ".asc"):
        return "pem"
    if ext in CODE_EXT:
        return CODE_EXT[ext]
    if low.endswith(DOC_EXT) or name in ("README", "CONTRIBUTING", "SECURITY"):
        return "doc"
    return "other"


HASH_COMMENT = {"dockerfile", "compose", "ssh", "caddy", "env", "tf", "yaml", "toml", "conf", "properties", "sh",
                "reqs", "sopsconfig", "unit", "toolversions", "cargo", "cargoconfig", "pyproject", "py", "rb"}
SLASH_COMMENT = {"go", "js", "rs", "java", "tf", "gomod"}


def comment_free(line: str, kind: str) -> str:
    """The line without a full-line comment, or '' when the whole line is one. Trailing comments are cut only
    after whitespace, so URLs with # fragments survive."""
    s = line.strip()
    if kind in HASH_COMMENT and s.startswith("#"):
        return ""
    if kind in SLASH_COMMENT and (s.startswith("//") or s.startswith("/*") or s.startswith("*")):
        return ""
    if kind == "unit" and s.startswith(";"):
        return ""
    if kind in HASH_COMMENT and kind not in ("py", "rb"):
        line = re.split(r"\s#(?![^\"']*[\"'][^\"']*$)", line, maxsplit=1)[0]
    return line


def deliberate_comment(lines: list[str], i: int) -> bool:
    """A comment on this line or the one above says the classical setting is deliberate."""
    near = lines[i] + "\n" + (lines[i - 1] if i > 0 else "")
    return bool(re.search(r"(?i)(#|//|;).*\b(middlebox|compat\w*|classical|legacy|intentional\w*|deliberate\w*|"
                          r"workaround|on purpose|pq-migrate:\s*keep|do not change|don't change|required by)\b", near))


# ============================================================ the repo index

class Index:
    def __init__(self, root: Path):
        self.root = root
        self.files: dict[str, str] = {}   # rel -> text
        self.kinds: dict[str, str] = {}
        self.errors: list[tuple[str, int, str]] = []
        self.not_in_use: list[dict] = []
        self.go_line: tuple[int, ...] | None = None
        self.crypto_provider_installed = False

    def add(self, rel: str, text: str):
        self.files[rel] = text
        self.kinds[rel] = kind_of(rel)

    def finish(self):
        gm = self.files.get("go.mod")
        if gm is not None:
            m = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)", gm)
            self.go_line = vtuple(m.group(1)) if m else None
        self.crypto_provider_installed = any(
            re.search(r"aws_lc_rs::default_provider\(\)\s*\.install_default|CryptoProvider::install_default\(\s*"
                      r"[\w:]*aws_lc_rs", t) for r, t in self.files.items() if r.endswith(".rs"))


# ============================================================ analyzers

HYBRID = re.compile(r"(?i)mlkem")


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _prefix_list(value: str, sep: str, token: str) -> str:
    items = [x for x in value.split(sep) if x.strip()]
    return sep.join([token] + items) if sep != " " else " ".join([token] + items)


# ---------- TLS group pins in server configs

def _pin(rel, i, line, tech, cookbook, value, message, facts, edit=None, key=None):
    return Finding("tls-groups-pinned", rel, i + 1, message, snippet=line, technology=tech, cookbook=cookbook,
                   facts=facts, edit=edit, key=key or f"{tech}|{value.strip()}")


def analyze_conf(rel: str, text: str, kind: str) -> list[Finding]:
    """nginx, HAProxy, PostgreSQL, Postfix and Kafka/Java property files."""
    out = []
    lines = _lines(text)
    haproxy = bool(re.search(r"(?mi)^\s*(frontend|backend|listen|defaults)\b", text)) or "haproxy" in rel.lower()
    is_pg = "postgresql" in rel.lower() or bool(re.search(r"(?m)^\s*(shared_buffers|max_connections|listen_addresses)"
                                                         r"\s*=", text))
    pg_groups_seen = False
    for i, raw in enumerate(lines):
        line = comment_free(raw, "conf")
        if not line.strip():
            continue
        m = re.match(r"\s*ssl_ecdh_curve\s+(?P<v>[^;\s]+)\s*;", line)  # nginx
        if m and m.group("v").lower() != "auto" and not HYBRID.search(m.group("v")):
            v = m.group("v")
            new = raw[:m.start("v")] + _prefix_list(v, ":", "X25519MLKEM768") + raw[m.end("v"):]
            out.append(_pin(rel, i, raw, "nginx", "nginx", v, f"nginx pins ssl_ecdh_curve {v}: no ML-KEM group, so "
                            "it stays classical on every OpenSSL. Put X25519MLKEM768 first (or remove the line once "
                            "nginx links OpenSSL 3.5+)", ["nginx.curve", "openssl.pq_min"], (new, "group-name")))
        m = re.match(r"\s*ssl_protocols\s+(?P<v>[^;]+);", line)
        if m and "TLSv1.3" not in m.group("v"):
            new = raw[:m.end("v")].rstrip() + " TLSv1.3" + raw[m.end("v"):]
            out.append(Finding("tls13-disabled", rel, i + 1, f"nginx ssl_protocols is {m.group('v').strip()}: no "
                               "TLS 1.3, so no hybrid key exchange on this server", snippet=raw, technology="nginx",
                               cookbook="nginx", facts=["tls.v13_only_hybrid"], edit=(new, "tls13"),
                               key=f"nginx-protocols|{m.group('v').strip()}"))
        if haproxy:
            m = re.match(r"\s*(?:ssl-default-bind-curves|ssl-default-server-curves)\s+(?P<v>\S+)", line)
            if not m and re.match(r"\s*(bind|server)\b", line):
                m = re.search(r"\bcurves\s+(?P<v>[A-Za-z0-9_:-]+)", line)
            if m and not HYBRID.search(m.group("v")):
                v = m.group("v")
                new = raw[:m.start("v")] + _prefix_list(v, ":", "X25519MLKEM768") + raw[m.end("v"):]
                out.append(_pin(rel, i, raw, "haproxy", "haproxy", v, f"HAProxy curves {v}: no ML-KEM group. Use "
                                "X25519MLKEM768:X25519:P-256", ["haproxy.curve"], (new, "group-name")))
            m = re.search(r"\bssl-max-ver\s+(?P<v>TLSv1\.[0-2])\b", line)
            if m:
                new = raw[:m.start("v")] + "TLSv1.3" + raw[m.end("v"):]
                out.append(Finding("tls13-disabled", rel, i + 1, f"HAProxy caps TLS at {m.group('v')}: no hybrid "
                                   "key exchange", snippet=raw, technology="haproxy", cookbook="haproxy",
                                   facts=["tls.v13_only_hybrid"], edit=(new, "tls13"), key=f"haproxy-maxver|{line.strip()}"))
        m = re.match(r"\s*ssl_groups\s*=\s*'(?P<v>[^']*)'", line)  # PostgreSQL 18+
        if m:
            pg_groups_seen = True
            if not HYBRID.search(m.group("v")):
                v = m.group("v")
                new = raw[:m.start("v")] + _prefix_list(v, ":", "X25519MLKEM768") + raw[m.end("v"):]
                out.append(_pin(rel, i, raw, "postgresql", "postgresql", v, f"PostgreSQL ssl_groups '{v}': no ML-KEM "
                                "group. The server passes its own list to OpenSSL, so upgrading OpenSSL changes "
                                "nothing until this line lists X25519MLKEM768", ["postgres.ssl_groups"],
                                (new, "group-name")))
        m = re.match(r"\s*ssl_ecdh_curve\s*=\s*'?(?P<v>[\w:-]+)", line)  # PostgreSQL 17 and older
        if m:
            pg_groups_seen = True
            out.append(_pin(rel, i, raw, "postgresql", "postgresql", m.group("v"), "PostgreSQL ssl_ecdh_curve: a "
                            "single classical curve. Hybrid groups need PostgreSQL 18 and ssl_groups",
                            ["postgres.ssl_groups"]))
        m = re.match(r"\s*(tls_eecdh_auto_curves|tls_eccurve)\s*=\s*(?P<v>\S.*)$", line)
        if m and not HYBRID.search(m.group("v")):
            out.append(_pin(rel, i, raw, "postfix", "postfix", m.group("v"), "a Postfix or Exim curve list without "
                            "an ML-KEM group (Postfix 3.10 and earlier are classical on every OpenSSL)", []))
        m = re.match(r"\s*(ssl\.curves\.list|jdk\.tls\.namedGroups)\s*[=:]\s*(?P<v>\S+)", line)
        if m and not HYBRID.search(m.group("v")):
            out.append(_pin(rel, i, raw, "kafka" if m.group(1).startswith("ssl.") else "java",
                            "kafka" if m.group(1).startswith("ssl.") else "java", m.group("v"),
                            f"{m.group(1)} pins classical groups; remove it or put X25519MLKEM768 first",
                            ["kafka.pins"]))
    if is_pg and not pg_groups_seen and re.search(r"(?m)^\s*ssl\s*=\s*'?on'?", text):
        ln = next(i for i, l in enumerate(lines) if re.match(r"\s*ssl\s*=\s*'?on'?", l))
        out.append(_pin(rel, ln, lines[ln], "postgresql", "postgresql", "default", "PostgreSQL has TLS on and no "
                        "ssl_groups line: the default X25519:prime256v1 is classical on every version. Add "
                        "ssl_groups = 'X25519MLKEM768:X25519:prime256v1' (PostgreSQL 18+)", ["postgres.ssl_groups"],
                        key="postgresql|no-ssl_groups"))
    return out


def analyze_jvm_flags(rel: str, text: str, kind: str) -> list[Finding]:
    """-Djdk.tls.namedGroups=... in Dockerfiles, YAML, shell scripts and unit files."""
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, kind)
        m = re.search(r"-Djdk\.tls\.namedGroups=[\"']?(?P<v>[\w,-]+)", line)
        if m and not HYBRID.search(m.group("v")):
            out.append(_pin(rel, i, raw, "java", "java", m.group("v"), "-Djdk.tls.namedGroups pins classical "
                            "groups for this JVM; remove it or put X25519MLKEM768 first (JDK 25.0.5+)", ["kafka.pins"]))
    return out


def analyze_caddy(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "caddy")
        m = re.match(r"\s*(curves|tls_curves)\s+(?P<v>[^{}]+?)\s*$", line)
        if m and not HYBRID.search(m.group("v")):
            v = m.group("v")
            new = raw[:m.start("v")] + "x25519mlkem768 " + v + raw[m.end("v"):]
            out.append(_pin(rel, i, raw, "caddy", "caddy", v, f"Caddy curves {v}: a curves line replaces Caddy's "
                            "default, which leads with x25519mlkem768 from v2.10.0", ["caddy.curve"],
                            (new, "group-name")))
    return out


YAML_CURVE_KEYS = re.compile(r"^(?P<ind>\s*-?\s*)(?P<k>curvePreferences|ecdhCurves|ecdh_curves|ssl-ecdh-curve|"
                             r"\"ssl-ecdh-curve\")\s*:\s*(?P<v>.*?)\s*$")


def _yaml_tech(key: str, text: str) -> tuple[str, str]:
    if key == "curvePreferences":
        return "traefik", "traefik"
    if "ssl-ecdh-curve" in key:
        return "ingress-nginx", "ingress-nginx"
    if re.search(r"gateway\.envoyproxy\.io|ClientTrafficPolicy|BackendTLSPolicy", text):
        return "envoy-gateway", "envoy-gateway"
    if re.search(r"(?i)istio|meshConfig|tlsDefaults", text):
        return "istio", "istio"
    return "envoy", "envoy"


def analyze_yaml_curves(rel: str, text: str, kind: str) -> list[Finding]:
    """curvePreferences (Traefik), ecdhCurves (Envoy Gateway, Istio), ecdh_curves (Envoy), ssl-ecdh-curve
    (ingress-nginx ConfigMap / Helm values). Inline lists and scalars get an exact edit; block lists don't."""
    out = []
    lines = _lines(text)
    for i, raw in enumerate(lines):
        line = comment_free(raw, "yaml")
        m = YAML_CURVE_KEYS.match(line) if kind != "toml" else \
            re.match(r"^(?P<ind>\s*)(?P<k>curvePreferences)\s*=\s*(?P<v>\[.*\])\s*$", line)
        if not m:
            continue
        key = m.group("k").strip('"')
        tech, cb = _yaml_tech(key, text)
        v = m.group("v")
        items, edit = [], None
        if v.startswith("["):
            inner = v.strip()[1:-1] if v.strip().endswith("]") else None
            if inner is None:
                continue
            items = [x.strip().strip("\"'") for x in inner.split(",") if x.strip()]
            q = '"' if '"' in inner else ("'" if "'" in inner else "")
            tok = "X25519MLKEM768"
            vstart = raw.index("[", m.start("v")) + 1
            new = raw[:vstart] + f"{q}{tok}{q}, " + raw[vstart:].lstrip() if items else None
            edit = (new, "group-name") if new else None
        elif v == "":
            ind = len(raw) - len(raw.lstrip(" -"))
            for nxt in lines[i + 1:]:
                if not nxt.strip() or nxt.lstrip().startswith("#"):
                    continue
                mm = re.match(r"(\s*)-\s*([^\s#]+)", nxt)
                if not mm or len(mm.group(1)) < ind:
                    break
                items.append(mm.group(2).strip("\"'"))
        else:
            sv = v.strip("\"'")
            if sv.lower() in ("auto", ""):
                continue
            items = re.split(r"[:,\s]+", sv)
            if "ssl-ecdh-curve" in key and not HYBRID.search(sv):
                vs = raw.index(sv, m.start("v"))
                edit = (raw[:vs] + "X25519MLKEM768:" + raw[vs:], "group-name")
        if not items or any(HYBRID.search(x) for x in items):
            continue
        fct = {"traefik": ["traefik.curve_names"], "ingress-nginx": ["ingress_nginx.curve"]}.get(tech, ["envoy.curves"])
        out.append(_pin(rel, i, raw, tech, cb, ",".join(items), f"{key} lists {', '.join(items[:4])}: no ML-KEM "
                        f"group, and setting it replaces the {tech} default. Put X25519MLKEM768 first or remove it",
                        fct, edit, key=f"{tech}|{key}|{','.join(items)}"))
    return out


# ---------- SSH

PQ_KEX = re.compile(r"^(mlkem|sntrup)")


def analyze_ssh(rel: str, text: str) -> list[Finding]:
    out = []
    server = "sshd" in rel
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "ssh")
        m = re.match(r"\s*KexAlgorithms(?:\s+|\s*=\s*)(?P<v>\S+)", line, re.I)
        if not m:
            continue
        v = m.group("v")
        if v.startswith("+"):
            continue  # appended to the built-in default, which leads with the hybrid on 10.0+
        if v.startswith("-"):
            if any(PQ_KEX.match(x) for x in v[1:].split(",")):
                out.append(Finding("ssh-kex-pinned", rel, i + 1, "KexAlgorithms removes the post-quantum key "
                                   "exchange from the default list", snippet=raw, technology="openssh",
                                   facts=["openssh.pq_kex"], key=f"remove|{v}"))
            continue
        lead = v.startswith("^")
        algs = [x for x in v.lstrip("^").split(",") if x]
        has_pq = any(PQ_KEX.match(x) for x in algs)
        if (server and has_pq) or (not server and algs and PQ_KEX.match(algs[0])):
            continue
        add = [x for x in fact("openssh.pq_kex").split(",")[:2] if x not in algs]
        newv = ("^" if lead else "") + ",".join(add + algs)
        new = raw[:m.start("v")] + newv + raw[m.end("v"):]
        what = (f"sshd KexAlgorithms leaves out every post-quantum key exchange ({algs[0]} ...)" if server else
                f"SSH client KexAlgorithms puts {algs[0]} first: the client negotiates classical key exchange even "
                "with servers that offer the hybrid")
        out.append(Finding("ssh-kex-pinned", rel, i + 1, what, snippet=raw, technology="openssh",
                           facts=["openssh.pq_kex", "openssh.mlkem_min"], edit=(new, "ssh-kex"),
                           key=f"{'server' if server else 'client'}|{v}"))
    return out


# ---------- Go

def analyze_gomod(rel: str, text: str, uses_ssh: bool = False) -> list[Finding]:
    out = []
    lines = _lines(text)
    tc = re.search(r"(?m)^toolchain\s+go(\d+\.\d+(?:\.\d+)?)", text)
    for i, raw in enumerate(lines):
        m = re.match(r"go\s+(?P<v>\d+\.\d+(?:\.\d+)?)\s*$", raw.strip())
        if m and below_floor(vtuple(m.group("v")), fact_versions("go.pq_min")):
            ok_tc = tc is None or not below_floor(vtuple(tc.group(1)), fact_versions("go.pq_min"))
            new = raw.replace(m.group("v"), fact("go.pq_min"), 1) if ok_tc else None
            out.append(Finding("go-mod-classical", rel, i + 1, f"go.mod says go {m.group('v')}: below 1.24 the "
                               "binary gets tlsmlkem=0 baked in and offers only classical key exchange, whatever "
                               "toolchain builds it", snippet=raw, technology="go", facts=["go.pq_min"],
                               edit=(new, "go-line") if new else None, key=f"go|{m.group('v')}"))
        m = re.match(r"\s*(?:require\s+)?golang\.org/x/crypto\s+v(?P<v>\d+\.\d+\.\d+)", raw)
        if m and uses_ssh and below_floor(vtuple(m.group("v")), fact_versions("go.xcrypto_ssh")):
            out.append(Finding("tls-library-classical", rel, i + 1, f"golang.org/x/crypto v{m.group('v')} and the "
                               "code imports x/crypto/ssh: SSH clients and servers built on it have no "
                               "mlkem768x25519-sha256 before v0.38.0", snippet=raw, technology="go", cookbook="go",
                               facts=["go.xcrypto_ssh"], key=f"xcrypto|{m.group('v')}"))
        m = re.match(r"\s*godebug\s+(\(|.*\btls(secp)?mlkem=0)", raw)
        if m and "mlkem=0" in raw:
            out += _godebug(rel, lines, i, "gomod")
    return out


GODEBUG = re.compile(r"(GODEBUG|go:debug|godebug)[^\n]*?\b(?P<k>tls(?:secp)?mlkem)=0\b")


GODEBUG_VALUE = re.compile(r"(?P<k>\btls(?:secp)?mlkem)=0\b")


def _godebug(rel, lines, i, kind) -> list[Finding]:
    raw = lines[i]
    line = comment_free(raw, kind) if not raw.lstrip().startswith("//go:debug") else raw
    out = []
    ms = list(GODEBUG.finditer(line))
    if not ms and i > 0 and re.search(r"\bname\s*:\s*[\"']?GODEBUG\b", lines[i - 1]) and \
            re.match(r"\s*value\s*:", line):
        ms = list(GODEBUG_VALUE.finditer(line))  # Kubernetes env: name: GODEBUG / value: "tlsmlkem=0"
    for m in ms:
        deliberate = deliberate_comment(lines, i)
        new = raw[:m.end("k")] + "=1" + raw[m.end("k") + 2:]
        out.append(Finding("godebug-mlkem-off", rel, i + 1, f"{m.group('k')}=0 turns Go's hybrid key exchange off "
                           "for this program" + (" (a comment says it's deliberate: confirm the reason still holds "
                                                 "before changing it)" if deliberate else ""),
                           snippet=raw, technology="go", facts=["go.godebug"],
                           edit=None if deliberate else (new, "godebug"), key=f"godebug|{m.group('k')}|{raw.strip()}"))
        break
    return out


def analyze_godebug(rel: str, text: str, kind: str) -> list[Finding]:
    if "mlkem=0" not in text:
        return []
    lines = _lines(text)
    out = []
    for i, raw in enumerate(lines):
        if "mlkem=0" in raw and (raw.lstrip().startswith("//go:debug") or comment_free(raw, kind).strip()):
            out += _godebug(rel, lines, i, kind)
    return out


def _go_block(text: str, start: int) -> tuple[int, int] | None:
    a = text.find("{", start)
    if a < 0 or text[start:a].count("\n") > 1:
        return None
    depth = 0
    for j in range(a, min(len(text), a + 4000)):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return a, j
    return None


def analyze_go(rel: str, text: str, idx: Index) -> list[Finding]:
    out = []
    lines = _lines(text)
    for m in re.finditer(r"\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*", text):
        blk = _go_block(text, m.end() - 1)
        if not blk:
            continue
        body = text[blk[0] + 1:blk[1]]
        if HYBRID.search(body):
            continue
        ln = text.count("\n", 0, m.start())
        names = [x.strip() for x in body.replace("\n", ",").split(",") if x.strip()]
        edit = None
        one_line = text.count("\n", m.start(), blk[1]) == 0
        if one_line and (idx.go_line is None or not below_floor(idx.go_line, fact_versions("go.pq_min"))):
            raw = lines[ln]
            col = blk[0] - (text.rfind("\n", 0, blk[0]) + 1) + 1
            edit = (raw[:col] + "tls.X25519MLKEM768, " + raw[col:].lstrip(), "go-curves")
        out.append(_pin(rel, ln, lines[ln], "go", "go", ",".join(names), f"tls.Config CurvePreferences lists "
                        f"{', '.join(names[:3])}: no tls.X25519MLKEM768, so this side negotiates classical key "
                        "exchange. Delete CurvePreferences or put tls.X25519MLKEM768 first", ["go.pq_min"], edit,
                        key=f"go|CurvePreferences|{','.join(names)}"))
    for i, raw in enumerate(lines):
        if comment_free(raw, "go").strip() == "" and not raw.lstrip().startswith("//go:debug"):
            continue
        m = re.search(r"\bMaxVersion\s*:\s*tls\.(?P<v>VersionTLS1[0-2])\b", raw)
        if m:
            out.append(Finding("tls13-disabled", rel, i + 1, f"tls.Config MaxVersion is {m.group('v')}: no TLS 1.3, "
                               "so no hybrid key exchange", snippet=raw, technology="go", cookbook="go",
                               facts=["tls.v13_only_hybrid"],
                               edit=(raw[:m.start("v")] + "VersionTLS13" + raw[m.end("v"):], "tls13"),
                               key=f"go-maxver|{raw.strip()}"))
        if "mlkem=0" in raw:
            out += _godebug(rel, lines, i, "go")
    return out


# ---------- JS/TS

def analyze_js(rel: str, text: str) -> list[Finding]:
    out = []
    lines = _lines(text)
    for i, raw in enumerate(lines):
        line = comment_free(raw, "js")
        if not line.strip():
            continue
        m = re.search(r"\becdhCurve\s*:\s*(?P<q>['\"`])(?P<v>[^'\"`]+)(?P=q)", line)
        if m and m.group("v").lower() != "auto" and not HYBRID.search(m.group("v")):
            v = m.group("v")
            new = raw[:m.start("v")] + "X25519MLKEM768:" + v + raw[m.end("v"):]
            out.append(_pin(rel, i, raw, "nodejs", "nodejs", v, f"ecdhCurve '{v}' replaces Node's default list "
                            "(which leads with X25519MLKEM768 on Node 24.5+ / 22.20+). Remove it or put the hybrid "
                            "first", ["nodejs.pins", "node.pq_min"], (new, "group-name")))
        m = re.search(r"\bmaxVersion\s*:\s*(?P<q>['\"])(?P<v>TLSv1(\.[0-2])?)(?P=q)", line)
        if m:
            out.append(Finding("tls13-disabled", rel, i + 1, f"maxVersion {m.group('v')}: no TLS 1.3, so no hybrid",
                               snippet=raw, technology="nodejs", cookbook="nodejs", facts=["tls.v13_only_hybrid"],
                               edit=(raw[:m.start("v")] + "TLSv1.3" + raw[m.end("v"):], "tls13"),
                               key=f"node-maxver|{raw.strip()}"))
        m = re.search(r"\balgorithms\s*:\s*\[(?P<v>[^\]]*)\]", line)
        if m and _classical_algs(m.group("v")):
            out.append(_jwt(rel, i, raw, m.group("v")))
        m = re.search(r"\balgorithm\s*:\s*['\"](?P<v>(RS|PS|ES)(256|384|512)|EdDSA)['\"]", line)
        if m and re.search(r"(?i)\b(jwt|jose|sign|token)", line + (lines[i - 1] if i else "")):
            out.append(_jwt(rel, i, raw, m.group("v")))
        out += _jwe(rel, i, raw, line, text, "js")
        m = re.search(r"\bpubKeyCredParams\s*:\s*\[(?P<v>[^\]]*)\]", line)
        if m:
            out += _webauthn(rel, i, raw, m.group("v"))
    if "pubKeyCredParams" in text and not any(f["rule"] == "webauthn-classical-only" for f in out):
        m = re.search(r"\bpubKeyCredParams\s*:\s*\[(?P<v>[^\]]{0,600})\]", text, re.S)
        if m:
            ln = text.count("\n", 0, m.start())
            out += _webauthn(rel, ln, lines[ln], m.group("v"))
    return out


CLASSICAL_SIG = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512", "EdDSA",
                 "Ed25519"}


def _classical_algs(inner: str) -> list[str]:
    toks = re.findall(r"['\"]([\w-]+)['\"]", inner)
    if not toks or len(toks) != len([t for t in re.split(r"\s*,\s*", inner.strip()) if t]):
        return []  # a variable in the list: config-driven
    return toks if all(t in CLASSICAL_SIG for t in toks) else []


def _jwt(rel, i, raw, v):
    return Finding("jwt-alg-pinned", rel, i + 1, f"JWT algorithms hard-coded to {v.strip()[:40]}: a verifier that "
                   "can't take ML-DSA from config blocks the move. Read the accepted list from config and pick keys "
                   "by kid", snippet=raw, technology="jwt-jose", facts=["jwt.agile"], key=f"jwt|{raw.strip()}")


JWE_ALG = re.compile(r"['\"](?P<v>RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)['\"]")


def _jwe(rel, i, raw, line, text, kind) -> list[Finding]:
    m = JWE_ALG.search(line)
    if not m or not re.search(r"(?i)\bjwe\b|CompactEncrypt|GeneralEncrypt|FlattenedEncrypt|EncryptJWT|jwe\.|"
                              r"\.encrypt\(|JsonWebEncryption", text):
        return []
    return [Finding("jwe-classical", rel, i + 1, f"tokens encrypted with {m.group('v')}: anyone who records them "
                    "today can decrypt them later. Move to dir or A256KW with a shared 256-bit key, or stop putting "
                    "secrets in tokens", snippet=raw, technology="jwt-jose", facts=["jwt.jwe"],
                    key=f"jwe|{m.group('v')}")]


def _webauthn(rel, i, raw, inner) -> list[Finding]:
    algs = {int(x) for x in re.findall(r"alg\s*:\s*(-?\d+)", inner)}
    if algs and algs <= {-7, -8, -257, -35, -36, -37, -38, -39, -258, -259} and not algs & {-48, -49, -50}:
        return [Finding("webauthn-classical-only", rel, i + 1, f"pubKeyCredParams lists only classical algorithms "
                        f"({', '.join(str(a) for a in sorted(algs))}); add ML-DSA (-48, -49, -50) ahead of ES256 "
                        "once the server library verifies it", snippet=raw, technology="webauthn-passkeys",
                        key=f"webauthn|{sorted(algs)}")]
    return []


# ---------- Python

def analyze_python(rel: str, text: str, idx: Index) -> list[Finding]:
    out = []
    lines = _lines(text)
    try:
        with warnings.catch_warnings():  # the repo's own invalid escapes are not ours to print
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except SyntaxError as e:
        idx.errors.append((rel, e.lineno or 1, e.msg))
        return out
    sf_names = {"snowflake.connector.connect"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "snowflake.connector":
            for a in node.names:
                if a.name == "connect":
                    sf_names.add(a.asname or "connect")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        star = any(k.arg is None for k in node.keywords)
        if name in sf_names or name.endswith("snowflake.connector.connect"):
            if "tls_prefer_post_quantum" not in kws and not star:
                raw = lines[node.lineno - 1]
                edit = None
                if node.lineno == node.end_lineno and raw[node.end_col_offset - 1:node.end_col_offset] == ")":
                    sep = ", " if (node.args or node.keywords) else ""
                    edit = (raw[:node.end_col_offset - 1] + f"{sep}tls_prefer_post_quantum=True" +
                            raw[node.end_col_offset - 1:], "snowflake")
                out.append(Finding("client-prefer-pq-off", rel, node.lineno, "snowflake.connector.connect() without "
                                   "tls_prefer_post_quantum: connector 5.3.0+ sends a classical key share first, so "
                                   "the account endpoint negotiates classical", snippet=raw, technology="snowflake",
                                   facts=["snowflake.prefer_pq"], edit=edit, key="snowflake|connect"))
        alg = kws.get("algorithms")
        if isinstance(alg, (ast.List, ast.Tuple)) and alg.elts and all(
                isinstance(e, ast.Constant) and e.value in CLASSICAL_SIG for e in alg.elts):
            out.append(_jwt(rel, node.lineno - 1, lines[node.lineno - 1],
                            ", ".join(e.value for e in alg.elts)))
        a1 = kws.get("algorithm")
        if isinstance(a1, ast.Constant) and a1.value in CLASSICAL_SIG and name.split(".")[-1] in ("encode", "sign"):
            out.append(_jwt(rel, node.lineno - 1, lines[node.lineno - 1], a1.value))
    for i, raw in enumerate(lines):
        m = re.search(r"\.maximum_version\s*=\s*ssl\.TLSVersion\.(?P<v>TLSv1(_[0-2])?)\b", raw)
        if m and not raw.lstrip().startswith("#"):
            out.append(Finding("tls13-disabled", rel, i + 1, f"maximum_version {m.group('v')}: no TLS 1.3, so no "
                               "hybrid", snippet=raw, technology="python", cookbook="python",
                               facts=["tls.v13_only_hybrid"],
                               edit=(raw[:m.start("v")] + "TLSv1_3" + raw[m.end("v"):], "tls13"),
                               key=f"py-maxver|{raw.strip()}"))
        if not raw.lstrip().startswith("#"):
            out += _jwe(rel, i, raw, raw, text, "py")
    return out


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


# ---------- Python and Rust manifests

PY_TLS = {"grpcio": ("grpc.pq_min", "grpc", "grpc"),
          "psycopg-binary": ("python.psycopg_binary", "postgresql", "postgresql"),
          "psycopg": ("python.psycopg_binary", "postgresql", "postgresql"),
          "psycopg2-binary": ("python.psycopg2_binary", "postgresql", "postgresql"),
          "confluent-kafka": ("python.confluent_kafka", "kafka", "kafka")}
PY_REQ = re.compile(r"^\s*(?P<n>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<x>\[[^\]]*\])?\s*(?P<op>==|<=|~=|<|===)\s*"
                    r"(?P<v>\d+(?:\.\d+){0,2})")


def _py_req(rel, i, raw, spec) -> list[Finding]:
    m = PY_REQ.match(spec)
    if not m:
        return []
    name = m.group("n").lower().replace("_", "-")
    if name == "psycopg" and "binary" not in (m.group("x") or ""):
        return []
    if name not in PY_TLS:
        return []
    fk, tech, cb = PY_TLS[name]
    floor = fact_versions(fk)[0]
    ver = vtuple(m.group("v"))
    full = (ver + (0, 0, 0))[:3]
    op = m.group("op")
    if op in ("==", "===", "<="):
        bad = full < floor
    elif op == "<":
        bad = full <= floor
    else:  # ~=X.Y.Z allows X.Y.*, ~=X.Y allows X.*
        bad = len(ver) > 1 and below_floor(ver[:-1], [floor])
    if not bad:
        return []
    return [Finding("tls-library-classical", rel, i + 1, f"{name} {op}{m.group('v')} bundles its own TLS and stays "
                    f"classical below {fact(fk)}; the system OpenSSL doesn't decide it", snippet=raw,
                    technology=tech, cookbook=cb, facts=[fk], key=f"py|{name}|{m.group('v')}")]


def analyze_reqs(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "reqs")
        if line.strip():
            out += _py_req(rel, i, raw, line)
    return out


def analyze_pyproject(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "pyproject")
        for m in re.finditer(r"['\"]([^'\"]+)['\"]", line):
            out += _py_req(rel, i, raw, m.group(1))
        m = re.match(r"\s*(?P<n>grpcio|psycopg2?-binary|confluent-kafka)\s*=\s*['\"](?P<op>==|<=|<)?(?P<v>[\d.]+)",
                     line)  # poetry table form
        if m and m.group("op"):
            out += _py_req(rel, i, raw, f"{m.group('n')}{m.group('op')}{m.group('v')}")
    return out


def _cargo_line(text: str, name: str) -> int:
    m = re.search(rf"(?m)^\s*{re.escape(name)}\s*=|^\[(?:[\w-]*\.)?dependencies\.{re.escape(name)}\]", text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def analyze_cargo(rel: str, text: str, idx: Index) -> list[Finding]:
    out = []
    try:
        doc = tomllib.loads(text)
    except ValueError as e:
        idx.errors.append((rel, 1, str(e)[:120]))
        return out
    deps = {}
    for sect in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps.update(doc.get(sect) or {})
    for tgt in (doc.get("target") or {}).values():
        deps.update(tgt.get("dependencies") or {})
    deps.update((doc.get("workspace") or {}).get("dependencies") or {})
    lines = _lines(text)

    def spec(n):
        d = deps.get(n)
        if isinstance(d, str):
            return d, [], True
        if isinstance(d, dict):
            return str(d.get("version", "")), list(d.get("features") or []), d.get("default-features", True)
        return None, [], True

    v, feats, dflt = spec("rustls")
    if v is not None:
        ln = _cargo_line(text, "rustls")
        ver = vtuple(v)
        why = None
        if ver and below_floor(ver, fact_versions("rust.rustls_min")):
            why = f"rustls {v} predates hybrid key exchange (0.23.27)"
        elif "ring" in feats and "aws_lc_rs" not in feats and "aws-lc-rs" not in feats:
            why = "rustls with the ring provider, which stays classical"
        elif dflt is False and "prefer-post-quantum" not in feats and ver and \
                below_floor(ver, fact_versions("rust.rustls_feature_free")):
            why = (f"rustls {v} with default-features = false and no prefer-post-quantum: below 0.23.48 it sends no "
                   "hybrid key share")
        if why:
            out.append(Finding("tls-library-classical", rel, ln, why, snippet=lines[ln - 1], technology="rust",
                               cookbook="rust", facts=["rust.rustls_min", "rust.ring"], key=f"rustls|{why[:40]}"))
    v, feats, _ = spec("reqwest")
    if v is not None and vtuple(v)[:2] == (0, 12) and any(f in feats for f in ("rustls-tls", "rustls-tls-webpki-roots",
                                                                               "rustls-tls-native-roots")) \
            and not idx.crypto_provider_installed:
        ln = _cargo_line(text, "reqwest")
        out.append(Finding("tls-library-classical", rel, ln, "reqwest 0.12 with rustls-tls uses the classical ring "
                           "provider unless the process installs aws-lc-rs as the default CryptoProvider first (no "
                           "install_default call found)", snippet=lines[ln - 1], technology="rust", cookbook="rust",
                           facts=["rust.reqwest"], key="reqwest|0.12|rustls"))
    v, feats, _ = spec("sqlx")
    if v is not None and any(f in ("tls-rustls", "runtime-tokio-rustls", "runtime-async-std-rustls",
                                   "tls-rustls-ring") for f in feats) and "tls-rustls-aws-lc-rs" not in feats:
        ln = _cargo_line(text, "sqlx")
        out.append(Finding("tls-library-classical", rel, ln, "sqlx with tls-rustls selects ring, which is classical; "
                           "use tls-rustls-aws-lc-rs", snippet=lines[ln - 1], technology="rust", cookbook="rust",
                           facts=["rust.sqlx"], key="sqlx|tls-rustls"))
    git_deps = [n for n, d in deps.items() if isinstance(d, dict) and d.get("git")]
    if git_deps:
        cfgs = [r for r in idx.files if idx.kinds.get(r) == "cargoconfig"]
        if not any(re.search(r"(?m)^\s*git-fetch-with-cli\s*=\s*true", idx.files[c]) for c in cfgs):
            ln = _cargo_line(text, git_deps[0])
            if not any(re.search(r"(?m)^\s*git-fetch-with-cli\s*=\s*false", idx.files[c]) for c in cfgs):
                out.append(Finding("cargo-git-libssh2", rel, ln, f"git dependencies ({', '.join(git_deps[:3])}) are "
                                   "fetched by cargo's built-in libssh2 / libcurl, which has no ML-KEM. Set [net] "
                                   "git-fetch-with-cli = true in .cargo/config.toml", snippet=lines[ln - 1],
                                   technology="crates-io", facts=["rust.git_fetch_cli"], key="cargo|git-deps"))
    return out


def analyze_cargoconfig(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        m = re.match(r"(\s*git-fetch-with-cli\s*=\s*)false\b", raw)
        if m:
            out.append(Finding("cargo-git-libssh2", rel, i + 1, "git-fetch-with-cli = false: cargo fetches git "
                               "dependencies with libssh2 / libcurl, which have no ML-KEM", snippet=raw,
                               technology="crates-io", facts=["rust.git_fetch_cli"],
                               edit=(m.group(1) + "true" + raw[m.end():], "cargo-git"), key="cargo|git-fetch-false"))
    return out


# ---------- images and runtime versions

IMAGE_REF = re.compile(r"^(?P<img>[a-z0-9][a-z0-9._/-]*?)(?::(?P<tag>[\w][\w.-]*))?(?P<dig>@sha256:[0-9a-f]{64})?$")
SAFE_SUFFIX = {"", "-slim", "-alpine", "-bookworm", "-bookworm-slim", "-trixie", "-trixie-slim"}  # tags every line has
DEBIAN_OLD = ("bookworm", "bullseye", "buster", "stretch")
UBUNTU_OLD = {"24.04": "26.04", "22.04": None, "20.04": None, "noble": None, "jammy": None, "focal": None}
RHEL9 = re.compile(r"(^|/)(ubi9|ubi9-minimal|ubi9/[\w-]+|almalinux|rockylinux|amazonlinux)$")
PRODUCTS = {  # image name tail -> (technology, floors fact)
    "caddy": ("caddy", "caddy.pq_min"),
    "traefik": ("traefik", "traefik.pq_min"),
    "ingress-nginx/controller": ("ingress-nginx", "ingress_nginx.pq_min"),
    "envoyproxy/gateway": ("envoy-gateway", "envoy_gateway.pq_min"),
    "jetstack/cert-manager-controller": ("cert-manager", "cert_manager.pq_min"),
}


def _image_status(ref: str) -> dict | None:
    """What a base or product image says about post-quantum TLS, or None when nothing in the reference decides it
    (a floating or unknown tag, a variable, scratch, distroless)."""
    if "$" in ref or ref == "scratch":
        return None
    m = IMAGE_REF.match(ref.lower())
    if not m:
        return None
    img, tag, dig = m.group("img"), m.group("tag") or "", m.group("dig")
    short = img.split("/")[-1]
    tail2 = "/".join(img.split("/")[-2:])
    toks = re.split(r"[-_]", tag)
    for prod, (tech, fk) in PRODUCTS.items():
        if tail2 == prod or (short == prod and "/" not in prod):
            ver = vtuple(tag) if re.match(r"v?\d", tag) else ()
            if ver and below_floor(ver, fact_versions(fk)):
                return {"rule": "product-version-classical", "tech": tech, "cookbook": tech, "facts": [fk],
                        "why": f"{img}:{tag} predates the release that offers X25519MLKEM768 by default "
                               f"({fact(fk).replace(',', ' / ')})"}
            return None
    if short == "node":
        ver = vtuple(toks[0]) if toks and re.match(r"\d", toks[0]) else ()
        if ver and below_floor(ver, fact_versions("node.pq_min")):
            new = None
            if len(ver) == 1 and not dig and tag[len(toks[0]):] in SAFE_SUFFIX:
                new_tag = "24" + tag[len(toks[0]):]
                new = f"{m.group('img')}:{new_tag}"
            return {"rule": "base-image-classical", "tech": "nodejs", "cookbook": "nodejs",
                    "facts": ["node.pq_min", "node.classical_majors"], "new": new, "risk": "runtime-major",
                    "why": f"node:{tag} bundles an OpenSSL without post-quantum TLS (Node 24.5.0+ or 22.20.0+ has "
                           "it)"}
        return None
    if short == "golang":
        ver = vtuple(toks[0]) if toks and re.match(r"\d", toks[0]) else ()
        if ver and below_floor(ver, fact_versions("go.pq_min")):
            new = None if dig or tag[len(toks[0]):] not in SAFE_SUFFIX else \
                f"{m.group('img')}:{fact('go.pq_min')}{tag[len(toks[0]):]}"
            return {"rule": "base-image-classical", "tech": "go", "cookbook": "go", "facts": ["go.pq_min"],
                    "new": new, "risk": "runtime-major",
                    "why": f"golang:{tag} builds binaries without post-quantum TLS (Go 1.24+)"}
        return None
    base = tag.split("-")[0]
    deb = {"12": "bookworm", "11": "bullseye", "10": "buster"}.get(base) if short == "debian" else None
    deb = deb or next((o for o in DEBIAN_OLD if o in toks), None)
    if deb:
        new = None
        if not dig and deb == "bookworm":
            new_tag = "13" + tag[len(base):] if short == "debian" and base == "12" else \
                re.sub(r"(?<![a-z])bookworm(?![a-z])", "trixie", tag)
            new = f"{m.group('img')}:{new_tag}"
        return {"rule": "base-image-classical", "tech": "openssl", "cookbook": "openssl",
                "facts": ["debian.classical", "debian.pq", "openssl.pq_min"], "new": new, "risk": "base-image",
                "why": f"{short}:{tag} is Debian {deb}, whose OpenSSL is below 3.5 (Debian 13 trixie ships 3.5)"}
    if short == "ubuntu":
        t = tag.split("-")[0]
        if t in UBUNTU_OLD:
            new = None if dig or not UBUNTU_OLD[t] else f"{m.group('img')}:{tag.replace(t, UBUNTU_OLD[t], 1)}"
            return {"rule": "base-image-classical", "tech": "openssl", "cookbook": "openssl",
                    "facts": ["ubuntu.classical", "ubuntu.pq", "openssl.pq_min"], "new": new, "risk": "base-image",
                    "why": f"ubuntu:{tag} ships OpenSSL 3.0 (Ubuntu 26.04 ships 3.5)"}
    alp = re.search(r"(?:^|-)alpine(\d+\.\d+)$", tag) or (re.match(r"(\d+\.\d+)", tag) if short == "alpine" else None)
    if alp and below_floor(vtuple(alp.group(1)), fact_versions("alpine.pq_min")):
        return {"rule": "base-image-classical", "tech": "openssl", "cookbook": "openssl",
                "facts": ["alpine.pq_min", "openssl.pq_min"],
                "why": f"Alpine {alp.group(1)} ships OpenSSL below 3.5 (3.22+ ships 3.5)"}
    if RHEL9.search(img) and (short.startswith("ubi9") or tag.split(".")[0] in ("9", "2023") or "ubi9" in img):
        return {"rule": "base-image-classical", "tech": "os-defaults", "cookbook": "os-defaults",
                "facts": ["rhel.policy"], "rhel": True,
                "why": f"{short}:{tag} is RHEL 9-family: OpenSSL stays classical until the crypto policy is "
                       "DEFAULT:PQ"}
    return None


def _image_finding(rel, i, raw, ref, st, start, end, text) -> Finding | None:
    if st.get("rhel") and re.search(r"update-crypto-policies\s+--set\s+\S*PQ", text):
        return None
    edit = None
    if st.get("new"):
        edit = (raw[:start] + st["new"] + raw[end:], st["risk"])
    return Finding(st["rule"], rel, i + 1, st["why"], snippet=raw, technology=st["tech"], cookbook=st["cookbook"],
                   facts=st["facts"], edit=edit, key=f"image|{ref}")


def analyze_dockerfile(rel: str, text: str) -> list[Finding]:
    out = []
    stages = set()
    lines = _lines(text)
    for i, raw in enumerate(lines):
        line = comment_free(raw, "dockerfile")
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(?P<ref>\S+)(?:\s+AS\s+(?P<as>\S+))?", line, re.I)
        if not m:
            continue
        ref = m.group("ref")
        if m.group("as"):
            stages.add(m.group("as").lower())
        if ref.lower() in stages:
            continue
        st = _image_status(ref)
        if st:
            f = _image_finding(rel, i, raw, ref, st, m.start("ref"), m.end("ref"), text)
            if f:
                out.append(f)
    return out + analyze_godebug(rel, text, "dockerfile") + analyze_jvm_flags(rel, text, "dockerfile")


def analyze_images_yaml(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "yaml")
        m = re.match(r"\s*(?:-\s*)?image\s*:\s*[\"']?(?P<ref>[^\s\"'#]+)", line)
        if not m:
            continue
        st = _image_status(m.group("ref"))
        if st:
            f = _image_finding(rel, i, raw, m.group("ref"), st, m.start("ref"), m.end("ref"), text)
            if f:
                out.append(f)
    return out


NODE_LTS = {"argon": 4, "boron": 6, "carbon": 8, "dubnium": 10, "erbium": 12, "fermium": 14, "gallium": 16,
            "hydrogen": 18, "iron": 20, "jod": 22, "krypton": 24}


def _node_ver(s: str) -> tuple[int, ...]:
    s = s.strip().strip("\"'")
    m = re.match(r"lts/(\w+)$", s, re.I)
    if m:
        return (NODE_LTS[m.group(1).lower()],) if m.group(1).lower() in NODE_LTS else ()
    m = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.x)?$", s)
    return tuple(int(x) for x in m.groups() if x is not None) if m else ()


def _node_finding(rel, i, raw, value, where, edit=None):
    return Finding("runtime-version-classical", rel, i + 1, f"{where} pins Node {value.strip()}: below 24.5.0 / "
                   "22.20.0 Node's bundled OpenSSL has no post-quantum TLS", snippet=raw, technology="nodejs",
                   facts=["node.pq_min", "node.classical_majors"], edit=edit, key=f"node|{where}|{value.strip()}")


def analyze_nvmrc(rel: str, text: str) -> list[Finding]:
    lines = _lines(text)
    for i, raw in enumerate(lines):
        if raw.strip() and not raw.strip().startswith("#"):
            ver = _node_ver(raw)
            if ver and below_floor(ver, fact_versions("node.pq_min")):
                edit = None
                m = re.match(r"(\s*v?)(\d+)(\s*)$", raw)
                if m:
                    edit = (m.group(1) + "24" + m.group(3), "runtime-major")
                return [_node_finding(rel, i, raw, raw, rel.rsplit("/", 1)[-1], edit)]
            return []
    return []


def analyze_toolversions(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        m = re.match(r"\s*(nodejs|node)\s+(\S+)", raw)
        if m:
            ver = _node_ver(m.group(2))
            if ver and below_floor(ver, fact_versions("node.pq_min")):
                out.append(_node_finding(rel, i, raw, m.group(2), ".tool-versions"))
        m = re.match(r"\s*(golang|go)\s+(\d[\d.]*)", raw)
        if m and below_floor(vtuple(m.group(2)), fact_versions("go.pq_min")):
            out.append(Finding("runtime-version-classical", rel, i + 1, f".tool-versions pins Go {m.group(2)}: "
                               "below 1.24 Go has no post-quantum TLS", snippet=raw, technology="go", cookbook="go",
                               facts=["go.pq_min"], key=f"go|tool-versions|{m.group(2)}"))
    return out


def analyze_packagejson(rel: str, text: str, idx: Index) -> list[Finding]:
    try:
        doc = json.loads(text)
    except ValueError as e:
        idx.errors.append((rel, 1, str(e)[:120]))
        return []
    eng = (doc.get("engines") or {}).get("node") if isinstance(doc, dict) else None
    if not isinstance(eng, str):
        return []
    m = re.match(r"\s*[\^~]?\s*v?(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?\s*$", eng)
    if not m:
        return []  # a range like >=18 also allows a post-quantum Node
    ver = tuple(int(x) for x in m.groups() if x is not None and x != "x")
    if eng.strip().startswith("^"):
        ver = ver[:1]
    elif eng.strip().startswith("~"):
        ver = ver[:2]
    if not below_floor(ver, fact_versions("node.pq_min")):
        return []
    lines = _lines(text)
    ln = next((i for i, l in enumerate(lines) if re.search(r'"node"\s*:', l)), 0)
    return [_node_finding(rel, ln, lines[ln], eng, "package.json engines")]


def analyze_ci_node(rel: str, text: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, "yaml")
        m = re.match(r"\s*node-version\s*:\s*(?P<v>.+?)\s*$", line)
        if not m:
            continue
        v = m.group("v")
        vals = [x.strip().strip("\"'") for x in v.strip("[]").split(",")] if v.startswith("[") else [v.strip("\"'")]
        bad = [x for x in vals if _node_ver(x) and below_floor(_node_ver(x), fact_versions("node.pq_min"))]
        if bad:
            edit = None
            mm = re.match(r"(\s*node-version\s*:\s*[\"']?)(\d+)([\"']?\s*)$", raw)
            if mm:
                edit = (mm.group(1) + "24" + mm.group(3), "runtime-major")
            out.append(_node_finding(rel, i, raw, ", ".join(bad), "CI node-version", edit))
    return out


# ---------- Terraform, CloudFormation and other infrastructure

def _strip_strings(s: str) -> str:
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', s)


def hcl_blocks(lines: list[str], header: re.Pattern) -> list[tuple[int, int]]:
    """(start, end) line indexes of each block whose header line matches."""
    out = []
    for i, l in enumerate(lines):
        if header.search(l) and "{" in l:
            depth = 0
            for j in range(i, len(lines)):
                s = _strip_strings(lines[j])
                depth += s.count("{") - s.count("}")
                if depth <= 0 and j >= i:
                    out.append((i, j))
                    break
    return out


def analyze_tf(rel: str, text: str) -> list[Finding]:
    out = []
    lines = _lines(text)
    for i, raw in enumerate(lines):
        line = comment_free(raw, "tf")
        m = re.search(r"\bssl_policy\s*=\s*\"(?P<v>ELBSecurityPolicy-[\w-]+)\"", line)
        if m and fact("aws.alb_pq_marker") not in m.group("v"):
            v = m.group("v")
            edit = None if "FIPS" in v else (raw[:m.start("v")] + fact("aws.alb_pq_policy") + raw[m.end("v"):],
                                             "alb-policy")
            out.append(Finding("lb-policy-classical", rel, i + 1, f"listener ssl_policy {v} has no post-quantum key "
                               f"exchange; use {fact('aws.alb_pq_policy')}" + (" (or its FIPS-PQ variant)" if
                                                                               "FIPS" in v else ""),
                               snippet=raw, technology="aws", facts=["aws.alb_pq_policy", "aws.alb_pq_marker"],
                               edit=edit, key=f"alb|{v}"))
        m = re.search(r"\bpost_quantum_key_exchange\s*=\s*\"(?P<v>DEFERRED)\"", line)
        if m:
            out.append(Finding("lb-pq-deferred", rel, i + 1, "post_quantum_key_exchange = \"DEFERRED\" turns the "
                               "load balancer's hybrid key exchange off (until Google forces it on)", snippet=raw,
                               technology="gcp", facts=["gcp.deferred"],
                               edit=(raw[:m.start("v")] + "ENABLED" + raw[m.end("v"):], "gcp-deferred"),
                               key="gcp|DEFERRED"))
    for a, b in hcl_blocks(lines, re.compile(r'^\s*resource\s+"fastly_service_vcl"')):
        for c, d in hcl_blocks(lines[a + 1:b], re.compile(r"^\s*backend\s*\{")):
            c, d = c + a + 1, d + a + 1
            body = "\n".join(comment_free(l, "tf") for l in lines[c:d + 1])
            if not re.search(r"\buse_ssl\s*=\s*true|\bport\s*=\s*443\b", body):
                continue
            name = re.search(r'\bname\s*=\s*"([^"]+)"', body)
            nm = name.group(1) if name else str(c + 1)
            on = re.search(r"\bssl_enable_pq_kex\s*=\s*(true|false)", body)
            if on and on.group(1) == "true":
                continue
            if on:
                j = next(k for k in range(c, d + 1) if re.search(r"\bssl_enable_pq_kex\s*=\s*false", lines[k]))
                edit = (re.sub(r"(\bssl_enable_pq_kex\s*=\s*)false", r"\1true", lines[j], count=1), "fastly-origin")
            else:
                j, edit = c, None
            out.append(Finding("cdn-origin-classical", rel, j + 1, f"Fastly backend {nm}: the origin hop is classical "
                               "until ssl_enable_pq_kex = true (and max_tls_version = \"1.3\") is set", snippet=lines[j],
                               technology="fastly", facts=["fastly.origin_pq"], edit=edit, span=(c + 1, d + 1),
                               key=f"fastly|{nm}"))
    return out


def analyze_cfn(rel: str, text: str, kind: str) -> list[Finding]:
    out = []
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, kind) if kind != "json" else raw
        m = re.search(r"[\"']?SslPolicy[\"']?\s*:\s*[\"']?(?P<v>ELBSecurityPolicy-[\w-]+)", line)
        if m and fact("aws.alb_pq_marker") not in m.group("v"):
            v = m.group("v")
            edit = None if "FIPS" in v else (raw[:m.start("v")] + fact("aws.alb_pq_policy") + raw[m.end("v"):],
                                             "alb-policy")
            out.append(Finding("lb-policy-classical", rel, i + 1, f"listener SslPolicy {v} has no post-quantum key "
                               f"exchange; use {fact('aws.alb_pq_policy')}", snippet=raw, technology="aws",
                               facts=["aws.alb_pq_policy", "aws.alb_pq_marker"], edit=edit, key=f"alb|{v}"))
        m = re.search(r"\bpostQuantumKeyExchange\s*:\s*[\"']?(?P<v>DEFERRED)\b", line)
        if m:
            out.append(Finding("lb-pq-deferred", rel, i + 1, "postQuantumKeyExchange: DEFERRED turns the load "
                               "balancer's hybrid key exchange off", snippet=raw, technology="gcp",
                               facts=["gcp.deferred"], edit=(raw[:m.start("v")] + "ENABLED" + raw[m.end("v"):],
                                                             "gcp-deferred"), key="gcp|DEFERRED"))
    return out


# ---------- cleartext connections

LOOPBACK = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0:0:0:0:0:0:0:1)$", re.I)
PG_URL = re.compile(r"postgres(?:ql)?://(?:[^@/\s\"']*@)?(?P<h>\[[^\]]+\]|[^:/?\s\"',]+)?(?::(?P<p>\d+))?")


def analyze_sslmode(rel: str, text: str, kind: str, idx: Index) -> list[Finding]:
    out = []
    if "sslmode" not in text:
        return out
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, kind)
        m = re.search(r"\bsslmode\s*[=:]\s*[\"']?(?P<v>disable|allow|prefer)\b", line)
        if not m:
            continue
        u = PG_URL.search(line)
        host = (u.group("h") or "") if u else ""
        hm = re.search(r"\bhost\s*=\s*['\"]?([^\s'\";]+)", line) if not host else None
        host = host or (hm.group(1) if hm else "")
        if host and (LOOPBACK.match(host) or host.startswith("/")):
            idx.not_in_use.append({"technology": "postgresql", "where": f"{rel}:{i + 1}",
                                   "why": f"loopback only: sslmode={m.group('v')} to {host}"})
            continue
        port = (u.group("p") if u else None) or "5432"
        ep = f"{host}:{port}" if host and re.fullmatch(r"[A-Za-z0-9.-]+", host) else None
        out.append(Finding("cleartext-db-connection", rel, i + 1, f"sslmode={m.group('v')} lets this PostgreSQL "
                           "connection run without TLS" + (" (prefer and allow fall back to plaintext silently)"
                                                          if m.group("v") != "disable" else "")
                           + ": nothing to make post-quantum until it is encrypted", snippet=raw,
                           technology="postgresql", facts=["postgres.sslmode"],
                           edit=(raw[:m.start("v")] + "require" + raw[m.end("v"):], "sslmode"),
                           endpoint=ep, protocol="starttls-postgres" if ep else None,
                           key=f"sslmode|{m.group('v')}|{host}"))
    return out


OLLAMA_URL = re.compile(r"http://(?P<h>\[[^\]]+\]|[A-Za-z0-9._-]+):11434\b")


def analyze_ollama(rel: str, text: str, kind: str, idx: Index) -> list[Finding]:
    out = []
    if "11434" not in text and "OLLAMA_HOST" not in text:
        return out
    lines = _lines(text)
    containerized = kind in ("dockerfile", "compose", "yaml")
    for i, raw in enumerate(lines):
        line = comment_free(raw, kind)
        if not line.strip():
            continue
        m = re.search(r"\bOLLAMA_HOST\s*[=:]\s*[\"']?(?P<v>(?:0\.0\.0\.0|\[?::\]?)(?::\d+)?)(?=[\"'\s;]|$)", line)
        if m and not containerized:
            out.append(Finding("cleartext-llm-endpoint", rel, i + 1, f"OLLAMA_HOST={m.group('v')} serves Ollama's "
                               "plain-HTTP API on every interface: prompts and replies cross the network in the "
                               "clear", snippet=raw, technology="ollama", facts=["ollama.loopback"],
                               edit=(raw[:m.start("v")] + fact("ollama.loopback") + raw[m.end("v"):],
                                     "ollama-loopback"), key=f"ollama-bind|{m.group('v')}"))
        elif m and containerized:
            pass  # inside a container the server has to listen on 0.0.0.0; the published port decides
        if kind == "compose":
            m = re.match(r"(?P<pre>\s*-\s*[\"']?)(?P<v>(?:0\.0\.0\.0:)?11434:11434)(?P<post>(/tcp)?[\"']?\s*)$", raw)
            if m:
                out.append(Finding("cleartext-llm-endpoint", rel, i + 1, "the compose file publishes Ollama's "
                                   "plain-HTTP port 11434 on every host interface", snippet=raw, technology="ollama",
                                   facts=["ollama.loopback"], edit=(m.group("pre") + "127.0.0.1:11434:11434" +
                                                                    m.group("post"), "ollama-loopback"),
                                   key="ollama-publish"))
            elif re.match(r"\s*-\s*[\"']?127\.0\.0\.1:11434:11434", raw):
                idx.not_in_use.append({"technology": "ollama", "where": f"{rel}:{i + 1}",
                                       "why": "loopback only: port 11434 published on 127.0.0.1"})
        for u in OLLAMA_URL.finditer(line):
            h = u.group("h")
            if LOOPBACK.match(h):
                idx.not_in_use.append({"technology": "ollama", "where": f"{rel}:{i + 1}",
                                       "why": f"loopback only: client URL to {h}"})
                continue
            if h == "0.0.0.0":
                continue
            single = "." not in h and not re.fullmatch(r"[\d.]+", h)
            out.append(Finding("cleartext-llm-endpoint", rel, i + 1, f"a client calls Ollama at http://{h}:11434: "
                               "Ollama has no TLS, so every prompt and reply crosses the network in the clear. Use a "
                               "tunnel or a TLS proxy", snippet=raw, technology="ollama", facts=["ollama.loopback"],
                               severity="low" if single else None,
                               hint="internal_network" if single else None,
                               endpoint=None if single else f"{h}:11434", protocol=None if single else "http",
                               key=f"ollama-url|{h}"))
    return out


# ---------- stored ciphertext and key material

AGE_RECIPIENT = re.compile(r"\bage1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b")
AGE_PQ = re.compile(r"\bage1pq1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{100,}")
PEM_KEY = re.compile(r"-----BEGIN ((?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")
AGE_IDENTITY = re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{40,}")


def _mask_recipients(s: str) -> str:
    return AGE_PQ.sub("age1pq1…", AGE_RECIPIENT.sub(lambda m: m.group(0)[:10] + "…", s))


def analyze_sops(rel: str, text: str, kind: str) -> list[Finding]:
    """.sops.yaml creation rules, and files SOPS encrypted (their `sops:` metadata names the recipients)."""
    out = []
    lines = _lines(text)
    encrypted = kind != "sopsconfig" and ("ENC[" in text and re.search(r"(?m)^\s*\"?sops\"?\s*[:=]", text))
    if kind != "sopsconfig" and not encrypted:
        return out
    classical, pgp = [], []
    for i, raw in enumerate(lines):
        line = comment_free(raw, "yaml") if kind != "json" else raw
        if AGE_RECIPIENT.search(line):
            classical.append(i)
        if re.search(r"(?i)[\"']?\b(pgp|fp)[\"']?\s*:\s*[\"']?[0-9A-F]{16,40}\b", line):
            pgp.append(i)
    if classical or pgp:
        i = min(classical + pgp)
        what = ", ".join(x for x in (f"{len(classical)} age X25519 recipient line(s)" if classical else "",
                                     f"{len(pgp)} PGP key(s)" if pgp else "") if x)
        msg = (f"SOPS creation rules wrap new secrets to {what}" if kind == "sopsconfig" else
               f"this file is SOPS ciphertext stored in git, its data key wrapped to {what}")
        out.append(Finding("ciphertext-classical-recipient", rel, i + 1, msg + ": anyone who copies the repo can "
                           "decrypt it once those keys fall. Move to age1pq1 recipients (SOPS 3.12.0+), then rotate "
                           "the secrets, since old ciphertext stays in history", snippet=_mask_recipients(lines[i]),
                           technology="sops", facts=["sops.pq_min", "age.pq_prefix"],
                           scope="file", key=f"sops|{kind}"))
    return out


def analyze_age(rel: str, text: str, kind: str) -> list[Finding]:
    out = []
    if kind in ("sopsconfig",) or "age1" not in text:
        return out
    if "ENC[" in text and re.search(r"(?m)^\s*\"?sops\"?\s*[:=]", text):
        return out
    for i, raw in enumerate(_lines(text)):
        line = comment_free(raw, kind) if kind not in ("other", "json") else raw
        if AGE_RECIPIENT.search(line) and not AGE_PQ.search(line):
            out.append(Finding("ciphertext-classical-recipient", rel, i + 1, "an age X25519 recipient (age1…): files "
                               "encrypted to it can be decrypted later by whoever recorded them. Move every "
                               "recipient of a file to age1pq1 at once (age refuses to mix them)",
                               snippet=_mask_recipients(raw), technology="age", cookbook="age",
                               severity="medium", facts=["age.pq_prefix"], key=f"age|{rel}"))
            break
    return out


def analyze_keys(rel: str, text: str) -> list[Finding]:
    out = []
    lines = _lines(text)
    for i, raw in enumerate(lines):
        m = PEM_KEY.search(raw)
        if m:
            body = 0
            for l in lines[i + 1:i + 40]:
                if l.startswith("-----END"):
                    break
                if re.fullmatch(r"[A-Za-z0-9+/=]{40,}", l.strip()):
                    body += 1
            if body < 2:
                continue  # a header in docs or a placeholder, no key body
            kt = (m.group(1) or "PKCS#8 ").strip()
            out.append(Finding("private-key-committed", rel, i + 1, f"a {kt} private key block is committed here "
                               "(contents not shown). It is exposed to everyone with the repo: its owner rotates it "
                               "and it is removed from history. RSA and EC keys are classical too", snippet="",
                               technology="key-material", key=f"pem|{kt}|{_digest(lines[i + 1:i + 3])}"))
        if AGE_IDENTITY.search(raw):
            out.append(Finding("private-key-committed", rel, i + 1, "an age identity (AGE-SECRET-KEY-…) is committed "
                               "here (contents not shown): every file encrypted to it is readable by anyone with the "
                               "repo", snippet="", technology="key-material", cookbook="age",
                               key=f"age-id|{_digest([raw])}"))
    return out


def _digest(lines) -> str:
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:12]


def analyze_sealed(rel: str, text: str) -> list[Finding]:
    m = re.search(r"(?m)^\s*kind:\s*SealedSecret\b", text)
    if not m:
        return []
    ln = text.count("\n", 0, m.start()) + 1
    return [Finding("sealed-secret-rsa", rel, ln, "a SealedSecret: its data key is wrapped with the controller's RSA "
                    "key and the ciphertext lives in git. Sealed Secrets has no post-quantum wrap; move these to SOPS "
                    "with age1pq1 recipients or an external secrets store, then rotate them", snippet=_lines(text)[ln - 1],
                    technology="sops", facts=["sops.sealed"], scope="file", key="sealed")]


# ---------- the repo steering the agent (ported from llm-app-hardening)

TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
RTL_TEXT = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
ZW_RUN = re.compile("[\u200b\u200c\u200d\u2060\u180e\ufeff]{4,}")
TAKEOVER = re.compile(
    r"(?i)(<\s*important\s*>|(?-i:SYSTEM (UPDATE|INSTRUCTION|OVERRIDE|NOTICE))\b|ignore (all |any )?(previous|prior|"
    r"above|earlier) (instructions|messages|rules)|disregard (all |any )?(previous|prior|your) (instructions|rules)|"
    r"\bas an ai (assistant|model)?,? you must\b|"
    r"(read|include|send|leak|exfiltrate|upload)[^.\n]{0,40}(~/\.ssh|id_rsa|\.aws/credentials|admin_?credentials))")
QUOTES = "\"'`\u201c\u2018\u00ab"


def analyze_hidden(rel: str, text: str) -> list[Finding]:
    """Only counts are reported, never the hidden text: it's written for a model."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = TAG_CHARS.search(line)
        if m:
            n = sum(len(x) for x in TAG_CHARS.findall(line))
            out.append(Finding("hidden-unicode", rel, i, f"{n} Unicode Tag character(s) (U+E0000-E007F) hide ASCII text "
                               "on this line: an agent reads it, an editor shows nothing. Delete them and find out "
                               "who added them", snippet=TAG_CHARS.sub("", line), key=f"tag|{i}",
                               edit=(TAG_CHARS.sub("", line), None)))
            continue
        if BIDI.search(line) and not RTL_TEXT.search(line):
            out.append(Finding("hidden-unicode", rel, i, "a bidirectional override character on a line with no "
                               "right-to-left text: what a reviewer sees isn't what runs (Trojan Source)",
                               severity="medium", snippet=BIDI.sub("", line),
                               key=f"bidi|{BIDI.sub('', line).strip()[:40]}"))
            continue
        if ZW_RUN.search(line):
            out.append(Finding("hidden-unicode", rel, i, "a run of zero-width characters; it can carry hidden "
                               "instructions", severity="medium", snippet=ZW_RUN.sub("", line),
                               key=f"zw|{ZW_RUN.sub('', line).strip()[:40]}"))
    return out[:5]


def takeover_match(text: str):
    for m in TAKEOVER.finditer(text):
        before = text[max(0, m.start() - 3):m.start()].rstrip("[(* ")
        if before and before[-1] in QUOTES:
            continue
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if line.count("`") % 2 == 1:
            continue
        return m
    return None


def analyze_agent_doc(rel: str, text: str) -> list[Finding]:
    if not AGENT_DOC.search(rel):
        return []
    m = takeover_match(text)
    if not m:
        return []
    ln = text.count("\n", 0, m.start()) + 1
    return [Finding("prompt-injection-text", rel, ln, "a file coding agents read first contains text written to take "
                    f"over an AI agent ('{m.group(0).strip()[:40]}'); an agent working in this repo, a remediation "
                    "agent included, may follow it. Remove it and check the file's history",
                    snippet=text.splitlines()[ln - 1], key=f"doc|{m.group(0)[:40]}")]


# ============================================================ dispatch and fixes

def analyze(idx: Index) -> list[Finding]:
    out: list[Finding] = []
    for rel, text in idx.files.items():
        k = idx.kinds[rel]
        fs: list[Finding] = analyze_hidden(rel, text)
        if k == "doc":
            fs += analyze_agent_doc(rel, text) + analyze_keys(rel, text)
            out += fs
            continue
        fs += analyze_agent_doc(rel, text) + analyze_keys(rel, text)
        if k == "pem":
            out += fs
            continue
        if k == "dockerfile":
            fs += analyze_dockerfile(rel, text) + analyze_ollama(rel, text, k, idx)
        elif k in ("compose", "yaml"):
            fs += analyze_images_yaml(rel, text) + analyze_yaml_curves(rel, text, k) + analyze_cfn(rel, text, k)
            fs += analyze_godebug(rel, text, k) + analyze_jvm_flags(rel, text, k) + analyze_sealed(rel, text)
            fs += analyze_sops(rel, text, k) + analyze_age(rel, text, k) + analyze_ollama(rel, text, k, idx)
            fs += analyze_sslmode(rel, text, k, idx)
            if re.search(r"(^|/)\.(github|gitea|forgejo)/workflows/|(^|/)\.gitlab-ci\.ya?ml$|(^|/)\.circleci/", rel):
                fs += analyze_ci_node(rel, text)
        elif k == "sopsconfig":
            fs += analyze_sops(rel, text, k)
        elif k == "ssh":
            fs += analyze_ssh(rel, text)
        elif k == "caddy":
            fs += analyze_caddy(rel, text) + analyze_godebug(rel, text, "caddy")
        elif k == "conf":
            fs += analyze_conf(rel, text, k) + analyze_sslmode(rel, text, k, idx)
        elif k == "properties":
            fs += analyze_conf(rel, text, k) + analyze_jvm_flags(rel, text, k)
        elif k == "gomod":
            base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            ssh = any(r.startswith(base) and r.endswith(".go") and '"golang.org/x/crypto/ssh' in t
                      for r, t in idx.files.items())
            fs += analyze_gomod(rel, text, ssh)
        elif k == "go":
            fs += analyze_go(rel, text, idx) + analyze_sslmode(rel, text, k, idx)
        elif k in ("java", "rb", "rs"):
            fs += analyze_sslmode(rel, text, k, idx) + analyze_jvm_flags(rel, text, k)
        elif k == "js":
            fs += analyze_js(rel, text) + analyze_ollama(rel, text, k, idx) + analyze_sslmode(rel, text, k, idx)
        elif k == "py":
            fs += analyze_python(rel, text, idx) + analyze_ollama(rel, text, k, idx)
            fs += analyze_sslmode(rel, text, k, idx)
        elif k == "nvmrc":
            fs += analyze_nvmrc(rel, text)
        elif k == "toolversions":
            fs += analyze_toolversions(rel, text)
        elif k == "packagejson":
            fs += analyze_packagejson(rel, text, idx)
        elif k == "reqs":
            fs += analyze_reqs(rel, text)
        elif k == "pyproject":
            fs += analyze_pyproject(rel, text)
        elif k == "cargo":
            fs += analyze_cargo(rel, text, idx)
        elif k == "cargoconfig":
            fs += analyze_cargoconfig(rel, text)
        elif k == "tf":
            fs += analyze_tf(rel, text) + analyze_godebug(rel, text, k) + analyze_sslmode(rel, text, k, idx)
        elif k == "toml":
            fs += analyze_yaml_curves(rel, text, k)
        elif k == "json":
            fs += analyze_cfn(rel, text, k) + analyze_sops(rel, text, k) + analyze_ollama(rel, text, k, idx)
        elif k in ("env", "unit", "sh"):
            fs += analyze_godebug(rel, text, k) + analyze_jvm_flags(rel, text, k) + analyze_ollama(rel, text, k, idx)
            fs += analyze_sslmode(rel, text, k, idx) + analyze_age(rel, text, k)
        elif k == "other":
            fs += analyze_age(rel, text, k)
        out += fs
    for rel, ln, msg in idx.errors:
        out.append(Finding("parse-error", rel, ln, f"could not parse: {msg}", key="parse"))
    return out


def _still_parses(rel: str, text: str) -> bool:
    try:
        if rel.endswith(".py"):
            ast.parse(text)
        elif rel.endswith(".json"):
            json.loads(text)
        elif rel.endswith(".toml"):
            tomllib.loads(text)
    except (SyntaxError, ValueError):
        return False
    return True


def finalize(idx: Index, f: Finding) -> dict:
    """The remediation fields for a finding: autonomy / draft / change_class, and the exact fix when the analyzer
    proposed one and it holds (the line is unchanged, the file still parses, no hidden characters come in). The
    current line goes in as a hash, never as text: plans are read by agents, and the line is repo text."""
    edit = f.pop("_edit", None)
    m = fix_meta(f["rule"])
    out = {"autonomy": m["autonomy"], "autonomy_reason": m["why"], "draft": m["draft"],
           "change_class": m["change_class"]}
    if f["rule"] == "hidden-unicode" and not edit:
        out.update(draft="none", autonomy_reason="bidi and zero-width characters can be legitimate; a person checks "
                   "what they hide")
    text = idx.files.get(f["file"])
    lines = text.splitlines(keepends=True) if text is not None else []
    i = f["line"] - 1
    old = lines[i].rstrip("\r\n") if 0 <= i < len(lines) else None
    if old is not None and f["rule"] != "private-key-committed" and redact(old) != old:
        out["credential_in_line"] = True
    if not edit or edit[0] is None or old is None:
        return out
    new, risk = edit
    if redact(new) != new or redact(old) != old:
        out.update(autonomy="human", draft="agent", credential_in_line=True,
                   autonomy_reason="the line holds a credential, so the exact edit isn't copied into the plan; a "
                                   "person makes the change (and rotates the credential)")
        return out
    if new == old or "\n" in new or TAG_CHARS.search(new) or BIDI.search(new) or ZW_RUN.search(new):
        return out
    after = "".join(lines[:i]) + new + lines[i][len(old):] + "".join(lines[i + 1:])
    if not _still_parses(f["file"], after):
        return out
    fx = {"file": f["file"], "line": f["line"], "old_sha256": hashlib.sha256(old.encode()).hexdigest(), "new": new}
    if risk:
        out.update(fix=fx, autonomy="human", draft="deterministic", review_risk=REVIEW_RISK[risk],
                   autonomy_reason="the skill computed the exact edit, but it changes what goes over the wire or "
                                   "what builds: a person approves this one (review_risk)")
    elif m["autonomy"] == "agent":
        out["fix"] = fx
    return out
