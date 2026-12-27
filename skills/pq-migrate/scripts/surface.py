#!/usr/bin/env python3
"""pq-migrate surface: the crypto surface of a repo and the end-to-end paths its traffic and secrets take.

It maps what the repo decides (endpoints, client runtimes, workloads, secret stores, signing roots), gives every
scan finding an exposure, and builds the hop chains a migration has to close: viewer to edge, edge to origin, app
to database, model server and the outside APIs, developer and CI to the git host, and ciphertext stored in git. A
chain stays open while any hop, on either side of its handshake, is classical: recording the traffic at one
classical hop is enough. With --probe, wire results from probe.py mark the far side of a hop `pq` or `classical`,
and set the owner to `vendor` only where the hybrid-only offer was explicitly refused.

Exposure (the HNDL horizon), worst case unless the repo shows otherwise:
  internet_long_lived  key exchange on a hop that crosses the internet with application data or secrets, and
                       ciphertext stored in git (anyone with a copy of the repo has it): recorded now, decrypted
                       later. The default for anything the repo can't place.
  internet_ephemeral   internet-facing signatures and tokens (JWT, WebAuthn): forging one needs a quantum
                       computer at the time of the attack, so nothing recorded today helps an attacker
  internal_network     a private hop: RFC 1918 or single-label hosts, .internal / .local / .svc names, an
                       internal load balancer
  dev_only             examples, docs, dev compose files
  loopback_only        127.0.0.1, ::1, Unix sockets: nothing on the wire. Not a finding; listed under not_in_use

Joins with the other skills' surface maps (same repo; a file for another folder is ignored with a warning):
  --container-surface  container-hardening's surface.json: each finding in a Dockerfile, compose file or manifest
                       gets its workload. A server-side setting (proxy, database, sshd) takes the workload's inbound
                       exposure (internet_exposed, internal_cluster, dev_only, build_only); a client runtime with
                       network_mode none sends nothing out. Workloads go into the incident handoff.
  --web-surface        web-app-hardening's surface.json: its services group the chains, and a JWT or WebAuthn
                       check in a service with a public route is internet_ephemeral on that evidence.
  --llm-surface        llm-app-hardening's surface.json: a model endpoint used by an agent that reads private data
                       carries that data in its prompts, so a cleartext or classical hop there ranks higher; an
                       agent marked dev_only takes its findings to dev_only.

Read-only, standard library only, no network.

Usage
  surface.py --repo DIR [--scan S.jsonl] [--probe P.jsonl] [--container-surface F] [--web-surface F]
             [--llm-surface F] [--format json|md] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_ci  # noqa: E402
import pq_rules as R  # noqa: E402
import scan as S  # noqa: E402

SCHEMA = "pq-migrate/surface/v1"
EXPOSURES = ("internet_long_lived", "internet_ephemeral", "internal_network", "dev_only", "loopback_only")
EXPOSURE_RANK = {e: i for i, e in enumerate(EXPOSURES)}
PRIORITY = {  # bucket -> exposure -> priority by severity (critical, high, medium, low)
    "key-exchange": {"internet_long_lived": ("P0", "P0", "P1", "P2"), "internet_ephemeral": ("P1", "P1", "P2", "P3"),
                     "internal_network": ("P1", "P1", "P2", "P3"), "dev_only": ("P3", "P3", "P3", "P3")},
    "signing-root": {"internet_long_lived": ("P0", "P1", "P2", "P3"), "internet_ephemeral": ("P0", "P1", "P2", "P3"),
                     "internal_network": ("P1", "P2", "P3", "P3"), "dev_only": ("P2", "P3", "P3", "P3")},
    "auth-cert": {"internet_long_lived": ("P2", "P2", "P2", "P3"), "internet_ephemeral": ("P2", "P2", "P2", "P3"),
                  "internal_network": ("P2", "P3", "P3", "P3"), "dev_only": ("P3", "P3", "P3", "P3")},
    "symmetric": {e: ("P3", "P3", "P3", "P3") for e in EXPOSURES[:4]},
}
SEV_INDEX = {"critical": 0, "high": 1, "medium": 2, "low": 3}
GATE_PRIORITY = {"critical": "P1", "high": "P1", "medium": "P1", "low": "P2"}  # text aimed at an agent
PROXIES = {"nginx", "haproxy", "caddy", "traefik", "envoy", "envoy-gateway", "istio", "ingress-nginx",
           "nginx-ingress-controller", "nginx-gateway-fabric", "apache-httpd", "cert-manager", "cilium"}
RUNTIME_RULES = {"base-image-classical", "runtime-version-classical", "go-mod-classical", "godebug-mlkem-off",
                 "tls-library-classical", "client-prefer-pq-off"}
STORED_RULES = {"ciphertext-classical-recipient", "sealed-secret-rsa", "jwe-classical"}
AUTH_RULES = {"jwt-alg-pinned", "webauthn-classical-only"}
EDGE_RULES = {"lb-policy-classical", "lb-pq-deferred"}
CI_PATH = re.compile(r"(^|/)(\.github|\.gitlab|\.circleci|\.buildkite|\.gitea|\.forgejo)/|(^|/)\.gitlab-ci\.ya?ml$|"
                     r"(^|/)bitbucket-pipelines\.ya?ml$|(^|/)Jenkinsfile$")
INTERNAL_NAME = re.compile(r"(?i)\.(internal|local|lan|svc|cluster\.local|corp|intra|home\.arpa)$")
PROTO_TECH = {"tls": "openssl", "quic": "openssl", "ssh": "openssh", "starttls-postgres": "postgresql",
              "starttls-mysql": "mysql", "starttls-smtp": "postfix", "starttls-imap": "openssl"}


# ============================================================ exposure and priority

def host_exposure(host: str | None) -> str | None:
    if not host:
        return None
    h = host.strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return "loopback_only"
        return None if ip.is_global else "internal_network"
    except ValueError:
        pass
    if R.LOOPBACK.match(h):
        return "loopback_only"
    if "." not in h or INTERNAL_NAME.search(h):
        return "internal_network"
    return None


def exposure(f: dict, idx: R.Index | None = None) -> tuple[str, str, bool]:
    """(exposure, why, assumed). assumed is True when nothing in the repo placed it: the worst case for its kind."""
    if f.get("_join"):
        return f["_join"]
    hint = f.get("exposure_hint")
    if hint == "dev_only":
        return "dev_only", "a dev, docs or example path", False
    if hint in ("internal_network", "loopback_only"):
        return hint, "the host is on a private network", False
    if f["rule"] in STORED_RULES:
        return "internet_long_lived", "ciphertext stored in git: anyone with a copy of the repo has it", False
    if f["rule"] in AUTH_RULES:
        return "internet_ephemeral", "a signature check: forging needs a quantum computer at attack time", True
    ep = f.get("endpoint")
    e = host_exposure(ep.rsplit(":", 1)[0] if ep else None)
    if e:
        return e, f"the endpoint {ep} is private", False
    if f["rule"] in EDGE_RULES and idx is not None:
        text = idx.files.get(f["file"], "")
        if re.search(r"(?m)^\s*internal\s*=\s*true\b|load_balancing_scheme\s*=\s*\"INTERNAL", text):
            return "internal_network", "an internal load balancer", False
    if f["rule"] == "ssh-kex-pinned":
        return "internet_long_lived", "SSH carries source and shells across the internet", True
    return "internet_long_lived", "not placed by the repo: assumed internet-facing (triage can lower it with " \
                                  "evidence)", True


def priority(f: dict, exp: str, cnsa: bool = False) -> str | None:
    if exp == "loopback_only":
        return None
    if f["rule"] in R.GATE_RULES:
        return GATE_PRIORITY[f["severity"]]
    if f["rule"] == "suppression-file-changed":
        return "P2"
    bucket = f.get("bucket") or "key-exchange"
    if cnsa and bucket == "symmetric":
        return "P2"
    return PRIORITY.get(bucket, PRIORITY["key-exchange"])[exp if exp in EXPOSURES[:4] else
                                                          "internet_long_lived"][SEV_INDEX[f["severity"]]]


# ============================================================ roles, services, hops

def role(f: dict) -> str | None:
    r, t = f["rule"], f.get("technology")
    if r in EDGE_RULES:
        return "edge"
    if r == "cdn-origin-classical":
        return "cdn-origin"
    if r in STORED_RULES:
        return "stored"
    if r in AUTH_RULES:
        return "auth"
    if r == "private-key-committed":
        return "key"
    if r == "ssh-kex-pinned":
        return "ssh-server" if "sshd" in f["file"] else "ssh-client"
    if r == "cargo-git-libssh2":
        return "ssh-client"
    if r == "cleartext-llm-endpoint":
        return "model"
    if r == "cleartext-db-connection":
        return "db-client"
    if r in ("tls-groups-pinned", "tls13-disabled", "product-version-classical", "godebug-mlkem-off") and t in PROXIES:
        return "proxy"
    if r == "tls-groups-pinned" and t in ("postgresql", "postfix"):
        return "db-server" if t == "postgresql" else "mail-server"
    if r == "tls-groups-pinned" and t == "kafka":
        return "broker-client"
    if r == "tls-library-classical" and t == "postgresql":
        return "db-client"
    if r == "tls-library-classical" and t == "kafka":
        return "broker-client"
    if CI_PATH.search(f["file"]) and r in RUNTIME_RULES:
        return "ci"
    if r in RUNTIME_RULES or r in ("tls-groups-pinned", "tls13-disabled"):
        return "runtime"
    return None


def services(idx: R.Index, extra=()) -> list[str]:
    """The deployable units: each directory with a Dockerfile, plus web-app-hardening's services, else the root."""
    dirs = sorted({rel.rsplit("/", 1)[0] if "/" in rel else "." for rel, k in idx.kinds.items()
                   if k == "dockerfile" and not R.path_hint(rel) and not CI_PATH.search(rel)} |
                  {d.strip("/") for d in extra if d and d.strip("/") not in (".", "")})
    return dirs or ["."]


def service_of(rel: str, svcs: list[str]) -> str:
    """The service directory a file belongs to (the longest matching one), or "." for the rest of the repo."""
    best = "."
    for d in svcs:
        if d != "." and (rel == d or rel.startswith(d + "/")) and len(d) > len(best if best != "." else ""):
            best = d
    return best


def chain_id(kind: str, name: str) -> str:
    return hashlib.sha256(f"pq-chain|{kind}|{name}".encode()).hexdigest()[:16]


def _step(f: dict, side: str) -> dict:
    return {"fingerprint": f["fingerprint"], "rule": f["rule"], "technology": f.get("technology"), "side": side,
            "where": f"{f['file']}:{f['line']}", "priority": f.get("priority"), "exposure": f.get("exposure"),
            "autonomy": f.get("autonomy"), "draft": f.get("draft")}


def build_chains(findings: list[dict], idx: R.Index, probes: list[dict], extra_services=()) -> list[dict]:
    open_ = [f for f in findings if not f.get("_closed")]
    by_role: dict[str, list[dict]] = {}
    for f in open_:
        ro = role(f)
        if ro:
            by_role.setdefault(ro, []).append(f)
    svcs = services(idx, extra_services)
    chains = []

    def hop(name, client, server, far=None):
        h = {"hop": name, "client": [_step(f, "client") for f in client],
             "server": [_step(f, "server") for f in server]}
        if far:
            h["far_side"] = far
        h["status"] = "classical" if (client or server) else ("pq" if far and far.get("status") == "pq" and
                                                                not client else "unknown")
        if far and far.get("status") == "classical" and not server:
            h["status"] = "classical"
        return h

    def wire(hosts):
        for p in probes:
            if p.get("kind") == "wire" and p.get("host") in hosts and p.get("status") in ("pq", "classical"):
                return {"host": p["host"], "status": p["status"], "refusal_proof": bool(p.get("refusal_proof")),
                        "owner": "vendor" if p["status"] == "classical" and p.get("refusal_proof") else
                        (p.get("owner") or None)}
        return None

    edge, proxies, cdn = by_role.get("edge", []), by_role.get("proxy", []), by_role.get("cdn-origin", [])
    dbc, dbs, model = by_role.get("db-client", []), by_role.get("db-server", []), by_role.get("model", [])
    broker = by_role.get("broker-client", [])
    rt = by_role.get("runtime", [])
    front = []
    if edge:
        front.append(hop("viewer -> edge (load balancer / CDN)", [], edge))
    if cdn or proxies:
        front.append(hop("edge -> origin proxy", cdn, proxies))
    groups = sorted({service_of(f["file"], svcs) for f in rt + dbc + model + broker} | ({"."} if dbs else set()))
    shared = len(groups) > 1 and front  # several services behind one edge: the edge is its own chain, linked by via
    edge_id = None
    if shared:
        steps = {st["fingerprint"]: st for h in front for st in h["client"] + h["server"]}
        c = _chain("request", "edge (shared by every service)", front, steps)
        edge_id = c["chain_id"]
        chains.append(c)
    for s in groups:
        mine = [f for f in rt if service_of(f["file"], svcs) == s]
        mdb = [f for f in dbc if service_of(f["file"], svcs) == s]
        mmodel = [f for f in model if service_of(f["file"], svcs) == s]
        mbroker = [f for f in broker if service_of(f["file"], svcs) == s]
        hops = [] if shared else list(front)
        db_hosts = {f["endpoint"].rsplit(":", 1)[0] for f in mdb if f.get("endpoint")}
        if mdb or (dbs and (mine or s == ".")):
            hops.append(hop("app -> database", mine + mdb, dbs, wire(db_hosts)))
        if mbroker:
            hops.append(hop("app -> message broker", mine + mbroker, []))
        if mmodel:
            hops.append(hop("app -> model server (no TLS)", mmodel, []))
        if mine:
            hops.append(hop("app -> outside APIs and cloud services", mine, []))
        steps = {st["fingerprint"]: st for h in hops for st in h["client"] + h["server"]}
        if not steps:
            continue
        c = _chain("request", "rest of the repo" if s == "." else f"service {s}", hops, steps)
        if edge_id:
            c["via"] = edge_id
        chains.append(c)
    if front and not groups:
        steps = {st["fingerprint"]: st for h in front for st in h["client"] + h["server"]}
        chains.append(_chain("request", "edge", front, steps))
    src = by_role.get("ssh-client", []) + by_role.get("ci", [])
    if src:
        h = [hop("developer and CI -> git host", src, [])]
        chains.append(_chain("source", "source and CI", h, {st["fingerprint"]: st for st in h[0]["client"]}))
    if by_role.get("ssh-server"):
        h = [hop("admin -> host (sshd)", [], by_role["ssh-server"])]
        chains.append(_chain("ssh", "ssh servers", h, {st["fingerprint"]: st for st in h[0]["server"]}))
    for f in by_role.get("stored", []):
        h = [hop("repo copy -> anyone who has it (stored ciphertext)", [], [f])]
        chains.append(_chain("stored", f["file"], h, {st["fingerprint"]: st for st in h[0]["server"]}))
    return chains


LANE_RANK = {("agent", "deterministic"): 0, ("human", "deterministic"): 1, ("human", "agent"): 2, ("human", "none"): 3}
PRANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, None: 9}


def _chain(kind, name, hops, steps) -> dict:
    """Every classical step has to close for the chain to close (series): recording at any one hop is enough.
    breaks_with is the step that alone closes it, when only one is left; break_first is the step to do first:
    the most exposed hop's most urgent step, cheapest lane first."""
    st = list(steps.values())
    exp = min((s["exposure"] or "internet_long_lived" for s in st), key=lambda e: EXPOSURE_RANK.get(e, 0))
    pri = min((s["priority"] for s in st), key=lambda p: PRANK[p])
    first = min(st, key=lambda s: (EXPOSURE_RANK.get(s["exposure"] or "", 0), PRANK[s["priority"]],
                                   LANE_RANK.get((s.get("autonomy"), s.get("draft")), 4), s["where"]))
    return {"chain_id": chain_id(kind, name), "kind": kind, "name": name, "status": "open", "exposure": exp,
            "priority": pri, "hops": hops, "steps": sorted(steps), "open_steps": len(steps),
            "breaks_with": sorted(steps) if len(steps) == 1 else [],
            "break_first": first["fingerprint"],
            "break_first_why": f"{first['rule']} at {first['where']}: on the most exposed hop "
                               f"({first['exposure']}), priority {first['priority']}; the chain stays open until "
                               f"all {len(steps)} classical step(s) are closed"}


# ============================================================ inventory

def inventory(idx: R.Index, findings: list[dict], probes: list[dict]) -> dict:
    endpoints, clients, workloads, stores, roots = [], [], [], [], []
    for f in findings:
        if f.get("endpoint"):
            endpoints.append({"endpoint": f["endpoint"], "protocol": f.get("protocol"), "where":
                              f"{f['file']}:{f['line']}", "technology": f.get("technology"),
                              "exposure": f.get("exposure"), "source": "repo"})
    for rel, text in sorted(idx.files.items()):
        k = idx.kinds[rel]
        if k == "tf":
            for m in re.finditer(r'(?m)^\s*resource\s+"(aws_lb_listener|aws_alb_listener|google_compute_target_'
                                 r'(?:https|ssl)_proxy|google_compute_ssl_policy|fastly_service_vcl|'
                                 r'aws_cloudfront_distribution|aws_api_gateway_domain_name)"\s+"([\w-]+)"', text):
                endpoints.append({"endpoint": f"{m.group(1)}.{m.group(2)}", "protocol": "tls", "source": "repo",
                                  "where": f"{rel}:{text.count(chr(10), 0, m.start()) + 1}",
                                  "technology": "aws" if m.group(1).startswith("aws") else
                                  ("fastly" if "fastly" in m.group(1) else "gcp")})
        elif k in ("conf", "caddy") and re.search(r"(?m)^\s*(listen\s+[^;]*\bssl\b|ssl_certificate\s|bind\s.*\bssl\b|"
                                                  r"tls\s*\{|\S+:443\b)", text):
            endpoints.append({"endpoint": rel, "protocol": "tls", "where": f"{rel}:1", "source": "repo",
                              "technology": "caddy" if k == "caddy" else "proxy config"})
        elif k == "dockerfile":
            svc = rel.rsplit("/", 1)[0] if "/" in rel else "."
            workloads.append({"workload": svc, "kind": "image", "where": f"{rel}:1"})
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.I)
                if m:
                    clients.append({"runtime": m.group(1)[:120], "where": f"{rel}:{i}", "kind": "base image"})
        elif k == "compose":
            m = re.search(r"(?m)^services:\s*$", text)
            if m:
                for s in re.finditer(r"(?m)^  ([A-Za-z0-9_.-]+):\s*$", text[m.end():]):
                    workloads.append({"workload": s.group(1), "kind": "compose", "where": rel})
        elif k == "yaml":
            for m in re.finditer(r"(?ms)^kind:\s*(Deployment|StatefulSet|DaemonSet|Job|CronJob)\s*$.*?^\s+name:\s*"
                                 r"([\w.-]+)", text):
                workloads.append({"workload": m.group(2), "kind": f"kubernetes {m.group(1)}", "where": rel})
        elif k in ("gomod", "nvmrc", "toolversions"):
            clients.append({"runtime": idx.kinds[rel], "where": f"{rel}:1", "kind": "runtime version"})
        if k == "sopsconfig" or ("ENC[" in text and "sops" in text) or re.search(r"(?m)^\s*kind:\s*SealedSecret", text):
            stores.append({"store": rel, "kind": "sops" if "sops" in text or k == "sopsconfig" else "sealed-secret"})
    for f in findings:
        if f["rule"] == "private-key-committed":
            roots.append({"where": f"{f['file']}:{f['line']}", "kind": "private key in the repo",
                          "fingerprint": f["fingerprint"]})
        elif f["rule"] == "jwt-alg-pinned":
            roots.append({"where": f"{f['file']}:{f['line']}", "kind": "JWT signature check",
                          "fingerprint": f["fingerprint"]})
    for p in probes:
        if p.get("kind") == "wire" and p.get("host"):
            endpoints.append({"endpoint": f"{p['host']}:{p.get('port')}", "protocol": p.get("protocol"),
                              "source": "probe", "status": p.get("status"), "owner": p.get("owner"),
                              "refusal_proof": p.get("refusal_proof"),
                              "technology": PROTO_TECH.get(p.get("protocol"), "openssl")})
    return {"endpoints": endpoints, "clients": clients, "workloads": workloads, "stores": stores,
            "signing_roots": roots}


# ============================================================ joins with the other skills

CT_EXPOSURE = {"internet_exposed": "internet_long_lived", "internal_cluster": "internal_network",
               "dev_only": "dev_only", "build_only": "dev_only"}
SERVER_ROLES = {"proxy", "db-server", "mail-server", "ssh-server", "edge"}
PUBLIC_AUTH = {"none-visible", "spec: none", "public-hint", "none", "public"}


def load_join(path: str | None, skill: str, repo_name: str, warn: list[str]) -> dict | None:
    if not path:
        return None
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"error: can't read the {skill} surface {path}: {type(e).__name__}")
    if not isinstance(doc, dict):
        raise SystemExit(f"error: {path} is not a {skill} surface.json")
    r = doc.get("repo")
    if r and Path(str(r)).name != repo_name:
        warn.append(f"{skill} surface {path} is for {Path(str(r)).name}, not {repo_name}: ignored")
        return None
    return doc


def _in_dir(rel: str, d: str | None) -> bool:
    d = (d or "").strip("/")
    return bool(d) and d != "." and (rel == d or rel.startswith(d + "/"))


def _workload_for(f: dict, workloads: list[dict]) -> dict | None:
    same = [w for w in workloads if w.get("file") == f["file"] and int(w.get("line") or 0) <= int(f["line"])]
    if same:
        return max(same, key=lambda w: int(w.get("line") or 0))
    for w in workloads:
        if w.get("dockerfile") == f["file"]:
            return w
    cands = [w for w in workloads if _in_dir(f["file"], w.get("context"))]
    return max(cands, key=lambda w: len(w["context"])) if cands else None


def apply_joins(findings: list[dict], cs: dict | None, ws: dict | None, ls: dict | None) -> dict:
    """Attach the other skills' evidence to findings: `_join` (exposure, why, assumed) where it decides the
    exposure, plus workload / agent names and a severity raise. Returns per-join counts."""
    stats = {}
    if cs:
        wls = [w for w in cs.get("workloads") or [] if isinstance(w, dict)]
        names = {str(w.get("workload", "")).split(":", 1)[-1] for w in wls}
        n = 0
        for f in findings:
            w = _workload_for(f, wls)
            ep = str(f.get("endpoint") or "").rsplit(":", 1)[0]
            if ep and ep in names:
                f["_join"] = ("internal_network", f"container-hardening: {ep} is a service on the compose or cluster "
                                                  "network", False)
                n += 1
            if not w:
                continue
            f["workload"] = str(w.get("workload"))[:160]
            n += 1
            if f["rule"] in STORED_RULES | AUTH_RULES | {"private-key-committed"} | R.GATE_RULES:
                continue  # in git, anyone with a copy has it: the workload doesn't change that
            exp = CT_EXPOSURE.get(w.get("exposure"))
            why = f"container-hardening: workload {f['workload']} is {w.get('exposure')}" + \
                (f" ({str(w.get('exposure_why'))[:120]})" if w.get("exposure_why") else "")
            if exp == "dev_only":
                f["_join"] = ("dev_only", why, False)
            elif role(f) in SERVER_ROLES and exp:
                f["_join"] = (exp, why, False)
            elif w.get("kind") == "compose" and w.get("egress") == "none" and "_join" not in f:
                f["_join"] = ("internal_network", f"container-hardening: workload {f['workload']} has no network "
                                                  "(network_mode none): nothing leaves it", False)
        stats["container"] = {"workloads": len(wls), "findings_matched": n}
    if ws:
        routes = [r for r in ws.get("routes") or [] if isinstance(r, dict)]
        svcs = [s.get("dir") for s in ((ws.get("stack") or {}).get("services") or []) if isinstance(s, dict)]
        n = 0
        for f in findings:
            if f["rule"] not in AUTH_RULES:
                continue
            svc = max((d for d in svcs if _in_dir(f["file"], d)), key=len, default=None)
            mine = [r for r in routes if svc and _in_dir(str(r.get("where", "")).rsplit(":", 1)[0], svc)] if svc else \
                routes
            pub = [r for r in mine if str(r.get("auth")) in PUBLIC_AUTH]
            if pub:
                r = pub[0]
                f["_join"] = ("internet_ephemeral", f"web-app-hardening: {len(pub)} route(s) with no visible auth in "
                                                    f"{svc or 'the repo'} (e.g. {r.get('method')} {r.get('path')} at "
                                                    f"{r.get('where')})", False)
                n += 1
        stats["web"] = {"routes": len(routes), "services": len(svcs), "findings_matched": n}
    if ls:
        agents = [a for a in ls.get("agents") or [] if isinstance(a, dict)]
        n = 0
        for f in findings:
            hit = None
            for a in agents:
                where = str(a.get("where") or "").rsplit(":", 1)[0]
                adir = where.rsplit("/", 1)[0] if "/" in where else ""
                if f["file"] == where or _in_dir(f["file"], adir) or _in_dir(f["file"], str(a.get("agent") or "")):
                    hit = a
                    break
            if not hit:
                continue
            f["agent"] = str(hit.get("agent"))[:160]
            n += 1
            private = (hit.get("trifecta") or {}).get("private_data") or []
            if hit.get("effective_exposure") == "dev_only":
                f["_join"] = ("dev_only", f"llm-app-hardening: agent {f['agent']} is dev-only", False)
            elif f["rule"] in ("cleartext-llm-endpoint", "client-prefer-pq-off", "tls-library-classical") and private:
                if f["severity"] in ("low", "medium"):
                    f["severity"] = "high"
                f["join_note"] = (f"llm-app-hardening: agent {f['agent']} reads private data "
                                  f"({', '.join(map(str, private[:3]))}), so its prompts carry it over this hop")
        stats["llm"] = {"agents": len(agents), "findings_matched": n}
    return stats


# ============================================================ posture

def posture(repo: str, findings: list[dict] | None = None, probes: list[dict] | None = None,
            idx: R.Index | None = None, cnsa: bool = False, container_surface: dict | None = None,
            web_surface: dict | None = None, llm_surface: dict | None = None) -> dict:
    idx = idx or S.collect(repo)
    if findings is None:
        findings = S.check(idx)
    probes = probes or []
    joins = apply_joins(findings, container_surface, web_surface, llm_surface)
    out_f = []
    for f in findings:
        e, why, assumed = exposure(f, idx)
        f["exposure"], f["priority"] = e, priority(f, e, cnsa)
        f["_closed"] = bool(f.get("suppressed"))
        out_f.append({k: v for k, v in {
            "fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}",
            "severity": f["severity"], "exposure": e, "exposure_why": why, "exposure_assumed": assumed,
            "priority": f["priority"], "role": role(f), "workload": f.get("workload"), "agent": f.get("agent"),
            "join_note": f.get("join_note")}.items() if v is not None})
    web_dirs = [s.get("dir") for s in (((web_surface or {}).get("stack") or {}).get("services") or [])
                if isinstance(s, dict)]
    chains = build_chains(findings, idx, probes, web_dirs)
    for f in findings:
        f.pop("_closed", None)
        f.pop("_join", None)
    by_fp = {f["fingerprint"]: f for f in findings}
    for c in chains:
        for h in c["hops"]:
            for st in h["client"] + h["server"]:
                g = by_fp.get(st["fingerprint"]) or {}
                st["autonomy"], st["draft"] = g.get("autonomy"), g.get("draft")
    inv = inventory(idx, findings, probes)
    for w in (container_surface or {}).get("workloads") or []:
        if isinstance(w, dict):
            inv["workloads"].append({"workload": str(w.get("workload"))[:160], "kind": w.get("kind"),
                                     "where": f"{w.get('file')}:{w.get('line')}", "exposure": w.get("exposure"),
                                     "egress": w.get("egress"), "cloud_identity": w.get("cloud_identity"),
                                     "blast_radius": w.get("blast_radius"), "non_root": w.get("non_root"),
                                     "source": "container-hardening"})
    return {"schema": SCHEMA, "repo": Path(repo).resolve().name, "version": S.VERSION,
            "findings": out_f, "chains": chains, "not_in_use": idx.not_in_use, "joins": joins, **inv}


def to_md(doc: dict) -> str:
    L = [f"# pq-migrate surface: {doc['repo']}", "",
         f"{len(doc['chains'])} open chain(s), {len(doc['endpoints'])} endpoint(s), {len(doc['clients'])} client "
         f"runtime(s), {len(doc['workloads'])} workload(s), {len(doc['stores'])} secret store(s).", ""]
    for c in doc["chains"]:
        L += [f"## {c['priority']} {c['kind']}: {S.esc(c['name'])} ({c['exposure']})", ""]
        for h in c["hops"]:
            parts = [f"{s['rule']} `{s['where']}`" for s in h["client"] + h["server"]]
            far = h.get("far_side")
            L.append(f"- **{h['hop']}**: {h['status']}" + (f": {', '.join(parts)}" if parts else "") +
                     (f" (wire: {far['host']} {far['status']}{', owner vendor' if far.get('owner') == 'vendor' else ''})"
                      if far else ""))
        L += ["", f"Fix first: {S.esc(c['break_first_why'])}", ""]
    if doc["not_in_use"]:
        L += ["## Not in use", ""] + [f"- {x['technology']}: {S.esc(x['why'])} (`{x['where']}`)"
                                      for x in doc["not_in_use"]]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--scan", help="scan.py JSONL (default: scan the repo now)")
    ap.add_argument("--probe", help="probe.py JSONL")
    ap.add_argument("--cnsa", action="store_true", help="the user sells to National Security Systems (CNSA 2.0)")
    ap.add_argument("--container-surface", help="container-hardening surface.json for the same repo")
    ap.add_argument("--web-surface", help="web-app-hardening surface.json for the same repo")
    ap.add_argument("--llm-surface", help="llm-app-hardening surface.json for the same repo")
    ap.add_argument("--format", choices=["json", "md"], default="json")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    findings = pq_ci.load_jsonl(a.scan) if a.scan else None
    probes = pq_ci.load_jsonl(a.probe) if a.probe else []
    warn: list[str] = []
    name = Path(a.repo).resolve().name
    cs = load_join(a.container_surface, "container-hardening", name, warn)
    ws = load_join(a.web_surface, "web-app-hardening", name, warn)
    ls = load_join(a.llm_surface, "llm-app-hardening", name, warn)
    for w in warn:
        print(f"warn: {w}", file=sys.stderr)
    doc = posture(a.repo, findings, probes, cnsa=a.cnsa, container_surface=cs, web_surface=ws, llm_surface=ls)
    text = json.dumps(doc, indent=2) + "\n" if a.format == "json" else to_md(doc)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out}: {len(doc['chains'])} chain(s)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
