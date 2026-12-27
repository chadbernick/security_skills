#!/usr/bin/env python3
"""pq-migrate probe: what a host negotiates on the wire, what this machine's tools can do, and what a client sends.

Three separate modes, so it is always clear what touches the network:

  --local         local only. Which openssl is usable (OpenSSL 3.5+, 4.x, LibreSSL), the SSH client's key exchange
                  support and effective order (ssh -Q kex, ssh -G), Node's and Python's TLS library. No connection.
  --client-check  loopback only. Listens on 127.0.0.1, points a client (node, python3, curl, openssl, or your own
                  command) at it, reads the ClientHello and closes. Says whether the first key share is the hybrid.
                  Replaces the tls.peet.ws check and works air-gapped.
  --probe         network. The three-probe TLS check from cookbook/openssl.md (control, hybrid only, hybrid plus
                  X25519, and the SecP256r1MLKEM768 / SecP384r1MLKEM1024 variant when the hybrid is refused), its
                  STARTTLS (postgres, mysql, smtp, imap) and QUIC variants, and the SSH key exchange check. It prints
                  every target before connecting. Without --probe nothing is contacted: the targets are listed with
                  the commands that would run, and each comes out `unknown`.

Safety
  - Hosts named with --host are the user's. Hosts read from a file (--targets, e.g. endpoints scan.py found in a
    repo) are repo text: a hostile pull request can plant an attacker domain or an internal address to get a
    connection or a DNS lookup out of you. They need --allow-repo-hosts, or a yes at the terminal.
  - A name is resolved once and the probe connects to that address (with SNI set to the name), so DNS can't swap
    in another address between the check and the connection. Loopback, link-local, private (RFC 1918, ULA, CGNAT)
    and other non-public addresses are refused unless --allow-private. Cloud metadata addresses are always refused.
  - SSH probes use no config file (-F /dev/null), no agent, no keys and an empty known_hosts, so the client stops
    at host-key verification, after key exchange and before any authentication.
  - A missing line, a timeout, a reset or a local tool error is always `unknown`, never `classical`. `vendor` needs
    an explicit refusal of the hybrid-only offer (refusal_proof).

Output: one JSON line per target (probe.jsonl), merged by report.py with scan.jsonl and triage.jsonl.

Usage
  probe.py --local [--out F]
  probe.py --client-check node|python3|curl|openssl [--client-argv JSON] [--out F]
  probe.py --host H[:PORT] ... [--targets F.jsonl --allow-repo-hosts] [--protocol P] [--probe] [--allow-private]
           [--owner you|vendor] [--quic] [--timeout S] [--openssl PATH] [--out F]
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

VERSION = "0.1.0"
HYBRID = "X25519MLKEM768"
PROTOCOLS = ("tls", "starttls-postgres", "starttls-mysql", "starttls-smtp", "starttls-imap", "quic", "ssh")
DEFAULT_PORT = {"tls": 443, "starttls-postgres": 5432, "starttls-mysql": 3306, "starttls-smtp": 587,
                "starttls-imap": 143, "quic": 443, "ssh": 22}
GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x6399: "X25519Kyber768Draft00",
          0x001D: "X25519", 0x001E: "X448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
          0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096"}
PQ_GROUP = re.compile(r"(?i)mlkem")
PQ_KEX = re.compile(r"^(mlkem|sntrup)")
METADATA = {ipaddress.ip_address(a) for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200",
                                             "fd00:ec2::254")}
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                     r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
OPENSSL_CANDIDATES = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                      "/home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl",
                      "/usr/local/bin/openssl")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def say(msg: str):
    print(f"probe: {msg}", file=sys.stderr)


# ============================================================ running tools

@dataclass
class Out:
    rc: int | None
    text: str
    timed_out: bool = False
    error: str | None = None


def run(argv: list[str], timeout: float, env: dict | None = None) -> Out:
    """Run a tool with stdin closed and a hard timeout. Never raises."""
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           env=env if env is not None else tool_env())
        return Out(p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace"))
    except subprocess.TimeoutExpired as e:
        return Out(None, ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace"), timed_out=True)
    except OSError as e:
        return Out(None, "", error=f"{type(e).__name__}: {e}")


def tool_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSLKEYLOGFILE")}
    env["LC_ALL"] = "C"
    return env


# ============================================================ openssl

def openssl_info(path: str, runner=None) -> dict:
    runner = runner or run
    o = runner([path, "version"], 10)
    line = (o.text.strip().splitlines() or [""])[0]
    info = {"path": path, "version_line": line[:120], "flavor": "unknown", "version": None, "capable": False}
    m = re.match(r"(OpenSSL|LibreSSL|BoringSSL)\s+(\d+)\.(\d+)\.(\d+)", line)
    if m:
        info["flavor"] = m.group(1).lower()
        info["version"] = ".".join(m.group(2, 3, 4))
        v = tuple(int(x) for x in m.group(2, 3, 4))
        info["capable"] = m.group(1) == "OpenSSL" and v >= (3, 5, 0)
        info["refusal_marker"] = "NID: 0" if v >= (4, 0, 0) else "<NULL>"
    if o.timed_out or o.error:
        info["error"] = o.error or "timed out"
    return info


def find_openssl(explicit: str | None = None, runner=None, exists=os.path.exists, which=shutil.which) -> dict | None:
    """The first OpenSSL 3.5+ among: --openssl, $PQM_OPENSSL, Homebrew's openssl@3, then the openssl on PATH.
    Each is called by its own path; nothing is added to PATH or shadows the system tool. Returns the best one
    found (capable or not), or None when there is no openssl at all."""
    runner = runner or run
    cands = [c for c in (explicit, os.environ.get("PQM_OPENSSL")) if c] + list(OPENSSL_CANDIDATES)
    w = which("openssl")
    if w:
        cands.append(w)
    first = None
    seen = set()
    for c in cands:
        if c in seen or not exists(c):
            continue
        seen.add(c)
        info = openssl_info(c, runner)
        if info["capable"]:
            return info
        first = first or info
        if explicit and c == explicit:
            return info  # the user picked it; report on it rather than silently using another
    return first


# ============================================================ parsing s_client output

def _group(name: str | None) -> str | None:
    if not name:
        return None
    name = name.strip().split(",")[0].strip()
    return None if name in ("<NULL>", "NID:", "") else name


def parse_sclient(text: str) -> dict:
    r = {"version": None, "none": False, "group": None, "temp_key": None, "refused": False, "reset": False,
         "established": "CONNECTION ESTABLISHED" in text, "local_error": None, "lines": []}
    m = re.search(r"^New, (TLSv1(?:\.[0-3])?|SSLv3|\(NONE\)), Cipher is (\S+)", text, re.M)
    if m:
        r["none"] = m.group(1) == "(NONE)"
        r["version"] = None if r["none"] else m.group(1)
        r["lines"].append(m.group(0))
    m = re.search(r"^Protocol version: (TLSv1(?:\.[0-3])?)", text, re.M)  # -brief
    if m and not r["version"]:
        r["version"] = m.group(1)
    m = re.search(r"Negotiated TLS1\.3 group(?: NID)?:\s*(\S+)", text)
    if m:
        r["lines"].append(m.group(0))
        g = m.group(1)
        if g in ("<NULL>", "0"):
            r["refused"] = True
        else:
            r["group"] = _group(g)
    m = re.search(r"(?:Peer|Server) Temp Key:\s*([^\n]+)", text)
    if m:
        r["temp_key"] = _group(m.group(1))
        r["lines"].append(m.group(0).strip())
    if re.search(r"alert handshake failure|alert protocol version|no protocols available|"
                 r"alert insufficient security|alert illegal parameter", text, re.I):
        r["refused"] = True
        r["lines"].append("handshake alert")
    if re.search(r"Connection reset|errno=(54|104)|ECONNRESET|unexpected eof|BrokenPipe|errno=32", text, re.I):
        r["reset"] = True
    m = re.search(r"(Call to SSL_CONF_cmd\(-groups[^\n]*|Error (?:with command|setting)[^\n]*|"
                  r"[Uu]nknown option[^\n]*|unknown group[^\n]*|Invalid groups[^\n]*)", text)
    if m:
        r["local_error"] = m.group(0)[:120]
    return r


def classify_tls(control: Out, hybrid: Out, mixed: Out, secp: Out | None = None) -> dict:
    """Status from the three probes, following cookbook/openssl.md#check. Anything inconclusive is unknown."""
    c, h, x = parse_sclient(control.text), parse_sclient(hybrid.text), parse_sclient(mixed.text)
    s = parse_sclient(secp.text) if secp is not None else None
    rec = {"control_ok": bool(c["version"]) and not control.timed_out, "tls_version": c["version"],
           "hybrid_only": h["group"] or ("refused" if h["refused"] else
                                         ("timeout" if hybrid.timed_out else ("reset" if h["reset"] else None))),
           "mixed": x["group"] or x["temp_key"], "secp_hybrid": None, "refusal_proof": False,
           "evidence": [], "status": "unknown"}
    rec["evidence"] = [f"control: {'; '.join(c['lines']) or 'no handshake'}",
                       f"hybrid only: {'; '.join(h['lines']) or ('timeout' if hybrid.timed_out else 'no group line')}",
                       f"hybrid+X25519: {'; '.join(x['lines']) or ('timeout' if mixed.timed_out else 'no group line')}"]
    if s is not None:
        rec["secp_hybrid"] = s["group"] or ("refused" if s["refused"] else None)
        rec["evidence"].append(f"SecP hybrids: {'; '.join(s['lines']) or 'no group line'}")
    for o, p in ((control, c), (hybrid, h), (mixed, x)):
        if p["local_error"] or o.error:
            rec["blocked_by"] = f"local openssl error: {p['local_error'] or o.error}"
            return rec
    if control.timed_out or not c["version"]:
        rec["blocked_by"] = ("control timed out" if control.timed_out else
                             "control failed: the host refused every handshake" if c["none"] else
                             "control failed: no handshake (DNS, timeout, blocked port or reset)")
        return rec
    normal = x["group"] or x["temp_key"]
    if c["version"] != "TLSv1.3" and not h["group"] and not x["group"]:
        rec.update(status="classical", tls12_only=True, refusal_proof=h["refused"],
                   problem=f"{c['version']} only", solution="TLS 1.3 with X25519MLKEM768")
        return rec
    if h["group"] == HYBRID and x["group"] == HYBRID:
        rec["status"] = "pq"
        return rec
    if normal and not PQ_GROUP.search(normal):
        rec.update(status="classical", refusal_proof=h["refused"] and not h["group"], problem=normal,
                   solution=HYBRID)
        if h["group"] == HYBRID:
            rec["note"] = "the server supports the hybrid but picks a classical group when X25519 is also offered"
        return rec
    if h["refused"] and not h["group"] and (c["group"] and not PQ_GROUP.search(c["group"])):
        rec.update(status="classical", refusal_proof=True, problem=c["group"], solution=HYBRID)
        return rec
    rec["blocked_by"] = ("hybrid-only probe " + (rec["hybrid_only"] or "printed no group line")
                         if h["group"] != HYBRID else "the hybrid+X25519 probe printed no group line")
    return rec


def classify_quic(o: Out) -> dict:
    p = parse_sclient(o.text)
    if p["local_error"] or o.error:
        return {"status": "unknown", "blocked_by": f"local openssl error: {p['local_error'] or o.error}"}
    if p["established"]:
        return {"status": "pq", "evidence": ["QUIC: CONNECTION ESTABLISHED offering only X25519MLKEM768"],
                "hybrid_only": HYBRID}
    return {"status": "unknown", "blocked_by": "the QUIC handshake didn't complete; an error alone is inconclusive",
            "evidence": ["QUIC: no connection"]}


def tls_commands(openssl: str, host: str, addr: str, port: int, protocol: str) -> list[tuple[str, list[str]]]:
    target = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
    base = [openssl, "s_client", "-connect", target, "-servername", host]
    if protocol.startswith("starttls-"):
        base += ["-starttls", protocol.split("-", 1)[1]]
    if protocol == "quic":
        return [("quic", [openssl, "s_client", "-quic", "-alpn", "h3", "-connect", target, "-servername", host,
                          "-groups", HYBRID, "-brief"])]
    return [("control", base),
            ("hybrid", base + ["-tls1_3", "-groups", HYBRID]),
            ("mixed", base + ["-tls1_3", "-groups", f"{HYBRID}:X25519"]),
            ("secp", base + ["-tls1_3", "-groups", "SecP256r1MLKEM768:SecP384r1MLKEM1024"])]


def probe_tls(openssl: str, host: str, addr: str, port: int, protocol: str, timeout: float, runner=None) -> dict:
    runner = runner or run
    cmds = dict(tls_commands(openssl, host, addr, port, protocol))
    if protocol == "quic":
        return classify_quic(runner(cmds["quic"], timeout))
    outs = {k: runner(cmds[k], timeout) for k in ("control", "hybrid", "mixed")}
    secp = None
    if parse_sclient(outs["hybrid"].text)["refused"]:
        secp = runner(cmds["secp"], timeout)
    return classify_tls(outs["control"], outs["hybrid"], outs["mixed"], secp)


# ============================================================ ssh

SSH_SAFE = ["-F", "/dev/null", "-v", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "UpdateHostKeys=no"]


def ssh_commands(ssh: str, host: str, addr: str, port: int, timeout: float) -> dict:
    tail = ["-o", f"ConnectTimeout={int(max(1, timeout - 1))}", "-o", f"HostKeyAlias={host}", "-p", str(port),
            "-l", "pq-migrate-probe", addr, "exit"]
    return {"pq_only": [ssh, *SSH_SAFE, "-o", "KexAlgorithms=mlkem768x25519-sha256", *tail],
            "default": [ssh, *SSH_SAFE, *tail]}


def parse_ssh(text: str) -> dict:
    r = {"kex": None, "refused": False, "their_offer": [], "local_error": None}
    m = re.search(r"kex: algorithm: (\S+)", text)
    if m:
        r["kex"] = m.group(1)
    m = re.search(r"no matching key exchange method found\.\s*Their offer:\s*(\S+)", text)
    if m:
        r["refused"] = True
        r["their_offer"] = m.group(1).split(",")
    m = re.search(r"(Bad SSH2 KexAlgorithms[^\n]*|[Uu]nsupported KEX[^\n]*|command-line line \d+: [^\n]*)", text)
    if m:
        r["local_error"] = m.group(0)[:120]
    return r


def _offer(p: dict) -> str:
    return "refused, server offers " + ",".join(p["their_offer"][:4]) if p["refused"] else "no kex line"


def classify_ssh(pq_only: Out, default: Out) -> dict:
    a, b = parse_ssh(pq_only.text), parse_ssh(default.text)
    rec = {"status": "unknown", "kex_pq_only": a["kex"] or ("refused" if a["refused"] else None),
           "kex_default": b["kex"], "refusal_proof": False,
           "evidence": [f"pq-only offer: {a['kex'] or _offer(a)}", f"default offer: {b['kex'] or 'no kex line'}"]}
    if b["local_error"] or default.error:
        rec["blocked_by"] = f"local ssh error: {b['local_error'] or default.error}"
        return rec
    if b["kex"] and PQ_KEX.match(b["kex"]):
        rec["status"] = "pq"
        return rec
    if b["kex"]:
        server_pq = bool(a["kex"]) or any(PQ_KEX.match(x) for x in a["their_offer"])
        rec.update(status="classical", problem=b["kex"], solution="mlkem768x25519-sha256",
                   refusal_proof=a["refused"] and not any(PQ_KEX.match(x) for x in a["their_offer"]))
        if server_pq:
            rec["note"] = "the server offers post-quantum key exchange; this client's default order picks classical"
        if a["local_error"]:
            rec["note"] = "this ssh is older than 9.9 (no mlkem768x25519-sha256); upgrade the client"
        return rec
    rec["blocked_by"] = "no key exchange line (unreachable, timeout or not an SSH server)"
    return rec


def probe_ssh(ssh: str, host: str, addr: str, port: int, timeout: float, runner=None) -> dict:
    runner = runner or run
    c = ssh_commands(ssh, host, addr, port, timeout)
    return classify_ssh(runner(c["pq_only"], timeout), runner(c["default"], timeout))


# ============================================================ targets and the address guard

def parse_target(s: str, protocol: str) -> tuple[str, int]:
    s = s.strip()
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d+))?", s) or re.fullmatch(r"([^:\s]+)(?::(\d+))?", s)
    if not m:
        try:
            ipaddress.IPv6Address(s)
            return s, DEFAULT_PORT[protocol]
        except ValueError:
            raise ValueError(f"not a host[:port]: {s!r}")
    host, port = m.group(1), int(m.group(2) or DEFAULT_PORT[protocol])
    if not 0 < port < 65536:
        raise ValueError(f"bad port in {s!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host.startswith("-") or not HOST_RE.match(host):
            raise ValueError(f"not a host name: {s!r}")
    return host, port


def address_problem(addr: str, allow_private: bool) -> str | None:
    ip = ipaddress.ip_address(addr)
    if ip in METADATA or (ip.version == 6 and ip.ipv4_mapped in METADATA):
        return f"{addr} is a cloud metadata address; never probed"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_global:
        return None
    if allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local or ip in
                          ipaddress.ip_network("100.64.0.0/10")):
        return None
    kind = ("loopback" if ip.is_loopback else "link-local" if ip.is_link_local else "multicast" if ip.is_multicast
            else "unspecified" if ip.is_unspecified else "private" if ip.is_private else "non-public")
    return f"{addr} is a {kind} address; pass --allow-private to probe your own internal hosts"


def resolve(host: str, port: int, allow_private: bool, getaddrinfo=socket.getaddrinfo) -> tuple[str | None, str | None]:
    """(address to connect to, problem). Every address the name resolves to must pass, so a name that also
    points at an internal address is refused rather than raced."""
    try:
        ipaddress.ip_address(host)
        return (None, p) if (p := address_problem(host, allow_private)) else (host, None)
    except ValueError:
        pass
    try:
        infos = getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        return None, f"DNS lookup failed: {type(e).__name__}"
    addrs = list(dict.fromkeys(i[4][0] for i in infos))
    if not addrs:
        return None, "DNS returned no address"
    for a in addrs:
        p = address_problem(a.split("%")[0], allow_private)
        if p:
            return None, f"{host} resolves to {p}"
    return addrs[0], None


# ============================================================ local checks

def local_checks(runner=None, which=shutil.which) -> list[dict]:
    runner = runner or run
    out = []
    o = find_openssl(runner=runner, which=which)
    if o:
        rec = {"kind": "local", "item": "openssl", "path": o["path"], "tool_version": o["version_line"],
               "status": "pq" if o["capable"] else "classical", "probed_at": now()}
        if o["flavor"] == "libressl":
            rec["note"] = "LibreSSL can't run the hybrid probes; install openssl@3 and pass --openssl"
        out.append(rec)
    else:
        out.append({"kind": "local", "item": "openssl", "status": "unknown", "blocked_by": "no openssl found",
                    "probed_at": now()})
    ssh = which("ssh")
    if ssh:
        v = runner([ssh, "-V"], 10).text.strip().splitlines()
        q = runner([ssh, "-Q", "kex"], 10).text
        g = runner([ssh, "-G", "pq-migrate.invalid"], 10).text
        first = next((ln.split()[1].split(",")[0] for ln in g.splitlines() if ln.lower().startswith("kexalgorithms ")),
                     None)
        supports = "mlkem768x25519-sha256" in q
        status = "unknown" if not first else ("pq" if PQ_KEX.match(first) else "classical")
        rec = {"kind": "local", "item": "ssh client", "path": ssh, "tool_version": (v or [""])[0][:80],
               "supports_mlkem": supports, "kex_first": first, "status": status, "probed_at": now()}
        if status == "classical":
            rec.update(problem=first, solution="^mlkem768x25519-sha256,sntrup761x25519-sha512",
                       note="the effective KexAlgorithms (after every Include) starts classical: see "
                            "cookbook/openssh.md#fix")
        out.append(rec)
    node = which("node")
    if node:
        o = runner([node, "-p", "process.versions.node + ' ' + process.versions.openssl"], 10)
        m = re.match(r"(\S+) (\d+\.\d+\.\d+)", o.text.strip())
        if m:
            cap = tuple(int(x) for x in m.group(2).split(".")) >= (3, 5, 0)
            out.append({"kind": "local", "item": "node", "path": node, "tool_version": f"node {m.group(1)}, "
                        f"bundled OpenSSL {m.group(2)}", "status": "pq" if cap else "classical", "probed_at": now(),
                        "note": "capable means the bundled OpenSSL is 3.5+; --client-check node proves the key share"})
    py = which("python3")
    if py:
        o = runner([py, "-I", "-c", "import ssl;print(ssl.OPENSSL_VERSION)"], 10)
        line = o.text.strip()
        m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", line)
        cap = bool(m) and tuple(int(x) for x in m.groups()) >= (3, 5, 0)
        out.append({"kind": "local", "item": "python3", "path": py, "tool_version": line[:80],
                    "status": "pq" if cap else ("classical" if line else "unknown"), "probed_at": now()})
    return out


# ============================================================ client check (loopback)

def parse_client_hello(data: bytes) -> dict | None:
    """{'key_shares': [...], 'supported_groups': [...]} from a TLS ClientHello record, or None."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32  # record(5) + handshake header(4), client_version, random
        sid = data[p]
        p += 1 + sid
        cs = int.from_bytes(data[p:p + 2], "big")
        p += 2 + cs
        comp = data[p]
        p += 1 + comp
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        shares, groups = [], []
        while p + 4 <= min(end, len(data)):
            et, el = int.from_bytes(data[p:p + 2], "big"), int.from_bytes(data[p + 2:p + 4], "big")
            body = data[p + 4:p + 4 + el]
            if et == 0x0033 and len(body) >= 2:
                q = 2
                while q + 4 <= len(body):
                    g, kl = int.from_bytes(body[q:q + 2], "big"), int.from_bytes(body[q + 2:q + 4], "big")
                    shares.append(GROUPS.get(g, f"0x{g:04x}"))
                    q += 4 + kl
            elif et == 0x000A and len(body) >= 2:
                for q in range(2, 2 + int.from_bytes(body[0:2], "big"), 2):
                    g = int.from_bytes(body[q:q + 2], "big")
                    groups.append(GROUPS.get(g, f"0x{g:04x}"))
            p += 4 + el
        return {"key_shares": shares, "supported_groups": groups}
    except (IndexError, ValueError):
        return None


def classify_client(hello: dict | None) -> dict:
    if not hello:
        return {"status": "unknown", "blocked_by": "no ClientHello reached the loopback listener"}
    ks, sg = hello["key_shares"], hello["supported_groups"]
    rec = {"key_shares": ks, "supported_groups": sg[:12], "evidence": [f"key shares: {' '.join(ks) or 'none'}"]}
    if ks and PQ_GROUP.search(ks[0]):
        rec["status"] = "pq"
    elif any(PQ_GROUP.search(g) for g in sg):
        rec.update(status="classical", problem=ks[0] if ks else "no key share", solution=HYBRID,
                   note="the client lists the hybrid but sends no key share for it: servers that don't ask for a "
                        "retry (most) get classical")
    else:
        rec.update(status="classical", problem=ks[0] if ks else (sg[0] if sg else "none"), solution=HYBRID)
    return rec


CLIENTS = {
    "node": lambda url: ["node", "-e", "fetch(process.argv[1]).catch(()=>{})", url],
    "python3": lambda url: ["python3", "-I", "-c", "import sys,urllib.request as u\ntry: u.urlopen(sys.argv[1], "
                            "timeout=5)\nexcept Exception: pass", url],
    "curl": lambda url: ["curl", "-s", "-o", "/dev/null", "--max-time", "5", url],
}


def client_check(client: str, argv_json: str | None, timeout: float, openssl: str | None = None) -> dict:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(timeout)
    port = srv.getsockname()[1]
    url = f"https://127.0.0.1:{port}/"
    got: dict = {}

    def accept():
        try:
            conn, _ = srv.accept()
            conn.settimeout(timeout)
            buf = b""
            while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
            got["data"] = buf
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    if argv_json:
        argv = [a.replace("{url}", url) for a in json.loads(argv_json)]
    elif client == "openssl":
        argv = [openssl or "openssl", "s_client", "-connect", f"127.0.0.1:{port}"]
    else:
        argv = CLIENTS[client](url)
    tool = shutil.which(argv[0]) or argv[0]
    o = run([tool, *argv[1:]], timeout)
    t.join(timeout)
    srv.close()
    rec = classify_client(parse_client_hello(got.get("data", b"")))
    rec.update(kind="client", item=client if not argv_json else Path(argv[0]).name, probed_at=now())
    if o.error:
        rec.update(status="unknown", blocked_by=f"couldn't run the client: {o.error}")
    return rec


def apply_owner(rec: dict, owner: str) -> dict:
    """Owner on a classical record. `vendor` sticks only with refusal_proof: the hybrid-only offer was explicitly
    refused, so no client setting can fix it. Otherwise the owner stays open and the record says why."""
    if rec.get("status") != "classical":
        return rec
    if owner == "vendor" and not rec.get("refusal_proof"):
        rec["owner_note"] = ("vendor needs an explicit refusal of the hybrid-only offer; none was seen, so the owner "
                             "is left open")
        return rec
    rec["owner"] = owner
    return rec


# ============================================================ main

def load_targets(path: str) -> list[dict]:
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        ep = d.get("endpoint") or (f"{d['host']}:{d['port']}" if d.get("host") and d.get("port") else d.get("host"))
        if ep:
            out.append({"target": ep, "protocol": d.get("protocol") or "tls", "from": d.get("file")})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--local", action="store_true", help="local checks only, no connection")
    ap.add_argument("--client-check", choices=["node", "python3", "curl", "openssl"],
                    help="loopback ClientHello check for a client runtime")
    ap.add_argument("--client-argv", help='your own client as a JSON argv with {url}, e.g. ["./app","--url","{url}"]')
    ap.add_argument("--host", action="append", default=[], help="a host you name: host[:port] (yours or a vendor's)")
    ap.add_argument("--targets", help="JSON lines with endpoint/host fields (e.g. scan.py output): repo text")
    ap.add_argument("--allow-repo-hosts", action="store_true", help="probe hosts read from --targets")
    ap.add_argument("--protocol", choices=PROTOCOLS, default="tls")
    ap.add_argument("--quic", action="store_true", help="also run the QUIC (HTTP/3) handshake for tls targets")
    ap.add_argument("--probe", action="store_true", help="connect to the targets (otherwise: list what would run)")
    ap.add_argument("--allow-private", action="store_true", help="allow loopback, link-local and private addresses")
    ap.add_argument("--owner", choices=["you", "vendor"], help="who controls the --host targets")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--openssl", help="the openssl to use (3.5+); default: Homebrew openssl@3, then PATH")
    ap.add_argument("--out")
    ap.add_argument("--version", action="version", version=f"pq-migrate probe {VERSION}")
    a = ap.parse_args(argv)
    recs: list[dict] = []
    if a.local:
        say("local checks only: openssl, ssh, node and python3 versions and settings on this machine; no connection")
        recs += local_checks()
    if a.client_check or a.client_argv:
        say("client check: loopback only (127.0.0.1); the client connects to a listener here, nothing leaves the "
            "machine")
        o = find_openssl(a.openssl) if (a.client_check == "openssl") else None
        recs.append(client_check(a.client_check or "custom", a.client_argv, a.timeout, o and o["path"]))
    targets = [{"target": h, "protocol": a.protocol, "source": "user"} for h in a.host]
    repo = [dict(t, source="repo") for t in load_targets(a.targets)] if a.targets else []
    if repo and a.probe and not a.allow_repo_hosts:
        say(f"{len(repo)} target(s) come from a file (repo text): " +
            ", ".join(sorted({t['target'] for t in repo})[:10]))
        if sys.stdin.isatty():
            ans = input("probe: connect to these repo-derived hosts? [y/N] ").strip().lower()
            if ans != "y":
                say("repo-derived hosts skipped")
                repo = []
        else:
            say("refused: pass --allow-repo-hosts to probe hosts read from a file (a pull request can plant them)")
            repo = []
    targets += repo
    if not (a.local or a.client_check or a.client_argv or targets):
        ap.error("nothing to do: give --local, --client-check, --host or --targets")
    openssl = None
    if targets:
        if any(t["protocol"] != "ssh" for t in targets):
            openssl = find_openssl(a.openssl)
        ssh = shutil.which("ssh")
        plan = []
        for t in targets:
            proto = t["protocol"] if t["protocol"] in PROTOCOLS else None
            rec = {"kind": "wire", "target": t["target"], "protocol": t["protocol"], "source": t["source"],
                   "status": "unknown", "owner": None, "probed_at": now()}
            if t.get("from"):
                rec["from"] = t["from"]
            if not proto:
                rec["blocked_by"] = f"{t['protocol']} has no TLS to probe (plaintext); see the scan finding"
                recs.append(rec)
                continue
            try:
                host, port = parse_target(t["target"], proto)
            except ValueError as e:
                rec["blocked_by"] = str(e)
                recs.append(rec)
                continue
            rec.update(host=host, port=port)
            plan.append((rec, host, port, proto))
        if not a.probe:
            for rec, host, port, proto in plan:
                tool = "ssh" if proto == "ssh" else (openssl["path"] if openssl else "openssl")
                cmds = ssh_commands(tool, host, host, port, a.timeout) if proto == "ssh" else \
                    dict(tls_commands(tool, host, host, port, proto))
                rec.update(probed=False, blocked_by="not probed: offline (rerun with --probe)",
                           would_run=[" ".join(c) for c in cmds.values()])
                recs.append(rec)
            say(f"offline: {len(plan)} target(s) listed with the commands that would run; nothing was contacted. "
                "Rerun with --probe to connect")
        else:
            say("network: about to connect from this machine to " + ", ".join(
                f"{h}:{p} ({pr}{', from a file' if r['source'] == 'repo' else ''})" for r, h, p, pr in plan) +
                ". TLS: up to four handshakes with openssl s_client, no application data. SSH: key exchange only, "
                "no config, keys or agent; it stops at host-key verification")
            for rec, host, port, proto in plan:
                addr, prob = resolve(host, port, a.allow_private)
                if prob:
                    rec["blocked_by"] = prob
                    recs.append(rec)
                    continue
                rec["address"] = addr
                if proto == "ssh":
                    if not ssh:
                        rec["blocked_by"] = "no ssh client on PATH"
                    else:
                        rec.update(probe_ssh(ssh, host, addr, port, a.timeout), tool_version=run([ssh, "-V"], 10)
                                   .text.strip()[:80], probed=True)
                elif not openssl or not openssl["capable"]:
                    rec["blocked_by"] = ("local openssl is " + (openssl["version_line"] if openssl else "missing") +
                                         ": the probes need OpenSSL 3.5+ (macOS /usr/bin/openssl is LibreSSL; "
                                         "brew install openssl@3)")
                else:
                    rec.update(probe_tls(openssl["path"], host, addr, port, proto, a.timeout),
                               tool_version=openssl["version_line"], probed=True)
                    if a.quic and proto == "tls":
                        q = probe_tls(openssl["path"], host, addr, port, "quic", a.timeout)
                        rec["quic"] = q["status"]
                if rec["source"] == "user" and a.owner:
                    apply_owner(rec, a.owner)
                recs.append(rec)
    text = "".join(json.dumps(r) + "\n" for r in recs)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        say(f"wrote {a.out} ({len(recs)} record(s))")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
