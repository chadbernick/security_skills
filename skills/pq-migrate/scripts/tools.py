#!/usr/bin/env python3
"""pq-migrate tools: vet the local binaries the checks run (openssl, ssh, curl, age, sops, kubectl, docker), and
Trivy even though this skill never runs it. Standard library only.

For each tool it reports where it is, which channel it came from, its version, and what that version means for
post-quantum work (a cited fact from pq_facts.json). A tool is asked for its version only when it came from a
channel you already trust: the operating system's own paths, Homebrew's homebrew/core, or a binary you verified and
pinned with --trust. An unmanaged binary is located but never run.

Problems that stop a tool from being used:
  * a third-party Homebrew formula with the same name (it could shadow the real one);
  * a known-compromised version (KNOWN_BAD): Trivy 0.69.4 shipped a credential stealer (GHSA-69fq-xp46-6x23), and a
    compromised scanner on the machine is a STOP whatever else you run;
  * with --osv (online, opt-in), an OSV advisory marking the version malicious.

Usage
  tools.py doctor [--json] [--trust PATH] [--osv]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_rules as R  # noqa: E402

CACHE = Path(os.environ.get("PQM_CACHE") or Path.home() / ".cache" / "pq-migrate")
STATE = CACHE / "tools.json"
SYSTEM_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/libexec")
TOOLS = {
    "openssl": {"args": ["version"], "formula": "openssl@3", "osv": None, "fact": "openssl.pq_min",
                "why": "runs the wire probes (needs OpenSSL 3.5+; LibreSSL can't run them)"},
    "ssh": {"args": ["-V"], "formula": "openssh", "osv": None, "fact": "openssh.mlkem_min",
            "why": "SSH key exchange probe (mlkem768x25519-sha256 needs OpenSSH 9.9+)"},
    "curl": {"args": ["--version"], "formula": "curl", "osv": None, "fact": "curl.classical_backends",
             "why": "the client check names its TLS backend; LibreSSL or GnuTLS builds are classical"},
    "age": {"args": ["--version"], "formula": "age", "osv": ("Go", "filippo.io/age"), "fact": "age.pq_min",
            "why": "post-quantum recipients (age1pq1) need age 1.3.0+"},
    "sops": {"args": ["--version"], "formula": "sops", "osv": ("Go", "github.com/getsops/sops/v3"),
             "fact": "sops.pq_min", "why": "post-quantum age recipients need SOPS 3.12.0+"},
    "kubectl": {"args": ["version", "--client", "-o", "json"], "formula": "kubernetes-cli", "osv": None,
                "fact": "kubectl.pq_min", "why": "kubectl offers the hybrid from v1.33"},
    "docker": {"args": ["--version"], "formula": "docker", "osv": None, "fact": "docker.cli_classical",
               "why": "the Docker CLI through 29.10.1 is classical"},
    "trivy": {"args": ["--version"], "formula": "trivy", "osv": ("Go", "github.com/aquasecurity/trivy"),
              "fact": None, "why": "vetted only (this skill never runs it as a scanner): a compromised Trivy on this machine is a STOP",
              "vet_only": True},
}
KNOWN_BAD: dict[str, dict[str, str]] = {
    "trivy": {"0.69.4": "GHSA-69fq-xp46-6x23, the March 2026 release-channel compromise (credential stealer)"},
}
BREW_ENV = {"HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1"}


def _run(argv, timeout=30):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env={**os.environ, **BREW_ENV, "LC_ALL": "C"})
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(d: dict):
    CACHE.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(d, indent=2))


def sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_BREW: dict = {}


def brew_info(formula: str) -> dict | None:
    b = shutil.which("brew")
    if not b:
        return None
    if formula not in _BREW:
        code, out = _run([b, "info", "--json=v2", "--formula", formula], 60)
        info = None
        if code == 0:
            try:
                f = json.loads(out[out.index("{"):])["formulae"][0]
                inst = f.get("installed") or []
                info = {"tap": f.get("tap"), "installed": inst[-1]["version"] if inst else None,
                        "prefix": _run([b, "--prefix"], 10)[1].strip()}
            except (ValueError, KeyError, IndexError):
                info = None
        _BREW[formula] = info
    return _BREW[formula]


def shadowing(name: str) -> list[str]:
    b = shutil.which("brew")
    if not b:
        return []
    code, out = _run([b, "list", "--formula", "--full-name"], 30)
    return [x for x in out.split() if x.endswith("/" + name) and not x.startswith("homebrew/")] if code == 0 else []


def parse_version(name: str, out: str) -> str | None:
    if name == "kubectl":
        m = re.search(r'"gitVersion"\s*:\s*"v?(\d+\.\d+\.\d+)', out)
    elif name == "ssh":
        m = re.search(r"OpenSSH_(\d+\.\d+)(?:p\d+)?", out)
    elif name == "openssl":
        m = re.search(r"(?:OpenSSL|LibreSSL)\s+(\d+\.\d+\.\d+)", out)
    else:
        m = re.search(r"v?(\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def pq_ready(name: str, version: str | None, out: str) -> tuple[bool | None, str]:
    """(ready, why) from the cited fact; None when the version doesn't decide it."""
    if not version:
        return None, "version unknown"
    v = R.vtuple(version)
    if version.startswith("LibreSSL"):
        return False, "LibreSSL: can't run the hybrid probes (use Homebrew openssl@3 by its own path)"
    if name == "openssl":
        if "LibreSSL" in out:
            return False, "LibreSSL: can't run the hybrid probes (use Homebrew openssl@3 by its own path)"
        return (v >= R.vtuple(R.fact("openssl.pq_min")),
                f"OpenSSL {version} (3.5+ needed: cookbook/openssl.md)")
    if name == "ssh":
        return v >= R.vtuple(R.fact("openssh.mlkem_min")), f"OpenSSH {version} (9.9+ for mlkem768x25519-sha256)"
    if name == "curl":
        first = out.splitlines()[0] if out else ""
        classical = bool(re.search(r"LibreSSL|GnuTLS|SecureTransport", first))
        m = re.search(r"OpenSSL/(\d+\.\d+\.\d+)", first)
        if m:
            return R.vtuple(m.group(1)) >= (3, 5, 0), f"curl on OpenSSL {m.group(1)}"
        return (False if classical else None), "curl's TLS backend: " + (re.findall(r"\b(LibreSSL|GnuTLS|"
                                                                                   r"SecureTransport|BoringSSL|"
                                                                                   r"wolfSSL|rustls)\S*", first)
                                                                        or ["unknown"])[0]
    if name == "docker":
        return v > R.vtuple(R.fact("docker.cli_classical")), f"Docker CLI {version} (classical through 29.10.1)"
    fk = TOOLS[name].get("fact")
    if not fk:
        return None, ""
    return v >= R.vtuple(R.fact(fk)), f"{name} {version} ({R.fact(fk)}+ needed)"


def osv_malicious(name: str, version: str) -> list[str]:
    eco, pkg = TOOLS[name]["osv"]
    body = json.dumps({"package": {"ecosystem": eco, "name": pkg}, "version": version}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                 headers={"Content-Type": "application/json", "User-Agent": "pq-migrate"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return sorted(v["id"] for v in json.loads(r.read()).get("vulns", []))


def vet(name: str, state: dict | None = None, osv: bool = False, which=shutil.which) -> dict:
    """Whether `name` may be used. A binary outside a trusted channel is located, never run."""
    state = state if state is not None else load_state()
    path = which(name)
    if name == "openssl":  # the one probe.py would pick: Homebrew's openssl@3 before the one on PATH
        import probe
        path = next((c for c in probe.OPENSSL_CANDIDATES if os.path.exists(c)), path)
    r = {"tool": name, "path": path, "version": None, "channel": None, "ok": False, "problems": [], "notes": [],
         "pq_ready": None}
    if not path:
        r["problems"].append("not installed")
        return r
    real = os.path.realpath(path)
    cellar = re.search(r"/Cellar/([^/]+)/", real)  # the formula that really owns it (openssl@4 vs openssl@3)
    bi = brew_info(cellar.group(1) if cellar else TOOLS[name]["formula"])
    prefix = os.path.realpath((bi or {}).get("prefix") or "/nonexistent")
    run_it = False
    if bi and bi.get("installed") and real.startswith(prefix + os.sep):
        r["channel"] = f"homebrew ({bi.get('tap')})"
        run_it = True
        if bi.get("tap") != "homebrew/core":
            r["problems"].append(f"installed from tap {bi.get('tap')}, not homebrew/core")
    elif real.startswith(tuple(d + os.sep for d in SYSTEM_DIRS)) or os.path.dirname(real) in SYSTEM_DIRS:
        r["channel"] = "operating system"
        run_it = True
    else:
        pinned = (state.get("trusted") or {}).get(real)
        if pinned and pinned.get("sha256") == sha256(real):
            r["channel"] = "pinned by tools.py doctor --trust"
            run_it = True
        else:
            r["channel"] = "unmanaged"
            r["problems"].append("not from a trusted channel, so it wasn't run: install it from homebrew/core or "
                                 f"the OS package manager, or verify it and pin it with `tools.py doctor --trust "
                                 f"{real}`" + (" (its SHA-256 changed since it was pinned)" if pinned else ""))
    for sh in shadowing(TOOLS[name]["formula"]):
        r["problems"].append(f"a third-party formula with the same name is installed: {sh}")
    out = ""
    if run_it:
        code, out = _run([real, *TOOLS[name]["args"]])
        r["version"] = parse_version(name, out)
        if name == "openssl" and "LibreSSL" in out:
            r["version"] = f"LibreSSL {r['version']}"
        r["version_line"] = R.redact((out.strip().splitlines() or [""])[0])[:120]
    bad = KNOWN_BAD.get(name, {}).get(str(r["version"] or ""))
    if bad:
        r["problems"].insert(0, f"KNOWN COMPROMISED VERSION {r['version']}: {bad}. Don't run it")
        r["compromised"] = True
    if osv and r["version"] and TOOLS[name].get("osv"):
        try:
            adv = osv_malicious(name, r["version"])
        except Exception as e:  # network or API trouble: say so, don't block
            r["notes"].append(f"OSV check failed ({type(e).__name__})")
            adv = []
        mal = [a for a in adv if a.startswith("MAL-")]
        if mal:
            r["problems"].insert(0, f"OSV lists {name} {r['version']} as malicious: {', '.join(mal)}")
            r["compromised"] = True
        elif adv:
            r["notes"].append(f"OSV advisories against {name} {r['version']}: {', '.join(adv[:6])}; upgrade it")
    if not TOOLS[name].get("vet_only"):
        r["pq_ready"], why = pq_ready(name, r["version"], out)
        if why:
            r["notes"].append(why)
    r["ok"] = not r["problems"]
    return r


def doctor(as_json=False, trust=None, osv=False) -> int:
    state = load_state()
    if trust:
        real = os.path.realpath(trust)
        if Path(real).name not in TOOLS or not Path(real).is_file():
            raise SystemExit(f"error: {trust} isn't one of {', '.join(TOOLS)}")
        state.setdefault("trusted", {})[real] = {"sha256": sha256(real), "at": dt.date.today().isoformat()}
        save_state(state)
        print(f"pinned {real} (sha256 {state['trusted'][real]['sha256'][:16]}…). Only do this for a binary you "
              "verified against the vendor's signature.", file=sys.stderr)
    res = [vet(n, state, osv) for n in TOOLS]
    worst = max((3 if v.get("compromised") else 1 if v["path"] and not v["ok"] else 0) for v in res)
    if as_json:
        print(json.dumps({"tools": res, "result": {0: "ok", 1: "some tools can't be used", 3: "STOP"}[worst]},
                         indent=2))
        return {0: 0, 1: 0, 3: 3}[worst]
    lines = [f"pq-migrate tools doctor ({'OSV check online' if osv else 'offline'})", ""]
    for v in res:
        meta = TOOLS[v["tool"]]
        if not v["path"]:
            if not meta.get("vet_only"):
                lines.append(f"  --  {v['tool']}: not installed. {meta['why']}")
            continue
        mark = "STOP" if v.get("compromised") else ("ok " if v["ok"] else "BAD")
        ready = {True: "post-quantum ready", False: "NOT post-quantum ready", None: ""}[v["pq_ready"]]
        lines.append(f"  {mark} {v['tool']} {v['version'] or '?'} via {v['channel']}" + (f": {ready}" if ready else "")
                     + f". {meta['why']}")
        lines += [f"       ! {p}" for p in v["problems"]] + [f"       · {x}" for x in v["notes"]]
    lines += ["", {0: "Result: OK", 1: "Result: some tools can't be used (see !)",
                   3: "Result: STOP, a compromised tool is installed: remove it and treat this machine's credentials "
                      "as exposed"}[worst]]
    print("\n".join(lines))
    return {0: 0, 1: 0, 3: 3}[worst]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor", help="vet the local tools the checks use, and Trivy")
    d.add_argument("--json", action="store_true")
    d.add_argument("--trust", metavar="PATH", help="pin a verified binary by SHA-256")
    d.add_argument("--osv", action="store_true", help="also ask OSV.dev about each tool's version (network)")
    a = ap.parse_args(argv)
    return doctor(a.json, a.trust, a.osv)


if __name__ == "__main__":
    sys.exit(main())
