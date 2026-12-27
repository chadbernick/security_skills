#!/usr/bin/env python3
"""sec-lab pipeline: run every scanning skill across a portfolio company's repos, merge the findings into one
prioritized queue, and watch for CISA KEV escalations against what was already found.

This is the orchestration layer over the skills, not a new scanner. It imports and calls:
  skills/cve-triage/scripts/triage.py           dependency CVEs, ranked by KEV + EPSS + CVSS
  skills/llm-app-hardening/scripts/scan.py      LLM/agent app weaknesses (OWASP LLM Top 10)
  skills/container-hardening/scripts/scan.py    Dockerfile / Compose weaknesses
  skills/web-app-hardening/scripts/scan.py      web app weaknesses (OWASP Top 10)
Each scanner already self-selects the files it applies to (lockfiles, Dockerfiles, LLM-marker source, web source),
so "routing to the right skill" happens by content, automatically: every scanner runs against every repo and
contributes only what it finds. Read-only on the repos throughout; every subcommand only reads source and CVE
feeds, and writes only the report path the caller gives and pipeline/state/<company>/ (the scan snapshots, the cve
cache, and `scan`'s skill plans: each hardening skill's scan, surface and report --plan for repos with high or
critical findings from it, which remediate.py ranks by).

Company config (YAML, see portfolio/example-company.yaml):
  name: str
  repos: [{path: str, notes: str}]      # local paths to scan: a clone, a checkout or a mounted read-only volume,
                                         # put there (with authorization) outside this tool
  policy: str | null                    # optional path to a cve-triage policy JSON override for this company

State (for `watch`): the last `scan` run's cve-triage findings are cached per company under
  pipeline/state/<company>/cve-triage-latest.jsonl
so a later `watch` run can tell "a CVE we already flagged just got added to KEV" without rescanning.

Usage
  pipeline.py scan   --company company.yaml [--format md|jsonl] [--out FILE] [--nvd] [--offline] [--no-skill-plans]
  pipeline.py watch  --company company.yaml [--days N] [--offline]
  pipeline.py list-companies --dir PORTFOLIO_DIR
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent  # the repo root
STATE_DIR = ROOT / "pipeline" / "state"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod  # some stdlib-only modules refer to themselves by module name; keep it resolvable
    spec.loader.exec_module(mod)
    return mod


sys.path.insert(0, str(ROOT / "skills/cve-triage/scripts"))
triage = _load_module("seclab_triage", ROOT / "skills/cve-triage/scripts/triage.py")
# cve-triage is standalone and caches in ~/.cache/cve-triage; the lab keeps its shared cache.
triage.CACHE = Path(os.environ.get("SECLAB_CACHE", Path.home() / ".cache" / "sec-lab"))
llmscan = _load_module("seclab_llmscan", ROOT / "skills/llm-app-hardening/scripts/scan.py")
ctscan = _load_module("seclab_ctscan", ROOT / "skills/container-hardening/scripts/scan.py")
wscan = _load_module("seclab_wscan", ROOT / "skills/web-app-hardening/scripts/scan.py")
pqscan = _load_module("seclab_pqscan", ROOT / "skills/pq-migrate/scripts/scan.py")
# container-hardening's YAML reader (stdlib only) also reads company.yaml; it lives in ch_yaml since 0.2.0
chyaml = _load_module("seclab_chyaml", ROOT / "skills/container-hardening/scripts/ch_yaml.py")

VERSION = "0.1.0"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
PRIORITY_TO_SEV = {"P0": "critical", "P1": "high", "P2": "medium", "P3": "low"}
SKILL_FOR = {
    "cve-triage": "cve-triage: upgrade the dependency",
    "llm-app-hardening": "llm-app-hardening: fix the tool/prompt code",
    "container-hardening": "container-hardening: fix the Dockerfile/Compose",
    "web-app-hardening": "web-app-hardening: fix the application code",
    "pq-migrate": "pq-migrate: move the TLS, SSH or key setting to post-quantum",
}

# Autonomy classification. The skills decide: each one follows docs/REMEDIATION-HANDOFF.md and marks every finding
# autonomy "agent" (an automated tool may apply it under CI, no person reviewing the change) or "human", per
# instance, and gives the exact change for the agent ones (`fix`: an edit with a hashed staleness guard, or
# `fix_command` for a dependency). The pipeline accepts "agent" only together with that exact change; a bare claim
# is "human". The one native rule is image-unpinned: the skill can't know a digest, but remediate.py can read one
# from the local Docker daemon. A company's policy can still force a rule either way (overrides), but forcing
# "agent" on a finding with no exact change gives remediate.py nothing to apply.
NATIVE_RULES = {
    "image-unpinned": ("agent", "pinning the current tag to the digest already pulled locally changes nothing today; "
                       "it only stops a future silent change"),
}
AUTONOMY_DEFAULT = ("human", "default: touches security logic, data handling or a trust decision; a human "
                    "reviews the change before it ships")


def exact_change(raw) -> bool:
    """The skill gave an exact change: a hashed edit or a command, for every manifest it applies to."""
    places = raw.get("places") if isinstance(raw.get("places"), list) and len(raw.get("places") or []) > 1 else [raw]
    return all(((p.get("fix") or {}).get("old_sha256") and "new" in (p.get("fix") or {})) or p.get("fix_command")
               for p in places)


def classify_autonomy(finding, overrides=None):
    """Return (level, reason). level is 'agent' (the skill's exact change may be applied under CI) or 'human'
    (a person reviews it). overrides maps a rule id (or 'cve-triage') to a forced level, from the company's
    policy file."""
    overrides = overrides or {}
    raw = finding.get("raw") or {}
    key = "cve-triage" if finding["skill"] == "cve-triage" else finding["id"]
    if finding["skill"] == "cve-triage" and raw.get("malicious"):
        level, reason = "human", "malicious package: removal needs forensics and credential rotation, " \
                                  "never just an upgrade — see the incident-triage skill"
    elif finding["skill"] == "container-hardening" and finding["id"] in NATIVE_RULES:
        level, reason = NATIVE_RULES[finding["id"]]
    elif raw.get("autonomy") == "agent" and exact_change(raw):
        level, reason = "agent", f"{finding['skill']}: {raw.get('autonomy_reason') or 'an exact change'}"
    elif raw.get("autonomy") == "human":
        level, reason = "human", f"{finding['skill']}: {raw.get('autonomy_reason') or 'a person reviews it'}"
    else:
        level, reason = AUTONOMY_DEFAULT
    if key in overrides:
        if overrides[key] == "agent" and level == "human" and raw.get("autonomy") == "human":
            # the skill said a person approves this instance (it may carry an exact edit for the review lane); a
            # policy can't waive that, or a review-lane fix would be applied with nobody looking at it
            return "human", f"{reason} (company policy asks for 'agent', but the skill requires a person here)"
        return overrides[key], f"company policy override: forced to '{overrides[key]}'"
    return level, reason


def load_company(path):
    text = Path(path).read_text()
    cfg = chyaml.load(text)
    if not isinstance(cfg, dict) or "name" not in cfg or "repos" not in cfg:
        raise ValueError(f"{path}: expected keys 'name' and 'repos'")
    cfg["repos"] = [r if isinstance(r, dict) else {"path": r} for r in (cfg.get("repos") or [])]
    _warn_overlapping_repos(cfg["repos"])
    return cfg


def _warn_overlapping_repos(repos):
    """One repo nested inside another gets scanned twice, double-counting its findings. Warn, don't fail:
    an overlap can be intentional (rare), but it is almost always a config mistake worth catching early."""
    resolved = [(r, Path(r["path"]).resolve()) for r in repos if Path(r["path"]).exists()]
    for i, (r1, p1) in enumerate(resolved):
        for r2, p2 in resolved[i + 1:]:
            if p1 == p2:
                print(f"warn: company config lists the same repo path twice: {r1['path']}", file=sys.stderr)
            elif p1 in p2.parents or p2 in p1.parents:
                outer, inner = (r1, r2) if p1 in p2.parents else (r2, r1)
                print(f"warn: '{inner['path']}' is inside '{outer['path']}'; both are configured as separate "
                      "repos, so files under the inner path are scanned twice and double-counted. Remove the "
                      "nested entry or narrow the outer one.", file=sys.stderr)


def _normalize(skill, rec):
    """One record from any scanner -> a common shape: skill, severity, repo_rel fields kept as-is."""
    sev = rec.get("severity") or PRIORITY_TO_SEV.get(rec.get("priority"), "low")
    ident = rec.get("rule") or rec.get("cve") or rec.get("vuln_id") or "finding"
    where = rec.get("file") or rec.get("manifest") or ""
    line = rec.get("line", "")
    msg = rec.get("message") or "; ".join(rec.get("reasons") or []) or rec.get("summary") or ""
    pkg = f"{rec.get('ecosystem', '')}:{rec.get('name', '')}" if rec.get("name") else ""
    return {"skill": skill, "severity": sev, "id": ident, "package": pkg, "location": f"{where}:{line}".rstrip(":"),
            "message": msg[:300], "owner": SKILL_FOR[skill], "raw": rec}


def scan_repo(repo_path, use_nvd, policy):
    """Run all five scanners against one repo. Returns the merged, normalized findings list."""
    out = []
    try:
        for r in triage.scan([repo_path], use_nvd, policy):
            out.append(_normalize("cve-triage", r))
    except Exception as e:
        out.append({"skill": "cve-triage", "severity": "low", "id": "scan-error", "package": "", "location": "",
                    "message": f"{type(e).__name__}: {e}", "owner": SKILL_FOR["cve-triage"], "raw": {}})
    for mod, name in ((llmscan, "llm-app-hardening"), (ctscan, "container-hardening"), (wscan, "web-app-hardening"),
                      (pqscan, "pq-migrate")):
        findings = mod.scan([repo_path])[0]  # each scanner returns (findings, files read, ...); only [0] is stable
        out += [_normalize(name, f) for f in findings]
    return out


def scan_company(cfg, use_nvd, policy, offline):
    triage.OFFLINE = offline
    overrides = cfg.get("autonomy_overrides") or {}
    all_findings = []
    for repo in cfg["repos"]:
        rp = repo["path"]
        if not Path(rp).exists():
            all_findings.append({"skill": "pipeline", "severity": "low", "id": "repo-missing", "package": "",
                                 "location": rp, "message": f"configured repo path does not exist: {rp}",
                                 "owner": "pipeline: fix company.yaml", "raw": {}, "repo": rp,
                                 "repo_notes": repo.get("notes", ""), "autonomy": "human",
                                 "autonomy_reason": "config error; a human fixes the company config"})
            continue
        for f in scan_repo(rp, use_nvd, policy):
            f["repo"] = repo.get("path")
            f["repo_notes"] = repo.get("notes", "")
            f["autonomy"], f["autonomy_reason"] = classify_autonomy(f, overrides)
            all_findings.append(f)
    all_findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["skill"], f["location"]))
    return all_findings


# The hardening skills whose report.py --plan ranks findings by exposure and attack chains (remediate.py reads
# these plans to put chain breakers and exposure-adjusted P0s first).
PLAN_SKILLS = ("llm-app-hardening", "web-app-hardening", "container-hardening", "pq-migrate")


def plans_dir(company_name):
    return STATE_DIR / company_name / "plans"


def build_skill_plans(cfg, findings, timeout=900):
    """For each repo with a high or critical finding from a hardening skill: run that skill's scan, surface and
    report --plan, as subprocesses, into pipeline/state/<company>/plans/<repo>/<skill>/. Read-only on the repo.
    Returns [(repo, skill, plan path or None, note)]."""
    import subprocess
    out = []
    hot = {(f.get("repo"), f["skill"]) for f in findings
           if f["skill"] in PLAN_SKILLS and f.get("severity") in ("critical", "high")}
    base = plans_dir(cfg["name"])
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    for repo in cfg["repos"]:
        rp = repo["path"]
        slug = hashlib.sha256(str(Path(rp).resolve()).encode()).hexdigest()[:8] + "-" + \
            "".join(c if c.isalnum() or c in "._-" else "_" for c in Path(rp).name)[:50]
        for skill in PLAN_SKILLS:
            d = base / slug / skill
            if (rp, skill) not in hot:
                if d.exists():  # nothing urgent any more: an old plan mustn't keep ranking
                    for x in d.glob("*"):
                        x.unlink()
                continue
            d.mkdir(parents=True, exist_ok=True)
            scripts = ROOT / "skills" / skill / "scripts"
            steps = [["scan.py", "--repo", rp, "--format", "jsonl", "--out", str(d / "scan.jsonl")],
                     ["surface.py", "--repo", rp, "--format", "json", "--out", str(d / "surface.json")],
                     ["report.py", "--scan", str(d / "scan.jsonl"), "--surface", str(d / "surface.json"), "--repo",
                      rp, "--out", str(d / "report.md"), "--plan", str(d / "plan.json")]]
            note = "ok"
            for st in steps:
                try:
                    r = subprocess.run([sys.executable, str(scripts / st[0]), *st[1:]], capture_output=True,
                                       text=True, timeout=timeout, env=env)
                except subprocess.TimeoutExpired:
                    note = f"{st[0]} timed out"
                    break
                if r.returncode not in (0, 1, 2) or (st[0] == "report.py" and not (d / "plan.json").exists()):
                    note = f"{st[0]} failed (exit {r.returncode}): {r.stderr.strip()[-200:]}"
                    break
            out.append((rp, skill, d / "plan.json" if (d / "plan.json").exists() and note == "ok" else None, note))
    return out


def skill_plan_files(company_name):
    """The plans build_skill_plans wrote for this company."""
    d = plans_dir(company_name)
    return sorted(d.glob("*/*/plan.json")) if d.exists() else []


def finding_key(f):
    """Identity for de-duplication across scans: same skill+rule+package+location is the same issue recurring."""
    return (f["skill"], f["id"], f.get("package", ""), f.get("location", ""), f.get("repo", ""))


def select_id(f):
    """Short, stable id for one finding, derived from finding_key: same input always gives the same id, so
    a `plan` run's ids are still valid to pass to a later `apply --select` as long as nothing about the
    finding (not the code, just its identity: skill/rule/package/location/repo) changed in between."""
    return hashlib.sha256(json.dumps(finding_key(f), sort_keys=True, default=str).encode()).hexdigest()[:10]


def save_state(company_name, findings):
    d = STATE_DIR / company_name
    d.mkdir(parents=True, exist_ok=True)

    # cve-only subset, for watch() to cross-reference against KEV (unchanged shape, existing callers rely on it)
    cve_findings = [f["raw"] for f in findings if f["skill"] == "cve-triage" and f["raw"].get("cve")]
    cve_path = d / "cve-triage-latest.jsonl"
    cve_path.write_text("\n".join(json.dumps(r) for r in cve_findings) + ("\n" if cve_findings else ""))

    # full merged snapshot, timestamped, for the dashboard to compute what has been remediated over time
    scans_dir = d / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    snapshot = [{k: v for k, v in f.items() if k != "raw"} for f in findings]
    (scans_dir / f"{stamp}.jsonl").write_text(
        "\n".join(json.dumps(r) for r in snapshot) + ("\n" if snapshot else ""))
    (d / "latest.jsonl").write_text("\n".join(json.dumps(r) for r in snapshot) + ("\n" if snapshot else ""))
    (d / "last_scan.txt").write_text(dt.datetime.now().isoformat())
    return cve_path


def load_snapshots(company_name):
    """All full-merged-findings snapshots for a company, oldest first: [(timestamp, [finding, ...]), ...]."""
    scans_dir = STATE_DIR / company_name / "scans"
    if not scans_dir.exists():
        return []
    out = []
    for path in sorted(scans_dir.glob("*.jsonl")):
        recs = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        out.append((path.stem, recs))
    return out


def load_state(company_name):
    path = STATE_DIR / company_name / "cve-triage-latest.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def watch_kev(company_name, days, offline):
    """Cross-reference CISA KEV's recent additions against CVEs this company's last scan already found.
    A CVE that was already flagged (at any priority) and just entered KEV is a real escalation: exploitation
    is now confirmed, so it jumps to P0 today, not whenever the next full scan runs."""
    triage.OFFLINE = offline
    known = {r["cve"]: r for r in load_state(company_name) if r.get("cve")}
    if not known:
        return {"company": company_name, "escalations": [], "note":
                 f"no cached cve-triage findings for '{company_name}'; run `pipeline.py scan` first so watch has "
                 "something to cross-reference"}
    kev = triage.kev_index()
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    escalations = []
    for cve, k in kev.items():
        if cve in known and k.get("dateAdded", "") >= cutoff:
            prior = known[cve]
            escalations.append({
                "cve": cve, "package": f"{prior.get('ecosystem', '')}:{prior.get('name', '')}",
                "manifest": prior.get("manifest"), "was_priority": prior.get("priority"),
                "kev_date_added": k.get("dateAdded"), "kev_due": k.get("dueDate"),
                "kev_ransomware": k.get("knownRansomwareCampaignUse"),
                "message": f"{cve} in {prior.get('ecosystem')}:{prior.get('name')} was already known at priority "
                           f"{prior.get('priority')}; CISA added it to KEV on {k.get('dateAdded')}. Exploitation "
                           "is now confirmed in the wild: treat as P0 regardless of the prior priority."})
    return {"company": company_name, "window_days": days, "known_cves_tracked": len(known),
            "kev_catalog_size": len(kev), "escalations": sorted(escalations, key=lambda e: e["cve"])}


# ---------------------------------------------------------------- output

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}


def to_md(findings, company_name):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    by_skill = {}
    for f in findings:
        by_skill.setdefault(f["skill"], 0)
        by_skill[f["skill"]] += 1
    out = [f"# Pipeline scan: {company_name}", "",
           f"Generated {now} by sec-lab pipeline {VERSION}. Runs cve-triage, llm-app-hardening, "
           "container-hardening and web-app-hardening across every configured repo.", "",
           "| Severity | Count |", "| --- | --- |"]
    out += [f"| {SEV_EMOJI[s]} {s} | {counts[s]} |" for s in SEV_ORDER if counts[s]]
    out += ["", "| Skill | Findings |", "| --- | --- |"]
    out += [f"| {s} | {n} |" for s, n in sorted(by_skill.items(), key=lambda kv: -kv[1])]
    out += ["", "| Severity | Skill | Package/Location | Finding |", "| --- | --- | --- | --- |"]
    for f in findings:
        loc = f.get("package") or f["location"]
        out.append(f"| {SEV_EMOJI[f['severity']]} {f['severity']} | {f['skill']} | `{loc}` | "
                   f"{f['message'][:150].replace('|', chr(92) + '|')} |")
    out += ["", "## Raw findings", "", "```jsonl"]
    out += [json.dumps({k: v for k, v in f.items() if k != "raw"}) for f in findings]
    out += ["```", ""]
    return "\n".join(out)


def to_jsonl(findings):
    return "\n".join(json.dumps({k: v for k, v in f.items() if k != "raw"}) for f in findings) + \
        ("\n" if findings else "")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan")
    s.add_argument("--company", required=True)
    s.add_argument("--format", choices=["jsonl", "md"], default="jsonl")
    s.add_argument("--out")
    s.add_argument("--nvd", action="store_true")
    s.add_argument("--offline", action="store_true")
    s.add_argument("--policy", help="JSON file overriding cve-triage priority thresholds")
    s.add_argument("--no-skill-plans", action="store_true",
                   help="skip running the hardening skills' report --plan for repos with high/critical findings")

    s = sub.add_parser("watch")
    s.add_argument("--company", required=True)
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--offline", action="store_true")
    s.add_argument("--format", choices=["jsonl", "md"], default="jsonl")

    s = sub.add_parser("list-companies")
    s.add_argument("--dir", default=str(ROOT / "portfolio"))

    a = ap.parse_args(argv)

    if a.cmd == "list-companies":
        d = Path(a.dir)
        files = sorted(d.glob("*.yaml")) if d.exists() else []
        for f in files:
            cfg = load_company(f)
            print(f"{cfg['name']}\t{len(cfg['repos'])} repo(s)\t{f}")
        if not files:
            print(f"no company configs found under {d}", file=sys.stderr)
        return 0

    cfg = load_company(a.company)
    if a.cmd == "scan":
        policy = {**triage.POLICY, **(json.loads(Path(a.policy).read_text()) if a.policy else {})}
        if cfg.get("policy") and not a.policy:
            policy = {**triage.POLICY, **json.loads(Path(cfg["policy"]).read_text())}
        t0 = time.time()
        findings = scan_company(cfg, a.nvd, policy, a.offline)
        state_path = save_state(cfg["name"], findings)
        print(f"info: {len(findings)} findings across {len(cfg['repos'])} repo(s) in {time.time() - t0:.1f}s; "
              f"cve state cached at {state_path}", file=sys.stderr)
        if not a.no_skill_plans:
            built = build_skill_plans(cfg, findings)
            ok = [b for b in built if b[2]]
            print(f"info: {len(ok)} skill plan(s) for exposure and chain ranking in {plans_dir(cfg['name'])}"
                  + "".join(f"\nwarn: {Path(r).name} {s}: {n}" for r, s, p, n in built if not p), file=sys.stderr)
        text = to_md(findings, cfg["name"]) if a.format == "md" else to_jsonl(findings)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(text)
            print(f"wrote {a.out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0

    if a.cmd == "watch":
        result = watch_kev(cfg["name"], a.days, a.offline)
        if a.format == "md":
            lines = [f"# KEV watch: {cfg['name']}", "",
                     f"Tracking {result.get('known_cves_tracked', 0)} previously-found CVEs. "
                     f"KEV catalog size: {result.get('kev_catalog_size', '?')}.", ""]
            if result.get("note"):
                lines.append(result["note"])
            elif not result["escalations"]:
                lines.append(f"No escalations in the last {a.days} day(s). Nothing already found just entered KEV.")
            else:
                lines.append(f"🚨 {len(result['escalations'])} escalation(s) in the last {a.days} day(s):")
                lines += ["", "| CVE | Package | Was | KEV added | Ransomware |",
                          "| --- | --- | --- | --- | --- |"]
                lines += [f"| {e['cve']} | {e['package']} | {e['was_priority']} | {e['kev_date_added']} | "
                         f"{e['kev_ransomware']} |" for e in result["escalations"]]
            sys.stdout.write("\n".join(lines) + "\n")
        else:
            sys.stdout.write(json.dumps(result) + "\n")
        if result.get("escalations"):
            print(f"info: {len(result['escalations'])} KEV escalation(s)", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
