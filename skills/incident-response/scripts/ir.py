#!/usr/bin/env python3
"""incident-response: run a confirmed incident from declaration to lessons learned, with environment-specific
playbooks (AWS, Entra/M365/Azure, Google Cloud/Workspace, Okta, Kubernetes, Linux, macOS, Windows/AD, GitHub/CI,
web app, network appliances), common incident types (BEC, ransomware, credential theft, data theft, insider, DDoS
and more), and a track for high-speed automated / agentic intrusions such as ARTEX. Standard library only
(Python 3.11+).

The tool keeps the case file, sweeps exported logs, and prints the response plan. It never runs a containment,
eradication or notification step itself: every command in the plan is for the company's own responders, on their
own systems, and every step that changes anything is gated on a recorded human approval.

Subcommands
  first-hour [--id ID] [--profile PATH]   the one-page first hour, with the company's Day-0 contacts filled in
  profile init --out PATH | profile check [--profile PATH]   create or validate the Day-0 profile (TOML)
  open    --id ID --company NAME --env aws,azure,... --type bec,... --severity P1-P4 [--commander NAME]
          [--profile PATH] [--from-handoff FILE]
  update  --id ID --by NAME --reason TEXT [--severity P?] [--add-env ...] [--add-type ...] [--commander NAME]
          [--profile PATH] [--from-handoff FILE] [--from-containment FILE]
                                          re-classify or widen an open case; every change is logged as a decision
          --from-handoff: an application incident handoff (incident-handoff/v1, written by a hardening skill that
          reviewed the app's code). Its suggested types (web-compromise, credential-compromise, data-exfil) and
          environments are added, and its leads (chains, tools and MCP servers to disable, credentials to rotate,
          workloads, logs to preserve) go on the timeline. It never marks a step done.
          --from-containment: a containment result (containment-result/v1, written when a tool or MCP server
          was disabled for this case). Each change goes on the timeline as a contain action with its commit and
          rollback; it never marks a step done, and the weakness is still open.
  log     --id ID --text TEXT [--phase PHASE] [--kind event|decision|action|evidence|comms] [--by NAME]
  sweep   --id ID --input PATH [--input PATH ...] [--since ISO] [--until ISO] [--threshold KEY=N ...]
          (or without --id for a one-off sweep that writes nothing)
  plan    --id ID | --env ... --type ...   [--phase PHASE] [--mode now|hold|all] [--format md|json]
  sitrep  --id ID [--minutes 30] [--out PATH]   status update for execs and the holding company
  drill   [--scenario bec|ransomware|cloud-compromise --out DIR]   synthetic offline practice bundle + injects
  step    --id ID --step STEP-ID --status done|skipped|blocked [--by NAME] [--approved-by NAME] [--note TEXT]
  status  --id ID
  iocs    [--format csv|txt|json] [--kind ips|domains|all]
  report  --id ID [--out PATH] [--format md|json]
  evidence add      --id ID --path FILE_OR_DIR [--path ...] --source TEXT --by NAME [--note TEXT]
  evidence transfer --id ID --item E-0001[,E-0002|all] --to RECIPIENT --by NAME --method TEXT
  evidence verify   --id ID
  handoff --id ID [--out PATH]        package for an IR firm / vendor / cloud provider team: summary, timeline,
                                      findings, evidence manifest with hashes and custody, what's still missing
  iac     [--target aws-terraform|aws-cloudformation|gcp-terraform|azure-terraform] [--out DIR]
                                      copy the readiness / containment-as-code templates for review

Case files live in ./incidents/<ID>/. Keep that folder out of version control: it names people, hosts and
indicators from a live incident. If the optional incident-triage companion skill writes into the same case
folder, the report and handoff pick up its output too.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import drill  # noqa: E402
import runbooks  # noqa: E402
import sweep as sweeper  # noqa: E402

md = sweeper.md_cell  # escape attacker-controlled text for markdown tables and lists

VERSION = "1.2.0"
INCIDENTS_DIR = Path("incidents")
SEVERITIES = ["P1", "P2", "P3", "P4"]
KINDS = ["event", "decision", "action", "evidence", "comms"]
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GATED = {"reversible", "irreversible", "external"}
EFFECT_TAG = {"read-only": "READ-ONLY", "additive": "ADDITIVE", "reversible": "REVERSIBLE · IC approval",
              "irreversible": "IRREVERSIBLE · named approver", "external": "EXTERNAL · IC approval; counsel signs off on notices"}

# What FBI FLASH-20261113-001 asks victims of ARTEX / agentic frameworks to include in a report.
FBI_ARTEX_ASKS = [
    "ARTEX infrastructure artifacts: console screenshots, source, configuration files",
    "Authentication and access logs: service principal sign-ins from unusual networks/ASNs/geographies, user "
    "agents, IPs and timestamps, sign-ins from previously unseen infrastructure",
    "Application and API activity: Microsoft Graph activity, Entra and M365 audit records, sequential lookups or "
    "high records-per-session on portals, rate-limit violations",
    "LLM infrastructure indicators: outbound LLM API connections, self-hosted gateways or resellers (CLIProxyAPI, "
    "New API), token consumption or API billing anomalies",
    "Cloud and container activity: AWS IAM logs, ARM validation dry-runs, sub-second test blob write/delete, Kudu "
    "use, metadata service queries, unexpected role assumptions or PassRole",
    "Exploitation and persistence artifacts: web shells, BLOODALCHEMY, WISP/vshell/AdaptixC2, new accounts, OAuth "
    "credential changes, SSH keys, Elastic IPs, unexpected VM launches",
    "Attack characteristics: compressed bursts, iterative failed attempts, sub-agents duplicating requests, mass "
    "notification/email broadcasts",
    "Loss and impact: accounts affected, data types and volumes, time to detect, time to contain, attempted loss",
]


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _csv(s, allowed, what):
    vals = [v.strip().lower() for v in (s or "").split(",") if v.strip()]
    bad = [v for v in vals if v not in allowed]
    if bad:
        raise SystemExit(f"error: unknown {what}: {', '.join(bad)}. Choose from: {', '.join(allowed)}")
    return vals


def case_dir(case_id, create=False):
    if not ID_RE.match(case_id or ""):
        raise SystemExit("error: --id must be 1-64 chars of letters, digits, '.', '_' or '-'")
    d = INCIDENTS_DIR / case_id
    if create:
        d.mkdir(parents=True, exist_ok=True)
    elif not (d / "ir-case.json").exists():
        raise SystemExit(f"error: no case at {d}. Run `ir.py open --id {case_id} ...` first.")
    return d


def load_case(case_id):
    return json.loads((case_dir(case_id) / "ir-case.json").read_text())


def save_case(case):
    (case_dir(case["id"]) / "ir-case.json").write_text(json.dumps(case, indent=2))


def append_timeline(case_id, kind, text, phase=None, by=None, **extra):
    ev = {"ts": now(), "kind": kind, "phase": phase, "by": by, "text": text, **extra}
    with open(case_dir(case_id) / "ir-timeline.jsonl", "a") as f:
        f.write(json.dumps(ev) + "\n")
    return ev


def read_timeline(case_id):
    p = case_dir(case_id) / "ir-timeline.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


# ---------------------------------------------------------------- Day-0 profile
# A per-company TOML file filled in during onboarding: who to call, who approves, where evidence goes. TOML because
# Python 3.11+ parses it with the standard library; no YAML dependency to install on a responder's laptop.

PROFILE_TEMPLATE = HERE.parent / "templates" / "ir-profile.toml"
PROFILE_DEFAULT = Path("ir-profile.toml")
# Plan placeholders the profile can fill: placeholder -> (table, key)
PLACEHOLDERS = {"<IR_EVIDENCE_BUCKET>": ("aws", "evidence_bucket"), "<TRAIL_BUCKET>": ("aws", "cloudtrail_bucket"),
                "<IR_ROLE>": ("aws", "ir_role"), "<IR_PROFILE>": ("aws", "cli_profile"),
                "<TENANT_ID>": ("azure", "tenant_id"), "<TENANT_DOMAIN>": ("azure", "tenant_domain"),
                "<ORG_ID>": ("gcp", "org_id"), "<PROJECT>": ("gcp", "project_id"),
                "<GCP_EVIDENCE_BUCKET>": ("gcp", "evidence_bucket"), "<OKTA_ORG>": ("okta", "org_url"),
                "<GH_ORG>": ("github", "org"), "<EVIDENCE_DIR>": ("evidence", "local_dir")}
SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")  # what may be pasted into a shell command
REQUIRED = [("company", "name"), ("contacts.incident_commander", "name"), ("contacts.incident_commander", "phone"),
            ("contacts.ic_backup", "phone"), ("contacts.holdco_escalation", "phone"), ("contacts.msp", "hotline"),
            ("contacts.msp", "client_id"), ("contacts.insurer", "breach_hotline"), ("contacts.insurer", "policy_number"),
            ("contacts.breach_counsel", "phone"), ("contacts.bank_fraud", "fraud_desk_phone"), ("oob", "bridge")]
SECRETISH = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token|private[_-]?key)")
# Values that are unmistakably credentials, whatever field they were pasted into.
SECRET_VALUE = re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                          r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|"
                          r"\bAIza[0-9A-Za-z_-]{35}|\bSSWS [A-Za-z0-9_-]{20,}")


def find_profile(path=None):
    p = path or os.environ.get("IR_PROFILE") or (PROFILE_DEFAULT if PROFILE_DEFAULT.exists() else None)
    return Path(p) if p else None


def resolve_profile(explicit=None, case=None):
    """One precedence everywhere: --profile, then the snapshot taken when the case was opened, then IR_PROFILE or
    ./ir-profile.toml. A case never picks up another company's profile just because it sits in the current folder."""
    if explicit:
        return load_profile(explicit)
    if case and case.get("profile"):
        return case["profile"]
    p = find_profile()
    return load_profile(p) if p else None


def load_profile(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        raise SystemExit(f"error: profile {path} not found. Create one: ir.py profile init --out {path}")
    except tomllib.TOMLDecodeError as e:
        raise SystemExit(f"error: {path} isn't valid TOML: {e}")


def _pget(profile, table, key=None):
    cur = profile or {}
    for part in table.split("."):
        cur = cur.get(part, {}) if isinstance(cur, dict) else {}
    return cur if key is None else (cur.get(key) if isinstance(cur, dict) else None)


def profile_check(profile):
    missing = [f"{t}.{k}" for t, k in REQUIRED if not _pget(profile, t, k)]
    warnings = []
    for (t, k) in PLACEHOLDERS.values():
        v = _pget(profile, t, k)
        if v and not SAFE_VALUE.match(str(v)):
            warnings.append(f"{t}.{k} has characters that aren't safe to paste into a command; it won't be "
                            "filled into plan commands")

    def walk(d, prefix=""):
        for k, v in d.items():
            if isinstance(v, dict):
                walk(v, f"{prefix}{k}.")
            elif SECRETISH.search(k):
                warnings.append(f"{prefix}{k}: looks like a secret. Never store credentials in the profile.")
            elif any(SECRET_VALUE.search(str(x)) for x in (v if isinstance(v, list) else [v])):
                warnings.append(f"{prefix}{k}: the value looks like a real credential (access key, token or private "
                                "key). Remove it and rotate that credential.")
    walk(profile or {})
    return missing, warnings


def escalation_due(profile, severity, types):
    h = _pget(profile, "contacts.holdco_escalation")
    if not h:
        return None
    sev = h.get("page_when_severity") or []
    typ = set(h.get("page_when_types") or [])
    hit = [f"severity {severity}"] if severity in sev else []
    hit += [f"type {t}" for t in types if t in typ]
    return hit or None


def fill_placeholders(text, case=None, profile=None):
    import shlex
    text = text.replace("SKILL_DIR", shlex.quote(str(HERE.parent)))
    if case:
        text = text.replace("<ID>", case["id"])
    for ph, (t, k) in PLACEHOLDERS.items():
        v = _pget(profile, t, k)
        if v and SAFE_VALUE.match(str(v)):
            text = text.replace(ph, str(v))
    accts = _pget(profile, "aws", "account_ids") or []
    if isinstance(accts, list) and len(accts) == 1 and SAFE_VALUE.match(str(accts[0])):
        text = text.replace("<ACCOUNT>", str(accts[0]))  # only when there's no ambiguity about which account
    return text


def _c(d, *keys, extra=()):
    parts = [str(d[k]) for k in keys if d and d.get(k)] + [x for x in extra if x]
    return " · ".join(parts)


def contact_card(profile):
    """The Day-0 card: who to call, in what order, with the numbers."""
    if not profile:
        return ["> **No Day-0 profile loaded.** Responders will be hunting for phone numbers. Create one now: "
                "`ir.py profile init --out ir-profile.toml`, fill it in, and pass `--profile` (or set IR_PROFILE).", ""]
    P = lambda t: _pget(profile, t) or {}  # noqa: E731
    co = P("company")
    def tag(table, key, label):
        v = P(table).get(key)
        return f"{label} {', '.join(v) if isinstance(v, list) else v}" if v else ""
    h, msp, ins = "contacts.holdco_escalation", "contacts.msp", "contacts.insurer"
    rows = [
        ("Incident commander", _c(P("contacts.incident_commander"), "name", "phone", "email")),
        ("Backup IC", _c(P("contacts.ic_backup"), "name", "phone", "email")),
        ("Exec sponsor", _c(P("contacts.exec_sponsor"), "name", "phone", "email")),
        ("Holding-company escalation", _c(P(h), "name", "phone", "email", "notes",
                                          extra=[tag(h, "page_when_severity", "page at")])
         if P(h).get("phone") else ""),
        ("MSP / MDR (24/7)", _c(P(msp), "name", "hotline", "email", "portal",
                                extra=[tag(msp, "client_id", "client id"), tag(msp, "contract_id", "contract"),
                                       tag(msp, "sla", "SLA")]) if P(msp).get("hotline") else ""),
        ("IR retainer", _c(P("contacts.ir_retainer"), "name", "hotline", "email",
                           extra=[tag("contacts.ir_retainer", "retainer_id", "retainer")])),
        ("Cyber insurer", _c(P(ins), "carrier", "breach_hotline",
                             extra=[tag(ins, "policy_number", "policy"), tag(ins, "notice_window", "notice"),
                                    "**panel firms required**" if P(ins).get("panel_required") else ""])
         if P(ins).get("breach_hotline") else ""),
        ("Breach counsel", _c(P("contacts.breach_counsel"), "firm", "name", "phone", "email")),
        ("Bank fraud desk (wire recall)", _c(P("contacts.bank_fraud"), "bank", "fraud_desk_phone",
                                             "relationship_manager")),
        ("Law enforcement", _c(P("contacts.law_enforcement"), "fbi_field_office") or "ic3.gov · cisa.gov/report"),
    ]
    out = [f"## Day-0 contacts: {md(co.get('name') or 'company')}"
           + (f" (profile reviewed {md(co['last_reviewed'])})" if co.get("last_reviewed") else ""), "",
           "| Call | Who |", "| --- | --- |"]
    out += [f"| {r} | {md(v) or '**not filled in**'} |" for r, v in rows]
    oob = P("oob")
    out += ["", f"**Out-of-band bridge:** {md(oob.get('bridge')) or '**not set**'}"
            + (f" · **chat:** {md(oob['chat'])}" if oob.get("chat") else "")
            + (f" · {md(oob['notes'])}" if oob.get("notes") else ""), ""]
    return out


# ---------------------------------------------------------------- open


def _profile_snapshot(path):
    prof = load_profile(path)
    return prof, {"path": str(Path(path).resolve()), "sha256": _sha256(path), "loaded": now()}


def _escalation_notice(case_id, profile, severity, types, by=None):
    hit = escalation_due(profile, severity, runbooks.expand_types(types))
    if not hit:
        return None
    h = _pget(profile, "contacts.holdco_escalation")
    msg = (f"ESCALATE NOW to the holding company ({', '.join(hit)}): "
           f"{_c(h, 'name', 'phone', 'email') or 'contact not filled in'}")
    append_timeline(case_id, "comms", msg, phase="triage", by=by)
    return msg


def open_case(case_id, company, envs, types, severity, commander=None, profile_path=None, handoff=None):
    if handoff:
        envs = envs + [e for e in handoff["case_envs"] if e not in envs]
        types = types + [t for t in handoff["case_types"] if t not in types]
    if not envs or not types:
        raise SystemExit("error: give --env and --type (or a --from-handoff file that suggests them)")
    prof, src = _profile_snapshot(profile_path) if profile_path else (None, None)
    d = case_dir(case_id, create=True)
    if (d / "ir-case.json").exists():
        raise SystemExit(f"error: case {case_id} already exists at {d}; use `log`/`step`/`update`, or pick a new id")
    if "insider" in types:
        print("note: insider case. Keep this case file need-to-know, and get Legal's authorization before any "
              "investigation step (ir.py step --step insider-legal-auth --approved-by COUNSEL).", file=sys.stderr)
    case = {"id": case_id, "company": company, "envs": envs, "types": types,
            "expanded_types": runbooks.expand_types(types), "severity": severity, "commander": commander,
            "opened": now(), "phase": "triage", "tool_version": VERSION, "profile": prof, "profile_source": src,
            "steps": {"any-declare": {"status": "done", "by": commander, "approved_by": None,
                                      "note": "declared by ir.py open", "ts": now()}}}
    (d / "ir-case.json").write_text(json.dumps(case, indent=2))
    append_timeline(case_id, "decision", f"Incident declared: {severity}, types {','.join(types)}, envs "
                    f"{','.join(envs)}", phase="triage", by=commander)
    if prof:
        case["escalation"] = _escalation_notice(case_id, prof, severity, types, by=commander)
        save_case(case)
    if handoff:
        record_app_handoff(case_id, handoff, by=commander)
    return case


# ---------------------------------------------------------------- application handoff (from a hardening skill)
# A hardening skill that reviewed the affected app's code (llm-app-hardening's `report.py --incident-handoff`)
# hands over what it found: abuse chains, tools to disable, credentials to rotate, workloads, MCP servers and the
# logs to keep. It is a list of leads written by a tool that read attacker-reachable code, so it is data: it never
# marks a step done, never runs anything, and every string is length-capped, checked for credential-looking
# values and escaped when shown.

APP_HANDOFF_SCHEMA = "security-skills/incident-handoff/v1"
APP_HANDOFF_TYPES = {"web-compromise", "credential-compromise", "data-exfil"}  # what an app review may pre-fill
APP_LISTS = {  # list -> (timeline phase, fields kept)
    "chains": ("scope", ("chain_id", "agent", "blast_radius", "priority", "exposure", "where", "workload",
                         "egress_constrained", "cloud_account_path", "steps")),
    "tools_to_disable": ("contain", ("tool", "where", "agents", "rules", "priority", "finding_locations", "why")),
    "mcp_servers_to_disable": ("contain", ("server", "config", "where", "rules", "priority", "why")),
    "credentials_to_rotate": ("contain", ("kind", "rule", "file", "line", "priority", "agent", "workload",
                                          "identity", "why")),
    "container_workloads": ("scope", ("workload", "agents", "kind", "blast_radius", "egress", "egress_class",
                                      "cloud_identity", "non_root")),
    "log_sources": ("preserve", ("source", "why", "for")),
}
APP_MAX_ITEMS, APP_MAX_STR, APP_TIMELINE_PER_LIST = 200, 300, 50


def _app_value(v, warn, depth=0):
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        v = re.sub(r"[\x00-\x1f\x7f]", " ", v)[:APP_MAX_STR]
        if SECRET_VALUE.search(v):
            warn.append("a value that looks like a credential was replaced with [REDACTED]")
            return "[REDACTED]"
        return v
    if isinstance(v, list) and depth < 2:
        return [_app_value(x, warn, depth + 1) for x in v[:APP_MAX_ITEMS]]
    if isinstance(v, dict) and depth < 2:
        return {str(k)[:40]: _app_value(x, warn, depth + 1) for k, x in list(v.items())[:20]}
    return str(v)[:APP_MAX_STR]


def load_app_handoff(path):
    """Read and normalize an incident-handoff/v1 file. Returns (doc, warnings)."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"error: can't read the handoff {p}: {type(e).__name__}")
    if not isinstance(raw, dict) or raw.get("schema") != APP_HANDOFF_SCHEMA:
        raise SystemExit(f"error: {p} is not an incident handoff (schema {APP_HANDOFF_SCHEMA})")
    warn = []
    doc = {"schema": APP_HANDOFF_SCHEMA, "skill": _app_value(str(raw.get("skill") or "unknown"), warn)[:60],
           "version": _app_value(str(raw.get("version") or ""), warn)[:20],
           "repo": _app_value(str(raw.get("repo") or ""), warn)[:120],
           "generated": _app_value(str(raw.get("generated") or ""), warn)[:40],
           "file": p.name, "sha256": _sha256(p)}
    types = [t for t in raw.get("case_types") or [] if isinstance(t, str)]
    bad = [t for t in types if t not in APP_HANDOFF_TYPES or t not in runbooks.TYPES]
    if bad:
        warn.append(f"case types not taken from the handoff: {', '.join(md(t, 40) for t in bad[:5])} (an app review "
                    f"may suggest only {', '.join(sorted(APP_HANDOFF_TYPES))})")
    doc["case_types"] = [t for t in types if t not in bad]
    envs = [e for e in raw.get("case_envs") or [] if isinstance(e, str)]
    bad = [e for e in envs if e not in runbooks.ENVS or e == "any"]
    if bad:
        warn.append(f"environments not taken from the handoff: {', '.join(md(e, 40) for e in bad[:5])}")
    doc["case_envs"] = [e for e in envs if e not in bad]
    for name, (_, keys) in APP_LISTS.items():
        items = raw.get(name) if isinstance(raw.get(name), list) else []
        if len(items) > APP_MAX_ITEMS:
            warn.append(f"{name}: only the first {APP_MAX_ITEMS} of {len(items)} kept")
        doc[name] = [{k: _app_value(x[k], warn) for k in keys if k in x} for x in items[:APP_MAX_ITEMS]
                     if isinstance(x, dict)]
    doc["counts"] = {name: len(doc[name]) for name in APP_LISTS}
    doc["summary"] = (f"{doc['skill']} handoff: {doc['counts']['chains']} P0/P1 chain(s), "
                      f"{doc['counts']['tools_to_disable']} tool(s) to disable, "
                      f"{doc['counts']['credentials_to_rotate']} credential(s) to rotate, "
                      f"{doc['counts']['mcp_servers_to_disable']} MCP server(s) to disable")
    return doc, sorted(set(warn))


def _app_lead(name, x):
    """One timeline line per lead, in this tool's own words; values are the handoff's names and locations."""
    if name == "chains":
        return (f"{x.get('priority')} agent abuse chain via {x.get('agent')} to {x.get('blast_radius')} "
                f"({x.get('exposure')}) at {x.get('where')}"
                + (f", workload {x['workload']}" if x.get("workload") else "")
                + ("; cloud-account path (unrestricted egress, cloud identity)" if x.get("cloud_account_path") else ""))
    if name == "tools_to_disable":
        return (f"disable tool {x.get('tool')} ({x.get('where') or 'location not given'}; "
                f"{', '.join(map(str, x.get('rules') or []))}): {'; '.join(map(str, x.get('why') or []))}")
    if name == "mcp_servers_to_disable":
        return (f"disable MCP server {x.get('server')} in client configs"
                + (f" ({x['config']})" if x.get("config") else f" ({x.get('where')})" if x.get("where") else "")
                + f": {', '.join(map(str, x.get('rules') or []))}")
    if name == "credentials_to_rotate":
        loc = f"at {x['file']}:{x.get('line')}" if x.get("file") else "for " + ", ".join(
            f"{k} {x[k]}" for k in ("agent", "workload", "identity") if x.get(k))
        return f"rotate {x.get('kind')} {loc}" + (f": {x['why']}" if x.get("why") else "")
    if name == "container_workloads":
        return (f"workload {x.get('workload')} runs agent(s) {', '.join(map(str, x.get('agents') or [])) or '?'} "
                f"(blast radius {x.get('blast_radius')}, "
                f"egress {x.get('egress')}" + (f", identity {x['cloud_identity']}" if x.get("cloud_identity") else "")
                + ")")
    return f"preserve {x.get('source')}: {x.get('why')}"


CONTAINMENT_SCHEMA = "security-skills/containment-result/v1"


def load_containment(path, case_id):
    """Read and normalize a containment-result/v1 file (an auto-remediation tool's `contain` output). Returns
    (doc, warnings). The file's case must be this case."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"error: can't read the containment result {p}: {type(e).__name__}")
    if not isinstance(raw, dict) or raw.get("schema") != CONTAINMENT_SCHEMA:
        raise SystemExit(f"error: {p} is not a containment result (schema {CONTAINMENT_SCHEMA})")
    if raw.get("case") != case_id:
        raise SystemExit(f"error: {p} is for case {md(str(raw.get('case')), 64)}, not {case_id}")
    warn = []
    doc = {"schema": CONTAINMENT_SCHEMA, "file": p.name, "sha256": _sha256(p)}
    for k, n in (("repo", 120), ("branch", 200), ("base", 64), ("started_on", 200), ("generated", 40),
                 ("handoff", 200), ("handoff_sha256", 64)):
        doc[k] = _app_value(str(raw.get(k) or ""), warn)[:n]
    for name, keys in (("contained", ("kind", "name", "file", "commit", "revert")),
                       ("not_contained", ("kind", "name", "reason"))):
        items = raw.get(name) if isinstance(raw.get(name), list) else []
        doc[name] = [{k: _app_value(x[k], warn) for k in keys if k in x} for x in items[:APP_MAX_ITEMS]
                     if isinstance(x, dict)]
    return doc, sorted(set(warn))


def record_containment(case_id, doc, by=None):
    """Put each containment change on the timeline (phase contain) with its commit and rollback. Records only: no
    plan step is marked done, and the weakness itself is still open."""
    case = load_case(case_id)
    seen = case.setdefault("containments", [])
    if any(c.get("sha256") == doc["sha256"] for c in seen):
        return 0
    out = case_dir(case_id) / f"containment-{doc['sha256'][:12]}.json"
    out.write_text(json.dumps(doc, indent=2))
    seen.append({k: doc[k] for k in ("file", "sha256", "repo", "branch", "base", "generated")}
                | {"saved_as": out.name, "ts": now(), "by": by, "contained": len(doc["contained"])})
    save_case(case)
    n = 0
    for x in doc["contained"]:
        append_timeline(case_id, "action", f"Containment applied in {md(doc['repo'], 120)} on branch "
                        f"{md(doc['branch'], 200)}: {md(str(x.get('kind')), 20)} {md(str(x.get('name')), 160)} "
                        f"disabled in {md(str(x.get('file')), 200)} (commit {md(str(x.get('commit')), 40)}; rollback: "
                        f"{md(str(x.get('revert')), 120)}). Temporary: the weakness is still in the code, and the "
                        "branch still has to be deployed", phase="contain", by=by, source="containment")
        n += 1
    for x in doc["not_contained"]:
        append_timeline(case_id, "event", f"Containment not applied: {md(str(x.get('kind')), 20)} "
                        f"{md(str(x.get('name')), 160)}: {md(str(x.get('reason')), 300)}", phase="contain", by=by,
                        source="containment")
        n += 1
    return n


def record_app_handoff(case_id, doc, by=None):
    """Save the normalized handoff in the case folder and put each lead on the timeline. Records only: no step is
    marked done or skipped, and nothing is run."""
    case = load_case(case_id)
    seen = case.setdefault("from_handoff", [])
    if any(h.get("sha256") == doc["sha256"] for h in seen):
        return 0
    out = case_dir(case_id) / f"app-handoff-{doc['sha256'][:12]}.json"
    out.write_text(json.dumps(doc, indent=2))
    seen.append({k: doc[k] for k in ("file", "sha256", "skill", "version", "repo", "generated", "counts")}
                | {"saved_as": out.name, "ts": now(), "by": by})
    save_case(case)
    append_timeline(case_id, "evidence", f"Application handoff from {doc['skill']} {doc['version']} recorded "
                    f"({doc['file']}, sha256 {doc['sha256'][:12]}): {doc['summary']}. Leads only: each containment "
                    "step still needs the IC's approval", phase="triage", by=by, source="app-handoff")
    n = 0
    for name, (phase, _) in APP_LISTS.items():
        items = doc[name]
        for x in items[:APP_TIMELINE_PER_LIST]:
            append_timeline(case_id, "event", f"{doc['skill']} lead: {_app_lead(name, x)}", phase=phase, by=by,
                            source="app-handoff", item=name)
            n += 1
        if len(items) > APP_TIMELINE_PER_LIST:
            append_timeline(case_id, "event", f"{doc['skill']} lead: {len(items) - APP_TIMELINE_PER_LIST} more "
                            f"{name.replace('_', ' ')} in {out.name}", phase=phase, by=by, source="app-handoff",
                            item=name)
    return n


def app_handoff_lines(docs):
    """Report and handoff section: the application leads, escaped."""
    out = []
    for doc in docs:
        out += [f"## Application leads ({md(doc.get('skill'))} {md(doc.get('version'))}, repo "
                f"{md(doc.get('repo')) or '?'})", "",
                "_From a static review of the app's code: what it can do, not what the attacker did. Confirm each "
                "in the logs; every containment change still needs the IC's approval._", ""]
        for name, title in (("chains", "Abuse chains (P0/P1)"), ("tools_to_disable", "Tools to disable"),
                            ("mcp_servers_to_disable", "MCP servers to disable in client configs"),
                            ("credentials_to_rotate", "Credentials to rotate (locations, never values)"),
                            ("container_workloads", "Container workloads"),
                            ("log_sources", "Log sources to preserve")):
            items = doc.get(name) or []
            if items:
                out += [f"**{title}**", ""] + [f"- {md(_app_lead(name, x), 400)}" for x in items[:50]]
                out += ([f"- … {len(items) - 50} more in the case folder"] if len(items) > 50 else []) + [""]
    return out


def update_case(case_id, by, reason, severity=None, add_envs=(), add_types=(), commander=None, profile_path=None,
                handoff=None, containment=None):
    """Re-classify or widen an open case. Every change is a recorded decision with a reason."""
    by, reason = (by or "").strip() or None, (reason or "").strip() or None
    if not (by and reason):
        raise SystemExit("error: --by and --reason are required: every change to a case is a recorded decision")
    case = load_case(case_id)
    if handoff:
        add_envs = list(add_envs) + [e for e in handoff["case_envs"] if e not in add_envs]
        add_types = list(add_types) + [t for t in handoff["case_types"] if t not in add_types]
    changes = []
    if severity and severity != case["severity"]:
        changes.append(f"severity {case['severity']} -> {severity}")
        case["severity"] = severity
    new_envs = [e for e in add_envs if e not in case["envs"]]
    if new_envs:
        case["envs"] += new_envs
        changes.append(f"added envs {','.join(new_envs)}")
    new_types = [t for t in add_types if t not in case["types"]]
    if new_types:
        case["types"] += new_types
        case["expanded_types"] = runbooks.expand_types(case["types"])
        changes.append(f"added types {','.join(new_types)}")
    if commander and commander != case.get("commander"):
        changes.append(f"IC {case.get('commander') or 'unassigned'} -> {commander}")
        case["commander"] = commander
    if profile_path:
        case["profile"], case["profile_source"] = _profile_snapshot(profile_path)
        changes.append(f"profile reloaded from {profile_path}")
    if handoff:
        changes.append(f"application handoff {handoff['file']} from {handoff['skill']}")
    if containment:
        changes.append(f"containment result {containment['file']} ({len(containment['contained'])} change(s) on "
                       f"{md(containment['branch'], 200)})")
    if not changes:
        raise SystemExit("error: nothing to change")
    save_case(case)
    append_timeline(case_id, "decision", "Case updated: " + "; ".join(changes) + f". Reason: {reason}",
                    phase=case["phase"], by=by)
    if handoff:
        record_app_handoff(case_id, handoff, by=by)
        case = load_case(case_id)
    if containment:
        record_containment(case_id, containment, by=by)
        case = load_case(case_id)
    notes = []
    if "insider" in new_types:
        notes.append("insider type added: every step past triage now waits for insider-legal-auth, and so does "
                     "sweep. Keep the case need-to-know.")
    if case.get("profile") and (severity or new_types or profile_path):
        msg = _escalation_notice(case_id, case["profile"], case["severity"], case["types"], by=by)
        if msg:
            case["escalation"] = msg
            save_case(case)
            notes.append(msg)
    return case, changes, notes


# ---------------------------------------------------------------- plan


def plan(envs, types, phase=None, case=None, mode="all"):
    steps = runbooks.select(envs, types)
    if phase:
        steps = [s for s in steps if s["phase"] == phase]
    if mode in runbooks.STAGES:
        steps = [s for s in steps if s["stage"] == mode]
    status = (case or {}).get("steps", {})
    for s in steps:
        s["status"] = status.get(s["id"], {}).get("status", "pending")
    return sorted(steps, key=lambda s: runbooks.PHASES.index(s["phase"]))


def plan_md(steps, envs, types, case=None, profile=None, mode="all"):
    title = f"Response plan: {case['id']} ({md(case['company'])}, {case['severity']})" if case else "Response plan"
    scope = {"now": " (DO NOW steps only)", "hold": " (HOLD FOR MSP steps only)"}.get(mode, "")
    out = [f"# {title}{scope}", "",
           f"Environments: {', '.join(envs)}. Incident types: {', '.join(runbooks.expand_types(types))}.", "",
           "Nothing here is run by the tool. READ-ONLY and ADDITIVE steps are safe to start; every other step needs "
           "the recorded approval its tag names (`ir.py step ... --approved-by`). IRREVERSIBLE steps list the "
           "evidence steps that must be done first.", "",
           "> **DO NOW vs HOLD FOR MSP.** DO NOW steps are initial response: triage, preserving evidence, read-only "
           "scoping and reversible containment. Your team can run them before the MSP / IR firm takes over, however "
           "long that takes. HOLD FOR MSP steps (irreversible changes, eradication, rebuilds, restores, regulatory "
           "notices) wait until the MSP has engaged (`any-ir-firm` done), unless active damage forces the IC's hand. "
           "Then record why with `--override-reason`. If help is days or weeks away, ask the holding company and the "
           "insurer for another firm, and let the IC decide which holds can't wait that long. Notification clocks run "
           "from discovery either way: counsel tracks them from hour one.", ""]
    if "insider" in runbooks.expand_types(types):
        out += ["> **Insider investigation.** Nothing below starts until Legal authorizes it (`insider-legal-auth`). "
                "Legal picks the tier (monitor only, reduce access, or revoke) and the tool refuses every step past "
                "triage until that is recorded. Keep this plan need-to-know.", ""]
    for ph in runbooks.PHASES:
        group = [s for s in steps if s["phase"] == ph]
        if not group:
            continue
        out += [f"## {runbooks.PHASE_TITLES[ph]}", ""]
        for s in group:
            box = {"done": "x", "skipped": "-", "blocked": "!"}.get(s.get("status"), " ")
            out.append(f"- [{box}] **{s['id']}** [{runbooks.STAGES[s['stage']]}] [{EFFECT_TAG[s['effect']]}] "
                       f"({s['env']}) {fill_placeholders(s['action'], case, profile)}")
            if s["needs"]:
                out.append(f"  - first: {', '.join(n.replace('|', ' or ') for n in s['needs'])}")
            if s["note"]:
                out.append(f"  - {fill_placeholders(s['note'], case, profile)}")
            if s["command"]:
                cmd = fill_placeholders(s["command"], case, profile)
                out += [f"  - run in: {s['run_in']}", "  ```", *("  " + ln for ln in cmd.splitlines()), "  ```"]
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- step tracking with gates


def record_step(case_id, step_id, status, by=None, approved_by=None, note=None, override_reason=None):
    by, approved_by, note, override_reason = (((x or "").strip() or None) for x in (by, approved_by, note,
                                                                                    override_reason))
    case = load_case(case_id)
    steps = {s["id"]: s for s in runbooks.select(case["envs"], case["types"])}
    if step_id not in steps:
        raise SystemExit(f"error: {step_id} isn't in this case's plan. `ir.py plan --id {case_id}` lists them.")
    s = steps[step_id]
    # In an insider case every step past triage investigates or acts on a person: all of them wait for Legal.
    insider_gate = "insider" in runbooks.expand_types(case["types"]) and s["phase"] != "triage" \
        and step_id != "insider-legal-auth"
    if status == "done" and insider_gate and case["steps"].get("insider-legal-auth", {}).get("status") != "done":
        raise SystemExit(f"error: {step_id} is part of an insider investigation; record Legal's authorization first "
                         "(insider-legal-auth, --approved-by COUNSEL). Steps past triage in an insider case can't run before it.")
    if step_id == "insider-legal-auth" and status == "skipped":
        raise SystemExit("error: insider-legal-auth can't be skipped. Without Legal's authorization, stop.")
    if status == "done" and s["effect"] in GATED and not approved_by:
        raise SystemExit(f"error: {step_id} is {s['effect']}; record who approved it with --approved-by NAME")

    def met(need):  # "a|b" = any one of them; skipped counts only with a recorded reason (the IC's call)
        for n in need.split("|"):
            st = case["steps"].get(n, {})
            if n in steps and (st.get("status") == "done" or (st.get("status") == "skipped" and st.get("note"))):
                return True
        return not any(n in steps for n in need.split("|"))
    missing = [n for n in s["needs"] if not met(n)] if status == "done" else []
    bypassed = []
    if missing and s["effect"] == "irreversible":
        raise SystemExit(f"error: {step_id} is irreversible and needs these done first: {', '.join(missing)}. "
                         "Mark them done, or skipped with a --note giving the IC's reason.")
    if missing and s["effect"] != "read-only":
        # Containing before preserving is right when damage is active, but it must be a decision, not an accident.
        # A routine --note never unlocks a gate; only --override-reason does.
        if not override_reason:
            raise SystemExit(f"error: {step_id} normally comes after {', '.join(missing)} (evidence it changes or "
                             "destroys). Do those first, or, if active damage means containing now, record the "
                             "IC's decision with --override-reason \"why preservation was bypassed\".")
        print(f"warning: {step_id} recorded before {', '.join(missing)}; preservation bypassed: {override_reason}",
              file=sys.stderr)
        bypassed += missing
    # HOLD FOR MSP: eradication, rebuilds and irreversible changes wait for the MSP / IR firm unless the IC
    # decides active damage can't wait.
    msp_engaged = case["steps"].get("any-ir-firm", {}).get("status") == "done" or "any-ir-firm" not in steps
    held = status == "done" and s["stage"] == "hold" and s["effect"] in GATED and not msp_engaged
    if held and not override_reason:
        raise SystemExit(f"error: {step_id} is HOLD FOR MSP and the MSP / IR firm isn't recorded as engaged "
                         "(any-ir-firm). Wait for them, or, if active damage forces it now, record the IC's reason "
                         "with --override-reason.")
    if override_reason and not (bypassed or held):
        override_reason = None  # nothing was overridden; don't record a phantom override
    case["steps"][step_id] = {"status": status, "by": by, "approved_by": approved_by, "note": note, "ts": now()}
    if bypassed:
        case["steps"][step_id]["bypassed_needs"] = bypassed
    if override_reason:
        case["steps"][step_id]["override_reason"] = override_reason
        case["steps"][step_id]["overrode"] = (["preservation"] if bypassed else []) + (["hold-for-msp"] if held else [])
    if status == "done":
        idx = runbooks.PHASES.index(s["phase"])
        if idx > runbooks.PHASES.index(case["phase"]):
            case["phase"] = s["phase"]
    save_case(case)
    append_timeline(case_id, "action", f"{step_id} {status}" + (f": {note}" if note else ""), phase=s["phase"],
                    by=by, step=step_id, effect=s["effect"], approved_by=approved_by,
                    **({"bypassed_needs": bypassed} if bypassed else {}),
                    **({"override_reason": override_reason} if override_reason else {}))
    if override_reason:
        append_timeline(case_id, "decision", f"Safety gate overridden for {step_id} "
                        f"({', '.join(case['steps'][step_id]['overrode'])}): {override_reason}",
                        phase=s["phase"], by=approved_by or by)
    return case


# ---------------------------------------------------------------- sweep


def run_sweep(case_id, inputs, thresholds, since=None, until=None):
    if case_id:
        case = load_case(case_id)
        if "insider" in runbooks.expand_types(case["types"]) and \
                case["steps"].get("insider-legal-auth", {}).get("status") != "done":
            raise SystemExit("error: insider case. Sweeping an employee's logs is investigation, and it waits for "
                             "Legal's authorization (ir.py step --step insider-legal-auth --approved-by COUNSEL).")
    for p in inputs:
        if not Path(p).exists():
            raise SystemExit(f"error: {p} does not exist")
    for t in (since, until):
        if t and not sweeper.parse_ts(t):
            raise SystemExit(f"error: can't parse time {t!r}; use ISO 8601, e.g. 2026-12-20T03:00:00Z")
    result = sweeper.sweep(inputs, thresholds, exclude=[INCIDENTS_DIR], since=since, until=until)  # never sweep our own case files
    if case_id:
        d = case_dir(case_id)
        name = f"ir-sweep-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.json"
        (d / name).write_text(json.dumps(result, indent=2, default=str))
        s = result["summary"]
        append_timeline(case_id, "evidence", f"sweep over {len(result['files'])} file(s): "
                        + (", ".join(f"{k} {v}" for k, v in s.items()) or "no findings"), phase="scope",
                        file=name)
    return result


def _thresholds(pairs):
    out = {}
    for p in pairs or []:
        k, _, v = p.partition("=")
        if k not in sweeper.DEFAULTS or not v:
            raise SystemExit(f"error: --threshold {p}: known keys are {', '.join(sweeper.DEFAULTS)}")
        out[k] = type(sweeper.DEFAULTS[k])(v)
    return out


# ---------------------------------------------------------------- iocs


def iocs(kind="all", fmt="csv"):
    d = sweeper.read_ioc_data()
    rows = []
    if kind in ("ips", "all"):
        rows += [("ip", i["value"], i["context"], i["source"]) for i in d["ips"]]
    if kind in ("domains", "all"):
        rows += [("domain" if not i.get("weak") else "domain-watch", i["value"], i["context"], i["source"])
                 for i in d["domains"]]
        rows += [("llm-api-watch", i["value"], "Unexpected from servers", i["source"]) for i in d["llm_api_hosts"]]
    if kind == "all":
        rows += [("user-agent-prefix", u["prefix"], u["context"], u["source"]) for u in d["user_agents"]]
        rows += [("host-artifact", a["value"], a["context"], a["source"]) for a in d["host_artifacts"]]
    if fmt == "json":
        return json.dumps([dict(zip(("type", "value", "context", "source"), r)) for r in rows], indent=2)
    if fmt == "txt":
        return "\n".join(r[1] for r in rows)
    esc = lambda x: '"' + x.replace('"', '""') + '"'  # noqa: E731
    return "\n".join(["type,value,context,source"] + [",".join(esc(c) for c in r) for r in rows])


# ---------------------------------------------------------------- status and report


def status(case_id):
    case = load_case(case_id)
    steps = plan(case["envs"], case["types"], case=case)
    counts = {}
    for s in steps:
        counts.setdefault(s["phase"], {"done": 0, "total": 0})
        counts[s["phase"]]["total"] += 1
        counts[s["phase"]]["done"] += s["status"] in ("done", "skipped")
    return {"id": case_id, "company": case["company"], "severity": case["severity"], "phase": case["phase"],
            "opened": case["opened"], "progress": counts,
            "next": [s["id"] for s in steps if s["status"] == "pending"][:5]}


def build_report(case_id):
    case = load_case(case_id)
    d = case_dir(case_id)
    sweeps = [json.loads(p.read_text()) for p in sorted(d.glob("ir-sweep-*.json"))]
    triage = {p.stem: json.loads(p.read_text()) for p in sorted(d.glob("*.json"))
              if not p.name.startswith(("ir-", "app-handoff-"))}
    apps = [json.loads((d / h["saved_as"]).read_text()) for h in case.get("from_handoff") or []
            if (d / h["saved_as"]).exists()]
    return {"case": case, "timeline": read_timeline(case_id), "sweeps": sweeps, "triage": triage, "app_handoffs": apps,
            "plan": plan(case["envs"], case["types"], case=case), "evidence": read_evidence(case_id),
            "verify": evidence_verify(case_id)}


def _triage_lines(triage):
    out = []
    for k, v in triage.items():
        first = ""
        if isinstance(v, dict):
            first = (v.get("call") or v.get("kind") or v.get("summary") or "")
            first = str(first).splitlines()[0] if first else ""
        out.append(f"- `{md(k)}`: {md(first)}")
    return out


def report_md(r):
    c = r["case"]
    out = [f"# Incident {c['id']}: {md(c['company'])}", "",
           f"Severity **{c['severity']}** · phase **{runbooks.PHASE_TITLES[c['phase']]}** · opened {c['opened']} · "
           f"IC {md(c.get('commander')) or 'unassigned'}", "",
           f"Environments: {', '.join(c['envs'])}. Types: {', '.join(c['expanded_types'])}.", ""]
    findings = [f for s in r["sweeps"] for f in s["findings"]]
    if findings:
        top = sorted(findings, key=lambda f: (sweeper.SEV_ORDER[f["severity"]], -f["count"]))[:25]
        out += ["## Key findings", "", "| Sev | Finding | Actor | Count | First seen |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {f['severity']} | {md(f['title'])} | `{md(f['actor'])}` | {f['count']} | {md(f['first_seen'])} |"
                for f in top]
        out.append("")
    if r["triage"]:
        out += ["## Other tool output in this case folder", ""] + _triage_lines(r["triage"]) + [""]
    out += app_handoff_lines(r.get("app_handoffs") or [])
    out += ["## Timeline (UTC)", "", "| Time | Kind | Phase | By | What |", "| --- | --- | --- | --- | --- |"]
    out += [f"| {e['ts']} | {e['kind']} | {e.get('phase') or ''} | {md(e.get('by'))} | "
            f"{md(e['text'])}{' (approved: ' + md(e['approved_by']) + ')' if e.get('approved_by') else ''} |"
            for e in r["timeline"]]
    out.append("")
    active, blocked, bypassed, _ = _state(c, r["plan"])
    out += ["## Containment in place", ""]
    out += [f"- {i} since {x['ts']} (approved {md(x['approved_by'])})" for i, x in active] or ["- none recorded"]
    overrides = [(i, x) for i, x in c["steps"].items() if x.get("override_reason")]
    if overrides:
        out += ["", "Safety gates overridden by the IC:", ""]
        out += [f"- {i} ({', '.join(x.get('overrode', []))}): {md(x['override_reason'])}" for i, x in overrides]
    out.append("")
    st = {v["item"]: v["status"] for v in r["verify"]}
    out += ["## Evidence", ""]
    if r["evidence"]:
        bad = [i for i, v in st.items() if v != "OK"]
        handed = sorted({x["to"] for e in r["evidence"].values() for x in e["custody"]})
        out += [f"{len(r['evidence'])} item(s) registered with SHA-256 hashes; integrity at report time: "
                + ("all OK" if not bad else f"**{len(bad)} changed or missing** ({', '.join(bad)})")
                + (f". Handed to: {md(', '.join(handed))}." if handed else ". Not yet handed over."), "",
                "| Item | File | Source | Collected | Integrity |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {i} | `{md(Path(e['path']).name)}` | {md(e['source'])} | {e['ts']} | {st.get(i, '?')} |"
                for i, e in r["evidence"].items()]
    else:
        out.append("No evidence registered (`ir.py evidence add`).")
    out.append("")
    out += ["## Plan progress", ""]
    for ph in runbooks.PHASES:
        group = [s for s in r["plan"] if s["phase"] == ph]
        if group:
            done = sum(s["status"] in ("done", "skipped") for s in group)
            out.append(f"- {runbooks.PHASE_TITLES[ph]}: {done}/{len(group)}"
                       + (f" (pending: {', '.join(s['id'] for s in group if s['status'] == 'pending')})"
                          if done < len(group) else ""))
    out.append("")
    if "artex" in c["expanded_types"]:
        out += ["## What to send the FBI (FLASH-20261113-001 asks)", "",
                "Report to the local FBI field office or www.ic3.gov after counsel approves.", ""]
        out += [f"- [ ] {a}" for a in FBI_ARTEX_ASKS]
        out.append("")
    out.append("_Contains host names, identities and IOCs from a live incident. Share on a need-to-know basis; "
               "keep out of version control._")
    return "\n".join(out)


# ---------------------------------------------------------------- evidence chain of custody
# Files are hashed where they are and never moved or modified. The manifest records where each came from,
# who collected it, and every handover. `verify` re-hashes to prove nothing changed.

def _sha256(path, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(bufsize):
            h.update(chunk)
    return h.hexdigest()


def _evidence_path(case_id):
    return case_dir(case_id) / "ir-evidence.jsonl"


def read_evidence(case_id):
    p = _evidence_path(case_id)
    events = [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []
    items = {}
    for e in events:
        if e["event"] == "collected":
            items[e["item"]] = dict(e, custody=[])
        elif e["event"] == "transferred":
            for i in e["items"]:
                if i in items:
                    items[i]["custody"].append({k: e[k] for k in ("ts", "to", "by", "method")})
    return items


def _append_evidence(case_id, ev):
    with open(_evidence_path(case_id), "a") as f:
        f.write(json.dumps(ev) + "\n")


def evidence_add(case_id, paths, source, by, note=None):
    load_case(case_id)
    if not source or not by:
        raise SystemExit("error: --source (where it came from) and --by (who collected it) are required")
    files = []
    for p in paths:
        p = Path(p)
        if not p.exists():
            raise SystemExit(f"error: {p} does not exist")
        files += sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
    # Never register the case files themselves (they change on every write) or version-control internals.
    inc = INCIDENTS_DIR.resolve()
    files = [f for f in files if not f.resolve().is_relative_to(inc) and ".git" not in f.parts]
    have = read_evidence(case_id)
    known = {(i["path"], i["sha256"]) for i in have.values()}
    n, added = len(have), []
    for f in files:
        digest, st = _sha256(f), f.stat()
        if (str(f.resolve()), digest) in known:
            continue
        n += 1
        ev = {"event": "collected", "item": f"E-{n:04d}", "ts": now(), "path": str(f.resolve()), "sha256": digest,
              "bytes": st.st_size, "mtime": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
              "source": source, "by": by, "note": note}
        _append_evidence(case_id, ev)
        added.append(ev)
    if added:
        append_timeline(case_id, "evidence", f"{len(added)} item(s) registered from {source}", phase="preserve",
                        by=by, items=[a["item"] for a in added])
    return added


def evidence_transfer(case_id, item_spec, to, by, method):
    items = read_evidence(case_id)
    ids = list(items) if item_spec == "all" else [i.strip() for i in item_spec.split(",")]
    unknown = [i for i in ids if i not in items]
    if unknown:
        raise SystemExit(f"error: unknown evidence item(s): {', '.join(unknown)}")
    if not (to and by and method):
        raise SystemExit("error: --to, --by and --method are all required for a chain-of-custody entry")
    _append_evidence(case_id, {"event": "transferred", "ts": now(), "items": ids, "to": to, "by": by,
                               "method": method})
    append_timeline(case_id, "comms", f"evidence {', '.join(ids) if len(ids) < 6 else str(len(ids)) + ' items'} "
                    f"handed to {to} via {method}", phase=load_case(case_id)["phase"], by=by)
    return ids


def evidence_verify(case_id):
    out = []
    for i, e in read_evidence(case_id).items():
        p = Path(e["path"])
        status = "MISSING" if not p.exists() else ("OK" if _sha256(p) == e["sha256"] else "CHANGED")
        out.append({"item": i, "status": status, "path": e["path"], "sha256": e["sha256"]})
    return out


# ---------------------------------------------------------------- handoff package

def _state(case, steps):
    """What's in place right now: containment that's active (and must be reversed deliberately), pending
    approvals, and steps done before their preservation step."""
    by_id = {s["id"]: s for s in steps}
    rec = case["steps"]
    active = [(i, r) for i, r in rec.items() if r["status"] == "done" and i in by_id
              and by_id[i]["phase"] == "contain" and by_id[i]["effect"] in ("reversible", "irreversible")]
    blocked = [(i, r) for i, r in rec.items() if r["status"] == "blocked"]
    bypassed = [(i, r) for i, r in rec.items() if r.get("bypassed_needs")]
    nxt_gated = [s for s in steps if s["status"] == "pending" and s["stage"] == "now" and s["effect"] in GATED][:8]
    return active, blocked, bypassed, nxt_gated


def build_handoff(case_id):
    r = build_report(case_id)
    case = r["case"]
    done = {k for k, v in case["steps"].items() if v["status"] == "done"}
    plan_ids = {s["id"] for s in r["plan"]}
    checklist = []
    for env in ["any"] + case["envs"]:
        for what, why, steps in runbooks.HANDOFF.get(env, []):
            relevant = [x for x in steps if x in plan_ids]
            if steps and not relevant:
                continue  # produced only by steps outside this incident's plan: not expected here
            state = ("ready" if relevant and any(x in done for x in relevant) else
                     "manual" if not relevant else "missing")
            checklist.append({"env": env, "what": what, "why": why, "steps": relevant, "state": state})
    verify = r["verify"]
    actions = [e for e in r["timeline"] if e["kind"] == "action"]
    decisions = [e for e in r["timeline"] if e["kind"] == "decision"]
    return {"case": case, "checklist": checklist, "evidence": r["evidence"], "verify": verify,
            "actions": actions, "decisions": decisions, "sweeps": r["sweeps"], "timeline": r["timeline"],
            "triage": r["triage"], "plan": r["plan"], "app_handoffs": r["app_handoffs"]}


def handoff_md(h):
    c = h["case"]
    prof = c.get("profile")
    out = [f"# Responder handoff: {c['id']} ({md(c['company'])})", "",
           f"Prepared {now()} for the incident response team taking over or assisting. Severity **{c['severity']}**, "
           f"phase **{runbooks.PHASE_TITLES[c['phase']]}**, opened {c['opened']}, IC "
           f"{md(c.get('commander')) or 'unassigned'}.",
           "", f"Environments: {', '.join(c['envs'])}. Incident types: {', '.join(c['expanded_types'])}.", "",
           "## What we need from you first", "",
           "- Confirm the out-of-band channel and who on your side is lead.",
           "- Tell us which access you need (read-only roles, console, EDR) and what evidence format you prefer.",
           "- Review the containment in place and the actions already taken (below) before recommending changes, "
           "so nothing is undone by accident.",
           "- Agree who is IC from here, and who approves HOLD FOR MSP steps (eradication, rebuilds).", ""]
    out += contact_card(prof)
    active, blocked, bypassed, nxt = _state(c, h["plan"])
    out += ["## Containment in place now", ""]
    out += [f"- **{i}** since {r['ts']} by {md(r['by'])} (approved {md(r['approved_by'])})"
            + (f": {md(r['note'])}" if r.get("note") else "") for i, r in active] or ["- none recorded"]
    out += ["", "_Each is reversible unless marked otherwise in the plan; reversing one is a decision for the IC._", ""]
    if blocked or nxt:
        out += ["## Waiting on a decision or approval", ""]
        out += [f"- **{i}** blocked: {md(r.get('note')) or 'no reason given'}" for i, r in blocked]
        out += [f"- {s['id']} [{EFFECT_TAG[s['effect']]}]: {md(s['action'])[:160]}" for s in nxt]
        out.append("")
    if bypassed:
        out += ["## Done before their preservation step", ""]
        out += [f"- **{i}** before {', '.join(r['bypassed_needs'])}: {md(r.get('override_reason') or r.get('note'))}"
                for i, r in bypassed]
        out += ["", "_Evidence from before these changes may be incomplete._", ""]
    out += ["## Decisions so far", ""]
    out += [f"- {e['ts']} {md(e.get('by'))}: {md(e['text'], 600)}" for e in h["decisions"]] or ["- none recorded"]
    out += ["", "## Evidence readiness", "", "| Env | Item | State | Plan steps |", "| --- | --- | --- | --- |"]
    icon = {"ready": "ready", "missing": "**missing**", "manual": "confirm"}
    out += [f"| {i['env']} | {i['what']} | {icon[i['state']]} | {', '.join(i['steps'])} |" for i in h["checklist"]]
    out += ["", "_ready = the producing step is marked done; missing = in the plan but not done; confirm = no plan "
            "step produces it, so check by hand._", ""]
    bad = [v for v in h["verify"] if v["status"] != "OK"]
    out += ["## Evidence manifest (SHA-256, chain of custody)", ""]
    if h["evidence"]:
        out += ["| Item | File | Bytes | SHA-256 | Source | Collected | By | Integrity | Handed to |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        st = {v["item"]: v["status"] for v in h["verify"]}
        for i, e in h["evidence"].items():
            hand = "; ".join(f"{md(x['to'])} ({x['ts']}, {md(x['method'])})" for x in e["custody"]) or "-"
            out.append(f"| {i} | `{md(Path(e['path']).name)}` | {e['bytes']} | `{e['sha256']}` | {md(e['source'])} | "
                       f"{e['ts']} | {md(e['by'])} | {st.get(i, '?')} | {hand} |")
        out.append("")
        if bad:
            out += [f"**Integrity warning:** {len(bad)} item(s) changed or missing since collection: "
                    + ", ".join(f"{b['item']} {b['status']}" for b in bad) + ". Say so to the receiving team.", ""]
    else:
        out += ["No evidence registered yet (`ir.py evidence add`).", ""]
    out += ["## Actions already taken", ""]
    out += [f"- {a['ts']} {md(a['text'], 600)}" + (f" (approved: {md(a['approved_by'])})" if a.get("approved_by") else "")
            + (f" [{a.get('effect')}]" if a.get("effect") else "") for a in h["actions"]] or ["- none recorded"]
    findings = sorted((f for s in h["sweeps"] for f in s["findings"]),
                      key=lambda f: (sweeper.SEV_ORDER[f["severity"]], -f["count"]))[:15]
    if findings:
        out += ["", "## Leads from log sweeps", "", "| Sev | Finding | Actor | First seen |", "| --- | --- | --- | --- |"]
        out += [f"| {f['severity']} | {md(f['title'])} | `{md(f['actor'])}` | {md(f['first_seen'])} |" for f in findings]
    if h["triage"]:
        out += ["", "## Other tool output in the case folder", ""] + _triage_lines(h["triage"])
    if h.get("app_handoffs"):
        out += [""] + app_handoff_lines(h["app_handoffs"])
    out += ["", "## Full timeline", "", "See `ir-timeline.jsonl` in the case folder, or `ir.py report`.", "",
            "_Confidential incident material. Share only with the engaged responders, over the agreed channel._"]
    return "\n".join(out)


# ---------------------------------------------------------------- sitrep

def sitrep_md(case_id, minutes=30):
    """A status update for executives and the holding company, so they don't need to join the technical bridge.
    The tool fills what the case knows; the scribe fills the facts and unknowns only people know."""
    r = build_report(case_id)
    c = r["case"]
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")
    recent = [e for e in r["timeline"] if e["ts"] >= cutoff]
    active, blocked, bypassed, nxt = _state(c, r["plan"])
    crit = sorted((f for s in r["sweeps"] for f in s["findings"] if sweeper.SEV_ORDER[f["severity"]] <= 1),
                  key=lambda f: (sweeper.SEV_ORDER[f["severity"]], -f["count"]))[:5]
    now_pending = [s for s in r["plan"] if s["stage"] == "now" and s["status"] == "pending"]
    msp = c["steps"].get("any-ir-firm", {}).get("status") == "done"
    out = [f"# Sitrep {now()}: {c['id']} ({md(c['company'])})", "",
           f"**Severity {c['severity']}** · phase {runbooks.PHASE_TITLES[c['phase']]} · IC "
           f"{md(c.get('commander')) or 'unassigned'} · MSP/IR firm {'engaged' if msp else '**not yet engaged**'} · "
           f"opened {c['opened']}", "",
           "## Current status", "", "- <one sentence the IC agrees with: what is happening and whether it is contained>", "",
           "## Confirmed facts", ""]
    out += [f"- {md(e['text'], 300)} ({e['ts']})" for e in r["timeline"] if e["kind"] == "event"][-8:] or [
        "- <fill in: what we know for certain, with times>"]
    out += [f"- Sweep: {f['severity']} {md(f['title'])} (`{md(f['actor'])}`)" for f in crit]
    out += ["", "## Unknowns", "", "- <fill in: how they got in, what they took, whether they still have access>", "",
            f"## Actions in the last {minutes} minutes", ""]
    out += [f"- {e['ts']} {md(e['text'], 300)}" for e in recent if e["kind"] in ("action", "decision", "comms")] \
        or ["- none recorded"]
    out += ["", "## Containment in place", ""]
    out += [f"- {i} ({r_['ts']})" for i, r_ in active] or ["- none yet"]
    out += ["", f"## Next {minutes} minutes", ""]
    out += [f"- {s['id']}: {md(s['action'], 160)}" for s in now_pending[:5]] or ["- <fill in>"]
    out += ["", "## Decisions needed (and from whom)", ""]
    out += [f"- {i}: {md(r_.get('note')) or 'blocked'}" for i, r_ in blocked]
    out += [f"- Approve {s['id']} [{EFFECT_TAG[s['effect']]}]" for s in nxt[:5]]
    if not (blocked or nxt):
        out.append("- none")
    if c.get("escalation"):
        out += ["", f"_Escalation: {md(c['escalation'])}_"]
    out += ["", f"_Next sitrep in {minutes} minutes. Confidential: send only over the out-of-band channel._"]
    return "\n".join(out)


# ---------------------------------------------------------------- first hour

FIRST_HOUR = HERE.parent / "cookbook" / "first-hour.md"


def first_hour_md(case=None, profile=None):
    out = []
    if case:
        out += [f"# Case {case['id']}: {md(case['company'])}, {case['severity']}", ""]
        if case.get("escalation"):
            out += [f"> **{md(case['escalation'])}**", ""]
    out += contact_card(profile)
    out.append(FIRST_HOUR.read_text())
    return "\n".join(out)


# ---------------------------------------------------------------- IaC templates

IAC_DIR = HERE.parent / "iac"
IAC_TARGETS = {"aws-terraform": "terraform/aws", "aws-cloudformation": "cloudformation",
               "gcp-terraform": "terraform/gcp", "azure-terraform": "terraform/azure"}


def iac_copy(target, out):
    src = IAC_DIR / IAC_TARGETS[target]
    dst = Path(out)
    if dst.exists() and any(dst.iterdir()):
        raise SystemExit(f"error: {dst} is not empty; choose a new directory so nothing is overwritten")
    shutil.copytree(src, dst, dirs_exist_ok=True)
    return sorted(str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file())


# ---------------------------------------------------------------- CLI


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("first-hour")
    s.add_argument("--id")
    s.add_argument("--profile")

    s = sub.add_parser("profile")
    psub = s.add_subparsers(dest="pcmd", required=True)
    e = psub.add_parser("init")
    e.add_argument("--out", required=True)
    e = psub.add_parser("check")
    e.add_argument("--profile")

    s = sub.add_parser("open")
    s.add_argument("--id", required=True)
    s.add_argument("--company", required=True)
    s.add_argument("--env", help="required unless --from-handoff suggests environments")
    s.add_argument("--type", help="required unless --from-handoff suggests types")
    s.add_argument("--from-handoff", metavar="FILE", help="an application incident handoff (incident-handoff/v1, "
                   "from llm-app-hardening's report.py --incident-handoff): pre-fills types and envs, records its "
                   "leads on the timeline")
    s.add_argument("--severity", required=True, choices=SEVERITIES)
    s.add_argument("--commander")
    s.add_argument("--profile")

    s = sub.add_parser("update")
    s.add_argument("--id", required=True)
    s.add_argument("--by", required=True)
    s.add_argument("--reason", required=True)
    s.add_argument("--severity", choices=SEVERITIES)
    s.add_argument("--add-env")
    s.add_argument("--add-type")
    s.add_argument("--commander")
    s.add_argument("--profile")
    s.add_argument("--from-handoff", metavar="FILE", help="record an application incident handoff in this case")
    s.add_argument("--from-containment", metavar="FILE", help="record a containment result (containment-result/v1): "
                                                              "what was disabled, its commit and rollback")

    s = sub.add_parser("drill")
    s.add_argument("--scenario", choices=list(drill.SCENARIOS))
    s.add_argument("--out")

    s = sub.add_parser("sitrep")
    s.add_argument("--id", required=True)
    s.add_argument("--minutes", type=int, default=30)
    s.add_argument("--out")

    s = sub.add_parser("log")
    s.add_argument("--id", required=True)
    s.add_argument("--text", required=True)
    s.add_argument("--phase", choices=runbooks.PHASES)
    s.add_argument("--kind", choices=KINDS, default="event")
    s.add_argument("--by")

    s = sub.add_parser("sweep")
    s.add_argument("--id")
    s.add_argument("--input", action="append", required=True)
    s.add_argument("--threshold", action="append")
    s.add_argument("--since", help="ISO 8601; ignore events before this")
    s.add_argument("--until", help="ISO 8601; ignore events after this")
    s.add_argument("--format", choices=["md", "json"], default="md")

    s = sub.add_parser("plan")
    s.add_argument("--id")
    s.add_argument("--env")
    s.add_argument("--type")
    s.add_argument("--phase", choices=runbooks.PHASES)
    s.add_argument("--mode", choices=["now", "hold", "all"], default="all",
                   help="now = initial response your team runs before the MSP arrives; hold = waits for the MSP")
    s.add_argument("--profile", help="fill placeholders from a Day-0 profile when planning without --id")
    s.add_argument("--format", choices=["md", "json"], default="md")

    s = sub.add_parser("step")
    s.add_argument("--id", required=True)
    s.add_argument("--step", required=True)
    s.add_argument("--status", required=True, choices=["done", "skipped", "blocked"])
    s.add_argument("--by")
    s.add_argument("--approved-by")
    s.add_argument("--note", help="routine comment (host, ticket, PR). Never unlocks a gate")
    s.add_argument("--override-reason", help="the IC's reason for overriding a safety gate (preservation first, "
                   "HOLD FOR MSP) because active damage can't wait")

    s = sub.add_parser("status")
    s.add_argument("--id", required=True)

    s = sub.add_parser("iocs")
    s.add_argument("--format", choices=["csv", "txt", "json"], default="csv")
    s.add_argument("--kind", choices=["ips", "domains", "all"], default="all")

    s = sub.add_parser("report")
    s.add_argument("--id", required=True)
    s.add_argument("--format", choices=["md", "json"], default="md")
    s.add_argument("--out")

    s = sub.add_parser("evidence")
    esub = s.add_subparsers(dest="ecmd", required=True)
    e = esub.add_parser("add")
    e.add_argument("--id", required=True)
    e.add_argument("--path", action="append", required=True)
    e.add_argument("--source", required=True)
    e.add_argument("--by", required=True)
    e.add_argument("--note")
    e = esub.add_parser("transfer")
    e.add_argument("--id", required=True)
    e.add_argument("--item", required=True)
    e.add_argument("--to", required=True)
    e.add_argument("--by", required=True)
    e.add_argument("--method", required=True)
    e = esub.add_parser("verify")
    e.add_argument("--id", required=True)

    s = sub.add_parser("handoff")
    s.add_argument("--id", required=True)
    s.add_argument("--out")

    s = sub.add_parser("iac")
    s.add_argument("--target", choices=list(IAC_TARGETS))
    s.add_argument("--out")

    a = ap.parse_args(argv)
    # Whitespace-only values never satisfy a gate or count as a reason.
    for k in ("approved_by", "override_reason", "note", "reason", "by", "commander"):
        if hasattr(a, k) and isinstance(getattr(a, k), str):
            setattr(a, k, getattr(a, k).strip() or None)
    envs_all, types_all = list(runbooks.ENVS), list(runbooks.TYPES)

    if a.cmd == "first-hour":
        case = load_case(a.id) if a.id else None
        prof = resolve_profile(a.profile, case)
        print(first_hour_md(case, prof))
    elif a.cmd == "profile":
        if a.pcmd == "init":
            out = Path(a.out)
            if out.exists():
                raise SystemExit(f"error: {out} exists; not overwriting it")
            shutil.copyfile(PROFILE_TEMPLATE, out)
            print(f"wrote {out}. Fill it in, then: ir.py profile check --profile {out}")
        else:
            path = find_profile(a.profile)
            if not path:
                raise SystemExit("error: no profile found (--profile, IR_PROFILE, or ./ir-profile.toml). "
                                 "Create one: ir.py profile init --out ir-profile.toml")
            missing, warnings = profile_check(load_profile(path))
            for w in warnings:
                print(f"warning: {w}")
            for m in missing:
                print(f"missing: {m}")
            print(f"{path}: " + ("ready" if not missing else f"{len(missing)} required field(s) empty"))
            return 1 if missing else 0
    elif a.cmd == "open":
        path = find_profile(a.profile)
        handoff = None
        if a.from_handoff:
            handoff, warns = load_app_handoff(a.from_handoff)
            for w in warns:
                print(f"warning: handoff: {w}", file=sys.stderr)
        elif not (a.env and a.type):
            raise SystemExit("error: --env and --type are required (or --from-handoff FILE)")
        case = open_case(a.id, a.company, _csv(a.env, envs_all, "env"), _csv(a.type, types_all, "type"),
                         a.severity, a.commander, profile_path=path, handoff=handoff)
        if handoff:
            print(f"recorded {handoff['summary']} on the timeline (leads only: no step is marked done). Types "
                  f"{','.join(case['types'])}, envs {','.join(case['envs'])}.")
        if not path:
            print("warning: no Day-0 profile (--profile, IR_PROFILE or ./ir-profile.toml). Contacts and account "
                  "ids won't be filled in. Add one later: ir.py update --profile PATH", file=sys.stderr)
        if case.get("escalation"):
            print(case["escalation"])
        print(f"opened {case['id']} at {INCIDENTS_DIR / case['id']}. Next: `ir.py first-hour --id {case['id']}`, "
              f"then `ir.py plan --id {case['id']} --mode now`")
    elif a.cmd == "update":
        handoff = None
        if a.from_handoff:
            handoff, warns = load_app_handoff(a.from_handoff)
            for w in warns:
                print(f"warning: handoff: {w}", file=sys.stderr)
        cont = None
        if a.from_containment:
            cont, warns = load_containment(a.from_containment, a.id)
            for w in warns:
                print(f"warning: containment: {w}", file=sys.stderr)
        case, changes, notes = update_case(a.id, a.by, a.reason, a.severity,
                                           _csv(a.add_env, envs_all, "env") if a.add_env else [],
                                           _csv(a.add_type, types_all, "type") if a.add_type else [],
                                           a.commander, a.profile, handoff=handoff, containment=cont)
        print("updated: " + "; ".join(changes))
        for n in notes:
            print(n)
    elif a.cmd == "drill":
        if not a.scenario:
            for k, v in drill.SCENARIOS.items():
                print(f"{k:18} {v}")
            print("\nir.py drill --scenario <name> --out ./drill-practice   writes synthetic logs and an inject sheet")
        else:
            if not a.out:
                raise SystemExit("error: --out DIR is required with --scenario")
            r = drill.build(a.scenario, a.out)
            print(f"wrote {len(r['files'])} files to {r['out']}. Facilitator: read {r['out']}/INJECTS.md first.")
            print(f"Start: ir.py open --id {r['case_id']} --company <CO> --env {r['envs']} --type {r['case_types']} "
                  f"--severity {r['severity']} --commander <IC>")
    elif a.cmd == "sitrep":
        text = sitrep_md(a.id, a.minutes)
        out = Path(a.out) if a.out else case_dir(a.id) / f"sitrep-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        append_timeline(a.id, "comms", f"sitrep written to {out}", phase=load_case(a.id)["phase"])
        print(text)
    elif a.cmd == "log":
        load_case(a.id)
        append_timeline(a.id, a.kind, a.text, phase=a.phase, by=a.by)
        print("logged")
    elif a.cmd == "sweep":
        r = run_sweep(a.id, a.input, _thresholds(a.threshold), a.since, a.until)
        print(sweeper.to_md(r) if a.format == "md" else json.dumps(r, indent=2, default=str))
    elif a.cmd == "plan":
        if a.id:
            case = load_case(a.id)
            envs, types = case["envs"], case["types"]
        elif a.env and a.type:
            case, envs, types = None, _csv(a.env, envs_all, "env"), _csv(a.type, types_all, "type")
        else:
            raise SystemExit("error: give --id, or both --env and --type")
        prof = resolve_profile(a.profile, case)
        steps = plan(envs, types, a.phase, case, a.mode)
        text = plan_md(steps, envs, types, case, prof, a.mode) if a.format == "md" else json.dumps(steps, indent=2)
        if case:  # the saved plan is always the full one; --phase / --mode only filter what's printed
            full = plan(envs, types, None, case)
            (case_dir(case["id"]) / "ir-plan.md").write_text(plan_md(full, envs, types, case, prof))
        print(text)
    elif a.cmd == "step":
        record_step(a.id, a.step, a.status, a.by, a.approved_by, a.note, a.override_reason)
        print(f"{a.step}: {a.status}")
    elif a.cmd == "status":
        print(json.dumps(status(a.id), indent=2))
    elif a.cmd == "iocs":
        print(iocs(a.kind, a.format))
    elif a.cmd == "evidence":
        if a.ecmd == "add":
            added = evidence_add(a.id, a.path, a.source, a.by, a.note)
            print(json.dumps([{k: x[k] for k in ("item", "path", "sha256", "bytes")} for x in added], indent=2))
            if not added:
                print("nothing new: every file is already registered with the same hash", file=sys.stderr)
        elif a.ecmd == "transfer":
            print(f"recorded handover of {len(evidence_transfer(a.id, a.item, a.to, a.by, a.method))} item(s)")
        else:
            res = evidence_verify(a.id)
            print(json.dumps(res, indent=2))
            if any(r["status"] != "OK" for r in res):
                return 2
    elif a.cmd == "handoff":
        text = handoff_md(build_handoff(a.id))
        out = Path(a.out) if a.out else case_dir(a.id) / "HANDOFF.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        append_timeline(a.id, "comms", f"handoff package written to {out}", phase=load_case(a.id)["phase"])
        print(f"wrote {out}")
    elif a.cmd == "iac":
        if not a.target:
            for t, d in IAC_TARGETS.items():
                print(f"{t:20} {IAC_DIR / d}")
            print("\nReview before use: read iac/README.md. Apply only through your normal change control.")
        else:
            if not a.out:
                raise SystemExit("error: --out DIR is required with --target")
            for f in iac_copy(a.target, a.out):
                print(f"{a.out}/{f}")
    elif a.cmd == "report":
        r = build_report(a.id)
        text = report_md(r) if a.format == "md" else json.dumps(r, indent=2, default=str)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(text)
            print(f"wrote {a.out}", file=sys.stderr)
        else:
            print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
