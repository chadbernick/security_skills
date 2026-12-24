#!/usr/bin/env python3
"""incident-response sweep: read exported logs and flag signals of high-speed automated / agentic intrusions (such
as ARTEX) plus standard cloud, identity and web compromises. Standard library only. Read-only: it opens the files
you name and nothing else, makes no network calls.

Formats (auto-detected per file; .gz files are read transparently, detected by their magic bytes):
  access      Apache/nginx combined or common log format
  iis         IIS W3C extended log (#Fields: header)
  eve         Suricata eve.json (http, alert, dns, tls events; stats/flow lines are skipped cheaply)
  cloudtrail  AWS CloudTrail: {"Records": [...]}, a JSON array, or JSON lines
  okta        Okta System Log (/api/v1/logs JSON array, or JSON lines)
  entra-signin  Microsoft Entra sign-in logs: Graph JSON export ({"value": [...]}, array, or JSON lines), or a
                Log Analytics / Sentinel export of SigninLogs, AADNonInteractiveUserSignInLogs,
                AADServicePrincipalSignInLogs or AADManagedIdentitySignInLogs (PascalCase rows as a JSON array or
                JSON lines, e.g. `az monitor log-analytics query` output)
  entra-audit   Microsoft Entra audit logs: Graph directoryAudits export, or a Log Analytics AuditLogs export
  gcp-audit   Google Cloud Audit Logs (`gcloud logging read --format=json` array, {"entries": [...]}, or JSON lines)
  text        anything else: proxy, DNS, firewall, EDR exports. Matched against IOC strings only.

Files of the same format are analysed together (access and iis share one HTTP analysis), so window and
multi-region rules fire across rotated logs, per-region CloudTrail objects and chunked exports. Files are
streamed; only single-document JSON exports are loaded whole.

The durable signal of an agentic intrusion is behavioural (machine-speed bursts, exhaustive retries, several
attack chains at once from one source). Static IOCs are included but rotate cheaply; a sweep with no IOC hits is
not a clearance.
"""
from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import itertools
import json
import re
import zlib
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
IOC_FILE = HERE.parent / "data" / "artex-iocs.json"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

DEFAULTS = {
    "burst_per_min": 100,      # requests from one source in any 60 s window
    "fuzz_paths": 300,         # distinct paths from one source...
    "fuzz_4xx_ratio": 0.6,     # ...mostly 4xx = directory/route fuzzing (FBI: 500+ requests)
    "enum_ids": 25,            # distinct numeric ids on one route template = sequential enumeration / IDOR
    "login_posts": 30,         # POSTs to auth endpoints from one source in 10 min
    "spray_users": 10,         # distinct users failing from one IP in 60 min
    "dryrun_count": 10,        # EC2 DryRun responses from one principal in 5 min
    "denied_count": 20,        # AccessDenied from one principal in 5 min...
    "denied_actions": 8,       # ...across this many distinct API calls = permission mapping
    "secret_reads": 20,        # GetSecretValue/GetParameter/Decrypt from one principal in 5 min
    "s3_reads": 500,           # GetObject from one principal in 10 min (needs S3 data events)
    "agentic_categories": 3,   # distinct technique categories from one source within 30 min
    "flood_per_min": 3000,     # total requests per minute across all sources...
    "flood_sources": 50,       # ...from at least this many distinct sources = distributed flood (DDoS)
}


def _artifact_re(s):
    """Word-boundary match for an IOC string. A boundary is only required on an edge whose character is a word
    character (so '/opt/artex/' still matches inside a longer path). suffix entries (file extensions such as
    '.sorry') only need the right boundary."""
    v = s["value"].lower()
    if s.get("suffix"):
        return re.compile(re.escape(v) + r"\b")
    left = r"(?<![\w])" if re.match(r"\w", v[:1]) else ""
    right = r"(?![\w])" if re.match(r"\w", v[-1:]) else ""
    return re.compile(left + re.escape(v) + right)


def refang(v):
    """Undo defanging: 1[.]2[.]3[.]4 -> 1.2.3.4, hxxp -> http. The shipped IOC file is defanged on purpose."""
    return re.sub(r"^hxxp", "http", v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":"))


def read_ioc_data(path=IOC_FILE):
    """The IOC file with every value/prefix refanged, ready to match against logs."""
    d = json.loads(Path(path).read_text())
    for v in d.values():
        if isinstance(v, list):
            for i in v:
                for k in ("value", "prefix"):
                    if isinstance(i, dict) and isinstance(i.get(k), str):
                        i[k] = refang(i[k])
    return d


def load_iocs(path=IOC_FILE):
    d = read_ioc_data(path)
    strings = d["host_artifacts"] + d["tools"]
    return {
        "ips": {i["value"]: i for i in d["ips"]},
        "domains": d["domains"] + [dict(h, context="LLM API endpoint (suspicious only from servers that "
                                              "shouldn't call one)", weak=True) for h in d["llm_api_hosts"]],
        "uas": d["user_agents"],
        "tool_uas": d["tool_user_agents"],
        "strings": strings,
        "string_res": [(_artifact_re(s), s) for s in strings],  # compiled once per sweep
        "sources": d["sources"],
    }


# ---------------------------------------------------------------- small helpers


def _int(v, default=0):
    """int() for attacker- or exporter-controlled fields: '200', 200, 200.0, '100.0' work; junk gives default."""
    if isinstance(v, bool) or v is None:
        return default
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        try:
            return int(float(v))
        except (TypeError, ValueError, OverflowError):
            return default


def _d(v):
    return v if isinstance(v, dict) else {}


def _clip(s, n=120):
    s = str(s)
    return s if len(s) <= n else s[:n - 3] + "..."


def md_cell(s, limit=300):
    """Make an untrusted value safe to drop into a markdown table cell or list item: escape pipes (doubling any
    backslashes right before them so they can't un-escape the pipe), collapse CR/LF to spaces, swap backticks for
    quotes so code spans can't be closed early, and truncate to `limit` characters."""
    s = "" if s is None else str(s)
    s = re.sub(r"[\r\n]+", " ", s).replace("`", "'")
    s = _clip(s, limit) if limit else s
    return re.sub(r"(\\*)\|", lambda m: m.group(1) * 2 + "\\|", s)


# ---------------------------------------------------------------- time


MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                      "Nov", "Dec"], 1)}


def parse_ts(s):
    if not s:
        return None
    if isinstance(s, (int, float)):
        return dt.datetime.fromtimestamp(s, dt.timezone.utc)
    s = str(s).strip()
    m = re.match(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?", s)  # access log
    if m:
        d, mon, y, H, M, S, tz = m.groups()
        off = dt.timezone.utc
        if tz:
            sign = 1 if tz[0] == "+" else -1
            off = dt.timezone(sign * dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])))
        return dt.datetime(int(y), MONTHS.get(mon, 1), int(d), int(H), int(M), int(S), tzinfo=off)
    s = s.replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)  # eve: +0000
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Entra: 7 fractional digits
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def iso(t):
    return t.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z") if t else None


WINDOW = [None, None]  # [since, until], set by sweep(); events with no timestamp are kept


def in_window(t):
    lo, hi = WINDOW
    return t is None or ((lo is None or t >= lo) and (hi is None or t <= hi))


def max_in_window(times, seconds):
    """Largest number of events inside any window of `seconds`, and the window's start."""
    ts = sorted(t for t in times if t)
    best, start, j = 0, None, 0
    for i, t in enumerate(ts):
        while (t - ts[j]).total_seconds() > seconds:
            j += 1
        if i - j + 1 > best:
            best, start = i - j + 1, ts[j]
    return best, start


def max_distinct_in_window(pairs, seconds):
    """Largest number of distinct keys among (time, key) pairs inside any window of `seconds`, and its start.
    Pairs without a time count in every window."""
    timed = sorted(((t, k) for t, k in pairs if t), key=lambda x: x[0])
    untimed = Counter(k for t, k in pairs if not t)
    cur = Counter(untimed)
    best, start, j = len(cur), None, 0
    for i, (t, k) in enumerate(timed):
        cur[k] += 1
        while (t - timed[j][0]).total_seconds() > seconds:
            kj = timed[j][1]
            cur[kj] -= 1
            if not cur[kj]:
                del cur[kj]
            j += 1
        if len(cur) > best:
            best, start = len(cur), timed[j][0]
    return best, start


def distinct_windows(pairs, seconds, threshold):
    """Merged (start, end) intervals covering every window of `seconds` that holds at least `threshold` distinct
    keys among (time, key) pairs. Pairs without a time count in every window (as in max_distinct_in_window)."""
    timed = sorted(((t, k) for t, k in pairs if t), key=lambda x: x[0])
    cur = Counter(k for t, k in pairs if not t)
    out, j = [], 0
    for t, k in timed:
        cur[k] += 1
        while (t - timed[j][0]).total_seconds() > seconds:
            kj = timed[j][1]
            cur[kj] -= 1
            if not cur[kj]:
                del cur[kj]
            j += 1
        if len(cur) >= threshold:
            a = timed[j][0]
            if out and a <= out[-1][1]:
                out[-1] = (out[-1][0], t)
            else:
                out.append((a, t))
    return out


def _acc():
    """Bounded evidence accumulator for summary rules: [first time, last time, up to 3 sample refs]."""
    return [None, None, []]


def _note(acc, ts, ref, n=3):
    if ts:
        if acc[0] is None or ts < acc[0]:
            acc[0] = ts
        if acc[1] is None or ts > acc[1]:
            acc[1] = ts
    if ref and len(acc[2]) < n:
        acc[2].append(ref)


# ---------------------------------------------------------------- format detection and parsing


ACCESS_RE = re.compile(
    r'^(?P<src>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


READ_ERRORS = (gzip.BadGzipFile, EOFError, zlib.error, OSError)
_READ_FAILURES = {}  # path -> (last line read, error); filled while reading, reported and reset by sweep()


def _is_gzip(path):
    with open(path, "rb") as f:
        return f.read(2) == b"\x1f\x8b"


def _open(path):
    """Open a log for reading as text, decompressing gzip (detected by magic bytes, not the extension)."""
    if _is_gzip(path):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def _lines(path):
    """Yield (lineno, line), streaming. A corrupt or truncated file stops the stream and is recorded, not raised."""
    n = 0
    try:
        with _open(path) as f:
            for n, line in enumerate(f, 1):
                yield n, line
    except READ_ERRORS as e:
        _READ_FAILURES.setdefault(str(path), (n, f"{type(e).__name__}: {e}"))


_UNWRAP = ("Records", "value", "entries")


def _unwrap(obj):
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for k in _UNWRAP:
            if isinstance(obj.get(k), list):
                return obj[k]
        return [obj]
    return []


def _json_records(path):
    """Yield (location, record) from one file: JSON lines streamed line by line, or a single JSON document
    ({"Records": [...]}, {"value": [...]}, {"entries": [...]}, an array) loaded whole. It is JSON lines when the
    first non-empty line parses as a complete object and more lines follow."""
    it = _lines(path)
    first = None
    for n, line in it:
        if line.strip():
            first = (n, line)
            break
    if first is None:
        return
    try:
        obj = json.loads(first[1])
    except json.JSONDecodeError:
        obj = None
    nxt = None
    if isinstance(obj, dict):
        for n, line in it:
            if line.strip():
                nxt = (n, line)
                break
    if isinstance(obj, dict) and nxt is not None:  # JSON lines
        for n, line in itertools.chain([first, nxt], it):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            recs = _unwrap(rec)
            for i, r in enumerate(recs, 1):
                if isinstance(r, dict):
                    yield (f"{path}:{n}" if len(recs) == 1 else f"{path}:{n}#{i}"), r
        return
    if obj is None:  # multi-line document: has to be parsed whole
        text = first[1] + "".join(line for _, line in it)
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        del text
        if obj is None:  # not one document after all: salvage whatever lines are objects
            for n, line in _lines(path):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        r = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(r, dict):
                        yield f"{path}:{n}", r
            return
    for i, r in enumerate(_unwrap(obj), 1):
        if isinstance(r, dict):
            yield f"{path}:{i}", r


def _head(path, size=65536):
    with _open(path) as f:
        return f.read(size)


def detect_format(path):
    try:
        head = _head(path)
    except READ_ERRORS as e:
        _READ_FAILURES.setdefault(str(path), (0, f"{type(e).__name__}: {e}"))
        return "unreadable"
    first = next((ln for ln in head.splitlines() if ln.strip()), "")
    if first.startswith("#Software: Microsoft Internet Information Services") or first.startswith("#Fields:") \
            or "\n#Fields:" in head:
        return "iis"
    if first.lstrip().startswith(("{", "[")):
        if '"event_type"' in head:
            return "eve"
        if '"eventSource"' in head and '"eventName"' in head:
            return "cloudtrail"
        if all(re.search(rf'"{k}"\s*:', head) for k in ("eventType", "actor", "outcome")):
            return "okta"
        # Entra: Graph exports (camelCase) or Log Analytics / Sentinel table exports (PascalCase, often with a
        # "Type" column naming the table).
        table = re.search(r'"Type"\s*:\s*"(\w+)"', head)
        if table and table.group(1) == "AuditLogs":
            return "entra-audit"
        if table and table.group(1) in LA_SIGNIN_TABLES:
            return "entra-signin"
        if re.search(r'"[aA]ctivityDisplayName"\s*:', head) or (
                '"OperationName"' in head and ('"InitiatedBy"' in head or '"TargetResources"' in head)):
            return "entra-audit"
        if '"protoPayload"' in head and '"methodName"' in head:
            return "gcp-audit"
        if '"userPrincipalName"' in head or '"servicePrincipalId"' in head:
            return "entra-signin"
        if '"ResultType"' in head and any(f'"{k}"' in head for k in ("UserPrincipalName", "ServicePrincipalId",
                                                                         "ServicePrincipalName")):
            return "entra-signin"
        return "text"
    if ACCESS_RE.match(first):
        return "access"
    return "text"


def iter_http(path, fmt):
    """Normalized HTTP events: dict(ts, src, method, path, status, ua, ref, len). ref is "path:line"."""
    if fmt == "access":
        for n, line in _lines(path):
            m = ACCESS_RE.match(line)
            if m:
                yield {"ts": parse_ts(m["ts"]), "src": m["src"], "method": m["method"], "path": m["path"],
                       "status": _int(m["status"]), "ua": m["ua"] or "", "ref": f"{path}:{n}",
                       "len": m["bytes"]}
    elif fmt == "iis":
        fields = []
        for n, line in _lines(path):
            if line.startswith("#Fields:"):
                fields = line.split()[1:]
                continue
            if line.startswith("#") or not fields:
                continue
            v = dict(zip(fields, line.split()))
            q = v.get("cs-uri-query", "-")
            p = v.get("cs-uri-stem", "/") + ("" if q in ("-", "") else "?" + q)
            yield {"ts": parse_ts(f"{v.get('date', '')}T{v.get('time', '')}"), "src": v.get("c-ip", "?"),
                   "method": v.get("cs-method", "GET"), "path": p, "status": _int(v.get("sc-status")),
                   "ua": v.get("cs(User-Agent)", "").replace("+", " "), "ref": f"{path}:{n}",
                   "len": v.get("sc-bytes")}


def iter_eve(path):
    """Yield (location, record) for http/alert/dns/tls events."""
    keep = re.compile(r'"event_type":\s*"(http|alert|dns|tls)"')
    for n, line in _lines(path):
        if not keep.search(line[:400]):  # stats/flow lines (most of a busy eve.json) are skipped unparsed
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(r, dict):
            yield f"{path}:{n}", r


# ---------------------------------------------------------------- findings


class Findings:
    def __init__(self):
        self.items = {}

    def add(self, rule, severity, title, actor, ref, ts=None, technique="", why="", nxt="", count=1, extra=None,
            refs=(), last=None):
        """ref: one evidence location; refs: more (sample locations for summary rules). last: latest event time,
        when it differs from ts (summary rules spanning many events)."""
        k = (rule, actor, title)
        f = self.items.get(k)
        if f is None:
            f = self.items[k] = {"rule": rule, "severity": severity, "title": title, "actor": actor,
                                 "technique": technique, "count": 0, "first_seen": None, "last_seen": None,
                                 "evidence": [], "why": why, "next": nxt}
        f["count"] += count
        if extra:
            f.update(extra)
        for x in (ts, last):
            if x:
                t = iso(x)
                f["first_seen"] = min(filter(None, [f["first_seen"], t]))
                f["last_seen"] = max(filter(None, [f["last_seen"], t]))
        for r in ([ref] if ref else []) + list(refs):
            if len(f["evidence"]) >= 5:
                break
            if r not in f["evidence"]:
                f["evidence"].append(r)
        if SEV_ORDER[severity] < SEV_ORDER[f["severity"]]:
            f["severity"] = severity

    def sorted(self):
        return sorted(self.items.values(), key=lambda f: (SEV_ORDER[f["severity"]], -f["count"], f["rule"]))


# technique categories used for the composite "agentic pattern" finding
CAT = {"fuzz": "recon", "sensitive-probe": "recon", "tool-ua": "recon", "artex-ua": "recon",
       "injection-probe": "exploit", "ssrf-metadata": "exploit", "enum": "idor", "login": "credential",
       "webshell": "persistence", "shell-cmd": "execution"}

SENSITIVE = re.compile(r"(?i)(/\.env\b|/\.git/|\.js\.map\b|/\.aws/|/actuator\b|/server-status|/phpinfo|"
                       r"/wp-config|/web\.config|/swagger|/openapi\.json|/api-docs|/\.ssh/|/config\.(json|ya?ml)\b|"
                       r"/backup\.(zip|tar|sql)|\.bak\b|/etc/(passwd|shadow))")
INJECTION = re.compile(r"(?i)(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|'(\s|\+|%20)*or(\s|\+|%20)|sleep\(|"
                       r"benchmark\(|\{\{\s*7\s*\*\s*7|\$\{7\*7\}|%7b%7b7\*7|<!entity|/\*!?\d*|"
                       r"\.\./\.\./|%2e%2e%2f)")
METADATA = re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data|"
                      r"/metadata/instance|fd00:ec2::254|100\.100\.100\.200)")
SCRIPT_EXT = re.compile(r"(?i)\.(php\d?|phtml|jspx?|aspx?|ashx|asmx|cfm)$")
UPLOAD_DIR = re.compile(r"(?i)/(uploads?|files|images|img|media|static|tmp|temp|attachments|assets|userfiles)/")
SHELL_PARAM = re.compile(r"(?i)[?&](cmd|exec|command|c|run|shell|q)=[^&]*\b(id|whoami|uname|cat|ls|dir|"
                         r"ipconfig|ifconfig|powershell|bash|sh|nc|curl|wget|certutil)\b")
LOGIN_PATH = re.compile(r"(?i)(login|signin|sign-in|logon|auth|token|session|oauth|password|forgot|reset)")
NUM_SEG = re.compile(r"(?<=[/=])\d{1,12}(?=$|[/?&#])")
NUM_PATH_SEG = re.compile(r"(?<=/)\d{1,12}(?=$|/)")
OPAQUE_SEG = re.compile(r"(?<=/)(?=[^/]*\d)[A-Za-z0-9_\-.~%+=]{24,}(?=$|/)")  # tokens, hashes, signed ids
PARAM_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,40}$")


def _route_template(path):
    """Route with ids and query values redacted: numeric path segments -> {n}, long opaque segments -> {t},
    query values -> {n} (numeric) or {v}. Query parameter names are kept (odd-looking ones become {k}). The
    result can appear in titles, so it must not carry tokens or other secrets from the request."""
    p = path.split("#")[0]
    base, sep, q = p.partition("?")
    base = OPAQUE_SEG.sub("{t}", NUM_PATH_SEG.sub("{n}", base))
    if not sep:
        return base
    parts = []
    for kv in q.split("&"):
        if not kv:
            continue
        k, eq, v = kv.partition("=")
        if not eq:  # bare flag or a value with no name (?<token>)
            parts.append(k if PARAM_NAME.match(k) and not re.search(r"\d", k) else "{v}")
            continue
        k = k if PARAM_NAME.match(k) else "{k}"
        parts.append(f"{k}=" + ("" if not v else "{n}" if re.fullmatch(r"\d{1,12}", v) else "{v}"))
    return base + "?" + "&".join(parts)


def _ip_ok(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def analyze_http(events, iocs, F, th):
    # Summary rules keep bounded samples (_acc: first/last time + up to 3 refs) and the time each threshold was
    # crossed, which places summary-derived technique categories in time for the 30-minute agentic window.
    per_src = defaultdict(lambda: {"times": [], "paths": set(), "4xx": 0, "n": 0, "ids": defaultdict(set),
                                   "ids_ok": defaultdict(set), "logins": [], "cats": defaultdict(list),
                                   "cat_refs": {}, "shell_stems": defaultdict(set), "shapes": Counter(),
                                   "all": _acc(), "bad": _acc(), "fuzz_at": None, "ids_acc": defaultdict(_acc),
                                   "enum_at": {}, "login_acc": _acc(), "stem_acc": defaultdict(_acc),
                                   "stem_at": {}})
    every = _acc()

    def cat(s, c, ts, ref):
        s["cats"][c].append(ts)
        if ref:
            s["cat_refs"].setdefault(c, ref)

    for e in events:
        if not in_window(e["ts"]):
            continue
        s = per_src[e["src"]]
        ts, ref = e["ts"], e["ref"]
        s["times"].append(ts)
        s["n"] += 1
        _note(s["all"], ts, ref)
        _note(every, ts, ref)
        path = e["path"]
        s["paths"].add(path.split("?")[0])
        if s["fuzz_at"] is None and len(s["paths"]) >= th["fuzz_paths"]:
            s["fuzz_at"] = ts
        if 400 <= e["status"] < 500:
            s["4xx"] += 1
            _note(s["bad"], ts, ref)
        if e.get("len") not in (None, "-"):
            s["shapes"][(e["status"], str(e["len"]))] += 1
        ua = (e.get("ua") or "").lower()

        if e["src"] in iocs["ips"]:
            i = iocs["ips"][e["src"]]
            F.add("ioc-ip", "high", "Request from a published ARTEX-associated IP", e["src"], ref, ts,
                  "T1595", f"{i['context']} ({i['source']}). Historical infrastructure; corroborate before blocking.",
                  "Pull every request from this IP; check what returned 2xx.")
        for u in iocs["uas"]:
            if ua.startswith(u["prefix"]):
                F.add("artex-ua", "high", f"ARTEX user agent {u['prefix']}*", e["src"], ref, ts,
                      "T1595.002", u["context"] + f" ({u['source']}). Operators can change it, so absence proves nothing.",
                      "Treat the source as an agentic attacker; review all its traffic, not just this UA.")
                cat(s, "artex-ua", ts, ref)
        for t in iocs["tool_uas"]:
            if t in ua:
                F.add("tool-ua", "medium", f"Offensive tool user agent: {t}", e["src"], ref, ts,
                      "T1595.002", "ARTEX workers drive ordinary tools (sqlmap, nuclei, ffuf, gobuster, hydra, "
                      "headless Chromium); their default UAs leak through.", "")
                cat(s, "tool-ua", ts, ref)
                break
        if SENSITIVE.search(path):
            F.add("sensitive-probe", "medium" if e["status"] < 300 else "low",
                  "Probe for secrets/config/source maps" + (" (returned 2xx)" if e["status"] < 300 else ""),
                  e["src"], ref, ts, "T1552.001",
                  "Agents pull .env, .git, source maps and API docs to extract routes and hardcoded credentials.",
                  "Any 2xx here means the file was served: rotate every secret it held.")
            cat(s, "sensitive-probe", ts, ref)
        if INJECTION.search(path):
            F.add("injection-probe", "medium", "SQLi/SSTI/XXE/traversal payloads in requests", e["src"], ref,
                  ts, "T1190", "Iterated injection payloads from one source; ARTEX retries variations until one works.",
                  "Check the 2xx/5xx responses to these for a working payload.")
            cat(s, "injection-probe", ts, ref)
        if METADATA.search(path):
            F.add("ssrf-metadata", "high", "Cloud metadata address inside a request (SSRF/XXE to IMDS)", e["src"],
                  ref, ts, "T1552.005", "FBI: agents queried cloud metadata via XXE/SSRF to steal instance "
                  "credentials.", "If any returned 2xx, treat the instance role's credentials as stolen.")
            cat(s, "ssrf-metadata", ts, ref)
        base = path.split("?")[0]
        if SCRIPT_EXT.search(base) and UPLOAD_DIR.search(base):
            F.add("webshell", "high" if e["status"] < 300 else "medium", "Script file requested from an upload/static "
                  "directory", e["src"], ref, ts, "T1505.003", "Classic web-shell access path.",
                  "Hash and copy the file, then find how it was written (upload, log poisoning).")
            cat(s, "webshell", ts, ref)
        if SCRIPT_EXT.search(base):
            stem = re.sub(r"\d+$", "", Path(base).stem)
            num = re.search(r"(\d+)$", Path(base).stem)
            if num:
                key = (str(Path(base).parent), stem)
                s["shell_stems"][key].add(num.group(1))
                _note(s["stem_acc"][key], ts, ref)
                if key not in s["stem_at"] and len(s["shell_stems"][key]) >= 3:
                    s["stem_at"][key] = ts
        if SHELL_PARAM.search(path):
            F.add("shell-cmd", "high", "Shell command in a request parameter", e["src"], ref, ts, "T1059",
                  "Web shell or command-injection use.", "Find the handler that executed it; check process lineage.")
            cat(s, "shell-cmd", ts, ref)
        ids = NUM_SEG.findall(path.split("#")[0])  # ids come from the raw path; only the template is redacted
        if ids:
            tmpl = _route_template(path)
            s["ids"][tmpl].update(ids)
            _note(s["ids_acc"][tmpl], ts, ref)
            if tmpl not in s["enum_at"] and len(s["ids"][tmpl]) >= th["enum_ids"]:
                s["enum_at"][tmpl] = ts
            if 200 <= e["status"] < 300:
                s["ids_ok"][tmpl].update(ids)
        if e["method"] == "POST" and LOGIN_PATH.search(base):
            s["logins"].append(ts)
            _note(s["login_acc"], ts, ref)

    all_times = [t for s in per_src.values() for t in s["times"] if t]
    if len(per_src) >= th["flood_sources"] and len(all_times) >= th["flood_per_min"]:
        fpeak, fstart = max_in_window(all_times, 60)
        if fpeak >= th["flood_per_min"]:
            top = sorted(((len(s["times"]), src) for src, s in per_src.items()), reverse=True)[:10]
            F.add("ddos-flood", "high", f"Distributed request flood: {fpeak} requests/min from {len(per_src)} sources",
                  "(many sources)", None, fstart, "T1498/T1499",
                  "High total rate spread over many sources is an L7 DDoS (or a legitimate spike: check with the app "
                  "owner before blocking).", "Run the ddos plan: rate-based rules, geo or IP-set blocks, provider "
                  "response team.", count=fpeak, extra={"sources": len(per_src),
                                                        "top_sources": [{"src": x, "requests": n} for n, x in top]},
                  refs=every[2])

    for src, s in per_src.items():
        peak, start = max_in_window(s["times"], 60)
        if peak >= th["burst_per_min"]:
            F.add("burst", "medium", f"Machine-speed burst: {peak} requests in 60 s", src, None, start, "T1595",
                  "Microsoft: bursts of machine-speed activity are the most durable ARTEX signal.", "",
                  count=peak, extra={"peak_per_min": peak, "total": s["n"]}, refs=s["all"][2])
        if len(s["paths"]) >= th["fuzz_paths"] and s["n"]:
            # Mostly 4xx = classic fuzzing. Mostly one identical (status, size) response = fuzzing a soft-404 app
            # (SPAs like Juice Shop return the same 200 index page for every unknown route).
            shape, same = (s["shapes"].most_common(1) or [((None, None), 0)])[0]
            by_4xx = s["4xx"] / s["n"] >= th["fuzz_4xx_ratio"]
            how = (f"{s['4xx'] * 100 // s['n']}% 4xx" if by_4xx else
                   f"{same * 100 // s['n']}% identical {shape[0]} responses of {shape[1]} bytes (soft 404)"
                   if same / s["n"] >= th["fuzz_4xx_ratio"] else None)
            if how:
                a = s["bad"] if by_4xx else s["all"]
                F.add("fuzz", "medium", f"Route/directory fuzzing: {len(s['paths'])} distinct paths, {how}", src, None,
                      a[0], "T1595.003", "FBI: fuzzing web directories across 500+ requests.",
                      "Look for the paths whose response differed: those exist.", count=len(s["paths"]),
                      refs=a[2], last=a[1])
                cat(s, "fuzz", s["fuzz_at"] or a[0], (a[2] or [None])[0])
        for tmpl, ids in s["ids"].items():
            if len(ids) >= th["enum_ids"]:
                ok = len(s["ids_ok"][tmpl])
                a = s["ids_acc"][tmpl]
                F.add("enum", "high" if ok >= th["enum_ids"] else "medium",
                      f"Sequential object enumeration on {_clip(tmpl)}: {len(ids)} ids, {ok} returned 2xx", src, None,
                      a[0], "T1190", "FBI/Akamai: sequential lookups and unusually many records per session on "
                      "partner and employee portals (IDOR).",
                      "Each 2xx is a record that left, unless the objects are public by design (a product catalog): "
                      "scope them for notification. Fix server-side authorization on that route and its siblings."
                      if ok else "None returned 2xx in these logs; confirm authorization held on every id.",
                      count=len(ids), extra={"ids_2xx": ok}, refs=a[2], last=a[1])
                cat(s, "enum", s["enum_at"].get(tmpl) or a[0], (a[2] or [None])[0])
        lpeak, lstart = max_in_window(s["logins"], 600)
        if lpeak >= th["login_posts"]:
            F.add("login", "high", f"Credential attack: {lpeak} auth POSTs in 10 min", src, None, lstart, "T1110",
                  "Spraying/brute force or account-recovery abuse.", "Check for a success after the failures.",
                  count=lpeak, refs=s["login_acc"][2])
            cat(s, "login", lstart, (s["login_acc"][2] or [None])[0])
        for key, nums in s["shell_stems"].items():
            if len(nums) >= 3:
                parent, stem = key
                a = s["stem_acc"][key]
                F.add("webshell-iter", "high", f"Incrementing script names {_clip(f'{parent}/{stem}N')} "
                      f"({len(nums)} variants)",
                      src, None, a[0], "T1505.003", "Microsoft: several short-lived web shells with incrementing names "
                      "as agents fix errors until one runs.", "", count=len(nums), refs=a[2], last=a[1])
                cat(s, "webshell", s["stem_at"].get(key) or a[0], (a[2] or [None])[0])

        # Distinct technique categories inside any 30-minute window (DEFAULTS["agentic_categories"]), so unrelated
        # activity from one long-lived source on different days doesn't add up. Events with no timestamp count in
        # every window.
        pairs = [(t, CAT[c]) for c, ts_list in s["cats"].items() for t in ts_list]
        ncats, wstart = max_distinct_in_window(pairs, 1800)
        if ncats < th["agentic_categories"] or peak < max(20, th["burst_per_min"] // 5):
            continue
        if wstart:
            wend = wstart + dt.timedelta(seconds=1800)
            cats = {k for t, k in pairs if not t or wstart <= t <= wend}
        else:
            cats = {k for t, k in pairs if not t}
        refs = [r for c, r in s["cat_refs"].items() if CAT[c] in cats][:5]
        F.add("agentic-pattern", "critical" if {"persistence", "execution"} & cats else "high",
              f"Agentic intrusion pattern: {len(cats)} technique categories ({', '.join(sorted(cats))}) "
              f"from one source within 30 min, peak {peak}/min", src, None, wstart or start, "T1595,T1190",
              "Recon, exploitation and credential attempts chained at machine speed from one source is the "
              "behavioural signature of an agentic offensive framework, independent of UA or IP.",
              "Open the artex playbook. Assume minutes, not days: contain the targeted app and any credential "
              "it could expose now.", count=s["n"], extra={"categories": sorted(cats), "peak_per_min": peak},
              refs=refs)


def _paths(p):
    return [p] if isinstance(p, (str, Path)) else list(p)


def analyze_eve(paths, iocs, F, th):
    """All eve files as one stream. Their http events get their own HTTP analysis, separate from server logs, so a
    request seen by both the sensor and the web server isn't counted twice."""
    def http_events():
        for ref, r in itertools.chain.from_iterable(iter_eve(p) for p in _paths(paths)):
            ts = parse_ts(r.get("timestamp"))
            if not in_window(ts):
                continue
            et = r.get("event_type")
            if et == "http":
                h = _d(r.get("http"))
                yield {"ts": ts, "src": r.get("src_ip", "?"), "method": h.get("http_method", "GET"),
                       "path": str(h.get("url") or "/"), "status": _int(h.get("status")),
                       "ua": str(h.get("http_user_agent") or ""), "ref": ref, "len": h.get("length")}
            elif et == "alert":
                a = _d(r.get("alert"))
                F.add(f"sensor-alert:{a.get('signature_id')}", "medium", f"Sensor alert: {a.get('signature')}",
                      r.get("src_ip", "?"), ref, ts, "", "Fired by the network sensor.", "")
            elif et in ("dns", "tls"):
                if et == "dns":
                    dns = _d(r.get("dns"))
                    q = dns.get("query")
                    name = dns.get("rrname") or (_d(q[0]).get("rrname") if isinstance(q, list) and q else "")
                else:
                    name = _d(r.get("tls")).get("sni")
                _domain_hit(str(name or "").lower(), r.get("src_ip", "?"), ref, ts, iocs, F)
    analyze_http(http_events(), iocs, F, th)


def _domain_match(name, iocs):
    for d in iocs["domains"]:
        v = d["value"].lower()
        if name == v or name.endswith("." + v):
            return d
    return None


def _domain_hit(name, actor, ref, ts, iocs, F):
    """Exact or subdomain match only: 'foo.api.x.ai' hits api.x.ai, 'myapi.x.aim.com' doesn't."""
    d = _domain_match(name, iocs)
    if d:
        F.add("ioc-domain" if not d.get("weak") else "egress-watch", "low" if d.get("weak") else "high",
              f"Lookup/connection to {d['value']}", actor, ref, ts, "T1071.001",
              d["context"], "Confirm which process on that host made the call.")


# ---------------------------------------------------------------- AWS CloudTrail

CT_PERSIST = {"CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateUser", "AttachUserPolicy",
              "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy", "CreateRole", "UpdateAssumeRolePolicy",
              "AddUserToGroup", "AttachGroupPolicy", "PutGroupPolicy", "CreatePolicyVersion",
              "SetDefaultPolicyVersion", "CreateServiceSpecificCredential", "UploadSSHPublicKey",
              "CreateOpenIDConnectProvider", "CreateSAMLProvider", "UpdateSAMLProvider"}
CT_EVASION = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DeleteDetector",
              "UpdateDetector", "DisassociateFromMasterAccount", "DisableSecurityHub", "DeleteConfigurationRecorder",
              "StopConfigurationRecorder", "DeleteLogGroup", "PutRetentionPolicy", "DeleteRuleGroup",
              "DeleteWebACL", "DisassociateWebACL", "DeleteIPSet", "LeaveOrganization", "DeactivateMFADevice",
              "DeleteVirtualMFADevice"}
CT_IMPACT = {"PutBucketPolicy", "PutBucketAcl", "DeleteBucketPolicy", "PutBucketVersioning", "PutBucketLifecycle",
             "PutBucketLifecycleConfiguration", "DeleteBucket", "PutBucketEncryption", "ScheduleKeyDeletion",
             "DisableKey", "PutKeyPolicy", "ModifySnapshotAttribute", "ModifyImageAttribute",
             "PutBucketReplication", "DeletePublicAccessBlock", "PutPublicAccessBlock",
             "DeleteBackupVault", "DeleteRecoveryPoint", "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute",
             "DeleteDBSnapshot", "DeleteDBClusterSnapshot", "DeleteSnapshot", "CloseAccount",
             "UpdateContactInformation", "PutAlternateContact"}
CT_FOOTHOLD = {"RunInstances", "AllocateAddress", "ImportKeyPair", "CreateKeyPair", "CreateVolume",
               "AuthorizeSecurityGroupIngress", "CreateFunction20150331", "UpdateFunctionCode20150331v2",
               "SendCommand", "StartSession", "CreateLaunchTemplate", "CreateAutoScalingGroup",
               "RequestSpotFleet", "RequestSpotInstances", "PutRule", "RunTask"}
CT_SECRETS = {"GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath", "Decrypt",
              "BatchGetSecretValue"}


def _ct_principal(r):
    u = r.get("userIdentity") or {}
    return u.get("arn") or u.get("principalId") or u.get("type") or "?"


def analyze_cloudtrail(records, iocs, F, th):
    """records: (location, record) pairs, possibly chained from many files."""
    by_p = defaultdict(lambda: {"dry": [], "denied": [], "denied_actions": set(), "secrets": [],
                                "secret_ids": set(), "s3": [], "risky": [], "launch_regions": set(), "gpu": [],
                                "acc": defaultdict(_acc)})  # acc: bounded samples per summary rule
    for loc, r in records:
        ts = parse_ts(r.get("eventTime"))
        if not in_window(ts):
            continue
        p = _ct_principal(r)
        name = r.get("eventName", "")
        err = r.get("errorCode") or ""
        ip = r.get("sourceIPAddress", "")
        ref = f"{loc} {name}"
        s = by_p[p]
        if ip in iocs["ips"]:
            F.add("ioc-ip", "high", "API call from a published ARTEX-associated IP", f"{p} from {ip}", ref, ts,
                  "T1078.004", iocs["ips"][ip]["context"], "Deactivate the credential used; review every call it made.")
        uid = r.get("userIdentity") or {}
        if uid.get("type") == "Root":
            crit = name in ("CreateAccessKey", "DeactivateMFADevice", "LeaveOrganization", "CloseAccount",
                            "UpdateContactInformation", "PasswordUpdated", "StopLogging", "DeleteTrail")
            F.add("aws-root" if not crit else "aws-root-critical", "critical" if crit else "high",
                  f"Root user {'takeover action: ' + name if crit else 'activity'}", "root", ref, ts, "T1078.004",
                  "Root bypasses IAM policies, SCPs and permission boundaries; root compromise is always P1.",
                  "Run aws-root-check and aws-root-lockdown now.")
        if name.startswith("AssumeRole") and not err:
            src_acct, dst_acct = uid.get("accountId"), r.get("recipientAccountId")
            if src_acct and dst_acct and src_acct != dst_acct:
                F.add("aws-cross-account-assume", "medium", f"Cross-account {name} from account {src_acct}",
                      f"{p} -> {(r.get('requestParameters') or {}).get('roleArn', '?')}", ref, ts, "T1199",
                      "Expected for your own org and vendors; an account you don't recognise is P1 (role-chain pivot).",
                      "Check the source account against your org and vendor list (aws-sts-trace).")
        if name == "RunInstances" and not err:
            _note(s["acc"]["launch"], ts, ref)
            if r.get("awsRegion"):
                s["launch_regions"].add(r["awsRegion"])
            itype = str((r.get("requestParameters") or {}).get("instanceType", ""))
            if re.match(r"(p[2-5]|g[3-6]|trn|inf|dl)", itype):
                s["gpu"].append(itype)
        if name == "ConsoleLogin" and (r.get("additionalEventData") or {}).get("MFAUsed") == "No":
            F.add("aws-console-nomfa", "medium", "Console sign-in without MFA", p, ref, ts, "T1078.004", "", "")
        if "DryRun" in err:
            s["dry"].append(ts)
            _note(s["acc"]["dry"], ts, ref)
        if err in ("AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation",
                   "AccessDeniedException"):
            s["denied"].append(ts)
            s["denied_actions"].add(name)
            _note(s["acc"]["denied"], ts, ref)
        if name in CT_SECRETS and not err:
            s["secrets"].append(ts)
            _note(s["acc"]["secrets"], ts, ref)
            rp = r.get("requestParameters") or {}
            s["secret_ids"].add(str(rp.get("secretId") or rp.get("name") or rp.get("path") or rp.get("keyId") or ""))
        if name == "GetObject" and not err:
            s["s3"].append(ts)
            _note(s["acc"]["s3"], ts, ref)
        if err:
            continue
        rp = r.get("requestParameters") or {}
        if name in CT_EVASION:
            F.add("aws-evasion", "critical", f"Logging/detection tampering: {name}", p, ref, ts, "T1562.008",
                  "Turning off logging or detection blinds responders; cloud ransomware and agentic intrusions both do it early.",
                  "Re-enable from a separate, uncompromised admin path and preserve what remains.")
            s["risky"].append(ts)
            _note(s["acc"]["risky"], ts, ref)
        elif name in CT_PERSIST and (uid.get("type") == "IAMUser" and rp.get("userName")
                                     and rp.get("userName") == (uid.get("userName") or uid.get("arn", "").rsplit("/", 1)[-1])):
            F.add("aws-self-grant", "high", f"Principal granted itself access: {name} on its own user", p, ref, ts,
                  "T1098", "Users adding keys or policies to themselves is the insider (and stolen-key) self-"
                  "escalation pattern.", "Confirm with the user's manager and Legal if this is an insider case.")
            s["risky"].append(ts)
            _note(s["acc"]["risky"], ts, ref)
        elif name in CT_PERSIST:
            F.add("aws-persistence", "high", f"Identity persistence/escalation: {name}", p, ref, ts, "T1098.001",
                  "FBI: agents added credentials, roles and SSH keys for persistence.",
                  "Confirm each change with its owner; attacker-made ones go on the eradication list.")
            s["risky"].append(ts)
            _note(s["acc"]["risky"], ts, ref)
        elif name in CT_IMPACT:
            F.add("aws-impact", "high", f"Data exposure or destruction setup: {name}", p, ref, ts, "T1485",
                  "Public policies, versioning suspension, lifecycle deletes, KMS key deletion and snapshot "
                  "sharing are the cloud-ransomware and exfiltration staging moves.", "")
            s["risky"].append(ts)
            _note(s["acc"]["risky"], ts, ref)
        elif name in CT_FOOTHOLD:
            sev, why = "medium", "Compute foothold (FBI: launched instances with high-value roles, allocated EIPs, " \
                                 "created SSH key pairs, created 100 GB volumes for staging)."
            if name == "RunInstances" and rp.get("iamInstanceProfile"):
                sev = "high"
            if name == "CreateVolume" and _int(rp.get("size")) >= 100:
                sev = "high"
            F.add("aws-foothold", sev, f"Compute foothold: {name}", p, ref, ts, "T1578", why, "")
            s["risky"].append(ts)
            _note(s["acc"]["risky"], ts, ref)

    for p, s in by_p.items():
        c, t = max_in_window(s["dry"], 300)
        if c >= th["dryrun_count"]:
            F.add("aws-dryrun-mapping", "high", f"Permission mapping with DryRun: {c} in 5 min", p, None, t,
                  "T1580", "FBI: compromised IAM users' permissions tested with DryRun flags.",
                  "Treat this credential as stolen. Deactivate it (plan: aws contain).", count=c,
                  refs=s["acc"]["dry"][2])
        c, t = max_in_window(s["denied"], 300)
        if c >= th["denied_count"] and len(s["denied_actions"]) >= th["denied_actions"]:
            F.add("aws-denied-enum", "high", f"Permission enumeration: {c} AccessDenied across "
                  f"{len(s['denied_actions'])} APIs in 5 min", p, None, t, "T1069.003",
                  "Sub-second capability checks across many services is how agents map a stolen key.", "", count=c,
                  refs=s["acc"]["denied"][2])
        c, t = max_in_window(s["secrets"], 300)
        if c >= th["secret_reads"] or len(s["secret_ids"]) >= 5 and c >= 5:
            F.add("aws-secret-burst", "high", f"Secrets read burst: {c} reads, {len(s['secret_ids'])} distinct",
                  p, None, t, "T1555.006", "Mass secret reads are the Key Vault / Secrets Manager step (5 minutes from "
                  "leaked key to vault data in one case).", "Rotate every secret in the list.", count=c,
                  extra={"secrets": sorted(x for x in s["secret_ids"] if x)[:50]}, refs=s["acc"]["secrets"][2])
        c, t = max_in_window(s["s3"], 600)
        if c >= th["s3_reads"]:
            F.add("aws-s3-mass-read", "high", f"Bulk S3 reads: {c} GetObject in 10 min", p, None, t, "T1530", "", "",
                  count=c, refs=s["acc"]["s3"][2])
        if len(s["launch_regions"]) >= 3 or len(s["gpu"]) >= 3:
            F.add("aws-mining-pattern", "high", f"Instances launched in {len(s['launch_regions'])} regions"
                  + (f", {len(s['gpu'])} GPU/accelerator instances" if s["gpu"] else ""), p, None,
                  s["acc"]["launch"][0], "T1496",
                  "Launching across many regions at once, or GPU fleets, is the cryptomining pattern.",
                  "Run the cryptomining playbook: list miners in every region, contain the launching credential.",
                  count=len(s["launch_regions"]), extra={"regions": sorted(s["launch_regions"])},
                  refs=s["acc"]["launch"][2], last=s["acc"]["launch"][1])
        c, t = max_in_window(s["risky"], 600)
        if c >= 5:
            F.add("aws-machine-speed", "critical", f"Machine-speed control-plane changes: {c} risky calls in 10 min",
                  p, None, t, "T1078.004", "A human admin doesn't chain persistence, compute and policy changes "
                  "this fast.", "Contain this principal first.", count=c, refs=s["acc"]["risky"][2])


# ---------------------------------------------------------------- Entra ID

AUDIT_RISK = {
    "Add service principal credentials": ("critical", "T1098.001", "FBI: credentials added to existing OAuth apps"),
    "Update application – Certificates and secrets management": ("critical", "T1098.001",
                                                                 "New secret/cert on an app registration"),
    "Update application - Certificates and secrets management": ("critical", "T1098.001",
                                                                 "New secret/cert on an app registration"),
    "Add owner to application": ("high", "T1098", "Ownership lets the attacker add credentials later"),
    "Add owner to service principal": ("high", "T1098", "Ownership lets the attacker add credentials later"),
    "Consent to application": ("high", "T1528", "Consent grant (illicit consent phishing or attacker app)"),
    "Add delegated permission grant": ("high", "T1528", "Delegated permission grant"),
    "Add app role assignment to service principal": ("high", "T1098.003", "Application permission granted"),
    "Add member to role": ("high", "T1098.003", "Directory role assigned"),
    "Add eligible member to role in PIM requested (permanent)": ("high", "T1098.003", "PIM role assignment"),
    "Add application": ("medium", "T1098", "New app registration"),
    "Add service principal": ("medium", "T1098", "New service principal / enterprise app"),
    "Update conditional access policy": ("high", "T1556", "Conditional Access changed"),
    "Delete conditional access policy": ("critical", "T1556", "Conditional Access removed"),
    "Set domain authentication": ("critical", "T1484.002", "Domain federation changed (federation backdoor)"),
    "Set federation settings on domain": ("critical", "T1484.002", "Domain federation changed (federation backdoor)"),
    "Reset user password": ("medium", "T1098", "FBI: account takeover via password resets"),
    "User registered security info": ("medium", "T1556.006", "New MFA method registered"),
    "Admin registered security info": ("medium", "T1556.006", "MFA method registered by an admin"),
}
FAIL_CODES_SP = {"7000215", "7000222", "700027", "7000112"}
LA_SP_TABLES = {"AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs"}
LA_SIGNIN_TABLES = {"SigninLogs", "AADNonInteractiveUserSignInLogs"} | LA_SP_TABLES

# A success from a spraying IP counts as entra-spray-success / okta-spray-success only if it falls between the start
# of a spray window (>= spray_users distinct identities failing within 60 min) and 24 h after that window's end.
# A spray that works is usually followed by sign-ins within hours; an unrelated success weeks later from a shared
# NAT/VPN address is not evidence the spray worked. Successes with no timestamp can't be placed and still count.
SPRAY_SUCCESS_AFTER = dt.timedelta(hours=24)


def _spray_success(intervals, ts):
    return ts is None or not intervals or any(a <= ts <= b + SPRAY_SUCCESS_AFTER for a, b in intervals)


def _j(v):
    """Log Analytics exports may carry dynamic columns (InitiatedBy, TargetResources, Status) as JSON strings."""
    if isinstance(v, str) and v.strip()[:1] in ("{", "["):
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            return v
    return v


def _g(r, *keys):
    """First non-empty value among `keys`, matched case-insensitively (Graph camelCase or Log Analytics
    PascalCase)."""
    if not isinstance(r, dict):
        return None
    low = None
    for k in keys:
        v = r.get(k)
        if v is None:
            if low is None:
                low = {str(x).lower(): x for x in r}
            v = r.get(low.get(k.lower()))
        if v not in (None, ""):
            return v
    return None


def _signin_code(r):
    """Graph status.errorCode, else Log Analytics ResultType, else Status.errorCode. "0" = success."""
    v = _d(_j(r.get("status"))).get("errorCode")
    if v is None:
        v = _g(r, "ResultType")
    if v is None:
        v = _d(_j(r.get("Status"))).get("errorCode")
    c = "0" if v is None else str(v).strip()
    return str(int(float(c))) if re.fullmatch(r"-?\d+(\.0+)?", c) else c


def analyze_entra_signin(records, iocs, F, th):
    """Graph signIns exports and Log Analytics SigninLogs / AADNonInteractiveUserSignInLogs /
    AADServicePrincipalSignInLogs / AADManagedIdentitySignInLogs exports."""
    by_ip = defaultdict(lambda: {"fails": [], "success": [], "acc": _acc()})
    sp_fail = defaultdict(list)
    sp_acc = defaultdict(_acc)
    for loc, r in records:
        ts = parse_ts(_g(r, "createdDateTime", "TimeGenerated"))
        if not in_window(ts):
            continue
        ip = str(_g(r, "ipAddress") or "?")
        code = _signin_code(r)
        upn = _g(r, "userPrincipalName")
        spid = _g(r, "servicePrincipalId")
        who = str(upn or _g(r, "servicePrincipalName") or spid or _g(r, "appDisplayName") or "?")
        is_sp = (bool(spid) and not upn) or r.get("Type") in LA_SP_TABLES
        ref = loc
        if ip in iocs["ips"]:
            F.add("ioc-ip", "high", "Sign-in from a published ARTEX-associated IP", f"{who} from {ip}", ref, ts,
                  "T1078.004", iocs["ips"][ip]["context"], "Revoke sessions and review everything this identity did.")
        if code != "0":
            by_ip[ip]["fails"].append((ts, who))
            _note(by_ip[ip]["acc"], ts, ref)
            if is_sp or code in FAIL_CODES_SP:
                sp_fail[who].append(ts)
                _note(sp_acc[who], ts, ref)
        else:
            by_ip[ip]["success"].append((ts, who, ref))
    for ip, s in by_ip.items():
        users, start = max_distinct_in_window(s["fails"], 3600)
        if users >= th["spray_users"]:
            peak, _ = max_in_window([t for t, _ in s["fails"]], 3600)
            F.add("entra-spray", "high", f"Password spray: {users} identities failing from one IP within 60 min "
                  f"(peak {peak} failures/h)", ip, None, start, "T1110.003", "Storm-0940 + ARTEX: 151,000 failed "
                  "sign-ins, peaking at 2,900/min.", "Look for any success from this IP (next finding).",
                  count=peak, refs=s["acc"][2])
            intervals = distinct_windows(s["fails"], 3600, th["spray_users"])
            for ts, who, ref in s["success"]:
                if _spray_success(intervals, ts):
                    F.add("entra-spray-success", "critical", "Successful sign-in from a spraying IP",
                          f"{who} from {ip}", ref, ts, "T1078.004", "The spray worked for this identity (success "
                          "within 24 h of the spray window).",
                          "Revoke sessions, reset, and review audit logs for this identity now.")
    for who, times in sp_fail.items():
        c, t = max_in_window(times, 3600)
        if c >= 10:
            F.add("entra-sp-fail-burst", "high", f"Service principal sign-in failures: {c}/h", who, None, t,
                  "T1110", "FBI: review successful and failed SP sign-ins separately; agents automate SP logins "
                  "with harvested app secrets.", "", count=c, refs=sp_acc[who][2])


def analyze_entra_audit(records, iocs, F, th):
    """Graph directoryAudits exports and Log Analytics AuditLogs exports (InitiatedBy / TargetResources may be
    objects or JSON strings)."""
    by_init = defaultdict(list)
    init_acc = defaultdict(_acc)
    for loc, r in records:
        act = str(_g(r, "activityDisplayName", "OperationName") or "")
        ts = parse_ts(_g(r, "activityDateTime", "TimeGenerated"))
        if not in_window(ts):
            continue
        ib = _d(_j(_g(r, "initiatedBy")))
        user, app = _d(_j(_g(ib, "user"))), _d(_j(_g(ib, "app")))
        init = str(_g(user, "userPrincipalName") or _g(app, "displayName") or _g(app, "servicePrincipalId") or "?")
        ip = str(_g(user, "ipAddress") or "")
        tr = _j(_g(r, "targetResources"))
        tr = [tr] if isinstance(tr, dict) else tr if isinstance(tr, list) else []
        targets = ", ".join(str(_g(t, "displayName") or _g(t, "id") or "") for t in tr if isinstance(t, dict))
        ref = f"{loc} {act} -> {targets}"[:300]
        if ip in iocs["ips"]:
            F.add("ioc-ip", "high", "Directory change from a published ARTEX-associated IP", f"{init} from {ip}", ref,
                  ts, "T1098", iocs["ips"][ip]["context"], "")
        if act in AUDIT_RISK and str(_g(r, "result") or "success").lower() == "success":
            sev, tech, why = AUDIT_RISK[act]
            F.add(f"entra-{re.sub(r'[^a-z]+', '-', act.lower()).strip('-')}", sev, act, init, ref, ts, tech, why,
                  "Verify with the app/role owner; preserve, then remove if unauthorized (search by appId, not "
                  "display name).")
            by_init[init].append(ts)
            _note(init_acc[init], ts, ref)
    for init, times in by_init.items():
        c, t = max_in_window(times, 600)
        if c >= 5:
            F.add("entra-machine-speed", "critical", f"Machine-speed directory changes: {c} high-risk ops in 10 min",
                  init, None, t, "T1098", "Credential additions, consents and role grants chained in minutes.",
                  "Disable this identity first.", count=c, refs=init_acc[init][2])



# ---------------------------------------------------------------- Google Cloud Audit Logs

# (substring of protoPayload.methodName, lowercased) -> (rule, severity, technique, why)
GCP_RISK = [
    ("deletesink", "gcp-evasion", "critical", "T1562.008", "Log sink deleted: audit logs stop reaching their destination"),
    ("updatesink", "gcp-evasion", "critical", "T1562.008", "Log sink changed: destination or filter may now drop evidence"),
    ("createexclusion", "gcp-evasion", "critical", "T1562.008", "Log exclusion created: matching logs are discarded"),
    ("updateexclusion", "gcp-evasion", "critical", "T1562.008", "Log exclusion changed"),
    ("configservicev2.updatebucket", "gcp-evasion", "high", "T1562.008", "Log bucket retention or settings changed"),
    ("loggingservicev2.deletelog", "gcp-evasion", "critical", "T1070", "Log deleted"),
    ("createserviceaccountkey", "gcp-persistence", "high", "T1098.001", "Service account key created (long-lived credential)"),
    ("uploadserviceaccountkey", "gcp-persistence", "high", "T1098.001", "Service account key uploaded"),
    ("createserviceaccount", "gcp-persistence", "medium", "T1136.003", "Service account created"),
    ("apikeys.createkey", "gcp-persistence", "medium", "T1098.001", "API key created"),
    ("setcommoninstancemetadata", "gcp-persistence", "high", "T1098.004", "Project-wide metadata changed (SSH keys / startup scripts)"),
    ("instances.setmetadata", "gcp-persistence", "high", "T1098.004", "Instance metadata changed (SSH keys / startup scripts)"),
    ("setiampolicy", "gcp-iam-change", "medium", "T1098.003", "IAM allow policy changed"),
    ("generateaccesstoken", "gcp-impersonation", "medium", "T1550.001", "Service account impersonated (access token minted)"),
    ("signjwt", "gcp-impersonation", "medium", "T1550.001", "Service account JWT signed (impersonation)"),
    ("instances.insert", "gcp-foothold", "medium", "T1578.002", "VM created"),
    ("firewalls.insert", "gcp-foothold", "high", "T1562.007", "Firewall rule created"),
    ("firewalls.patch", "gcp-foothold", "high", "T1562.007", "Firewall rule changed"),
    ("routes.insert", "gcp-foothold", "medium", "T1578", "VPC route created"),
    ("cloudfunctions.v1.cloudfunctionsservice.createfunction", "gcp-foothold", "medium", "T1648", "Cloud Function created"),
    ("services.run.v1.createservice", "gcp-foothold", "medium", "T1648", "Cloud Run service created"),
    ("cloudscheduler.v1.cloudscheduler.createjob", "gcp-foothold", "medium", "T1053", "Cloud Scheduler job created"),
    ("storage.buckets.delete", "gcp-impact", "high", "T1485", "Bucket deleted"),
    ("storage.setiampermissions", "gcp-iam-change", "medium", "T1098.003", "Bucket IAM changed"),
    ("disablesecretversion", "gcp-impact", "medium", "T1485", "Secret version disabled"),
    ("destroysecretversion", "gcp-impact", "high", "T1485", "Secret version destroyed"),
    ("destroycryptokeyversion", "gcp-impact", "high", "T1486", "KMS key version scheduled for destruction"),
]
GCP_SECRET_READ = ("accesssecretversion",)
GCP_OBJ_READ = ("storage.objects.get",)
GCP_OBJ_DELETE = ("storage.objects.delete",)


def _gcp_member_risk(pp):
    """External or public members added by a SetIamPolicy (policyDelta lists what changed)."""
    out = []
    for d in ((pp.get("serviceData") or {}).get("policyDelta") or pp.get("metadata", {}).get("datasetChange", {})
              or {}).get("bindingDeltas", []) or []:
        m = (d.get("member") or "").lower()
        if d.get("action") == "ADD" and (m.endswith("@gmail.com") or m in ("allusers", "allauthenticatedusers")):
            out.append(f"{d.get('role')} -> {d.get('member')}")
    return out


def analyze_gcp_audit(records, iocs, F, th):
    by_p = defaultdict(lambda: {"denied": [], "denied_methods": set(), "secrets": [], "secret_ids": set(),
                                "reads": [], "deletes": [], "risky": [],
                                "acc": defaultdict(_acc)})  # acc: bounded samples per summary rule
    for loc, r in records:
        pp = r.get("protoPayload") or {}
        ts = parse_ts(r.get("timestamp") or r.get("receiveTimestamp"))
        if not in_window(ts):
            continue
        ai = pp.get("authenticationInfo") or {}
        rm = pp.get("requestMetadata") or {}
        who = ai.get("principalEmail") or ai.get("principalSubject") or "(no principal: unauthenticated or denied read)"
        method = pp.get("methodName") or ""
        low = method.lower()
        code = _int(_d(pp.get("status")).get("code"))
        ip = rm.get("callerIp") or ""
        ua = (rm.get("callerSuppliedUserAgent") or "").lower()
        ref = f"{loc} {method} {pp.get('resourceName', '')}"[:300]
        s = by_p[who]
        if ip in iocs["ips"]:
            F.add("ioc-ip", "high", "GCP API call from a published ARTEX-associated IP", f"{who} from {ip}", ref, ts,
                  "T1078.004", iocs["ips"][ip]["context"], "Disable or deny the principal; review every call it made.")
        for u in iocs["uas"]:
            if ua.startswith(u["prefix"]):
                F.add("artex-ua", "high", f"ARTEX user agent {u['prefix']}* on GCP API calls", who, ref, ts,
                      "T1595.002", u["context"], "")
        deleg = ai.get("serviceAccountDelegationInfo") or []
        for d in deleg:
            first = ((d.get("firstPartyPrincipal") or {}).get("principalEmail")) or ""
            if first:
                F.add("gcp-acting-via-sa", "info", f"{first} acting as {who}", first, ref, ts, "T1550.001",
                      "Impersonation chain: the first-party principal is the impersonator.",
                      "If the impersonator is compromised, everything done as this service account is in scope.")
        if code == 7:
            s["denied"].append(ts)
            s["denied_methods"].add(method)
            _note(s["acc"]["denied"], ts, ref)
            continue
        if code:
            continue
        if any(k in low for k in GCP_SECRET_READ):
            s["secrets"].append(ts)
            _note(s["acc"]["secrets"], ts, ref)
            s["secret_ids"].add(pp.get("resourceName", ""))
        if any(k in low for k in GCP_OBJ_READ):
            s["reads"].append(ts)
            _note(s["acc"]["reads"], ts, ref)
        if any(k in low for k in GCP_OBJ_DELETE):
            s["deletes"].append(ts)
            _note(s["acc"]["deletes"], ts, ref)
        for key, rule, sev, tech, why in GCP_RISK:
            if key in low:
                ext = _gcp_member_risk(pp) if rule == "gcp-iam-change" else []
                if ext:
                    sev, why = "critical", why + ": external or public member added (" + "; ".join(ext[:3]) + ")"
                if rule == "gcp-iam-change" and not ext:
                    title = f"{why}: {method.rsplit('.', 1)[-1]}"
                else:
                    title = why
                F.add(rule, sev, title, who, ref, ts, tech,
                      "GCP attack matrix: persistence through keys, accounts, bindings, metadata SSH keys and "
                      "compute; evasion through sinks and exclusions." if rule != "gcp-impersonation" else
                      "Impersonation lets a principal act with a service account's permissions.",
                      "Confirm with the owner; attacker-made changes go on the eradication list.")
                if rule != "gcp-impersonation":
                    s["risky"].append(ts)
                    _note(s["acc"]["risky"], ts, ref)
                break

    for p, s in by_p.items():
        c, t = max_in_window(s["denied"], 300)
        if c >= th["denied_count"] and len(s["denied_methods"]) >= th["denied_actions"]:
            F.add("gcp-denied-enum", "high", f"Permission enumeration: {c} PERMISSION_DENIED across "
                  f"{len(s['denied_methods'])} methods in 5 min", p, None, t, "T1069.003",
                  "Status code 7 bursts across many APIs is a stolen credential being mapped.",
                  "Treat the credential as stolen: gcp-deny-policy / gcp-disable-sa.", count=c,
                  refs=s["acc"]["denied"][2])
        c, t = max_in_window(s["secrets"], 300)
        if c >= th["secret_reads"] or len(s["secret_ids"]) >= 5 and c >= 5:
            F.add("gcp-secret-burst", "high", f"Secret Manager read burst: {c} reads, {len(s['secret_ids'])} distinct",
                  p, None, t, "T1555.006", "Mass AccessSecretVersion is the secret-store step.",
                  "Rotate every secret in the list.", count=c,
                  extra={"secrets": sorted(x for x in s["secret_ids"] if x)[:50]}, refs=s["acc"]["secrets"][2])
        c, t = max_in_window(s["reads"], 600)
        if c >= th["s3_reads"]:
            F.add("gcp-gcs-mass-read", "high", f"Bulk Cloud Storage reads: {c} objects.get in 10 min", p, None, t,
                  "T1530", "Needs Data Access logs for Cloud Storage; if they were off, reads are invisible.", "",
                  count=c, refs=s["acc"]["reads"][2])
        c, t = max_in_window(s["deletes"], 600)
        if c >= 100:
            F.add("gcp-gcs-mass-delete", "critical", f"Bulk Cloud Storage deletes: {c} in 10 min", p, None, t, "T1485",
                  "Mass object deletion is the cloud-ransomware and destruction pattern.",
                  "Contain the principal; check soft delete and versioning for recovery.", count=c,
                  refs=s["acc"]["deletes"][2])
        c, t = max_in_window(s["risky"], 600)
        if c >= 5:
            F.add("gcp-machine-speed", "critical", f"Machine-speed control-plane changes: {c} risky calls in 10 min",
                  p, None, t, "T1078.004", "Keys, bindings, metadata and compute changes chained faster than a human "
                  "admin works.", "Contain this principal first.", count=c, refs=s["acc"]["risky"][2])

# ---------------------------------------------------------------- Okta System Log

# (eventType, prefix match?, severity, technique, why). Only outcome SUCCESS counts.
OKTA_ADMIN = [
    ("user.account.privilege.grant", False, "high", "T1098.003", "Admin role granted to a user"),
    ("group.privilege.grant", False, "high", "T1098.003", "Admin role granted to a group"),
    ("system.api_token.create", True, "critical", "T1098.001",
     "API token created (long-lived credential carrying its creator's admin rights)"),
    ("system.idp.lifecycle.create", True, "critical", "T1484.002", "Identity provider added (inbound federation "
                                                                   "backdoor)"),
    ("system.idp.lifecycle.update", True, "critical", "T1484.002", "Identity provider changed"),
    ("policy.lifecycle.update", False, "high", "T1556", "Sign-on or authentication policy changed"),
    ("policy.lifecycle.delete", True, "critical", "T1556", "Policy deleted"),
    ("policy.rule.update", False, "high", "T1556", "Policy rule changed"),
    ("policy.rule.delete", True, "critical", "T1556", "Policy rule deleted"),
    ("policy.rule.deactivate", True, "critical", "T1556", "Policy rule deactivated"),
    ("user.mfa.factor.reset_all", False, "high", "T1556.006", "All MFA factors reset for a user"),
    ("user.mfa.factor.deactivate", False, "high", "T1556.006", "MFA factor removed from a user"),
    ("system.mfa.factor.deactivate", True, "critical", "T1556.006", "MFA factor type disabled for the org"),
    ("user.account.reset_password", False, "high", "T1098", "Password reset (account takeover path)"),
    ("application.lifecycle.create", False, "high", "T1098", "Application integration created"),
    ("app.oauth2.as.policy.rule.update", False, "high", "T1556", "Authorization server policy rule changed"),
    ("zone.update", False, "high", "T1556", "Network zone changed (can widen trusted IP ranges)"),
    ("zone.delete", True, "critical", "T1556", "Network zone deleted"),
]


def _okta_admin(et):
    for name, prefix, sev, tech, why in OKTA_ADMIN:
        if et == name or (prefix and et.startswith(name)):
            return sev, tech, why
    return None


def analyze_okta(records, iocs, F, th):
    """records: (location, record) pairs from Okta System Log exports, possibly chained from many files."""
    by_ip = defaultdict(lambda: {"fails": [], "success": [], "acc": _acc()})
    by_actor = defaultdict(list)
    geo = defaultdict(list)
    acc = defaultdict(_acc)  # (rule, key) -> bounded samples
    for loc, r in records:
        ts = parse_ts(r.get("published"))
        if not in_window(ts):
            continue
        et = str(r.get("eventType") or "")
        actor = _d(r.get("actor"))
        who = str(actor.get("alternateId") or actor.get("displayName") or actor.get("id") or "?")
        client = _d(r.get("client"))
        ip = str(client.get("ipAddress") or "")
        ua = str(_d(client.get("userAgent")).get("rawUserAgent") or "").lower()
        res = str(_d(r.get("outcome")).get("result") or "").upper()
        targets = ", ".join(str(_d(t).get("alternateId") or _d(t).get("displayName") or "")
                            for t in (r.get("target") or []) if isinstance(t, dict))
        ref = f"{loc} {et}" + (f" -> {targets}" if targets else "")
        ref = ref[:300]
        if ip in iocs["ips"]:
            F.add("ioc-ip", "high", "Okta event from a published ARTEX-associated IP", f"{who} from {ip}", ref, ts,
                  "T1078.004", iocs["ips"][ip]["context"], "Clear the user's sessions and review everything this "
                  "identity did.")
        for u in iocs["uas"]:
            if ua.startswith(u["prefix"]):
                F.add("artex-ua", "high", f"ARTEX user agent {u['prefix']}* on Okta events", who, ref, ts,
                      "T1595.002", u["context"], "")
        debug = _d(_d(r.get("debugContext")).get("debugData"))
        if et == "security.threat.detected" or str(debug.get("threatSuspected")).lower() == "true":
            F.add("okta-threat-insight", "high", "Okta ThreatInsight flagged this activity", ip or who, ref, ts,
                  "T1110", "Okta classifies the source as a credential-stuffing, spraying or otherwise malicious "
                  "client.", "Check for any successful session from this IP; block it in a network zone.")
        auth = et == "user.session.start" or et.startswith("user.authentication.")
        if auth and res == "FAILURE":
            by_ip[ip or "?"]["fails"].append((ts, who))
            _note(by_ip[ip or "?"]["acc"], ts, ref)
        if et == "user.session.start" and res == "SUCCESS":
            by_ip[ip or "?"]["success"].append((ts, who, ref))
        if auth and res == "SUCCESS":
            country = _d(_d(client.get("geographicalContext"))).get("country")
            if country:
                geo[who].append((ts, str(country)))
                _note(acc[("geo", who)], ts, ref)
        hit = _okta_admin(et) if res == "SUCCESS" else None
        if hit:
            sev, tech, why = hit
            F.add("okta-admin-change", sev, f"{why}: {et}", who, ref, ts, tech, why + ".",
                  "Verify with the admin who owns the change; preserve the event, then revert if unauthorized.")
            by_actor[who].append(ts)
            _note(acc[("admin", who)], ts, ref)

    for ip, s in by_ip.items():
        users, start = max_distinct_in_window(s["fails"], 3600)
        if users >= th["spray_users"]:
            F.add("okta-spray", "high", f"Password spray: {users} identities failing from one IP within 60 min", ip,
                  None, start, "T1110.003", "Many identities failing from one client IP is password spraying or "
                  "credential stuffing.", "Look for any successful session from this IP (okta-spray-success).",
                  count=users, refs=s["acc"][2])
            intervals = distinct_windows(s["fails"], 3600, th["spray_users"])
            for ts, who, ref in s["success"]:
                if not _spray_success(intervals, ts):  # same 24 h rule as entra-spray-success
                    continue
                F.add("okta-spray-success", "critical", "Successful Okta sign-in from a spraying IP", f"{who} from {ip}",
                      ref, ts, "T1078.004", "The spray worked for this identity.",
                      "Clear sessions, reset the password and factors, and review the System Log for this user now.")
    for who, pairs in geo.items():
        c, start = max_distinct_in_window(pairs, 3600)
        if c >= 3:
            F.add("okta-session-roaming", "medium", f"Successful sign-ins from {c} countries within 60 min", who, None,
                  start, "T1078.004", "One identity authenticating from several countries in an hour suggests "
                  "shared, stolen or replayed credentials or sessions (or a VPN).",
                  "Ask the user; if unexplained, clear sessions and reset.", count=c, refs=acc[("geo", who)][2])
    for who, times in by_actor.items():
        c, t = max_in_window(times, 600)
        if c >= 5:
            F.add("okta-machine-speed", "critical", f"Machine-speed Okta admin changes: {c} in 10 min", who, None, t,
                  "T1098", "Tokens, IdPs, policies and factor changes chained faster than a human admin works.",
                  "Suspend this admin and revoke its API tokens first.", count=c, refs=acc[("admin", who)][2])


# ---------------------------------------------------------------- text

HOST_TOKEN = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WEB_SHELL_SPAWN = re.compile(r"(w3wp|php-fpm|httpd|apache2|nginx|tomcat|java)\S*.{0,80}\b(cmd\.exe|powershell|"
                             r"/bin/(ba)?sh|bash -c|sh -c)")


def analyze_text(paths, iocs, F):
    string_res = iocs.get("string_res") or [(_artifact_re(s), s) for s in iocs["strings"]]
    for path in _paths(paths):
        for n, line in _lines(path):
            low = line.lower()
            ref = f"{path}:{n}"
            for ip in IPV4.findall(line):
                if ip in iocs["ips"]:
                    F.add("ioc-ip", "high", f"Published ARTEX-associated IP {ip}", ip, ref, None, "T1071",
                          iocs["ips"][ip]["context"], "")
            hits = {}
            for tok in set(HOST_TOKEN.findall(low)):
                d = _domain_match(tok, iocs)
                if d:
                    hits.setdefault(d["value"], tok)
            for tok in hits.values():
                _domain_hit(tok, "text", ref, None, iocs, F)
            for rx, s in string_res:
                if rx.search(low):
                    F.add("ioc-artifact", "high", f"Known artifact: {s['value']}", s["value"], ref, None, "",
                          s["context"] + f" ({s['source']})", "")
            for u in iocs["uas"]:
                if u["prefix"] in low:
                    F.add("artex-ua", "high", f"ARTEX user agent {u['prefix']}*", "text", ref, None, "T1595.002",
                          u["context"], "")
            if WEB_SHELL_SPAWN.search(low):
                F.add("webserver-shell", "critical", "Web server process spawning a shell", "text", ref, None,
                      "T1505.003", "Microsoft: web server processes starting sh/bash/cmd/PowerShell is the "
                      "post-exploitation tell.", "Isolate the host; capture memory before anything else.")


# ---------------------------------------------------------------- entry point

JSON_ANALYZERS = {"cloudtrail": analyze_cloudtrail, "okta": analyze_okta, "entra-signin": analyze_entra_signin,
                  "entra-audit": analyze_entra_audit, "gcp-audit": analyze_gcp_audit}
GROUP = {"access": "http", "iis": "http"}  # formats analysed together; everything else groups by its own name

LIMITS = ("Built for high-speed automated / agentic intrusions (such as ARTEX) plus standard cloud, identity and "
          "web compromises. Static IOCs are historical and cheap to rotate; behavioural thresholds are tunable "
          "(--threshold KEY=N). No finding is not a clearance: it means these logs, over this window, didn't show "
          "these patterns.")


def sweep(paths, thresholds=None, ioc_file=IOC_FILE, force_format=None, exclude=(), since=None, until=None):
    th = dict(DEFAULTS, **(thresholds or {}))
    _READ_FAILURES.clear()
    try:
        WINDOW[:] = [parse_ts(since) if since else None, parse_ts(until) if until else None]
        skip = [Path(x).resolve() for x in exclude]
        iocs = load_iocs(ioc_file)
        F = Findings()
        files = []
        groups = defaultdict(list)  # group -> [(path, format)], in input order
        for p in paths:
            p = Path(p)
            targets = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
            for t in targets:
                if any(t.resolve().is_relative_to(x) for x in skip):
                    continue
                fmt = force_format or detect_format(t)
                files.append({"path": str(t), "format": fmt})
                if fmt != "unreadable":
                    groups[GROUP.get(fmt, fmt)].append((t, fmt))
        # One pass per format group over the chained records of all its files, so window and multi-region rules
        # see activity split across rotated logs, per-region CloudTrail objects and chunked exports.
        for g, members in groups.items():
            ps = [t for t, _ in members]
            if g == "http":
                analyze_http(itertools.chain.from_iterable(iter_http(t, f) for t, f in members), iocs, F, th)
            elif g == "eve":
                analyze_eve(ps, iocs, F, th)
            elif g in JSON_ANALYZERS:
                JSON_ANALYZERS[g](itertools.chain.from_iterable(_json_records(t) for t in ps), iocs, F, th)
            else:
                analyze_text(ps, iocs, F)
        for path, (n, err) in _READ_FAILURES.items():
            F.add("unreadable-file", "info", "Unreadable file (corrupt or truncated)" if not n else
                  "File only partly readable (corrupt or truncated)", path, path if not n else f"{path}:{n}", None,
                  "", f"{err}. " + ("Nothing in it was analysed." if not n else
                                    f"Reading stopped after line {n}; records before that were analysed."),
                  "Copy the file again from its source (check it with gzip -t) and re-run the sweep.")
        findings = F.sorted()
        sev = Counter(f["severity"] for f in findings)
        return {"tool": "incident-response sweep", "generated": iso(dt.datetime.now(dt.timezone.utc)),
                "files": files, "thresholds": th, "window": {"since": since, "until": until}, "summary": dict(sev),
                "findings": findings, "limits": LIMITS}
    finally:
        WINDOW[:] = [None, None]
        _READ_FAILURES.clear()


def to_md(result):
    out = ["# Sweep results", "", f"Generated {md_cell(result['generated'])}. Files: " +
           ", ".join(f"`{md_cell(f['path'])}` ({md_cell(f['format'])})" for f in result["files"]), ""]
    s = result["summary"]
    out.append("Severity: " + ", ".join(f"{k} {s[k]}" for k in SEV_ORDER if k in s) if s else "No findings.")
    out.append("")
    if result["findings"]:
        out += ["| Sev | Finding | Actor | Count | First seen | ATT&CK |", "| --- | --- | --- | --- | --- | --- |"]
        for f in result["findings"]:
            out.append(f"| {md_cell(f['severity'])} | {md_cell(f['title'])} | `{md_cell(f['actor'])}` | "
                       f"{md_cell(f['count'])} | {md_cell(f['first_seen'] or '')} | {md_cell(f['technique'])} |")
        out.append("")
        for f in result["findings"]:
            if SEV_ORDER[f["severity"]] <= 1:
                why = (f["why"].rstrip(".") + ". ") if f["why"] else ""
                out.append(f"- **{md_cell(f['title'])}** (`{md_cell(f['actor'])}`): "
                           f"{md_cell(why + (f['next'] or ''), 1000)}".rstrip())
                for e in f["evidence"][:3]:
                    out.append(f"  - `{md_cell(e)}`")
        out.append("")
    out.append(f"_{md_cell(result['limits'], 1000)}_")
    return "\n".join(out)
