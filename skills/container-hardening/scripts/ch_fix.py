"""container-hardening remediation handoff: per-finding autonomy, the deterministic fixes and the locations that
change together, following the remediation-plan/v1 contract shared by the security skills (SKILL.md "Output
contract"). Standard library only. Read-only: it reads the repo and computes edits; it never writes.

A deterministic fix is `{"file", "line", "old_sha256", "new"}`: the line as it is now travels as its SHA-256 (it
is repo text), and `new` replaces it. `new` may hold several lines when the fix inserts a key under the line it
replaces (`  web:` becomes `  web:` plus `    security_opt: [...]`); the line itself is kept unchanged as the
first of them. A fix is only emitted when:
  * the line and its block are plain block style the fixer understands (no flow mapping, no anchor on the line,
    no key that comes from a merged anchor shared with other services);
  * the whole edited file still parses with the skill's YAML reader, and the parsed result equals the original
    with exactly the one intended setting changed;
  * a rescan of the edited file no longer reports the targeted finding and reports nothing new;
  * `new` has no hidden characters.
Anything else is left to a person (no fix, autonomy human).

These fixers are the one source of truth for the auto-safe rules: scan.py attaches them to findings, report.py
--plan carries them, mkpatch.py --from-plan builds the patch from them, and mkpatch.py --suggest uses the same
edits for these rules before adding its own review-gated suggestions.
"""
from __future__ import annotations

import copy
import hashlib
import re
from collections import Counter
from pathlib import Path

import ch_rules as R
import ch_yaml as Y

# the values the auto-safe fixes write, shared with mkpatch --suggest
NNP_ITEM = '"no-new-privileges:true"'      # Compose security_opt item
CAP_ITEM = "ALL"                            # Compose cap_drop item
APE_LINE = "allowPrivilegeEscalation: false"
K8S_RESTRICTED = ["securityContext:", "  " + APE_LINE, "  runAsNonRoot: true", "  readOnlyRootFilesystem: true",
                  "  capabilities:", "    drop: [ALL]", "  seccompProfile:", "    type: RuntimeDefault"]
# services doing host-level work: their privileges need a person who knows the workload (mkpatch --suggest skips
# them for the same reason)
SKIP_BASELINE = ("privileged", "host-network", "host-pid", "runtime-socket-mount")
# line separators other than \n that str.splitlines() honours: they would shift line numbers between readers
ODD_BREAKS = re.compile("[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
REFUSED = "this instance isn't one the deterministic fixer handles ({}); a person reviews the change"


class Context:
    """What the fixers need from one scan: the inventory, every finding, and the repo's file text."""

    def __init__(self, inv, findings):
        self.inv = inv
        self.findings = findings
        self._text: dict = {}

    def text(self, rel: str) -> str | None:
        if rel not in self._text:
            try:
                p = (self.inv.root / rel).resolve()
                ok = p.is_relative_to(self.inv.root) and p.is_file()
                # bytes, not read_text(): universal newlines would hide a CRLF file's \r
                self._text[rel] = p.read_bytes().decode("utf-8", "surrogateescape") if ok else None
            except OSError:
                self._text[rel] = None
        return self._text[rel]


def sha(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", "surrogateescape")).hexdigest()


def _indent(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def _blank(s: str) -> bool:
    t = s.strip()
    return not t or t.startswith("#")


def _next_content(lines, i):
    """Index of the first non-blank, non-comment line after index i, or None."""
    for j in range(i + 1, len(lines)):
        if not _blank(lines[j]):
            return j
    return None


def _plain(x):
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_plain(v) for v in x]
    return x


def _list_add(lines, kl: int, seq, item: str):
    """(new line, why not, added first) for adding `item` to the list whose key is on line kl (1-based): a one-line
    flow list gets it before the closing bracket, a block list gets a new first item."""
    raw = lines[kl - 1]
    core = Y.strip_comment(raw)
    m = re.match(r"^(\s*)([\w\"'-]+)\s*:\s*(.*)$", core)
    if not m or not isinstance(seq, list):
        return None, "the list isn't a plain key: value", False
    body = m.group(3).strip()
    if body.startswith("[") and body.endswith("]") and Y.balanced(body) and body.count("[") == 1:
        pos = len(core) - 1
        inner = core[core.index("[") + 1:pos].strip()
        return core[:pos] + (", " if inner else "") + item + raw[pos:], None, False
    if body == "" and getattr(seq, "lc", None):
        first = lines[seq.lc[0] - 1]
        d = re.match(r"^(\s*)-\s", first)
        if not d or seq.lc[0] <= kl:
            return None, "the list items aren't plain block items", False
        return raw + "\n" + d.group(1) + "- " + item, None, True
    return None, "the list is written in a style the fixer doesn't edit", False


# ============================================================ Compose: no-new-privileges, cap_drop

def _compose_fix(ctx: Context, f: dict, lines: list[str], review: bool = False):
    """(line, new, expect, why-not, related) for no-new-privileges-missing and cap-drop-missing on one service.
    review: cap_drop: [ALL] on a service that may run as root, for a person to approve (REVIEW_FIXERS)."""
    rel, wl = f["file"], f.get("workload") or ""
    name = wl.split(":", 1)[1] if wl.startswith("compose:") else None
    cs = next((c for c in ctx.inv.services if c.file == rel and c.name == name), None)
    if cs is None:
        return None, None, None, "the service wasn't found", []
    if any(x.get("workload") == wl and x["file"] == rel and x["rule"] in SKIP_BASELINE for x in ctx.findings):
        return None, None, None, "the service runs privileged, in a host namespace or with the runtime socket", []
    svc, lc = cs.svc, getattr(cs.svc, "lc", {})
    kl = cs.line
    if not 0 < kl <= len(lines):
        return None, None, None, "the service line is out of range", []
    key_raw = lines[kl - 1]
    if not re.match(r"^(\s*)([\"']?)" + re.escape(name) + r"\2\s*:\s*(#.*)?$", key_raw):
        return None, None, None, "the service isn't a plain block mapping (flow style, an anchor or an alias)", []
    j = _next_content(lines, kl - 1)
    end = max(cs.end, getattr(svc, "end", 0) or 0)
    if j is None or j + 1 > end or _indent(lines[j]) <= _indent(key_raw) or lines[j].lstrip()[:1] in "{[-":
        return None, None, None, "the service body isn't a plain block mapping", []
    child = " " * _indent(lines[j])
    if f["rule"] == "no-new-privileges-missing":
        key, item, value = "security_opt", NNP_ITEM, "no-new-privileges:true"
        if R.security_opts(svc).get("no-new-privileges") is False:
            return None, None, None, "no-new-privileges is set to false explicitly, so someone turned it off", []
        info = ctx.inv.dockerfiles.get(cs.dockerfile) if cs.dockerfile else None
        if info and any(x["file"] == info.rel and x["rule"] in ("sudo-or-sshd-installed", "setuid-added")
                        for x in ctx.findings):
            return None, None, None, (f"the image it builds ({info.rel}) installs sudo or adds a setuid bit, which "
                                      "no-new-privileges disables"), [{"role": "Dockerfile", "where": f"{info.rel}:1"}]
    else:
        key, item, value = "cap_drop", CAP_ITEM, "ALL"
        info = ctx.inv.dockerfiles.get(cs.dockerfile) if cs.dockerfile else None
        user = svc.get("user")
        nonroot = (user is not None and not R.user_is_root(user)) or \
            (user is None and not cs.target and info is not None and info.final_root is False)
        if not nonroot and not review:
            # a root entrypoint (postgres, mongo, nginx...) chowns its data, switches user or binds :80 with the
            # default capabilities; dropping ALL can stop it starting, so a person decides
            return None, None, None, ("the service may run as root (no non-root user: and no non-root USER in an "
                                      "image it builds); root entrypoints use CHOWN, SETUID or NET_BIND_SERVICE, so "
                                      "cap_drop: [ALL] can stop it starting. Add cap_add for what it needs, or run "
                                      "it as non-root first"), []
        if svc.get("cap_add"):
            where = lc.get("cap_add")
            return None, None, None, ("the service adds capabilities: cap_drop: [ALL] would turn its cap_add list "
                                      "into the complete list and remove defaults (CHOWN, SETUID) it may use"), \
                [{"role": "cap_add", "where": f"{rel}:{where}"}] if where else []
    first = False
    if key not in svc:
        new = key_raw + "\n" + child + f"{key}: [{item}]"
        line = kl
    else:
        line = lc.get(key, 0)
        if not kl < line <= end:
            return None, None, None, f"{key} comes from a merged anchor that other services share", \
                [{"role": "shared anchor (every service that merges it changes)", "where": f"{rel}:{line}"}]
        new, why, first = _list_add(lines, line, svc[key], item)
        if new is None:
            return None, None, None, why, []

    def expect(docs):
        s = docs[0]["services"][name]
        old = list(s.get(key) or [])
        s[key] = [value] + old if first else old + [value]

    return line, new, expect, None, []


def _compose_rofs(ctx: Context, f: dict, lines: list[str]):
    """read_only: true on one service (writable-rootfs), for a person to approve: a service that writes outside
    its volumes and tmpfs mounts stops working."""
    rel, wl = f["file"], f.get("workload") or ""
    name = wl.split(":", 1)[1] if wl.startswith("compose:") else None
    cs = next((c for c in ctx.inv.services if c.file == rel and c.name == name), None)
    if cs is None:
        return None, None, None, "the service wasn't found", []
    if any(x.get("workload") == wl and x["file"] == rel and x["rule"] in SKIP_BASELINE for x in ctx.findings):
        return None, None, None, "the service runs privileged, in a host namespace or with the runtime socket", []
    svc, lc = cs.svc, getattr(cs.svc, "lc", {})
    kl = cs.line
    if not 0 < kl <= len(lines):
        return None, None, None, "the service line is out of range", []
    key_raw = lines[kl - 1]
    if not re.match(r"^(\s*)([\"']?)" + re.escape(name) + r"\2\s*:\s*(#.*)?$", key_raw):
        return None, None, None, "the service isn't a plain block mapping (flow style, an anchor or an alias)", []
    end = max(cs.end, getattr(svc, "end", 0) or 0)
    if "read_only" in svc:
        line = lc.get("read_only", 0)
        if not kl < line <= end:
            return None, None, None, "read_only comes from a merged anchor that other services share", []
        raw = lines[line - 1]
        m = re.match(r"^(\s*read_only\s*:\s*)(false|False|FALSE|no|No|\"false\"|'false')(\s*)$", raw)
        if not m:
            return None, None, None, "read_only isn't a plain false on its own line", []
        new = m.group(1) + "true" + m.group(3)
    else:
        j = _next_content(lines, kl - 1)
        if j is None or j + 1 > end or _indent(lines[j]) <= _indent(key_raw) or lines[j].lstrip()[:1] in "{[-":
            return None, None, None, "the service body isn't a plain block mapping", []
        new, line = key_raw + "\n" + " " * _indent(lines[j]) + "read_only: true", kl

    def expect(docs):
        docs[0]["services"][name]["read_only"] = True

    return line, new, expect, None, []


# ============================================================ Kubernetes: allowPrivilegeEscalation: false

def _k8s_target(ctx: Context, f: dict):
    o = next((x for x in ctx.inv.k8s if x.file == f["file"] and x.ident == f.get("workload")), None)
    if o is None:
        return None
    spec = R.pod_spec(o)
    hits = []
    for ckey in ("initContainers", "containers"):
        for i, c in enumerate(R._as_list(spec.get(ckey)) if isinstance(spec, dict) else []):
            if isinstance(c, dict) and f"{o.ident} container '{c.get('name') or '?'}'" == f.get("subject"):
                hits.append((o, spec, ckey, i, c))
    return hits[0] if len(hits) == 1 else None


def _k8s_fix(ctx: Context, f: dict, lines: list[str], key: str = "allowPrivilegeEscalation", value: bool = False):
    """(line, new, expect, why-not, related) setting one securityContext key on one container: allowPrivilegeEscalation:
    false (auto-safe), or readOnlyRootFilesystem: true (REVIEW_FIXERS)."""
    setting = f"{key}: {'true' if value else 'false'}"
    t = _k8s_target(ctx, f)
    if t is None:
        return None, None, None, "the container wasn't found, or its name isn't unique", []
    o, spec, ckey, ci, c = t
    csc = c.get("securityContext")
    psc = spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {}
    if str(R._get(spec, "os", "name") or "").lower() == "windows" or \
            R._get(csc if isinstance(csc, dict) else {}, "windowsOptions") or psc.get("windowsOptions"):
        return None, None, None, f"a Windows pod: Kubernetes doesn't accept {key} there", []
    if isinstance(csc, dict) and key in csc:
        return None, None, None, f"{key} is set explicitly, so someone chose it", []
    caps = R._get(csc if isinstance(csc, dict) else {}, "capabilities", "add")
    if key == "allowPrivilegeEscalation" and {R.cap_name(x) for x in R._as_list(caps)} & {"SYS_ADMIN", "ALL"}:
        return None, None, None, "the container adds SYS_ADMIN, which Kubernetes rejects together with " \
                                 "allowPrivilegeEscalation: false", []
    clc = getattr(c, "lc", {})
    cend = getattr(c, "end", 0) or 0
    if "securityContext" in c:
        kl = clc.get("securityContext", 0)
        if not (getattr(c, "line", 0) <= kl <= cend) or not 0 < kl <= len(lines):
            return None, None, None, "the securityContext line wasn't found", []
        raw = lines[kl - 1]
        m = re.match(r"^(\s*(?:-\s+)?)securityContext\s*:\s*(.*)$", raw)
        if not m:
            return None, None, None, "the securityContext isn't a plain key", []
        col = len(m.group(1))
        rest = m.group(2).strip()
        if rest == "{}":
            new = raw[:col] + "securityContext:\n" + " " * (col + 2) + setting
        elif rest == "" or rest.startswith("#"):
            j = _next_content(lines, kl - 1)
            if j is None or not isinstance(csc, dict) or not csc or j + 1 > (getattr(csc, "end", 0) or 0) or \
                    _indent(lines[j]) <= col or lines[j].lstrip()[:1] in "{[-":
                return None, None, None, "the securityContext body isn't a plain block mapping", []
            new = raw + "\n" + " " * _indent(lines[j]) + setting
        else:
            return None, None, None, "the securityContext is written in flow style", []
        line = kl
    else:
        k = "image" if "image" in clc else "name"
        kl = clc.get(k, 0)
        if not 0 < kl <= len(lines):
            return None, None, None, "the container has no image or name line", []
        raw = lines[kl - 1]
        m = re.match(r"^(\s*(?:-\s+)?)" + k + r"\s*:\s*(\S.*)$", Y.strip_comment(raw))
        if not m or m.group(2)[:1] in "|>{[&*!\"'":
            return None, None, None, "the container is written in flow style, or its value isn't a plain scalar", []
        col = len(m.group(1))
        j = _next_content(lines, kl - 1)
        if j is not None and _indent(lines[j]) > col:
            return None, None, None, "the value continues on the next line", []
        new = raw + "\n" + " " * col + "securityContext:\n" + " " * (col + 2) + setting
        line = kl
    path = R.WORKLOAD_KINDS[o.kind]
    ident = (o.kind, o.name, o.namespace)

    def expect(docs):
        hits = [d for d in docs if isinstance(d, dict) and d.get("kind") == ident[0] and
                (d.get("metadata") or {}).get("name") == ident[1] and
                (d.get("metadata") or {}).get("namespace") in (ident[2], None)]
        if len(hits) != 1:
            raise LookupError("workload not unique")
        cont = R._get(hits[0], *path)[ckey][ci]
        sc = cont.get("securityContext")
        if not isinstance(sc, dict):
            cont["securityContext"] = sc = {}
        sc[key] = value

    return line, new, expect, None, []


# ============================================================ validation

def _rescan(ctx: Context, rel: str, text: str, kind: str) -> list[dict]:
    """The checks for one file, from text (nothing on disk is read except what the inventory already holds)."""
    docs = Y.load_all(text)
    if kind == "compose":
        doc = docs[0] if docs else None
        path = ctx.inv.root / rel
        out = []
        for cs in R.compose_services(rel, path, doc, ctx.inv.root):
            out += R.check_compose_service(cs, ctx.inv.dockerfiles, None)
        return out
    objs = R.k8s_objects(rel, [d for d in docs if isinstance(d, dict) and d.get("apiVersion") and d.get("kind")])
    out = []
    for o in objs:
        if o.kind in R.WORKLOAD_KINDS:
            out += R.check_k8s_workload(o, {}, {})
    return out


def _sig(x) -> tuple:
    return x["rule"], x.get("workload"), x.get("subject"), x.get("_key")


def _validated(ctx: Context, f: dict, text: str, lines: list[str], line: int, new: str, expect) -> str | None:
    """None when the edit is safe to emit, else why not."""
    if R.hidden_chars(new) or R.hidden_chars(lines[line - 1]):
        return "the line holds hidden characters"
    after_lines = list(lines)
    after_lines[line - 1] = new
    after = "\n".join(after_lines)
    try:
        before_docs, after_docs = Y.load_all(text), Y.load_all(after)
    except Exception:  # noqa: BLE001 - the reader is lenient; any failure means don't emit
        return "the edited file wouldn't parse"
    want = copy.deepcopy(_plain(before_docs))
    try:
        expect(want)
    except (LookupError, TypeError, AttributeError, IndexError):
        return "the setting's place in the document wasn't found"
    if _plain(after_docs) != want:
        return "the edit would change more than the one setting"
    try:
        b, a = _rescan(ctx, f["file"], text, f["kind"]), _rescan(ctx, f["file"], after, f["kind"])
    except Exception:  # noqa: BLE001
        return "the edited file couldn't be rescanned"
    target = [x for x in b if x["rule"] == f["rule"] and x.get("workload") == f.get("workload") and
              x.get("subject") == f.get("subject")]
    if len(target) != 1:
        return "the finding didn't reproduce from the file alone"
    if Counter(map(_sig, a)) != Counter(map(_sig, b)) - Counter(map(_sig, target)):
        return "a rescan of the edited file doesn't show exactly this finding closed"
    return None


FIXERS = {("compose", "no-new-privileges-missing"): _compose_fix, ("compose", "cap-drop-missing"): _compose_fix,
          ("k8s", "allow-privilege-escalation"): _k8s_fix}
# Exact fixes a person approves one at a time (autonomy human, draft deterministic), with what each can break
# (review_risk, this skill's words). The same validation as the auto-safe ones: the file parses to the original
# with exactly the one setting changed, and a rescan shows exactly this finding closed.
ROFS_RISK = ("the container fails if it writes outside its volumes: add a tmpfs (Compose tmpfs:, Kubernetes an "
             "emptyDir) for every path it writes, such as /tmp, caches, pid and socket files")
REVIEW_FIXERS = {
    ("compose", "writable-rootfs"): (_compose_rofs, ROFS_RISK),
    ("k8s", "writable-rootfs"): (lambda ctx, f, lines: _k8s_fix(ctx, f, lines, "readOnlyRootFilesystem", True),
                                 ROFS_RISK),
    ("compose", "cap-drop-missing"): (lambda ctx, f, lines: _compose_fix(ctx, f, lines, review=True),
                                      "the service may run as root: its entrypoint can need CHOWN, SETUID, SETGID, "
                                      "DAC_OVERRIDE or NET_BIND_SERVICE (postgres, nginx, mongo do), so add those "
                                      "back with cap_add, or it won't start"),
}


def review_fix(ctx: Context, f: dict) -> tuple[dict | None, str | None]:
    """(fix, review_risk) for the instances a person approves, or (None, None)."""
    entry = REVIEW_FIXERS.get((f.get("kind"), f["rule"]))
    if entry is None:
        return None, None
    fixer, risk = entry
    text = ctx.text(f["file"])
    if text is None or ODD_BREAKS.search(text) or re.search("[\udc80-\udcff]", text):
        return None, None
    lines = text.split("\n")
    line, new, expect, why, _ = fixer(ctx, f, lines)
    if why or _validated(ctx, f, text, lines, line, new, expect):
        return None, None
    return {"file": f["file"], "line": line, "old_sha256": sha(lines[line - 1]), "new": new}, risk


def deterministic_fix(ctx: Context, f: dict) -> tuple[dict | None, str | None, list]:
    """(fix, why not, related) for one finding."""
    fixer = FIXERS.get((f.get("kind"), f["rule"]))
    if fixer is None:
        if f["rule"] == "cap-drop-missing" and f.get("kind") == "k8s":
            return None, ("Kubernetes: capabilities.drop [ALL] removes the defaults (CHOWN, SETUID, "
                          "NET_BIND_SERVICE) a root container's entrypoint may use, and manifests are rarely "
                          "deployed in CI, so nothing proves the workload still starts"), []
        return None, "no deterministic fixer for this kind of file", []
    text = ctx.text(f["file"])
    if text is None:
        return None, "the file couldn't be read", []
    if ODD_BREAKS.search(text) or re.search("[\udc80-\udcff]", text):
        return None, "the file has CRLF or unusual line breaks or bytes", []
    lines = text.split("\n")
    line, new, expect, why, related = fixer(ctx, f, lines)
    if why:
        return None, why, related
    why = _validated(ctx, f, text, lines, line, new, expect)
    if why:
        return None, why, related
    return {"file": f["file"], "line": line, "old_sha256": sha(lines[line - 1]), "new": new}, None, related


# ============================================================ related locations

def related_locations(ctx: Context, f: dict) -> list[dict]:
    """Other places that change together with this finding's fix."""
    out = []
    rule, kind = f["rule"], f.get("kind")
    if rule == "runs-as-root" and kind == "compose":
        name = (f.get("workload") or "").split(":", 1)[-1]
        cs = next((c for c in ctx.inv.services if c.file == f["file"] and c.name == name), None)
        info = ctx.inv.dockerfiles.get(cs.dockerfile) if cs and cs.dockerfile else None
        if info and info.final_user and info.final_user[2] == "USER":
            out.append({"role": "Dockerfile USER (the Compose user: overrides it)",
                        "where": f"{info.rel}:{info.final_user[1]}"})
    elif rule == "runs-as-root" and kind == "dockerfile":
        for cs in ctx.inv.services:
            if cs.dockerfile == f["file"]:
                ul = getattr(cs.svc, "lc", {}).get("user")
                if ul:
                    out.append({"role": "Compose user: override (wins over the Dockerfile USER)",
                                "where": f"{cs.file}:{ul}"})
    elif rule == "sa-token-automount":
        sa = f.get("serviceaccount")
        o = next((x for x in ctx.inv.k8s if x.file == f["file"] and x.ident == f.get("workload")), None)
        for s in ctx.inv.k8s:
            if o is not None and s.kind == "ServiceAccount" and s.name == sa and s.ns == o.ns:
                out.append({"role": "service account (automountServiceAccountToken can be set here)",
                            "where": f"{s.file}:{s.line}"})
    here = f"{f['file']}:{f['line']}"
    seen, uniq = {here}, []
    for x in out:
        if x["where"] not in seen:
            seen.add(x["where"])
            uniq.append(x)
    return uniq


def remediation(ctx: Context, f: dict) -> dict:
    """autonomy / draft / change_class for this instance, its deterministic fix, and related locations. A rule's
    `agent` autonomy holds only where the fixer produced an edit; elsewhere the instance is `human`."""
    m = R.fix_meta(f["rule"])
    out = {"autonomy": m["autonomy"], "autonomy_reason": m["why"], "draft": m["draft"],
           "change_class": m["change_class"]}
    related = []
    if m["draft"] == "deterministic":
        fx, why, related = deterministic_fix(ctx, f)
        if fx:
            out["fix"] = fx
        else:
            out.update(autonomy="human", draft="agent", autonomy_reason=REFUSED.format(why))
    if "fix" not in out:
        fx, risk = review_fix(ctx, f)
        if fx:
            out.update(fix=fx, autonomy="human", draft="deterministic", review_risk=risk,
                       autonomy_reason="the skill computed the exact edit, but it can break something legitimate: "
                                       "a person approves this one (review_risk)")
    rel = related + [x for x in related_locations(ctx, f) if x not in related]
    if rel:
        out["related"] = rel
    return out


# ============================================================ applying fixes (mkpatch --from-plan and --suggest)

def apply_to_lines(lines: list[str], fixes: list[dict]) -> tuple[list[dict], list[str]]:
    """Apply fixes in place to `lines` (str.splitlines(keepends=True)); (applied, skipped notes). Each line must
    still hash to old_sha256. A fix replaces its list element, so the list keeps its length and other edits can
    still use the original line numbers. Several fixes on one line (no-new-privileges and cap_drop both inserting
    under `  web:`) combine when each keeps the line as its first line; otherwise only the first is applied and the
    rest wait for a rescan."""
    by_line: dict = {}
    skipped, applied = [], []
    for fx in fixes:
        i = int(fx["line"]) - 1
        if not 0 <= i < len(lines) or sha(lines[i].rstrip("\n")) != fx["old_sha256"]:
            skipped.append(f"{fx['file']}:{fx['line']}: the line changed since the scan; rescan first")
            continue
        by_line.setdefault(i, []).append(fx)
    for i, group in by_line.items():
        old = lines[i].rstrip("\n")
        eol = lines[i][len(old):]
        if len(group) > 1 and not all(g["new"].startswith(old + "\n") for g in group):
            skipped += [f"{g['file']}:{g['line']}: another fix edits the same line; rescan after this patch"
                        for g in group[1:]]
            group = group[:1]
        new = group[0]["new"] if len(group) == 1 else old + "".join(g["new"][len(old):] for g in group)
        lines[i] = new + eol
        applied += group
    return applied, skipped


def apply_fixes(text: str, fixes: list[dict]) -> tuple[str, list[dict], list[str]]:
    """(new text, applied fixes, skipped notes) for one file's fixes."""
    if ODD_BREAKS.search(text):
        return text, [], [f"{fx['file']}:{fx['line']}: unusual line breaks; rescan" for fx in fixes]
    lines = text.splitlines(keepends=True)
    applied, skipped = apply_to_lines(lines, fixes)
    return "".join(lines), applied, skipped


def file_text(root: Path, rel: str) -> str | None:
    p = (root / rel).resolve()
    if not p.is_relative_to(root) or not p.is_file() or (root / rel).is_symlink():
        return None
    return p.read_bytes().decode("utf-8", "surrogateescape")


def hidden_new(fx: dict) -> bool:
    """Whether a fix's replacement text holds characters a reviewer can't see."""
    return R.hidden_chars(str(fx.get("new") or ""))
