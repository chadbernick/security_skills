#!/usr/bin/env python3
"""factory: run a workflow as phases that code sequences. Three kinds of phase: `code` (one command, no shell),
`agent` (one prompt in, one JSON envelope out, gates checked, bounded corrections in the same session) and
`engineer` (a named person's decision on the items code computed). See docs/FACTORY.md.

usage:
  factory.py run WORKFLOW --workspace DIR --config FILE [--approvals FILE | --engineer NAME]
                          [--agent openai|command|none] [--model-url URL] [--model NAME] [--agent-cmd CMD]
                          [--allow-remote-model] [--max-corrections N]
  factory.py resume --workspace DIR [the same approval and agent flags]
  factory.py trace --workspace DIR [--follow]
  factory.py list
Exit codes: 0 accepted, 1 a phase failed or the run wasn't accepted, 2 usage, 3 waiting for an engineer.
Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import agents  # noqa: E402

# workflows `import factory` for Gate and PhaseFailed: make that this module even when it runs as __main__
sys.modules.setdefault("factory", sys.modules[__name__])

VERSION = "0.2.0"
WORKFLOWS = {"full-loop": HERE / "workflows" / "full_loop.py", "patch-bench": HERE / "workflows" / "patch_bench.py",
             "incident": HERE / "workflows" / "incident.py"}
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=", "-c", "core.pager=cat"]


class PhaseFailed(Exception):
    def __init__(self, phase: str, reason: str):
        super().__init__(f"{phase}: {reason}")
        self.phase, self.reason = phase, reason


class Waiting(Exception):
    """An engineer phase has no decision source; the run stops and resumes from that phase."""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:80]


# ---------------------------------------------------------------- envelopes and gates

# a backslash JSON doesn't allow (a regex's \d, \s, \.): models write them inside strings, and the only reading
# that makes sense is a literal backslash
_ESCAPE = re.compile(r"\\(.)", re.S)


def fix_escapes(text: str) -> str:
    """Escape pairs read left to right, so a valid `\\\\` stays one pair; only a pair JSON doesn't allow gets its
    backslash doubled."""
    return _ESCAPE.sub(lambda m: m.group(0) if m.group(1) in '"\\/bfnrtu' else "\\\\" + m.group(1), text)


def extract_json(text: str):
    """The first JSON object in a reply: a ```json fence if there is one, else the first decodable {...}.
    Reasoning blocks (<think>...</think>) are dropped first."""
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    candidates = [m.group(1)] if m else []
    err = ""
    dec = json.JSONDecoder(strict=False)  # a raw newline inside a string is a common slip, and harmless
    for i, ch in enumerate(text):
        if ch == "{":
            candidates.append(text[i:])
            break
    for c in candidates:
        for attempt in (c, fix_escapes(c)):  # then with `\d`-style escapes read as a literal backslash
            try:
                obj, _ = dec.raw_decode(attempt)
                if isinstance(obj, dict):
                    return obj, None
            except ValueError as e:
                err = err if attempt is not c else str(e)
    return None, (err if candidates else "no JSON object in the reply")


TYPES = {"str": str, "bool": bool, "int": int, "list": list, "dict": dict}


def check_schema(env: dict, schema: dict) -> list[str]:
    """schema: {field: "str" | "bool" | "int" | "list" | "dict" | ["str", ...] (list of that type)}. Every field is
    required; extra fields are allowed. `status` must be "success" or "fail"."""
    problems = []
    for k, t in {"status": "str", "summary": "str", **schema}.items():
        if k not in env:
            problems.append(f"missing field `{k}`")
            continue
        v = env[k]
        if isinstance(t, list):
            if not isinstance(v, list) or not all(isinstance(x, TYPES[t[0]]) for x in v):
                problems.append(f"`{k}` must be a list of {t[0]}")
        elif not isinstance(v, TYPES[t]) or (t == "int" and isinstance(v, bool)):
            problems.append(f"`{k}` must be {t}")
    if env.get("status") not in ("success", "fail"):
        problems.append('`status` must be "success" or "fail"')
    return problems


class Gate:
    """A named check on an envelope. fn(envelope) -> list of (item, ok, note)."""

    def __init__(self, name, fn):
        self.name, self.fn = name, fn

    def run(self, env):
        try:
            checks = [(str(i), bool(ok), str(note)) for i, ok, note in self.fn(env)]
        except Exception as e:  # a gate that crashes on a malformed envelope fails it
            checks = [("gate", False, f"{type(e).__name__}: {e}")]
        return {"gate": self.name, "ok": all(c[1] for c in checks), "checks": checks}


def spec_matches(spec: dict, item: dict) -> bool:
    return all(item.get(k) == v for k, v in spec.items() if not k.startswith("pin_"))


# ---------------------------------------------------------------- the run

class Run:
    def __init__(self, workspace: Path, *, run_id: str, workflow: str, backend=None, approvals: Path | None = None,
                 engineer: str | None = None, interactive: bool | None = None, max_corrections: int = 2,
                 repos: list[Path] | None = None, resume: bool = False):
        self.ws = Path(workspace).resolve()
        self.dir = self.ws / "factory"
        self.phases_dir = self.dir / "phases"
        self.phases_dir.mkdir(parents=True, exist_ok=True)
        self.trace_path = self.dir / "trace.jsonl"
        self.run_id, self.workflow = run_id, workflow
        self.backend = backend
        self.engineer_name = engineer
        self.interactive = sys.stdin.isatty() if interactive is None else interactive
        self.max_corrections = max_corrections
        self.repos = [Path(r) for r in (repos or [])]
        self.seq = 0
        self.notes: dict[str, list] = {"would_ask": [], "deviations": []}
        self.approvals, self.approvals_sha = None, None
        if approvals:
            raw = Path(approvals).read_bytes()
            self.approvals = json.loads(raw)
            self.approvals_sha = hashlib.sha256(raw).hexdigest()
            self.approvals_path = str(Path(approvals).resolve())
        self.passed: dict[str, dict] = {}
        if resume and self.trace_path.exists():
            for ev in self.events():
                if ev.get("event") == "phase_end" and ev.get("status") == "pass":
                    rp = self.dir / ev["result"]
                    if rp.exists():
                        self.passed[ev["phase"]] = json.loads(rp.read_text())
            self.seq = max([e.get("seq", 0) for e in self.events()] + [0])
            notes = self.dir / "notes.json"
            if notes.exists():
                self.notes = json.loads(notes.read_text())
        self.emit("run_start" if not resume else "run_resume", workflow=workflow, version=VERSION,
                  backend=backend.describe() if backend else None, approvals=self.approvals_sha,
                  engineer=engineer)

    # -- trace
    def emit(self, event: str, **kw):
        rec = {"ts": now(), "run_id": self.run_id, "event": event, **kw}
        with open(self.trace_path, "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        return rec

    def events(self):
        if not self.trace_path.exists():
            return []
        return [json.loads(x) for x in self.trace_path.read_text().splitlines() if x.strip()]

    def note(self, kind: str, **item):
        """Something for the operator's report: would_ask, deviations."""
        if item not in self.notes.setdefault(kind, []):
            self.notes[kind].append(item)
        (self.dir / "notes.json").write_text(json.dumps(self.notes, indent=2) + "\n")
        self.emit("note", kind=kind, **item)

    # -- phase plumbing
    def _begin(self, name, kind, owner, description):
        if name in self.passed:
            self.emit("phase_skip", phase=name, kind=kind, reason="passed in an earlier session")
            return None
        self.seq += 1
        d = self.phases_dir / f"{self.seq:03d}-{slug(name)}"
        d.mkdir(parents=True, exist_ok=True)
        self.emit("phase_start", seq=self.seq, phase=name, kind=kind, owner=owner, description=description)
        return d

    def _end(self, name, d, status, reason, result):
        (d / "result.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
        self.emit("phase_end", seq=self.seq, phase=name, status=status, reason=reason,
                  result=str((d / "result.json").relative_to(self.dir)))
        if status == "pass":
            self.passed[name] = result
        elif status == "fail":
            raise PhaseFailed(name, reason)

    # -- code phases
    def code(self, name, argv, *, cwd=None, ok=(0,), owner="code", description="", timeout=1800):
        """Run one command without a shell. Passes when the exit code is in `ok`."""
        if name in self.passed:
            self._begin(name, "code", owner, description)
            return self.passed[name]
        d = self._begin(name, "code", owner, description)
        argv = [str(a) for a in argv]
        cwd = str(cwd or ROOT)
        t0 = time.monotonic()
        try:
            p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
            code, out, err = p.returncode, p.stdout, p.stderr
        except (OSError, subprocess.TimeoutExpired) as e:
            code, out, err = -1, "", f"{type(e).__name__}: {e}"
        dur = round(time.monotonic() - t0, 2)
        (d / "stdout").write_text(out)
        (d / "stderr").write_text(err)
        with open(self.dir / "commands.log", "a") as fh:
            fh.write(f"# {name} (cwd {cwd})\n{shlex.join(argv)}\n")
        self.emit("command", seq=self.seq, phase=name, argv=argv, cwd=cwd, exit_code=code, duration_s=dur)
        result = {"argv": argv, "cwd": cwd, "exit_code": code, "stdout": out, "stderr": err, "duration_s": dur}
        status = "pass" if code in ok else "fail"
        reason = "" if status == "pass" else f"exit {code}: {(err or out).strip()[-400:]}"
        self._end(name, d, status, reason, result)
        return result

    def py(self, name, fn, *, owner="factory", description=""):
        """A deterministic step written in Python (read a plan, compute candidates, write a file). Its return value
        must be JSON-serializable; it is saved and returned again on resume."""
        if name in self.passed:
            self._begin(name, "code", owner, description)
            return self.passed[name]["value"]
        d = self._begin(name, "code", owner, description)
        try:
            value = fn()
        except Exception as e:
            self._end(name, d, "fail", f"{type(e).__name__}: {e}", {"error": str(e)})
        self._end(name, d, "pass", "", {"value": value})
        return value

    # -- agent phases
    def _snapshot(self):
        snap = {}
        for r in self.repos:
            head = subprocess.run(GIT + ["-C", str(r), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
            st = subprocess.run(GIT + ["-C", str(r), "status", "--porcelain", "--untracked-files=all"],
                                capture_output=True, text=True).stdout
            snap[str(r)] = hashlib.sha256((head + st).encode()).hexdigest()
        return snap

    def agent(self, name, role, *, prompt, schema, system, gates=(), session=None, description=""):
        """One agent phase: send `prompt` (in `session` if given, so earlier phases' context is kept), parse the
        envelope, check the schema and gates, and correct up to max_corrections times. Returns (envelope,
        session)."""
        if name in self.passed:
            self._begin(name, "agent", role, description)
            res = self.passed[name]
            return res["envelope"], agents.Session(self.backend, system, res["messages"])
        d = self._begin(name, "agent", role, description)
        if self.backend is None:
            self._end(name, d, "fail", "no agent backend configured (--agent none)", {})
        session = session or agents.Session(self.backend, system)
        text = prompt
        for attempt in range(self.max_corrections + 1):
            before = self._snapshot()
            (d / f"prompt-{attempt}.txt").write_text(text)
            try:
                reply, usage, secs = session.send(text)
            except agents.AgentError as e:
                self._end(name, d, "fail", str(e), {"messages": session.messages})
            (d / f"response-{attempt}.txt").write_text(reply)
            self.emit("agent_call", seq=self.seq, phase=name, role=role, attempt=attempt, prompt_chars=len(text),
                      reply_chars=len(reply), usage=usage, duration_s=secs)
            changed = [r for r, h in self._snapshot().items() if before.get(r) != h]
            if changed:
                self._end(name, d, "fail", f"a workspace repo changed during the agent call: {changed}; "
                          "stopped without rolling back, look before resuming", {"messages": session.messages})
            env, err = extract_json(reply)
            problems = [f"the reply isn't one JSON object: {err}"] if env is None else check_schema(env, schema)
            reports = []
            if not problems:
                reports = [g.run(env) for g in gates]
                for rep in reports:
                    self.emit("gate", seq=self.seq, phase=name, **rep)
                problems = [f"gate {r['gate']}: {i}: {note}" for r in reports for i, ok, note in r["checks"] if not ok]
            if not problems:
                (d / "envelope.json").write_text(json.dumps(env, indent=2) + "\n")
                self._end(name, d, "pass", "", {"envelope": env, "messages": session.messages,
                                                "corrections": attempt})
                return env, session
            if attempt == self.max_corrections:
                self._end(name, d, "fail", "; ".join(problems)[:600], {"messages": session.messages,
                                                                       "problems": problems})
            text = ("Your last reply can't be used:\n" + "\n".join(f"- {p}" for p in problems) +
                    "\n\nReply again with one JSON object in the same format, fixing exactly these problems.")
            self.emit("correction", seq=self.seq, phase=name, attempt=attempt + 1, problems=problems)

    @staticmethod
    def correction(problems):
        """The text of a correction a workflow sends into a continued session after a later code phase failed."""
        return ("Your last answer was checked and failed:\n" + "\n".join(f"- {p}" for p in problems) +
                "\n\nReply with one JSON object in the same format as before, fixing exactly these problems.")

    # -- engineer phases
    def engineer(self, name, items, *, question, show=lambda it: json.dumps(it), description=""):
        """A person's decision on `items` (dicts with an `id`). Returns the approved items. From an approvals file
        (match specs per phase; pin_<field> refuses an item whose <field> differs) or a person at the terminal;
        with neither, the run stops (Waiting)."""
        if name in self.passed:
            self._begin(name, "engineer", "engineer", description)
            ids = set(self.passed[name]["approved"])
            return [it for it in items if it["id"] in ids]
        d = self._begin(name, "engineer", "engineer", description)
        approved, declined, refused = [], [], []
        if not items:  # nothing to decide: don't stop the run to ask
            self._end(name, d, "pass", "nothing to decide", {"question": question, "approved": [], "declined": [],
                                                              "refused": [], "items": []})
            return []
        if self.approvals is not None:
            specs = []
            for key, val in (self.approvals.get("phases") or {}).items():
                if fnmatch.fnmatchcase(name, key):
                    specs = val
                    break
            for it in items:
                hit = next((s for s in specs if spec_matches(s, it)), None)
                if hit is None:
                    declined.append(it["id"])
                    continue
                bad = [k[4:] for k, v in hit.items() if k.startswith("pin_") and it.get(k[4:]) != v]
                if bad:
                    refused.append({"id": it["id"], "reason": f"approved {bad} differ from the item's"})
                else:
                    approved.append(it["id"])
            by, source = self.approvals.get("by") or "unnamed", {"file": self.approvals_path,
                                                                  "sha256": self.approvals_sha}
        elif self.interactive and self.engineer_name:
            print(f"\n== {name}: {question}", file=sys.stderr)
            for it in items:
                print("  " + show(it), file=sys.stderr)
                ans = input(f"  approve {it['id']}? [y/N] ").strip().lower()
                (approved if ans in ("y", "yes") else declined).append(it["id"])
            by, source = self.engineer_name, {"terminal": True}
        else:
            (d / "items.json").write_text(json.dumps(items, indent=2, default=str) + "\n")
            self.emit("phase_end", seq=self.seq, phase=name, status="waiting",
                      reason="needs an engineer: rerun `factory.py resume` with --approvals FILE, or on a terminal "
                             "with --engineer NAME", result=None)
            raise Waiting(name)
        result = {"question": question, "by": by, "source": source, "approved": approved, "declined": declined,
                  "refused": refused, "items": items}
        self.emit("approval", seq=self.seq, phase=name, by=by, source=source, approved=approved,
                  declined=declined, refused=refused)
        self._end(name, d, "pass", "", result)
        ids = set(approved)
        return [it for it in items if it["id"] in ids]

    def finish(self, accepted: bool, reason: str = ""):
        self.emit("run_end", accepted=accepted, reason=reason)
        return accepted


# ---------------------------------------------------------------- CLI

def load_workflow(name):
    path = WORKFLOWS.get(name)
    if not path:
        raise SystemExit(f"unknown workflow {name!r}; known: {', '.join(WORKFLOWS)}")
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))  # workflows share workflows/common.py
    spec = importlib.util.spec_from_file_location(f"factory_wf_{slug(name)}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_backend(a):
    if a.agent == "none":
        return None
    if a.agent == "openai":
        if not a.model:
            raise agents.AgentError("--model is required with --agent openai")
        return agents.OpenAIBackend(a.model_url, a.model, allow_remote=a.allow_remote_model,
                                    api_key_env=a.api_key_env)
    return agents.CommandBackend(a.agent_cmd or "", allow_remote=a.allow_remote_model)


def print_trace(path: Path, follow: bool):
    def line(e):
        ev = e["event"]
        if ev == "phase_start":
            return f"{e['ts']}  #{e['seq']:<3} {e['kind']:<8} {e['phase']}  ({e.get('owner')})"
        if ev == "phase_end":
            return f"{e['ts']}  #{e.get('seq', 0):<3} -> {e['status']}" + (f": {e['reason'][:160]}" if e.get("reason") else "")
        if ev == "command":
            return f"{'':27}exit {e['exit_code']} in {e['duration_s']}s: {shlex.join(e['argv'])[:150]}"
        if ev == "agent_call":
            return (f"{'':27}agent {e['role']} attempt {e['attempt']}: {e['prompt_chars']} chars in, "
                    f"{e['reply_chars']} out, {e['duration_s']}s, usage {e.get('usage') or {}}")
        if ev in ("gate", "correction", "approval", "note", "phase_skip"):
            rest = {k: v for k, v in e.items() if k not in ("ts", "run_id", "event", "seq", "phase")}
            return f"{'':27}{ev}: {json.dumps(rest, default=str)[:200]}"
        return f"{e['ts']}  {ev} {json.dumps({k: v for k, v in e.items() if k not in ('ts', 'event')})[:200]}"
    pos = 0
    while True:
        if path.exists():
            with open(path) as fh:
                fh.seek(pos)
                for raw in fh:
                    if raw.strip():
                        print(line(json.loads(raw)))
                pos = fh.tell()
        if not follow:
            return 0
        time.sleep(1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="factory.py", description="run a workflow as code-sequenced phases")
    ap.add_argument("--version", action="version", version=f"factory {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def run_flags(s):
        s.add_argument("--workspace", required=True)
        s.add_argument("--approvals", help="the engineer's decisions, written in advance (see docs/FACTORY.md)")
        s.add_argument("--engineer", help="your name, to answer engineer phases at the terminal")
        s.add_argument("--agent", choices=["openai", "command", "none"], default="openai")
        s.add_argument("--model-url", default="http://127.0.0.1:1234/v1")
        s.add_argument("--model")
        s.add_argument("--api-key-env", help="environment variable holding the endpoint's API key, if it needs one")
        s.add_argument("--agent-cmd", help="with --agent command: reads the prompt on stdin, prints the reply")
        s.add_argument("--allow-remote-model", action="store_true",
                       help="allow sending prompts (repo text, plan data) to a non-loopback model or a command")
        s.add_argument("--max-corrections", type=int, default=2)
    s = sub.add_parser("run")
    s.add_argument("workflow")
    s.add_argument("--config", required=True, help="the workflow's request file")
    run_flags(s)
    s = sub.add_parser("resume")
    run_flags(s)
    s = sub.add_parser("trace")
    s.add_argument("--workspace", required=True)
    s.add_argument("--follow", action="store_true")
    sub.add_parser("list")
    a = ap.parse_args(argv)

    if a.cmd == "list":
        for n, p in WORKFLOWS.items():
            print(f"{n}\t{load_workflow(n).__doc__.strip().splitlines()[0]}")
        return 0
    ws = Path(a.workspace).resolve()
    if a.cmd == "trace":
        return print_trace(ws / "factory" / "trace.jsonl", a.follow)
    if a.approvals and a.engineer:
        print("error: --approvals and --engineer are two decision sources; pick one", file=sys.stderr)
        return 2
    meta_path = ws / "factory" / "run.json"
    if a.cmd == "run":
        if meta_path.exists():
            print(f"error: {ws} already has a factory run; use `resume`, or a fresh workspace", file=sys.stderr)
            return 2
        meta = {"workflow": a.workflow, "config": str(Path(a.config).resolve()), "started": now(),
                "run_id": (ws / "RUN_ID").read_text().strip() if (ws / "RUN_ID").exists() else
                dt.datetime.now().strftime("%Y%m%dT%H%M%S")}
        (ws / "factory").mkdir(parents=True, exist_ok=True)
        meta_path.write_text(json.dumps(meta, indent=2) + "\n")
    else:
        if not meta_path.exists():
            print(f"error: no factory run in {ws}", file=sys.stderr)
            return 2
        meta = json.loads(meta_path.read_text())
    try:
        backend = make_backend(a)
    except agents.AgentError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    wf = load_workflow(meta["workflow"])
    cfg = json.loads(Path(meta["config"]).read_text())
    run = Run(ws, run_id=meta["run_id"], workflow=meta["workflow"], backend=backend, approvals=a.approvals,
              engineer=a.engineer, max_corrections=a.max_corrections, repos=wf.repos(ws, cfg),
              resume=a.cmd == "resume")
    try:
        ok = wf.run(run, ws, cfg)
    except Waiting as w:
        print(f"waiting for an engineer at phase {w}; resume with: factory.py resume --workspace {ws} "
              "--approvals FILE (or --engineer NAME on a terminal)", file=sys.stderr)
        return 3
    except PhaseFailed as e:
        run.finish(False, str(e))
        print(f"phase failed: {e}\ntrace: factory.py trace --workspace {ws}", file=sys.stderr)
        return 1
    print(f"run {'accepted' if ok else 'not accepted'}; trace: factory.py trace --workspace {ws}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
