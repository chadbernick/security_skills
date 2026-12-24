"""container-hardening YAML reader: the subset Compose and Kubernetes manifests use. Standard library only.

Handles block mappings and sequences (including Kubernetes' `key:` followed by `- item` at the same indent),
flow collections over several lines, anchors and aliases in block and flow context, merge keys (`<<: *a`,
`<<: [*a, *b]`, and inside `{ <<: *a, image: x }`), literal and folded block scalars (`|`, `>-`, `|2+`), quoted
scalars with escapes, tags (`!!str`, `!Ref`), comments, and multi-document streams (`---`, `...`).

Every mapping and sequence remembers where it came from: `.line` (first line), `.end` (last line), and `.lc`, the
line of each key or item. Findings point at the exact line of the setting, and diff mode can tell whether a pull
request touched a container block.

It is not a validating parser. Explicit keys win over merged ones (as in YAML), later duplicate keys win, and a
construct it doesn't know is read as a plain string rather than raising.
"""
from __future__ import annotations

import copy
import re


class YamlError(Exception):
    pass


class YMap(dict):
    """A mapping with line numbers: .line, .end, .lc[key]."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.line = 0
        self.end = 0
        self.lc: dict = {}


class YSeq(list):
    """A sequence with line numbers: .line, .end, .lc[index]."""

    def __init__(self, *a):
        super().__init__(*a)
        self.line = 0
        self.end = 0
        self.lc: list = []


DOC_START = re.compile(r"^---(\s|$)")
DOC_END = re.compile(r"^\.\.\.\s*$")
TAG = re.compile(r"^!(!?[\w./:-]*)\s+")
INT = re.compile(r"[-+]?(0|[1-9]\d*)")
FLOAT = re.compile(r"[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?")


def strip_comment(s: str) -> str:
    """Drop a trailing # comment (a # at the start or after whitespace, outside quotes)."""
    q = None
    for i, c in enumerate(s):
        if q:
            if q == '"' and c == "\\":
                continue
            if c == q and not (q == '"' and i and s[i - 1] == "\\" and (i < 2 or s[i - 2] != "\\")):
                q = None
        elif c in "\"'" and (i == 0 or s[i - 1] in " \t[{,:-"):
            q = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] == "'":
        return tok[1:-1].replace("''", "'")
    if len(tok) >= 2 and tok[0] == tok[-1] == '"':
        body, out, i = tok[1:-1], [], 0
        esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", '"': '"', "\\": "\\", "/": "/", " ": " ", "e": "\x1b"}
        while i < len(body):
            c = body[i]
            if c == "\\" and i + 1 < len(body):
                n = body[i + 1]
                if n == "x" and i + 3 < len(body):
                    out.append(chr(int(body[i + 2:i + 4], 16)))
                    i += 4
                    continue
                if n == "u" and i + 5 < len(body):
                    out.append(chr(int(body[i + 2:i + 6], 16)))
                    i += 6
                    continue
                out.append(esc.get(n, n))
                i += 2
                continue
            out.append(c)
            i += 1
        return "".join(out)
    return tok


def scalar(tok: str):
    tok = tok.strip()
    m = TAG.match(tok)
    forced_str = False
    if m:
        forced_str = m.group(1) in ("!str", "str")
        tok = tok[m.end():]
    if not tok:
        return "" if forced_str else None
    if tok[0] in "\"'":
        return unquote(tok)
    if forced_str:
        return tok
    low = tok.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "~"):
        return None
    if INT.fullmatch(tok):
        return int(tok)
    if FLOAT.fullmatch(tok):
        try:
            return float(tok)
        except ValueError:
            return tok
    return tok


def split_key(content: str):
    """'key: rest' -> (key, rest); None when the line isn't a mapping entry. The separator is the first ':'
    followed by a space or the end of the line, outside quotes and brackets."""
    if not content or content[0] in "[{" or content.startswith(("- ", "? ")) or content == "-":
        return None
    q, depth = None, 0
    for i, c in enumerate(content):
        if q:
            if c == q and not (q == '"' and content[i - 1] == "\\"):
                q = None
            continue
        if c in "\"'" and (i == 0 or content[i - 1] in " \t"):
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == ":" and depth <= 0 and (i + 1 == len(content) or content[i + 1] in " \t"):
            key = content[:i].strip()
            if not key:
                return None
            return unquote(key) if key[0] in "\"'" else key, content[i + 1:].strip()
    return None


def balanced(s: str) -> bool:
    q, depth = None, 0
    for i, c in enumerate(s):
        if q:
            if c == q and not (q == '"' and s[i - 1] == "\\"):
                q = None
        elif c in "\"'":
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
    return depth <= 0 and q is None


class _Doc:
    def __init__(self, raw: list[tuple[int, str]]):
        self.raw = raw          # [(lineno, raw line)]
        self.i = 0              # next raw index
        self.pending: list = []  # pushed-back virtual rows (indent, content, lineno)
        self.anchors: dict = {}
        self.last = 0

    # -- rows --------------------------------------------------------------
    def peek(self):
        if self.pending:
            return self.pending[-1]
        j = self.i
        while j < len(self.raw):
            n, line = self.raw[j]
            s = strip_comment(line)
            if s.strip():
                if "\t" in line[:len(line) - len(line.lstrip())]:
                    line = line.replace("\t", "  ")
                    s = strip_comment(line)
                ind = len(s) - len(s.lstrip(" "))
                return ind, s.strip(), n
            j += 1
        return None

    def take(self):
        if self.pending:
            row = self.pending.pop()
            self.last = max(self.last, row[2])
            return row
        while self.i < len(self.raw):
            n, line = self.raw[self.i]
            self.i += 1
            if "\t" in line[:len(line) - len(line.lstrip())]:
                line = line.replace("\t", "  ")
            s = strip_comment(line)
            if s.strip():
                self.last = max(self.last, n)
                return len(s) - len(s.lstrip(" ")), s.strip(), n
        return None

    # -- nodes -------------------------------------------------------------
    def node(self, min_indent: int):
        row = self.peek()
        if row is None or row[0] < min_indent:
            return None
        ind, content, _ = row
        if content.startswith("- ") or content == "-":
            return self.seq(ind)
        if split_key(content) is not None:
            return self.map(ind)
        self.take()
        return self.inline(content, ind, row[2])

    def seq(self, ind: int) -> YSeq:
        out = YSeq()
        first = self.peek()
        out.line = first[2] if first else 0
        while True:
            row = self.peek()
            if row is None or row[0] != ind or not (row[1].startswith("- ") or row[1] == "-"):
                break
            self.take()
            _, content, n = row
            item = content[1:].lstrip()
            col = ind + len(content) - len(item)
            anchor = None
            if item.startswith("&"):
                parts = item.split(None, 1)
                anchor, item = parts[0][1:], (parts[1] if len(parts) > 1 else "")
            m = TAG.match(item)
            if m and not item.startswith(("!!str", "!str")):
                item = item[m.end():]
            if not item:
                val = self.node(ind + 1)
            elif split_key(item) is not None and not item.startswith(("*", "&")):
                self.pending.append((col, item, n))
                val = self.map(col)
            elif item.startswith("- ") or item == "-":
                self.pending.append((col, item, n))
                val = self.seq(col)
            else:
                val = self.inline(item, col, n, ind)
            if anchor:
                self.anchors[anchor] = val
            out.append(val)
            out.lc.append(n)
        out.end = self.last
        return out

    def map(self, ind: int) -> YMap:
        out = YMap()
        first = self.peek()
        out.line = first[2] if first else 0
        merged: list = []
        prev_key = None
        while True:
            row = self.peek()
            if row is None or row[0] < ind:
                break
            if row[0] > ind:
                # continuation of a multi-line plain scalar, or something unindented we don't model
                self.take()
                if prev_key is not None and isinstance(out.get(prev_key), str):
                    out[prev_key] = (out[prev_key] + " " + row[1]).strip()
                continue
            kv = split_key(row[1])
            if kv is None:
                break
            self.take()
            key, rest = kv
            n = row[2]
            anchor = None
            if rest.startswith("&"):
                parts = rest.split(None, 1)
                anchor, rest = parts[0][1:], (parts[1] if len(parts) > 1 else "")
            m = TAG.match(rest + " ") if rest.startswith("!") else None
            if m and not rest.startswith(("!!str", "!str")):
                rest = (rest + " ")[m.end():].strip()
            if rest == "":
                nxt = self.peek()
                if nxt and nxt[0] > ind:
                    val = self.node(ind + 1)
                elif nxt and nxt[0] == ind and (nxt[1].startswith("- ") or nxt[1] == "-"):
                    val = self.seq(ind)  # Kubernetes style: the list items sit at the key's indent
                else:
                    val = None
            else:
                val = self.inline(rest, ind, n, ind)
            if anchor:
                self.anchors[anchor] = val
            if key == "<<":
                merged += [s for s in (val if isinstance(val, list) else [val]) if isinstance(s, dict)]
                continue
            out[key] = val
            out.lc[key] = n
            prev_key = key
        for src in merged:
            for k, v in src.items():
                if k not in out:
                    out[k] = copy.deepcopy(v)
                    out.lc[k] = getattr(src, "lc", {}).get(k, out.line)
        out.end = self.last
        return out

    def inline(self, tok: str, col: int, n: int, parent_indent: int | None = None):
        """A value on the same line as its key or dash: alias, block scalar, flow collection or scalar."""
        tok = tok.strip()
        if tok.startswith("*"):
            name = tok[1:].split()[0] if tok[1:].split() else ""
            v = self.anchors.get(name)
            return copy.deepcopy(v)
        if tok.startswith("&"):
            parts = tok.split(None, 1)
            v = self.inline(parts[1], col, n, parent_indent) if len(parts) > 1 else None
            self.anchors[parts[0][1:]] = v
            return v
        if tok[:1] in "|>" and re.fullmatch(r"[|>][-+]?\d?[-+]?", tok):
            return self.block_scalar(tok, parent_indent if parent_indent is not None else col)
        if tok[:1] in "[{":
            text = tok
            while not balanced(text):
                row = self.take()
                if row is None:
                    break
                text += " " + row[1]
            return Flow(text, n, self.anchors).parse()
        if tok[:1] in "\"'" and not _closed(tok):
            # a quoted scalar continued on the next lines
            text = tok
            while not _closed(text):
                row = self.take()
                if row is None:
                    break
                text += " " + row[1]
            return scalar(text)
        return scalar(tok)

    def block_scalar(self, header: str, parent_indent: int) -> str:
        style, chomp = header[0], ("-" if "-" in header else "+" if "+" in header else "")
        lines = []
        block_indent = None
        while self.i < len(self.raw):
            n, line = self.raw[self.i]
            if not line.strip():
                lines.append("")
                self.i += 1
                continue
            ind = len(line) - len(line.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            if ind < block_indent:
                break
            lines.append(line[block_indent:])
            self.last = max(self.last, n)
            self.i += 1
        while lines and lines[-1] == "" and chomp != "+":
            lines.pop()
        text = "\n".join(lines) if style == "|" else _fold(lines)
        return text if chomp == "-" else text + "\n" if text else text


def _closed(tok: str) -> bool:
    q = tok[0]
    body = tok[1:]
    if q == "'":
        return bool(re.search(r"(?<!')'(?:'')*$", body)) and len(tok) >= 2 and tok.rstrip().endswith("'")
    i = 0
    while i < len(body):
        if body[i] == "\\":
            i += 2
            continue
        if body[i] == '"':
            return True
        i += 1
    return False


def _fold(lines: list[str]) -> str:
    out, para = [], []
    for ln in lines:
        if ln == "" or ln.startswith((" ", "\t")):
            if para:
                out.append(" ".join(para))
                para = []
            out.append(ln)
        else:
            para.append(ln)
    if para:
        out.append(" ".join(para))
    return "\n".join(out)


class Flow:
    """A flow collection: [a, {b: c}, *alias], { <<: *base, k: v }. One source line for every element."""

    def __init__(self, text: str, line: int, anchors: dict):
        self.s, self.p, self.line, self.anchors = text, 0, line, anchors

    def parse(self):
        v = self.value()
        return v

    def ws(self):
        while self.p < len(self.s) and self.s[self.p] in " \t\r\n":
            self.p += 1

    def value(self):
        self.ws()
        if self.p >= len(self.s):
            return None
        c = self.s[self.p]
        anchor = None
        if c == "&":
            m = re.compile(r"&([^\s,\[\]{}]+)\s*").match(self.s, self.p)
            anchor, self.p = m.group(1), m.end()
            c = self.s[self.p] if self.p < len(self.s) else ""
        if c == "!":
            m = re.compile(r"!!?[\w./:-]*\s*").match(self.s, self.p)
            self.p = m.end()
            c = self.s[self.p] if self.p < len(self.s) else ""
        if c == "[":
            v = self.seq()
        elif c == "{":
            v = self.map()
        elif c == "*":
            m = re.compile(r"\*([^\s,\[\]{}]+)").match(self.s, self.p)
            self.p = m.end()
            v = copy.deepcopy(self.anchors.get(m.group(1)))
        else:
            v = scalar(self.token())
        if anchor:
            self.anchors[anchor] = v
        return v

    def token(self, key=False) -> str:
        self.ws()
        start = self.p
        if self.p < len(self.s) and self.s[self.p] in "\"'":
            q = self.s[self.p]
            self.p += 1
            while self.p < len(self.s):
                if q == '"' and self.s[self.p] == "\\":
                    self.p += 2
                    continue
                if self.s[self.p] == q:
                    if q == "'" and self.s[self.p + 1:self.p + 2] == "'":
                        self.p += 2
                        continue
                    self.p += 1
                    break
                self.p += 1
            return self.s[start:self.p]
        while self.p < len(self.s):
            c = self.s[self.p]
            if c in ",]}":
                break
            if c == ":" and (self.p + 1 >= len(self.s) or self.s[self.p + 1] in " \t,]}") and key:
                break
            self.p += 1
        return self.s[start:self.p].strip()

    def seq(self) -> YSeq:
        out = YSeq()
        out.line = out.end = self.line
        self.p += 1
        while True:
            self.ws()
            if self.p >= len(self.s) or self.s[self.p] == "]":
                self.p += 1
                break
            if self.s[self.p] == ",":
                self.p += 1
                continue
            save = self.p
            k = self.token(key=True)
            self.ws()
            if self.p < len(self.s) and self.s[self.p] == ":" and k and k[0] not in "[{*":
                # a single-pair mapping inside a sequence: [a: 1]
                self.p += 1
                m = YMap({scalar(k) if k[0] in "\"'" else k: self.value()})
                m.line = m.end = self.line
                m.lc = {next(iter(m)): self.line}
                out.append(m)
            else:
                self.p = save
                out.append(self.value())
            out.lc.append(self.line)
        return out

    def map(self) -> YMap:
        out = YMap()
        out.line = out.end = self.line
        merged = []
        self.p += 1
        while True:
            self.ws()
            if self.p >= len(self.s) or self.s[self.p] == "}":
                self.p += 1
                break
            if self.s[self.p] == ",":
                self.p += 1
                continue
            k = self.token(key=True)
            self.ws()
            v = None
            if self.p < len(self.s) and self.s[self.p] == ":":
                self.p += 1
                v = self.value()
            key = unquote(k) if k[:1] in "\"'" else k
            if key == "<<":
                merged += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]
                continue
            out[key] = v
            out.lc[key] = self.line
        for src in merged:
            for k, v in src.items():
                if k not in out:
                    out[k] = copy.deepcopy(v)
                    out.lc[k] = getattr(src, "lc", {}).get(k, self.line)
        return out


def load_all(text: str) -> list:
    """Every document in the stream, in order. Empty documents are dropped."""
    docs, cur = [], []
    for n, line in enumerate(text.splitlines(), 1):
        if DOC_START.match(line):
            docs.append(cur)
            rest = line[3:].strip()
            cur = [(n, rest)] if rest and not rest.startswith("#") else []
            continue
        if DOC_END.match(line):
            docs.append(cur)
            cur = []
            continue
        if not cur and line.startswith("%"):  # %YAML / %TAG directives
            continue
        cur.append((n, line))
    docs.append(cur)
    out = []
    for raw in docs:
        if not any(strip_comment(line).strip() for _, line in raw):
            continue
        d = _Doc(raw)
        v = d.node(0)
        if v is not None:
            out.append(v)
    return out


def load(text: str):
    """The first document, or {} when there is none."""
    docs = load_all(text)
    return docs[0] if docs else YMap()
