"""llm-app-hardening JS/TS module index and tool argument flow. Standard library only. Read-only.

The Python analysis follows a tool's arguments through the AST; this is the same design for JavaScript and
TypeScript with a bracket-matching scanner instead of a parser:

- a module index per file (built on demand): the functions it defines (function declarations, `export function`,
  `const f = (async)? (...) =>`, `const f = function`, CommonJS `exports.f = ...`, default exports, class methods),
  their parameter lists (destructured `{ a, b: c }` too) and body spans, and its imports (ES named, default and
  namespace imports, re-exports, `require()`), resolved to repo files with the TS/JS extensions, `/index.*`, and
  tsconfig/jsconfig `compilerOptions.paths` / `baseUrl`;
- argument flow from each tool handler: the handler's model-filled parameters, local propagation through
  declarations, destructuring, reassignment, `for...of` and array callbacks, and calls into same-file or imported
  functions where a tainted value is passed (argument position to parameter, object-literal keys to destructured
  parameters, spreads), three calls deep like the Python side. A callee is followed only where a tainted value
  reaches it.

Every scan works on the comment-stripped text with string contents blanked (template `${...}` expressions kept),
so offsets and line numbers match the source and nothing inside a string is read as code. All passes are linear
scans or regexes without nested unbounded quantifiers.
"""
from __future__ import annotations

import json
import posixpath
import re

EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
JS_TO_TS = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}
DEPTH = 3
IDENT = r"[A-Za-z_$][\w$]*"
KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "function", "typeof", "await", "new", "super",
            "delete", "void", "yield", "in", "of", "instanceof", "do", "else", "try", "throw", "case", "import",
            "export", "class", "const", "let", "var", "async", "with", "default", "extends", "require"}
HANDLER_KEYS = ("execute", "func", "handler", "invoke", "callback", "call", "run")

_NONL = re.compile(r"[^\n]")
_CODE_STOP = re.compile(r"[\"'`{}/]")
_RX_PREV = set("(,=:[!&|?{};+-*%~^")
_RX_KW = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "yield", "await")
_STR_STOP = {'"': re.compile(r'[\\"\n]'), "'": re.compile(r"[\\'\n]"), "`": re.compile(r"[\\`$]")}
_BRACKETS = re.compile(r"[()\[\]{}]")
_STMT = re.compile(r"[()\[\]{};,\n]")
_ID = re.compile(IDENT)


def _regex_end(s: str, i: int) -> int:
    """Index just past the regex literal starting at s[i] == "/", or -1 when the slash is division (or a JSX
    closing tag): decided by the code before it, as a tokenizer does. A literal must close on its own line."""
    k = i - 1
    while k >= 0 and s[k] in " \t\r\n":
        k -= 1
    if k >= 0 and s[k] not in _RX_PREV and not (s[k] == ">" and k > 0 and s[k - 1] == "="):  # x => /re/
        w = k
        while w >= 0 and (s[w].isalnum() or s[w] in "_$"):
            w -= 1
        if s[w + 1:k + 1] not in _RX_KW:  # return /re/ is a regex; total / n is division
            return -1
    j, cls, n = i + 1, False, len(s)
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            return -1
        if c == "[":
            cls = True
        elif c == "]":
            cls = False
        elif c == "/" and not cls:
            return j + 1 if j > i + 1 else -1
        j += 1
    return -1


def mask(s: str) -> str:
    """s (comments already blanked) with every string, template literal and regex literal's text replaced by
    spaces; template `${...}` expressions stay, so code inside them is still read. Same length and line breaks as
    s. A quote inside a regex (s.replace(/"/g, ...)) doesn't start a string."""
    out, i, n = [], 0, len(s)
    stack, depth, mode = [], 0, None
    while i < n:
        if mode is None:
            m = _CODE_STOP.search(s, i)
            if not m:
                out.append(s[i:])
                break
            j = m.start()
            c = s[j]
            if c == "/":
                e = _regex_end(s, j)
                if e < 0:
                    out.append(s[i:j + 1])
                    i = j + 1
                else:
                    out.append(s[i:j + 1] + " " * (e - j - 2) + "/")
                    i = e
                continue
            out.append(s[i:j + 1])
            i = j + 1
            if c == "{":
                depth += 1
            elif c == "}":
                if stack and stack[-1] == depth:
                    stack.pop()
                    mode = "`"
                else:
                    depth -= 1
            else:
                mode = c
            continue
        m = _STR_STOP[mode].search(s, i)
        if not m:
            out.append(_NONL.sub(" ", s[i:]))
            break
        j = m.start()
        c = s[j]
        out.append(_NONL.sub(" ", s[i:j]))
        if c == "\\":
            out.append(" ")
            if j + 1 < n:
                out.append("\n" if s[j + 1] == "\n" else " ")
            i = j + 2
        elif c == "\n":  # an unterminated ' or " string ends at the line
            out.append("\n")
            mode, i = None, j + 1
        elif c == "$":
            if j + 1 < n and s[j + 1] == "{":
                out.append("${")
                stack.append(depth)
                mode, i = None, j + 2
            else:
                out.append(" ")
                i = j + 1
        else:
            out.append(c)
            mode, i = None, j + 1
    return "".join(out)


def close(m: str, i: int) -> int:
    """Index just past the bracket closing the one at m[i], in masked text (no string contents to skip)."""
    depth = 0
    for b in _BRACKETS.finditer(m, i):
        if b.group() in "([{":
            depth += 1
        else:
            depth -= 1
            if depth <= 0:
                return b.end()
    return len(m)


def _ws(m, i):
    n = len(m)
    while i < n and m[i] in " \t\r\n":
        i += 1
    return i


def _angles(m, i):
    """Past a <...> type parameter list starting at m[i] (bounded)."""
    if i >= len(m) or m[i] != "<":
        return i
    depth = 0
    for j in range(i, min(len(m), i + 400)):
        c = m[j]
        if c == "<":
            depth += 1
        elif c == ">" and m[j - 1] != "=":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c in ";{}":
            break
    return i


def split_top(m: str, a: int, b: int, sep: str = ",") -> list:
    """(start, end) spans of the sep-separated pieces of m[a:b] at bracket depth 0 (<> counted in type lists)."""
    out, depth, ang, start = [], 0, 0, a
    for j in range(a, b):
        c = m[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "<" and depth == 0:
            ang += 1
        elif c == ">" and depth == 0 and ang and m[j - 1] != "=":
            ang -= 1
        elif c == sep and depth == 0 and ang == 0:
            out.append((start, j))
            start = j + 1
    out.append((start, b))
    return [(x, y) for x, y in out if m[x:y].strip()]


def stmt_end(m: str, i: int, limit: int | None = None) -> int:
    """End of the expression starting at i: a ; or , at depth 0, the bracket closing an enclosing one, or a line
    break that doesn't continue the expression."""
    depth, n = 0, min(len(m), limit if limit is not None else len(m), i + 6000)
    for t in _STMT.finditer(m, i, n):
        c, p = t.group(), t.start()
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return p
            depth -= 1
        elif depth:
            continue
        elif c in ";,":
            return p
        else:  # newline at depth 0
            prev = m[i:p].rstrip()
            nxt = m[p:min(n, p + 200)].lstrip()
            if prev and (prev[-1] in "=+-*/%&|?:,(<>!" or prev.endswith("=>")) or \
                    nxt and (nxt[0] in ".?:+-*/%&|)]}" or nxt.startswith("as ")):
                continue
            if not prev:
                continue
            return p
    return n


# ---------------------------------------------------------------- parameters and patterns

def pattern(m: str, a: int, b: int) -> tuple[dict, set]:
    """A destructuring pattern m[a:b] ({...} or [...]): ({key: locals}, all locals). Rest entries key '*'."""
    keys, names = {}, set()
    arr = m[a] == "["
    for x, y in split_top(m, a + 1, b - 1):
        while x < y and m[x] in " \t\r\n":
            x += 1
        if m.startswith("...", x):
            loc = _ID.match(m, _ws(m, x + 3))
            if loc:
                keys.setdefault("*", set()).add(loc.group())
                names.add(loc.group())
            continue
        if m[x] in "{[":
            e = close(m, x)
            _, sub = pattern(m, x, e)
            names |= sub
            continue
        k = _ID.match(m, x)
        if not k:
            continue
        j = _ws(m, k.end())
        if not arr and j < y and m[j] == ":":
            v = _ws(m, j + 1)
            if v < y and m[v] in "{[":
                _, sub = pattern(m, v, close(m, v))
            else:
                lv = _ID.match(m, v)
                sub = {lv.group()} if lv else set()
            keys.setdefault(k.group(), set()).update(sub)
            names |= sub
        else:
            keys.setdefault(k.group(), set()).add(k.group())
            names.add(k.group())
    return keys, names


def params(m: str, a: int, b: int) -> list:
    """The parameters inside m[a:b] (between the parentheses): [{kind: name|pattern|rest, name, keys, names}]."""
    out = []
    for x, y in split_top(m, a, b):
        x = _ws(m, x)
        mod = re.match(r"(?:(?:public|private|protected|readonly|override)\s+)+", m[x:y])
        if mod:
            x += mod.end()
        if m.startswith("...", x):
            loc = _ID.match(m, _ws(m, x + 3))
            out.append({"kind": "rest", "name": loc.group() if loc else "", "keys": {},
                        "names": {loc.group()} if loc else set()})
        elif x < y and m[x] in "{[":
            keys, names = pattern(m, x, close(m, x))
            out.append({"kind": "pattern", "name": "", "keys": keys, "names": names})
        else:
            loc = _ID.match(m, x)
            nm = loc.group() if loc else ""
            if nm == "this":
                continue  # a TS `this:` type parameter
            out.append({"kind": "name", "name": nm, "keys": {}, "names": {nm} if nm else set()})
    return out


def _after_params(m, i, arrow):
    """From just past a parameter list's ), skip a return type; the index of the body { (or => for an arrow)."""
    j = _ws(m, i)
    if j >= len(m) or m[j] != ":":
        return j
    j += 1
    depth, ang, last = 0, 0, ":"
    n = min(len(m), j + 600)
    while j < n:
        c = m[j]
        if arrow and depth == 0 and ang == 0 and m.startswith("=>", j) and last not in "(,:":
            return j
        if c == "<":
            ang += 1
        elif c == ">" and m[j - 1] != "=":
            ang = max(0, ang - 1)
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "{":
            if depth == 0 and ang == 0 and last not in ":|&,<(=" and not arrow:
                return j
            j = close(m, j)
            last = "}"
            continue
        elif c == ";" and depth == 0:
            return j
        if c not in " \t\r\n":
            last = c
        j += 1
    return j


def fn_literal(m: str, i: int):
    """A function expression starting at m[i] (after whitespace): (params, body_start, body_end, block) or None.
    Arrow functions (with or without parentheses, async, a type parameter list) and `function` expressions."""
    j = _ws(m, i)
    if m.startswith("async", j) and not re.match(r"[\w$]", m[j + 5:j + 6]):
        j = _ws(m, j + 5)
    if m.startswith("function", j) and not re.match(r"[\w$]", m[j + 8:j + 9]):
        j = _ws(m, j + 8)
        if j < len(m) and m[j] == "*":
            j = _ws(m, j + 1)
        nm = _ID.match(m, j)
        if nm:
            j = _ws(m, nm.end())
        j = _ws(m, _angles(m, j))
        if j >= len(m) or m[j] != "(":
            return None
        pe = close(m, j)
        k = _after_params(m, pe, False)
        if k >= len(m) or m[k] != "{":
            return None
        return params(m, j + 1, pe - 1), k, close(m, k), True
    j = _ws(m, _angles(m, j))
    if j < len(m) and m[j] == "(":
        pe = close(m, j)
        k = _after_params(m, pe, True)
        if not m.startswith("=>", k):
            return None
        ps = params(m, j + 1, pe - 1)
    else:
        nm = _ID.match(m, j)
        if not nm or nm.group() in KEYWORDS:
            return None
        k = _ws(m, nm.end())
        if not m.startswith("=>", k):
            return None
        ps = [{"kind": "name", "name": nm.group(), "keys": {}, "names": {nm.group()}}]
    k = _ws(m, k + 2)
    if k < len(m) and m[k] == "{":
        return ps, k, close(m, k), True
    return ps, k, stmt_end(m, k), False


# ---------------------------------------------------------------- the module index

class JsFunc:
    __slots__ = ("name", "rel", "start", "params", "a", "b", "cls")

    def __init__(self, name, rel, start, ps, a, b, cls=None):
        self.name, self.rel, self.start, self.params, self.a, self.b, self.cls = name, rel, start, ps, a, b, cls


FUNC_KW = re.compile(rf"(?<![\w$.])(?P<exp>export\s+(?P<dflt>default\s+)?)?(?:async\s+)?function\b\s*\*?\s*"
                     rf"(?P<name>{IDENT})?")
DECL_FN = re.compile(rf"(?<![\w$.])(?P<exp>export\s+)?(?:const|let|var)\s+(?P<name>{IDENT})\s*"
                     rf"(?::[^=;\n]{{0,200}}?)?=(?![=>])|(?<![\w$.])(?:module\.)?exports\.(?P<cjs>{IDENT})\s*=(?![=>])")
DEFAULT_EXPR = re.compile(r"(?<![\w$.])export\s+default\s+(?!function\b|async\s+function\b|class\b)")
CLASS = re.compile(rf"(?<![\w$.])class\s+(?P<name>{IDENT})[^{{;]{{0,300}}\{{")
EXPORT_LIST = re.compile(r"(?<![\w$.])export\s+(?:type\s+)?\{(?P<names>[^{}]{0,3000})\}(?P<from>\s*from\s*"
                         r"(?P<q>[\"'])(?P<spec>[^\"'\n]+)(?P=q))?")
EXPORT_STAR = re.compile(rf"(?<![\w$.])export\s+\*\s*(?:as\s+(?P<ns>{IDENT})\s+)?from\s*(?P<q>[\"'])"
                         r"(?P<spec>[^\"'\n]+)(?P=q)")
MODULE_EXPORTS = re.compile(r"(?<![\w$.])module\.exports\s*=\s*")
IMPORT = re.compile(r"(?<![\w$.])import\s+(?P<what>[^;\"'`()]{1,2000}?)\s+from\s*(?P<q>[\"'])(?P<spec>[^\"'\n]+)(?P=q)")
REQUIRE = re.compile(rf"(?<![\w$.])(?:const|let|var)\s+(?P<lhs>\{{[^{{}}]{{0,2000}}\}}|{IDENT})\s*=\s*"
                     r"(?:await\s+)?require\s*\(\s*(?P<q>[\"'])(?P<spec>[^\"'\n]+)(?P=q)\s*\)"
                     rf"(?:\s*\.\s*(?P<prop>{IDENT}))?")
CALL = re.compile(rf"(?<![\w$.])(?:(?P<obj>{IDENT})\s*\??\.\s*)?(?P<name>{IDENT})\s*(?:<[\w$\s,.\[\]|]{{0,80}}>\s*)?\(")
DECL = re.compile(r"(?<![\w$.])(?:const|let|var)\s+")
ASSIGN = re.compile(rf"(?<![\w$.])(?P<name>{IDENT})\s*(?:\+|\?\?|\|\||&&)?=(?![=>])")
FOR_OF = re.compile(r"(?<![\w$.])for\s*(?:await\s*)?\(\s*(?:const|let|var)\s+")
# a URL whose scheme and host are fixed: a literal `https://host/...`, or a constant base (`${API_BASE}/...`,
# API_BASE + "/...", new URL(path, API_BASE))
FIXED_URL = re.compile(r"\s*(?:[`\"'][a-z][a-z0-9+.-]*://[^/`\"'${}\s?#@]+/|`\$\{\s*[A-Z][A-Z0-9_]*\s*\}/|"
                       r"[A-Z][A-Z0-9_]*\s*\+\s*[`\"']/|new\s+URL\s*\([^,()]*,\s*[A-Z][A-Z0-9_]*\s*\))", re.I)
ENCODE = re.compile(r"(?<![\w$.])encodeURIComponent\s*\(")
CALLBACK = re.compile(r"\.\s*(?:map|forEach|filter|flatMap|some|every|find|findIndex|reduce|then|sort)\s*\(")


class JsMod:
    def __init__(self, rel: str, s: str):
        self.rel, self.s = rel, s
        self.m = mask(s)
        self.funcs: dict = {}        # name -> [JsFunc]
        self.imports: dict = {}      # local name -> (spec, imported name | "default" | "*")
        self.exports: dict = {}      # exported name -> local name
        self.reexports: list = []    # (spec, {exported: imported} | None for export *)
        self._decls: dict = {}
        self._parse()

    def _add(self, f: JsFunc):
        if f.name:
            self.funcs.setdefault(f.name, []).append(f)

    def code_at(self, i):
        return self.m[i:i + 1] == self.s[i:i + 1]

    def _parse(self):
        m, s, rel = self.m, self.s, self.rel
        for t in FUNC_KW.finditer(m):
            j = _ws(m, _angles(m, _ws(m, t.end())))
            if j >= len(m) or m[j] != "(":
                continue
            pe = close(m, j)
            k = _after_params(m, pe, False)
            if k >= len(m) or m[k] != "{":
                continue  # an overload signature or a declaration
            name = t.group("name")
            f = JsFunc(name, rel, t.start(), params(m, j + 1, pe - 1), k, close(m, k))
            self._add(f)
            if t.group("dflt"):
                if not name:
                    self._add(JsFunc("default", rel, t.start(), f.params, f.a, f.b))
                self.exports["default"] = name or "default"
            elif t.group("exp") and name:
                self.exports[name] = name
        for t in DECL_FN.finditer(m):
            name = t.group("name") or t.group("cjs")
            lit = fn_literal(m, t.end())
            if not lit:
                continue
            ps, a, b, _ = lit
            self._add(JsFunc(name, rel, t.start(), ps, a, b))
            if t.group("exp") or t.group("cjs"):
                self.exports[name] = name
        for t in DEFAULT_EXPR.finditer(m):
            lit = fn_literal(m, t.end())
            if lit:
                self._add(JsFunc("default", rel, t.start(), lit[0], lit[1], lit[2]))
                self.exports["default"] = "default"
            else:
                nm = _ID.match(m, t.end())
                if nm and nm.group() not in KEYWORDS:
                    self.exports["default"] = nm.group()
        for t in MODULE_EXPORTS.finditer(m):
            j = t.end()
            lit = fn_literal(m, j)
            if lit:
                self._add(JsFunc("default", rel, t.start(), lit[0], lit[1], lit[2]))
                self.exports["default"] = "default"
            elif j < len(m) and m[j] == "{":
                e = close(m, j)
                for x, y in split_top(m, j + 1, e - 1):
                    seg = m[x:y].strip()
                    kv = re.match(rf"({IDENT})\s*(?::\s*({IDENT}))?\s*$", seg)
                    if kv:
                        self.exports[kv.group(1)] = kv.group(2) or kv.group(1)
                    else:
                        meth = re.match(rf"(?:async\s+)?({IDENT})\s*\(", seg)
                        if meth:
                            p = x + m[x:y].index("(")
                            pe = close(m, p)
                            k = _after_params(m, pe, False)
                            if k < len(m) and m[k] == "{":
                                self._add(JsFunc(meth.group(1), rel, x, params(m, p + 1, pe - 1), k, close(m, k)))
                                self.exports[meth.group(1)] = meth.group(1)
                        else:
                            kf = re.match(rf"({IDENT})\s*:", seg)
                            if kf:
                                lit = fn_literal(m, x + kf.end())
                                if lit:
                                    self._add(JsFunc(kf.group(1), rel, x, lit[0], lit[1], lit[2]))
                                    self.exports[kf.group(1)] = kf.group(1)
            else:
                nm = _ID.match(m, j)
                if nm:
                    self.exports["default"] = nm.group()
        for t in CLASS.finditer(m):
            self._methods(t.group("name"), t.end() - 1)
        for t in EXPORT_LIST.finditer(s):
            if not self.code_at(t.start()):
                continue
            mp = {}
            for part in t.group("names").split(","):
                part = re.sub(r"^\s*type\s+", "", part).strip()
                am = re.match(rf"({IDENT}|default)(?:\s+as\s+({IDENT}|default))?$", part)
                if am:
                    mp[am.group(2) or am.group(1)] = am.group(1)
            if t.group("from"):
                self.reexports.append((t.group("spec"), mp))
            else:
                self.exports.update(mp)
        for t in EXPORT_STAR.finditer(s):
            if self.code_at(t.start()) and not t.group("ns"):
                self.reexports.append((t.group("spec"), None))
        for t in IMPORT.finditer(s):
            if not self.code_at(t.start()):
                continue
            what = t.group("what").strip()
            if re.match(r"type\s", what):
                continue
            spec = t.group("spec")
            brace = re.search(r"\{([^{}]*)\}", what)
            if brace:
                for part in brace.group(1).split(","):
                    part = re.sub(r"^\s*type\s+", "", part).strip()
                    am = re.match(rf"({IDENT}|default)(?:\s+as\s+({IDENT}))?$", part)
                    if am:
                        self.imports[am.group(2) or am.group(1)] = (spec, am.group(1))
                what = what[:brace.start()] + what[brace.end():]
            ns = re.search(rf"\*\s*as\s+({IDENT})", what)
            if ns:
                self.imports[ns.group(1)] = (spec, "*")
                what = what[:ns.start()] + what[ns.end():]
            d = re.match(rf"\s*({IDENT})\s*(,|$)", what)
            if d:
                self.imports[d.group(1)] = (spec, "default")
        for t in REQUIRE.finditer(s):
            if not self.code_at(t.start()):
                continue
            spec, lhs = t.group("spec"), t.group("lhs")
            if lhs.startswith("{"):
                for part in lhs[1:-1].split(","):
                    am = re.match(rf"\s*({IDENT})\s*(?::\s*({IDENT}))?\s*$", part)
                    if am:
                        self.imports[am.group(2) or am.group(1)] = (spec, am.group(1))
            else:
                self.imports[lhs] = (spec, t.group("prop") or "*")

    def _methods(self, cls, a):
        """Class methods and arrow-function properties, at the class body's top level."""
        m, b = self.m, close(self.m, a)
        j, seg = a + 1, a + 1
        while j < b - 1:
            c = m[j]
            if c == "(":
                head = m[seg:j]
                pe = close(m, j)
                hm = re.search(rf"(?:^|[\s;}}])(?:(?:public|private|protected|static|async|override|get|set)\s+)*"
                               rf"\*?\s*(?P<name>{IDENT})\s*(?:<[^<>]{{0,200}}>)?\s*\??\s*$", head)
                am = re.search(rf"(?:^|[\s;}}])(?:(?:public|private|protected|static|readonly)\s+)*(?P<name>{IDENT})"
                               rf"\s*(?::[^=]{{0,200}})?=\s*(?:async\s*)?$", head)
                if am:
                    lit = fn_literal(m, seg + head.rindex("=") + 1)
                    if lit:
                        self._add(JsFunc(am.group("name"), self.rel, seg + am.start("name"), lit[0], lit[1], lit[2],
                                         cls))
                        j = seg = lit[2]
                        continue
                if hm and hm.group("name") not in KEYWORDS:
                    k = _after_params(m, pe, False)
                    if k < len(m) and m[k] == "{":
                        e = close(m, k)
                        self._add(JsFunc(hm.group("name"), self.rel, seg + hm.start("name"), params(m, j + 1, pe - 1),
                                         k, e, cls))
                        j = seg = e
                        continue
                j = pe
            elif c in "{[":
                j = close(m, j)
                seg = j
            elif c in ";\n":
                j += 1
                seg = j
            else:
                j += 1

    # ------------------------------------------------------------ flow inside one function
    def decls(self, a, b) -> list:
        """(target names, rhs start, rhs end) for the bindings in m[a:b]: declarations, destructuring,
        reassignment, for...of / for...in heads and array callbacks (items.map((x) => ...))."""
        key = (a, b)
        if key in self._decls:
            return self._decls[key]
        m, out = self.m, []
        for t in DECL.finditer(m, a, b):
            j = t.end()
            if j < b and m[j] in "{[":
                e = close(m, j)
                _, names = pattern(m, j, e)
            else:
                nm = _ID.match(m, j)
                if not nm:
                    continue
                names, e = {nm.group()}, nm.end()
            k = _ws(m, e)
            if k < b and m[k] == ":":  # a type annotation
                q = k
                while q < min(b, k + 300) and not (m[q] == "=" and m[q + 1:q + 2] not in ("=", ">")):
                    if m[q] in ";\n" and m[q - 1] not in ",|&:<":
                        break
                    q += 1
                k = q
            if k < b and m[k] == "=" and m[k + 1:k + 2] not in ("=", ">"):
                out.append((names, k + 1, stmt_end(m, k + 1, b)))
        for t in ASSIGN.finditer(m, a, b):
            if re.search(r"(?:const|let|var)\s+$", m[max(a, t.start() - 8):t.start()]):
                continue
            out.append(({t.group("name")}, t.end(), stmt_end(m, t.end(), b)))
        for t in FOR_OF.finditer(m, a, b):
            j = t.end()
            if j < b and m[j] in "{[":
                e = close(m, j)
                _, names = pattern(m, j, e)
            else:
                nm = _ID.match(m, j)
                if not nm:
                    continue
                names, e = {nm.group()}, nm.end()
            om = re.match(r"\s+(?:of|in)\s+", m[e:e + 20])
            if om:
                out.append((names, e + om.end(), stmt_end(m, e + om.end(), b)))
        for t in CALLBACK.finditer(m, a, b):
            lit = fn_literal(m, t.end())
            if not lit or not lit[0]:
                continue
            r0 = t.start()
            back = max(a, r0 - 300)
            cut = max(m.rfind(c, back, r0) for c in ";{(=,\n")
            names = set().union(*(p["names"] for p in lit[0][:1]))
            out.append((names, max(back, cut + 1), r0))
        self._decls[key] = out
        return out

    def refs(self, a, b, taint) -> bool:
        """Whether m[a:b] reads one of the taint names (as a variable, not a property or an object key)."""
        if not taint:
            return False
        rx = _names_rx(frozenset(taint))
        m = self.m
        for t in rx.finditer(m, a, b):
            p = t.start()
            if p and m[p - 1] == "." and not m.startswith("...", max(0, p - 3)):
                continue
            q = _ws(m, t.end())
            if q < len(m) and m[q] == ":" and m[q + 1:q + 2] != ":":
                prev = m[max(0, p - 200):p].rstrip()
                if prev[-1:] in ("{", ","):
                    continue  # { orderId: x }: a key
            return True
        return False

    def local_taint(self, a, b, seed: set) -> set:
        taint = set(seed)
        ds = self.decls(a, b)
        for _ in range(4):
            grew = False
            for names, x, y in ds:
                if names - taint and self.refs(x, y, taint):
                    taint |= names
                    grew = True
            if not grew:
                break
        return taint

    def fixed_names(self, a, b, taint, seed_fixed) -> set:
        """Names in m[a:b] that hold a URL on a fixed host (FIXED_URL), and aren't also given a tainted value."""
        fixed = set(seed_fixed)
        ds = [(names, x, y) for names, x, y in self.decls(a, b) if names & taint]
        for _ in range(min(len(ds) + 1, 10)):
            unfixed, new = set(), set(seed_fixed)
            for names, x, y in ds:
                # a fixed base, a value read from one (the response of a fixed-host fetch), or the argument only
                # inside encodeURIComponent(): none of them picks the host
                if FIXED_URL.match(self.s, x, y) or not self.refs_unencoded(x, y, taint - fixed):
                    new |= names
                else:
                    unfixed |= names
            new -= unfixed
            if new == fixed:
                break
            fixed = new
        return fixed

    def refs_unencoded(self, a, b, taint) -> bool:
        """refs(), not counting reads inside encodeURIComponent(...), which can't form a scheme or a host."""
        x = a
        for t in ENCODE.finditer(self.m, a, b):
            if self.refs(x, t.start(), taint):
                return True
            x = max(x, close(self.m, t.end() - 1))
        return self.refs(x, b, taint)

    def calls(self, a, b):
        """(object or None, name, paren index, [(arg start, arg end)]) for the calls in m[a:b]."""
        m = self.m
        for t in CALL.finditer(m, a, b):
            name, obj = t.group("name"), t.group("obj")
            if name in KEYWORDS or (obj in KEYWORDS and obj != "this" if obj else False):
                continue
            pre = m[max(a, t.start() - 12):t.start()]
            if re.search(r"(?:function|new|class)\s*\*?\s*$", pre):
                continue
            p = t.end() - 1
            e = close(m, p)
            yield obj, name, p, split_top(m, p + 1, e - 1), e


_RX_CACHE: dict = {}


def _names_rx(names: frozenset):
    rx = _RX_CACHE.get(names)
    if rx is None:
        alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
        rx = _RX_CACHE[names] = re.compile(rf"(?<![\w$])(?:{alt})(?![\w$])")
        if len(_RX_CACHE) > 4096:
            _RX_CACHE.clear()
    return rx


# ---------------------------------------------------------------- tsconfig paths

def loose_json(text: str):
    """JSON with comments and trailing commas (tsconfig.json), or None."""
    t = re.sub(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
    t = re.sub(r'("(?:\\.|[^"\\\n])*")|,(\s*[}\]])', lambda m: m.group(1) or m.group(2), t)
    try:
        return json.loads(t)
    except ValueError:
        return None


def ts_aliases(configs: dict) -> list:
    """[(config dir, base dir, [(pattern, [targets])])] from tsconfig/jsconfig files, nearest-first by depth.
    `extends` is followed for relative paths inside the repo (two levels)."""
    docs = {rel: loose_json(text) for rel, text in configs.items()}
    out = []

    def opts(rel, depth=0):
        d = docs.get(rel)
        if not isinstance(d, dict):
            return {}, posixpath.dirname(rel)
        co = d.get("compilerOptions") if isinstance(d.get("compilerOptions"), dict) else {}
        here = posixpath.dirname(rel)
        base, base_dir = {}, here
        ext = d.get("extends")
        if isinstance(ext, str) and ext.startswith(".") and depth < 2:
            target = posixpath.normpath(posixpath.join(here, ext))
            if not target.endswith(".json"):
                target += ".json"
            base, base_dir = opts(target, depth + 1)
        res = dict(base)
        res["_dir"] = base.get("_dir", base_dir)
        if "baseUrl" in co or "paths" in co:
            res.update({k: co[k] for k in ("baseUrl", "paths") if k in co})
            res["_dir"] = here
        return res, here

    for rel in configs:
        if not posixpath.basename(rel).startswith(("tsconfig", "jsconfig")):
            continue
        o, here = opts(rel)
        if not o.get("paths") and not o.get("baseUrl"):
            continue
        cdir = o.get("_dir", here)
        base = posixpath.normpath(posixpath.join(cdir, o.get("baseUrl") or "."))
        paths = [(k, [t for t in v if isinstance(t, str)]) for k, v in (o.get("paths") or {}).items()
                 if isinstance(k, str) and isinstance(v, list)]
        out.append((here, base, paths, bool(o.get("baseUrl"))))
    out.sort(key=lambda x: -len(x[0]))
    return out


# ---------------------------------------------------------------- the project and the flow

class JsProject:
    def __init__(self, js: dict, configs: dict):
        self.src = {rel: v[1] for rel, v in js.items()}
        self.mods: dict = {}
        self.aliases = ts_aliases(configs)
        self.reached: dict = {}   # (rel, func start) -> {"func": JsFunc, "tools": {tool: {taint, guards, via}}}

    def mod(self, rel) -> JsMod | None:
        if rel not in self.src:
            return None
        if rel not in self.mods:
            self.mods[rel] = JsMod(rel, self.src[rel])
        return self.mods[rel]

    def _file(self, base):
        base = posixpath.normpath(base)
        if base.startswith("..") or base.startswith("/"):
            return None
        if base in self.src:
            return base
        stem, ext = posixpath.splitext(base)
        for alt in JS_TO_TS.get(ext, ()):
            if stem + alt in self.src:
                return stem + alt
        for e in EXTS:
            if base + e in self.src:
                return base + e
        for e in EXTS:
            if f"{base}/index{e}" in self.src:
                return f"{base}/index{e}"
        return None

    def resolve(self, from_rel: str, spec: str) -> str | None:
        if spec.startswith("."):
            return self._file(posixpath.join(posixpath.dirname(from_rel), spec))
        for cdir, base, paths, has_base in self.aliases:
            if cdir and not (from_rel + "/").startswith(cdir + "/"):
                continue
            for pat, targets in paths:
                if "*" in pat:
                    pre, _, suf = pat.partition("*")
                    if not (spec.startswith(pre) and spec.endswith(suf) and len(spec) >= len(pre) + len(suf)):
                        continue
                    star = spec[len(pre):len(spec) - len(suf)]
                elif spec != pat:
                    continue
                else:
                    star = ""
                for t in targets:
                    got = self._file(posixpath.join(base, t.replace("*", star)))
                    if got:
                        return got
            if has_base:
                got = self._file(posixpath.join(base, spec))
                if got:
                    return got
        return None

    def lookup(self, rel: str, name: str, hops: int = 0) -> list:
        """The functions file rel exports as name ("default" for its default export)."""
        mod = self.mod(rel)
        if mod is None or hops > 4:
            return []
        local = mod.exports.get(name, name)
        hits = [f for f in mod.funcs.get(local, []) if f.cls is None]
        if hits:
            return hits
        if local in mod.imports:  # import { f } from './x'; export { f }
            spec, imp = mod.imports[local]
            tgt = self.resolve(rel, spec)
            if tgt:
                return self.lookup(tgt, "default" if imp == "*" else imp, hops + 1)
        for spec, mp in mod.reexports:
            if mp is None or name in mp:
                tgt = self.resolve(rel, spec)
                if tgt:
                    got = self.lookup(tgt, name if mp is None else mp[name], hops + 1)
                    if got:
                        return got
        return []

    def callees(self, mod: JsMod, obj, name) -> list:
        if obj == "this":
            return [f for f in mod.funcs.get(name, []) if f.cls]
        if obj is None:
            same = [f for f in mod.funcs.get(name, []) if f.cls is None]
            if same:
                return same
            if name in mod.imports:
                spec, imp = mod.imports[name]
                tgt = self.resolve(mod.rel, spec)
                if tgt:
                    return self.lookup(tgt, "default" if imp == "*" else imp)
            return []
        if obj in mod.imports:
            spec, imp = mod.imports[obj]
            if imp in ("*", "default"):
                tgt = self.resolve(mod.rel, spec)
                if tgt:
                    return self.lookup(tgt, name)
        return []

    # ------------------------------------------------------------ tool handlers
    def handler(self, rec, mod: JsMod):
        """(JsFunc for the handler, inline) for a tool record; None when it can't be found."""
        m = mod.m
        a, b = rec.js_span
        if m[a:a + 1] != "(":
            return None
        args = split_top(m, a + 1, close(m, a) - 1)
        if not args:
            return None
        reg = rec.framework == "mcp" or getattr(rec, "dispatcher", False)
        order = [args[-1]] if reg else ([args[0]] + args[1:])
        for x, y in order:
            x = _ws(m, x)
            if m[x] == "{":
                got = self._from_object(mod, x, close(m, x))
                if got:
                    return got
                continue
            got = self._value(mod, x, y)
            if got:
                return got
        return None

    def _takes_args(self, mod, rec) -> bool:
        """Whether an MCP registration declares arguments: an input/args schema, or a schema value between the
        name and the callback (a string there is the description, an annotations object has no zod types)."""
        if rec.kind == "resource":
            return True
        m = mod.m
        a, _ = rec.js_span
        reg = re.search(r"\.\s*(\w+)\s*$", m[max(0, a - 40):a])
        args = split_top(m, a + 1, close(m, a) - 1)
        if reg and reg.group(1).startswith("register"):
            return len(args) >= 3 and bool(re.search(r"\b(inputSchema|argsSchema|paramsSchema)\b",
                                                     m[args[1][0]:args[1][1]]))
        for x, y in args[1:-1]:
            seg = m[x:y].strip()
            if re.match(r"^([\"'`])\s*\1$", seg):
                continue
            if seg.startswith("{") and not re.search(r"\bz\s*\.|\btype\s*:", seg):
                continue
            return True
        return False

    def _value(self, mod, x, y):
        m = mod.m
        lit = fn_literal(m, x)
        if lit:
            return JsFunc(None, mod.rel, x, lit[0], lit[1], lit[2]), True
        ref = re.match(rf"\s*(?:(this)\s*\.\s*)?({IDENT})\s*(?:\.\s*bind\s*\([^)]*\)\s*)?$", m[x:y])
        if ref:
            fs = self.callees(mod, ref.group(1), ref.group(2))
            if fs:
                return fs[0], False
        return None

    def _from_object(self, mod, a, b):
        """The execute / func / handler member of an object literal at m[a:b], at its top level."""
        m = mod.m
        for x, y in split_top(m, a + 1, b - 1):
            km = re.match(rf"\s*(?:async\s+)?(?P<k>{IDENT})\s*(?P<rest>[:(])", m[x:y])
            if not km or km.group("k") not in HANDLER_KEYS:
                continue
            if km.group("rest") == ":":
                got = self._value(mod, x + km.end(), y)
                if got:
                    return got
            else:
                p = x + km.end() - 1
                pe = close(m, p)
                k = _after_params(m, pe, False)
                if k < len(m) and m[k] == "{":
                    return JsFunc(None, mod.rel, x, params(m, p + 1, pe - 1), k, close(m, k)), True
        return None

    # ------------------------------------------------------------ propagation
    def run(self, tools, validator, path_guard, url_guard):
        for rec in tools:
            if getattr(rec, "listing_only", False) or not getattr(rec, "js_span", None):
                continue
            try:
                self._run_tool(rec, validator, path_guard, url_guard)
            except (IndexError, ValueError, RecursionError):
                continue  # code this scanner can't read: the tool's own body is still checked
        return self.reached

    def _run_tool(self, rec, validator, path_guard, url_guard):
        mod = self.mod(rec.file)
        if mod is None:
            return
        if rec.framework == "mcp" and not getattr(rec, "dispatcher", False) and not self._takes_args(mod, rec):
            return  # server.tool(name, cb): the callback gets only the request context
        h = self.handler(rec, mod)
        if h is None:
            return
        fn, inline = h
        ps = fn.params
        n_seed = 2 if rec.kind == "resource" else 1  # a resource handler gets (uri, variables)
        seed = set().union(*(p["names"] for p in ps[:n_seed])) if ps else set()
        if not seed:
            return
        rec.js_handler = (fn.rel, fn.start, inline)
        guard_span = rec.js_span if inline else (fn.a, fn.b)
        frontier = [(fn, seed, [] if inline else [fn], inline, guard_span, frozenset(), frozenset())]
        depth = 0
        while frontier and depth <= DEPTH:
            nxt = []
            for f, sd, via, is_inline, gspan, gpath, fx in frontier:
                fm = self.mod(f.rel)
                taint = fm.local_taint(f.a, f.b, sd)
                fixed = fm.fixed_names(f.a, f.b, taint, fx)
                g = set(gpath) | self._guards(fm, gspan, f, taint, validator, path_guard, url_guard)
                if not is_inline:
                    key = (f.rel, f.start)
                    ent = self.reached.setdefault(key, {"func": f, "tools": {}})
                    have = ent["tools"].get(rec.name)
                    if have is not None and sd <= have["seed"] and have["guards"] <= g:
                        continue
                    if have is None:
                        ent["tools"][rec.name] = {"seed": set(sd), "taint": taint, "guards": set(g),
                                                  "fixed": set(fixed), "via": list(via), "rec": rec}
                    else:
                        have["seed"] |= sd
                        have["taint"] |= taint
                        have["guards"] &= g  # one unguarded path is enough
                        have["fixed"] &= fixed
                for obj, name, p, args, e in fm.calls(f.a, f.b):
                    hit = [(x, y) for x, y in args if fm.refs(x, y, taint)]
                    if not hit:
                        continue
                    for cf in self.callees(fm, obj, name):
                        if cf is f or (cf.rel == f.rel and f.a <= cf.a < f.b):
                            continue  # recursion, or a function nested in this one (read with it)
                        got, gfix = self._map(fm, args, taint, cf.params, fixed)
                        if got:
                            nxt.append((cf, got, via + [cf], False, (cf.a, cf.b), frozenset(g), frozenset(gfix)))
            frontier, depth = nxt, depth + 1

    def _map(self, fm: JsMod, args, taint, ps, fixed=frozenset()) -> tuple[set, set]:
        """The callee parameters that receive a tainted argument, and those of them given a fixed-host URL."""
        m, got, gfix = fm.m, set(), set()
        rest = next((p for p in ps if p["kind"] == "rest"), None)
        for i, (x, y) in enumerate(args):
            x = _ws(m, x)
            if not fm.refs(x, y, taint):
                continue
            if m.startswith("...", x):
                for p in ps[i:]:
                    got |= p["names"]
                continue
            p = ps[i] if i < len(ps) and ps[i]["kind"] != "rest" else rest
            if p is None:
                continue
            if p["kind"] in ("name", "rest"):
                got |= p["names"]
                arg = m[x:y].strip()
                if p["kind"] == "name" and (arg in fixed or FIXED_URL.match(fm.s, x, y) or
                                            not fm.refs_unencoded(x, y, taint - set(fixed))):
                    gfix |= p["names"]
                continue
            if m[x] == "{":  # an object literal into a destructured parameter: key by key
                e = close(m, x)
                for ex, ey in split_top(m, x + 1, e - 1):
                    if not fm.refs(ex, ey, taint):
                        continue
                    ex = _ws(m, ex)
                    if m.startswith("...", ex):
                        got |= p["names"]
                        continue
                    km = _ID.match(m, ex)
                    if km:
                        got |= p["keys"].get(km.group(), set()) | p["keys"].get("*", set())
            else:
                got |= p["names"]
        return got, gfix

    def _guards(self, fm: JsMod, span, f, taint, validator, path_guard, url_guard) -> set:
        a, b = span
        body = fm.s[a:b]
        g = set()
        if path_guard.search(body):
            g.add("path")
        if url_guard.search(body):
            g.add("url")
        if re.search(r"redirect\s*:\s*[\"'](manual|error)", body):
            g.add("redirect")
        if "path" not in g:
            for obj, name, p, args, e in fm.calls(a, b):
                if validator.search(name) and any(fm.refs(x, y, taint) for x, y in args):
                    g.add("path")
                    break
        return g


def reach(js: dict, configs: dict, tools, validator, path_guard, url_guard) -> JsProject:
    proj = JsProject(js, configs)
    proj.run(tools, validator, path_guard, url_guard)
    return proj
