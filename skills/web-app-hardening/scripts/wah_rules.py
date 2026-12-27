"""web-app-hardening rules: the patterns scan.py applies, with their OWASP, CWE and OWASP API mappings.

Line rules (RULES) run on each comment-stripped line. Rules marked `ml` also run on a whole statement joined
across up to 12 lines, so a call split over several lines is still seen. Rules marked `taint` also run with
variables that were assigned from request input earlier in the same file substituted by that input, so
`$page = $_GET['page']; ... include($page);` is found. File rules (FILE_RULES) look at a whole file.
Standard library only.
"""
from __future__ import annotations

import re

R = re.I
SQL = r"\b(select|insert\s+into|update|delete\s+from)\b"
WEBIN = r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)"
WEBXSS = r"(\$_(GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s*\[\s*[\"']HTTP_)"
# PHP: a double-quoted literal that interpolates, or a literal concatenated with a variable
PHP_QUOTED = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
PHP_DQ = re.compile(r'"(?:\\.|[^"\\])*"')
PHP_CONCAT = re.compile(r"[\"']\s*\.\s*\$\w|\$\w+(\[[^\]]*\])?\s*\.\s*[\"']")
PHP_PARAMETERIZED = re.compile(r"prepare\s*\(|bind_param|bindParam|bindValue|"
                               r"[\"'][^\"']*(\?|:\w+)[^\"']*[\"']\s*,\s*\[", re.I)


def php_sql_guarded(code: str) -> bool:
    """A prepared or parameterized call, as long as the SQL string itself interpolates nothing."""
    if not PHP_PARAMETERIZED.search(code) or PHP_CONCAT.search(code):
        return False
    return not any(re.search(r"\$\w|\{\$", m.group(0)) for m in PHP_DQ.finditer(code))
# words that mark a literal as a placeholder, with letter boundaries so "latest" or "contest" don't count
PLACEHOLDER = r"(?<![a-z])(example|changeme|placeholder|dummy|sample|fake|test|redacted)s?(?![a-z])"


SECRET_SKIP = re.compile(r"(os\.environ|getenv|process\.env|config\(|env\(|\$\{|<[^>]*>|" + PLACEHOLDER +
                         r"|your[_-]|xxx|\.\.\.|\*{3,})", re.I)
SECRET_VALUE = re.compile(r"(?P<key>[\w.-]+)[\"']?\s*\]?\s*(:=|=>|[:=])\s*[\"'`](?P<val>[^\"'`\s]{6,})[\"'`]")


def _norm(x: str) -> str:
    return re.sub(r"[^a-z0-9]", "", x.lower())


def not_a_secret(code: str) -> bool:
    """Skip placeholders, environment lookups, URL paths ("api/v2/user/reset-password") and constants whose value
    is their own name (FORGOT_PASSWORD: "FORGOT_PASSWORD")."""
    if SECRET_SKIP.search(code):
        return True
    for m in SECRET_VALUE.finditer(code):
        key, val = m.group("key"), m.group("val")
        if _norm(val) == _norm(key) or _norm(key).endswith(_norm(val)):
            continue
        if re.fullmatch(r"/?[a-z0-9_.-]+(/[a-z0-9_.{}:-]+)+/?", val) or re.fullmatch(r"https?://\S+", val) or \
                re.fullmatch(r"[A-Za-z]+[.!?]", val):  # a message ("Updated."), not a secret
            continue
        return False
    return True


def rule(rid, owasp, cwe, api, severity, langs, pattern, message, cookbook, skip=None, taint=False, ml=False):
    return {"id": rid, "owasp": owasp, "cwe": cwe, "owasp_api": api, "severity": severity, "langs": langs,
            "rx": pattern, "message": message, "cookbook": cookbook, "skip": skip, "taint": taint, "ml": ml}


RULES = [
    # ---- A03 Injection
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"php"},
         re.compile(SQL + r".*(" + WEBIN + r"|['\"]\s*\.\s*\$\w|\$\w+\s*\.\s*['\"]|'\$\w+'|\{\$\w+|\"[^\"]*\$\w+[^\"]*\")|\"[^\"]*" + SQL + r"[^\"]*\$\w+", R),
         "SQL built from variables or request input; SQL injection", "sql-injection",
         php_sql_guarded),
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"py"},
         re.compile(r"(\bexecute\w*|\.raw)\s*\(\s*(f[\"'][^\"']*" + SQL + r"|[\"'][^\"']*" + SQL + r"[^\"']*[\"']\s*(%|\+|\.format))", R),
         "SQL built with an f-string, %, + or .format(); SQL injection", "sql-injection",
         re.compile(r"(\?|%s)\s*[\"'],\s*[\(\[]", R)),
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"js"},
         re.compile(r"(query|execute|raw|\$queryRawUnsafe|sequelize\.query)\s*\(\s*(`[^`]*" + SQL + r"[^`]*\$\{|[\"'][^\"']*" + SQL + r"[^\"']*[\"']\s*\+)", R),
         "SQL built from a template literal or concatenation; SQL injection", "sql-injection"),
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"java"},
         re.compile(r"(executeQuery|executeUpdate|createStatement|prepareStatement|createQuery|createNativeQuery)\s*\([^)]*[\"']\s*\+|[\"'][^\"']*" + SQL + r"[^\"']*[\"']\s*\+\s*\w", R),
         "SQL built by string concatenation; SQL injection", "sql-injection"),
    rule("nosql-injection", "A03", "CWE-943", None, "high", {"js"},
         re.compile(r"\.(find|findOne|findOneAndUpdate|update\w*|delete\w*)\s*\(\s*req\.(body|query|params)\b|\$where\s*:", R),
         "request input passed straight into a NoSQL query/operator; NoSQL injection", "sql-injection"),
    rule("command-injection", "A03", "CWE-78", None, "critical", {"php"},
         re.compile(r"\b(shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\([^)]*\$", R),
         "OS command built from a variable; command injection", "command-injection",
         # escapeshellcmd is not a guard: it still allows extra arguments (-o, --checkpoint-action=...)
         re.compile(r"escapeshellarg", R)),
    # PHP's backtick operator runs a shell; a backtick inside a quoted SQL string (`users`) does not
    rule("command-injection", "A03", "CWE-78", None, "critical", {"php"},
         re.compile(r"`[^`]*\$\w"),
         "OS command built from a variable with the backtick operator; command injection", "command-injection",
         lambda code: not re.search(r"`[^`]*\$\w", PHP_QUOTED.sub("", code)) or "escapeshellarg" in code),
    rule("command-injection", "A03", "CWE-78", None, "critical", {"py"},
         re.compile(r"os\.(system|popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\bcommands\.getoutput", R),
         "shell execution of a string; command injection if any part is user-controlled", "command-injection",
         re.compile(r"shlex\.quote", R)),
    rule("command-injection", "A03", "CWE-78", None, "critical", {"js"},
         re.compile(r"\b(exec|execSync|spawn|spawnSync)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)|child_process\.exec(Sync)?\s*\(\s*\w", R),
         "shell command built from a variable; command injection", "command-injection"),
    rule("command-injection", "A03", "CWE-78", None, "critical", {"java"},
         re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+|new\s+ProcessBuilder\s*\([^)]*\+|"
                    r"\{\s*\"(/bin/|/usr/bin/)?(ba|z|da)?sh\"\s*,\s*\"-c\"\s*,\s*(?!\")\w|"
                    r"ProcessBuilder\s*\(\s*\"(/bin/)?(ba)?sh\"\s*,\s*\"-c\"\s*,\s*(?!\")\w", R),
         "OS command built by concatenation; command injection", "command-injection"),
    # assert() evaluates a string only in PHP; in Python and Node it is a plain check
    rule("code-eval", "A03", "CWE-95", None, "critical", {"php"},
         re.compile(r"(?<![\w.>:$])(eval|assert)\s*\(\s*(\$\w|`)|create_function\s*\(", R),
         "dynamic code evaluation of non-literal input (eval/assert/create_function); code injection", "command-injection"),
    rule("code-eval", "A03", "CWE-95", None, "critical", {"py", "js"},
         re.compile(r"(?<![\w.])eval\s*\(\s*([a-z_]\w*\s*[\),+.\[]|request|req\b|`)|new\s+Function\s*\((?!(\s*([\"'][^\"'`]*[\"'])\s*,?)+\s*\))|\bexec\s*\(\s*(request|req|input)", R),
         "dynamic code evaluation of non-literal input (eval/Function/exec); code injection", "command-injection",
         re.compile(r"literal_eval", R)),
    rule("lfi-include", "A03", "CWE-98", None, "critical", {"php"},
         re.compile(r"\b(include|require)(_once)?\b[^;]*" + WEBIN, R),
         "file include driven by request input; local/remote file inclusion", "path-traversal"),
    rule("xss-reflected", "A03", "CWE-79", None, "high", {"php"},
         re.compile(r"(\b(echo|print)\b[^;]*" + WEBXSS + r"|<\w[^>]*>[^;]*" + WEBXSS + r"|" + WEBXSS + r"[^;]*<\w)", R),
         "request data placed in HTML output without context-aware encoding (a blacklist like str_replace('<script>') "
         "is bypassable); cross-site scripting", "xss",
         re.compile(r"htmlspecialchars|htmlentities|esc_html|intval|\(int\)", R)),
    rule("xss-dom-sink", "A03", "CWE-79", None, "high", {"js", "html"},
         re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|v-html\s*=|\[innerHTML\]|"
                    r"bypassSecurityTrust(Html|Script|Url|ResourceUrl)|insertAdjacentHTML", R),
         "HTML/JS sink fed a dynamic value (innerHTML, dangerouslySetInnerHTML, bypassSecurityTrust); DOM XSS if the "
         "value is attacker-influenced", "xss",
         re.compile(r"DOMPurify|sanitize\s*\(|sanitizeHtml|escapeHtml|textContent", R)),
    rule("xss-template-unescaped", "A03", "CWE-79", None, "high", {"js"},
         re.compile(r"\bautoescape\s*:\s*false\b|noEscape\s*:\s*true", R),
         "template engine configured with escaping off (swig/nunjucks autoescape: false, Handlebars noEscape); "
         "every template variable is an XSS sink", "xss"),
    rule("xss-template-unescaped", "A03", "CWE-79", None, "high", {"py"},
         re.compile(r"render_template_string\s*\(\s*[^\"')]|\|\s*safe\b|Markup\s*\(\s*[^\"')]|mark_safe\s*\(|autoescape\s*=\s*False", R),
         "template rendered from a variable or with escaping disabled; XSS / template injection", "xss"),
    rule("xss-template-unescaped", "A03", "CWE-79", None, "high", {"tpl", "html"},
         re.compile(r"<%-(?!-)|\{\{\{(?!\s*\}\})|\|\s*(safe|raw)\b|\{%-?\s*autoescape\s+(false|off)\b|"
                    r"<%=\s*request\.getParameter|\$\{\s*param(Values)?\.|^\s*[\w.#-]*!=\s|!\{", R),
         "template output with escaping turned off (EJS <%-, Handlebars {{{ }}}, |safe, |raw, Pug !=, JSP "
         "${param...}); XSS if the value is attacker-influenced", "xss",
         re.compile(r"c:out|fn:escapeXml|DOMPurify|sanitize", R)),
    # ---- A08 Integrity (deserialization)
    rule("insecure-deserialization", "A08", "CWE-502", None, "high", {"php", "py", "java"},
         re.compile(r"\bunserialize\s*\(\s*\$|pickle\.loads?\s*\(|marshal\.loads?\s*\(|yaml\.load\s*\((?![^)]*Safe)|"
                    r"new\s+ObjectInputStream|\.readObject\s*\(", R),
         "untrusted data deserialized with a gadget-capable format; remote code execution", "deserialization"),
    rule("insecure-deserialization", "A08", "CWE-502", None, "high", {"js"},
         re.compile(r"node-serialize|serialize\.unserialize|require\s*\(\s*[\"']serialize-javascript[\"']\s*\)\s*\.deserialize", R),
         "untrusted data deserialized with a code-executing format; remote code execution", "deserialization"),
    # ---- A07 / A02 auth & crypto
    rule("jwt-none-or-unverified", "A07", "CWE-347", "API2:2023", "critical", {"py", "js", "java", "php"},
         re.compile(r"algorithm[s]?\s*[:=]\s*\[?[\"']none[\"']|verify_signature[\"']?\s*[:=]\s*False|verify\s*=\s*False.*jwt|"
                    r"jwt\.decode\s*\([^)]*verify\s*=\s*False|alg[\"']?\s*[:=]\s*[\"']none", R),
         "JWT accepted with alg none or signature verification off; token forgery", "jwt"),
    rule("jwt-verify-no-algorithms", "A07", "CWE-347", "API2:2023", "high", {"js"},
         re.compile(r"jwt\.verify\s*\([^)]*\)\s*(;|\))?\s*$|jwt\.verify\s*\(\s*\w+\s*,\s*[\w.\[\]\"']+\s*\)", R),
         "jwt.verify without an explicit algorithms allowlist; algorithm-confusion risk", "jwt",
         re.compile(r"algorithms", R)),
    rule("jwt-decode-only", "A07", "CWE-347", "API2:2023", "high", {"js", "py"},
         re.compile(r"jwt\.decode\s*\(\s*\w+\s*\)|jwt_decode\s*\(", R),
         "token decoded without verification; the claims are attacker-controlled", "jwt",
         re.compile(r"verify|algorithms", R)),
    rule("hardcoded-secret", "A02", "CWE-798", None, "high", {"php", "py", "js", "java", "go"},
         re.compile(r"(secret|jwt[_-]?secret|signing[_-]?key|api[_-]?key|passwd|password|private[_-]?key)\w*[\"']?\s*\]?\s*"
                    r"(:=|=>|[:=])\s*[\"'`][^\"'`\s]{6,}[\"'`]", R),
         "secret literal in source; anyone with the repo has it", "secrets", not_a_secret),
    rule("jwt-hardcoded-secret", "A02", "CWE-798", "API2:2023", "high", {"js", "py", "java", "php"},
         re.compile(r"jwt\.(sign|verify)\s*\([^,)]+,\s*[\"'][^\"']{3,}[\"']|JWT::(encode|decode)\s*\([^,)]+,\s*[\"'][^\"']{3,}[\"']|"
                    r"jwt\.(encode|decode)\s*\([^,)]+,\s*[\"'][^\"']{3,}[\"']", R),
         "JWT signed or verified with a secret literal in source; anyone with the repo can forge tokens", "jwt"),
    rule("private-key-in-source", "A02", "CWE-321", None, "critical", {"php", "py", "js", "java", "go", "cfg", "key"},
         re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
         "private key committed in source; treat it as compromised and rotate", "secrets"),
    rule("weak-password-hash", "A02", "CWE-916", None, "high", {"php", "py", "js", "java"},
         re.compile(r"(md5|sha1)\s*\([^)]*(pass|pwd)|hashlib\.(md5|sha1)\s*\([^)]*(pass|pwd)|createHash\s*\(\s*[\"'](md5|sha1)[\"']\s*\)[^;]*(pass|pwd)|"
                    r"MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-?1)[\"']\s*\)[^;]*(pass|pwd)|(pass|pwd)\w*\s*=.*MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-?1)[\"']", R),
         "password hashed with MD5/SHA-1 (fast, unsalted); use bcrypt/scrypt/argon2", "password-hashing"),
    rule("weak-hash-algorithm", "A02", "CWE-328", None, "medium", {"php", "py", "js", "java"},
         re.compile(r"createHash\s*\(\s*[\"'](md5|sha1)[\"']|hashlib\.(md5|sha1)\s*\(|\bmd5\s*\(|\bsha1\s*\(|MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-?1)[\"']", R),
         "MD5/SHA-1 in use; fine for non-security checksums, but never for passwords, signatures or tokens", "password-hashing",
         re.compile(r"checksum|etag|cache|fingerprint|file_hash|gravatar|usedforsecurity\s*=\s*False", R)),
    rule("tls-verify-off", "A02", "CWE-295", "API8:2023", "high", {"py", "js", "java", "go"},
         re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|"
                    r"TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|InsecureSkipVerify\s*[:=]\s*true\b", R),
         "TLS certificate verification disabled; man-in-the-middle", "transport",
         # PyJWT's old decode(..., verify=False) is a JWT finding, not a TLS one
         re.compile(r"jwt\.decode\s*\(", R)),
    # ---- A05 misconfiguration
    rule("debug-enabled", "A05", "CWE-489", "API8:2023", "medium", {"py", "php"},
         re.compile(r"\bdebug\s*=\s*True|^\s*DEBUG\s*=\s*True|display_errors\s*[=,]\s*[\"']?(1|on|true)|error_reporting\s*\(\s*E_ALL", R),
         "debug mode / verbose errors enabled; leaks internals and can expose a debugger console", "misconfig"),
    rule("cors-wildcard", "A05", "CWE-942", "API8:2023", "medium", {"py", "js", "java", "php", "go"},
         re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']?\*|origin\s*:\s*[\"']\*[\"']|cors\s*\(\s*\)|CORS\s*\(\s*app\s*\)|"
                    r"allowedOrigins\s*\(\s*[\"']\*[\"']|credentials\s*:\s*true.*origin\s*:\s*true|"
                    r"AllowedOrigins\s*:\s*\[\]string\s*\{\s*\"\*\"|AllowAllOrigins\s*:\s*true", R),
         "CORS allows any origin; combined with credentials this lets other sites read authenticated responses", "misconfig"),
    rule("cookie-insecure", "A05", "CWE-614", "API8:2023", "medium", {"py", "js", "php"},
         re.compile(r"(httponly|http_only)\s*[:=]\s*(false|False)|secure\s*[:=]\s*(false|False)|SESSION_COOKIE_(SECURE|HTTPONLY)\s*=\s*False", R),
         "session cookie without Secure/HttpOnly; theft over HTTP or via XSS", "misconfig"),
    # ---- A01 access control / redirects / SSRF
    rule("open-redirect", "A01", "CWE-601", None, "medium", {"php", "py", "js"},
         re.compile(r"header\s*\(\s*[\"']Location:[^)]*" + WEBIN + r"|redirect\s*\(\s*(request\.(args|form|values)|req\.(query|body|params))", R),
         "redirect target taken from request input; open redirect / phishing", "access-control"),
    # SSRF needs the input to choose the host: the URL argument starts with input, or input follows "://".
    # Input only in the query string ("https://api.example.com/x?q=" + q) is not SSRF.
    rule("ssrf-fetch", "A10", "CWE-918", "API7:2023", "high", {"py", "js", "php"},
         re.compile(r"\b(requests\.(get|post|put|patch|delete|head|request)|httpx\.(get|post|put|stream|request)|"
                    r"httpx\.(Async)?Client\([^)]*\)\.(get|post)|urllib\.request\.urlopen|urlopen|aiohttp\.\w+\.get|"
                    r"session\.(get|post)|axios(\.(get|post|put|request))?|fetch|got(\.(get|post))?|needle(\.(get|post|request))?|"
                    r"superagent\.(get|post)|request(\.(get|post))?|https?\.(get|request)|undici\.request|"
                    r"curl_init|file_get_contents|fopen|SoapClient|Http::(get|post))\s*\(\s*"
                    r"((f|`)?[\"'`]?(https?:)?//\s*[\"'`]?\s*(\+|\.|\{|\$\{)\s*)?\{?\s*(request\.(args|form|json|values|get_json\(\))|"
                    r"req\.(query|body|params)|" + WEBIN + r")", R),
         "outbound request to a URL whose host comes from request input; SSRF to internal services and cloud "
         "metadata", "ssrf",
         re.compile(r"allow(ed)?[_-]?list|is_private|urlparse\(.*hostname|safe_?(url|target|fetch)", R)),
    # send_from_directory (Flask) and sendFile with a root option contain the path themselves, so they aren't
    # sinks. path.resolve/normalize and a bare startsWith(base) are not guards: resolve('/uploads', '/etc/passwd')
    # returns '/etc/passwd', and startsWith('/uploads') also accepts '/uploads_secret'.
    rule("path-traversal", "A01", "CWE-22", None, "high", {"php", "py", "js", "java"},
         re.compile(r"(readFile\w*|createReadStream|sendFile|send_file|\bopen|file_get_contents|fopen|readfile|FileInputStream|Files\.(read|new)\w*)\s*\([^)]*(req\.(params|query|body)|request\.(args|form|values|GET|POST)|" + WEBIN + r"|getParameter)", R),
         "file read driven by request input with no containment; path traversal", "path-traversal",
         re.compile(r"realpath|basename|secure_filename|commonpath|safe_join|\broot\s*:|"
                    r"startsWith\s*\([^)]*(sep|[\"']/[\"']|File\.separator)", R)),
    rule("upload-no-validation", "A04", "CWE-434", None, "medium", {"php"},
         re.compile(r"move_uploaded_file\s*\(", R),
         "file upload stored on disk; confirm extension/MIME allowlist, a safe name, and a non-executable location", "file-upload",
         re.compile(r"getimagesize|pathinfo|in_array|mime_content_type|finfo", R)),
    rule("csrf-disabled", "A01", "CWE-352", "API8:2023", "medium", {"py", "js", "java"},
         re.compile(r"csrf\s*\(\s*\)\s*\.disable|@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false", R),
         "CSRF protection disabled; state-changing requests can be forged cross-site", "access-control"),
]

# a stronger rule on the same line replaces a weaker one
SUPERSEDES = {"weak-password-hash": {"weak-hash-algorithm"}, "path-traversal-write": {"path-traversal"},
              "cors-origin-reflected": {"cors-wildcard"}}

# ---------------------------------------------------------------------------------------------------------------
# Rules added in 0.3: the classes automated attackers go after first in modern apps and APIs.

REQ_JS = r"req\.(body|query|params|headers|cookies)\b"
NEXT_IN = (r"(?:(?:await\s+)?(?:request|req)\.(?:json|formData|text)\s*\(\s*\)|(?:request|req)\.nextUrl\.searchParams|"
           r"\bsearchParams\.get\s*\(|(?:await\s+)?\bsearchParams\b(?=\s*[;.\n]|\s*$)|\bparams\.\w+|(?:await\s+)?\bparams\s*;?\s*$|"
           r"\bheaders\(\)\.get\s*\(|\bcookies\(\)\.get\s*\()")
# Arguments of an exported function in a "use server" file: the client calls it with whatever it likes.
JS_ACTION_ARGS = re.compile(r"^\s*export\s+(?:default\s+)?async\s+function\s*\w*\s*\(([^)]*)\)|"
                            r"^\s*export\s+const\s+\w+\s*=\s*async\s*\(([^)]*)\)\s*=>")
REQ_GO = (r"(r\.(URL\.Query\(\)\.Get|FormValue|PostFormValue|URL\.Query\(\))|\bc\.(Query|Param|PostForm|FormValue|"
          r"QueryParam|DefaultQuery|Params\(|Body)|mux\.Vars\s*\(\s*r\s*\)|chi\.URLParam\s*\(\s*r)")
REQ_PY = r"request\.(args|form|values|json|data|get_json\(\)|GET|POST|cookies|headers|files)\b"
SECRETY = r"(signature|sig|hmac|digest|mac|token|secret|api_?key|apikey|otp|nonce)"
# a group that contains a quantifier and is itself quantified: (a+)+, ([-.\w]*[a-z])*, (x|y+){2,}
NESTED_Q = r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\d*\})"

RULES += [
    # ---- mass assignment / over-posting (OWASP API3:2023)
    rule("mass-assignment", "A01", "CWE-915", "API3:2023", "high", {"js"},
         re.compile(r"\.(create|update|insert|build|upsert|findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|"
                    r"save|set|assign)\w*\s*\(\s*([\w.]+\s*,\s*)?(\{\s*\.\.\.)?req\.body\s*[,)}]|"
                    r"Object\.assign\s*\(\s*[\w.]+\s*,\s*req\.body\s*\)|\bdata\s*:\s*(\{\s*\.\.\.)?req\.body\s*[,}]", R),
         "the whole request body is written to a model (create/update/Object.assign/spread); a client can set "
         "fields it shouldn't (role, isAdmin, tenantId, price)", "mass-assignment", taint=True),
    rule("mass-assignment", "A01", "CWE-915", "API3:2023", "high", {"py"},
         re.compile(r"\(\s*\*\*\s*" + REQ_PY + r"|\(\s*\*\*\s*request\.(get_json|json)\b|fields\s*=\s*[\"']__all__[\"']|"
                    r"exclude\s*=\s*\[\s*\]|setattr\s*\(\s*\w+\s*,\s*\w+\s*,\s*" + REQ_PY, R),
         "request data unpacked into a model (Model(**request.json), DRF/Django fields = '__all__'); a client can "
         "set fields it shouldn't", "mass-assignment", taint=True),
    rule("mass-assignment", "A01", "CWE-915", "API3:2023", "high", {"php"},
         re.compile(r"::(create|forceCreate|update|firstOrCreate|updateOrCreate)\s*\(\s*\$request->(all|input)\s*\(\s*\)\s*\)|"
                    r"->(fill|forceFill|update)\s*\(\s*\$request->(all|input)\s*\(\s*\)\s*\)|"
                    r"\$guarded\s*=\s*\[\s*\]|::unguard\s*\(", R),
         "all request input written to a model ($request->all(), $guarded = []); a client can set fields it "
         "shouldn't", "mass-assignment"),
    rule("mass-assignment", "A01", "CWE-915", "API3:2023", "medium", {"java"},
         re.compile(r"BeanUtils\.copyProperties\s*\(\s*\w*(request|req|dto|form|body|input)\w*\s*,|"
                    r"@ModelAttribute\s+(?!\w*(Dto|DTO|Form|Request|Command)\b)[A-Z]\w*\s+\w+", 0),
         "request data bound straight onto an entity (@ModelAttribute entity, BeanUtils.copyProperties); a client "
         "can set fields it shouldn't. Bind a DTO with only the editable fields", "mass-assignment"),
    # ---- prototype pollution
    rule("prototype-pollution", "A08", "CWE-1321", None, "high", {"js"},
         re.compile(r"(_|lodash)\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\([^)]*" + REQ_JS + r"|"
                    r"\b(deepmerge|deepMerge|mergeDeep|merge|extend|defaultsDeep)\s*\(\s*(true\s*,\s*)?[^)]*" + REQ_JS + r"|"
                    r"\[\s*" + REQ_JS + r"[^\]]*\]\s*(\[[^\]]+\]\s*)?=(?!=)", R),
         "request data merged or assigned by key into an object (deep merge, _.set, obj[key][key] = ...); "
         "__proto__ keys can pollute every object and bypass checks", "prototype-pollution", taint=True),
    # ---- server-side template injection
    rule("ssti", "A03", "CWE-1336", None, "critical", {"js"},
         re.compile(r"(handlebars|Handlebars|hbs)\.compile\s*\(\s*(" + REQ_JS + r"|[\w.]+\s*\+)|"
                    r"\b(ejs|pug|jade|nunjucks|eta|dot|doT|swig|twig|mustache|Mustache)\.(render|renderString|compile|template)\s*\(\s*" + REQ_JS + r"|"
                    r"_\.template\s*\(\s*" + REQ_JS, R),
         "a template compiled from request input; server-side template injection runs code on the server", "ssti",
         taint=True, ml=True),
    rule("ssti", "A03", "CWE-1336", None, "critical", {"py"},
         re.compile(r"\b(jinja2\.)?Template\s*\(\s*" + REQ_PY + r"|\.from_string\s*\(\s*" + REQ_PY + r"|"
                    r"render_template_string\s*\(\s*" + REQ_PY + r"|mako\.template\.Template\s*\(\s*" + REQ_PY, R),
         "a template built from request input; server-side template injection runs code on the server", "ssti",
         taint=True, ml=True),
    rule("ssti", "A03", "CWE-1336", None, "critical", {"php"},
         re.compile(r"->createTemplate\s*\(\s*\$|->(fetch|display)\s*\(\s*[\"'](string|eval):[^\"']*[\"']\s*\.\s*\$|"
                    r"->(fetch|display)\s*\(\s*[\"'](string|eval):\$", R),
         "a template compiled from a variable (Twig createTemplate, Smarty string:); server-side template "
         "injection runs code on the server", "ssti"),
    rule("ssti", "A03", "CWE-917", None, "critical", {"java"},
         re.compile(r"\.parseExpression\s*\(\s*(?![\"'])\w|new\s+Template\s*\([^,]+,\s*new\s+StringReader\s*\(\s*(?![\"'])\w|"
                    r"\.process\s*\(\s*[\"'][^\"']*[\"']\s*\+|return\s+\"[^\"]*(::|\$\{|__)[^\"]*\"\s*\+\s*\w", 0),
         "an expression or template built from a variable (SpEL parseExpression, FreeMarker, Thymeleaf view "
         "names); expression or template injection runs code on the server", "ssti", ml=True),
    # ---- XML external entities
    rule("xxe", "A05", "CWE-611", "API8:2023", "high", {"py"},
         re.compile(r"resolve_entities\s*=\s*True|no_network\s*=\s*False|load_dtd\s*=\s*True|huge_tree\s*=\s*True|"
                    r"disable_entities\s*=\s*False|xml\.dom\.(minidom|pulldom)\.parse(String)?\s*\(\s*" + REQ_PY, R),
         "XML parsed with entity or DTD loading turned on; XXE reads local files and reaches internal URLs",
         "xxe", taint=True),
    rule("xxe", "A05", "CWE-611", "API8:2023", "high", {"php"},
         re.compile(r"libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT|LIBXML_DTDLOAD|LIBXML_DTDATTR", R),
         "XML parsed with entity substitution or DTD loading (LIBXML_NOENT, LIBXML_DTDLOAD); XXE reads local "
         "files", "xxe"),
    rule("xxe", "A05", "CWE-611", "API8:2023", "high", {"js"},
         re.compile(r"\bnoent\s*:\s*true|\bdtdload\s*:\s*true|\bdtdvalid\s*:\s*true", R),
         "XML parsed with entity substitution or DTD loading (libxmljs noent/dtdload); XXE reads local files", "xxe"),
    # ---- JWT beyond the signature
    rule("jwt-claims-not-checked", "A07", "CWE-613", "API2:2023", "high", {"js", "py", "java"},
         re.compile(r"ignoreExpiration\s*:\s*true|[\"']verify_(exp|aud|iss|nbf)[\"']\s*:\s*False|"
                    r"verify_(exp|aud|iss)\s*=\s*False|\.setAllowedClockSkewSeconds\s*\(\s*\d{5,}|"
                    r"clockTolerance\s*:\s*\d{5,}|ignoreNotBefore\s*:\s*true", R),
         "JWT validation turns off the expiry, audience or issuer check; stolen or foreign tokens stay valid", "jwt"),
    rule("jwt-kid-injection", "A07", "CWE-73", "API2:2023", "critical", {"js", "py", "php", "java"},
         re.compile(r"(readFile\w*|\bopen|fopen|file_get_contents|query|execute\w*|findOne|createReadStream|"
                    r"Files\.read\w*|Paths\.get|new\s+File|path\.join)\s*\([^)]*\b(kid|header\.kid|header\[[\"']kid[\"']\]|"
                    r"getKeyI[Dd]\(\))", R),
         "the JWT 'kid' header (attacker-controlled) used in a file path or query to pick the key; path traversal "
         "or SQL injection mints valid tokens", "jwt"),
    rule("jwt-remote-key-url", "A07", "CWE-918", "API2:2023", "critical", {"js", "py", "php", "java"},
         re.compile(r"(header|decoded\.header|unverified_header|jwtHeader|headers?)\s*(\.|\[\s*[\"'])(jku|x5u)\b|"
                    r"\.(getJWKURL|getX509CertURL)\s*\(\s*\)", R),
         "the JWT 'jku'/'x5u' header (attacker-controlled) used to fetch the verification key; attacker-hosted "
         "keys verify forged tokens, and the fetch is an SSRF", "jwt"),
    # ---- auth flows: OAuth redirect checks, timing-safe comparison, host header
    rule("oauth-redirect-prefix", "A07", "CWE-601", "API2:2023", "high", {"js", "py", "php", "java"},
         re.compile(r"(redirect_?uri|redirectUri|return_?to|returnTo|callback_?url|callbackUrl|next_?url)\w*\s*"
                    r"(\.|->)\s*(startsWith|startswith|includes|indexOf|contains|endsWith|endswith|match)\s*\(|"
                    r"(strpos|str_starts_with|str_contains|str_ends_with|preg_match)\s*\([^)]*\$(redirect_?uri|return_?to|callback)", R),
         "redirect or callback URL checked by prefix, substring or suffix; https://app.example.com.evil.net "
         "passes and receives the code or token. Compare the full URL to an exact allowlist", "auth-flows"),
    rule("timing-unsafe-compare", "A07", "CWE-208", "API2:2023", "medium", {"js", "py", "php"},
         re.compile(r"(?<![\w.])[\w.$]*" + SECRETY + r"\s*(===?|!==?)\s*(?![\"'`]|(null|undefined|None|true|false|True|False|\d+)\b)[\w$]|"
                    r"(?<![\"'`])\b[\w$][\w.$\[\]'\"]*\s*(===?|!==?)\s*[\w.$]*" + SECRETY + r"\b(?!\s*[(.\[])", R),
         "a signature, token or secret compared with == or ===; the comparison time leaks how much matched. Use "
         "crypto.timingSafeEqual, hmac.compare_digest or hash_equals", "auth-flows",
         re.compile(r"timingSafeEqual|compare_digest|hash_equals|constant_time|secureCompare|typeof|\.length\b|"
                    r"(token|nonce|sig)_?(type|kind|name|id|count|len)\b|\bmode\b|\bkind\b", R)),
    rule("timing-unsafe-compare", "A07", "CWE-208", "API2:2023", "medium", {"java"},
         re.compile(r"\b\w*" + SECRETY + r"\w*\s*\.equals\s*\(|\.equals\s*\(\s*\w*" + SECRETY + r"\w*\s*\)", R),
         "a signature, token or secret compared with equals(); the comparison time leaks how much matched. Use "
         "MessageDigest.isEqual", "auth-flows", re.compile(r"isEqual|equalsIgnoreCase\(\"", R)),
    rule("host-header-url", "A01", "CWE-644", None, "medium", {"js", "py", "php"},
         re.compile(r"(\+\s*|\$\{\s*)req\.(headers\.host|headers\[[\"']host[\"']\]|hostname|get\s*\(\s*[\"']host[\"']\s*\))|"
                    r"req\.(headers\.host|hostname|get\s*\(\s*[\"']host[\"']\s*\))\s*\+|"
                    r"\{\s*request\.(host_url|url_root|host)\b|request\.(host_url|url_root)\s*\+|"
                    r"\.\s*\$_SERVER\s*\[\s*[\"']HTTP_(HOST|X_FORWARDED_HOST)[\"']\s*\]|"
                    r"\$_SERVER\s*\[\s*[\"']HTTP_(HOST|X_FORWARDED_HOST)[\"']\s*\]\s*\.", R),
         "an absolute URL built from the request's Host header; in password-reset or verification links the "
         "attacker's host receives the token. Use a configured base URL", "auth-flows"),
    # ---- secrets that reach the browser
    rule("client-exposed-secret", "A02", "CWE-200", "API8:2023", "high", {"js", "cfg"},
         re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC|EXPO_PUBLIC|GATSBY)_\w*"
                    r"(SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|SERVICE_KEY|ADMIN|DB_|DATABASE_URL|SIGNING|TOKEN)\w*", 0),
         "a secret-looking variable with a browser-public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_); it is built "
         "into the client bundle and anyone can read it", "secrets"),
    # ---- XSS and uploads beyond PHP
    rule("xss-reflected", "A03", "CWE-79", None, "high", {"js"},
         re.compile(r"\bres\.(send|write|end)\s*\(\s*(`[^`]*\$\{\s*" + REQ_JS + r"|[\"'][^\"']*<[^\"']*[\"']\s*\+\s*" + REQ_JS + r"|" + REQ_JS + r")", R),
         "request data written into the response body as HTML (res.send/write); reflected XSS unless it is "
         "encoded or sent as JSON", "xss", re.compile(r"escape|encode|sanitize|DOMPurify|JSON\.stringify|res\.json", R),
         taint=True),
    rule("xss-reflected", "A03", "CWE-79", None, "high", {"py"},
         re.compile(r"\breturn\s+(f[\"'][^\"']*\{\s*" + REQ_PY + r"|[\"'][^\"']*<\w[^\"']*[\"']\s*(\+|%)\s*\(?\s*" + REQ_PY + r")|"
                    r"\b(make_response|HttpResponse)\s*\(\s*(f[\"'][^\"']*\{\s*" + REQ_PY + r"|[\"'][^\"']*[\"']\s*(\+|%)\s*" + REQ_PY + r"|" + REQ_PY + r")", R),
         "request data returned in an HTML string (f-string, +, %); reflected XSS. Render a template with "
         "autoescape, or escape()", "xss", re.compile(r"escape\s*\(|bleach|jsonify|json\.dumps|mimetype\s*=\s*[\"']application/json", R),
         taint=True),
    rule("xss-reflected", "A03", "CWE-79", None, "high", {"java"},
         re.compile(r"getWriter\s*\(\s*\)\s*\.(print|println|write|append|printf)\s*\([^;]*getParameter\s*\(", 0),
         "request parameter written straight to the response; reflected XSS", "xss",
         re.compile(r"escapeHtml|Encode\.forHtml|HtmlUtils\.htmlEscape|StringEscapeUtils", 0), taint=True),
    rule("upload-no-validation", "A04", "CWE-434", None, "high", {"java"},
         re.compile(r"(transferTo|new\s+File|Paths\.get|Path\.of|resolve)\s*\([^;]*getOriginalFilename\s*\(\s*\)", 0),
         "an uploaded file stored under the client's filename; path traversal and executable uploads", "file-upload",
         re.compile(r"cleanPath|getName\(\)|FilenameUtils\.getName|UUID", 0)),
    rule("upload-no-validation", "A04", "CWE-434", None, "high", {"py"},
         re.compile(r"\.save\s*\([^)]*\.filename\b|\.save\s*\([^)]*os\.path\.join\s*\([^)]*\bfilename\b", R),
         "an uploaded file saved under the client's filename; path traversal and executable uploads", "file-upload",
         re.compile(r"secure_filename|uuid", R)),
    rule("upload-no-validation", "A04", "CWE-434", None, "medium", {"js"},
         re.compile(r"multer\s*\(\s*\{\s*dest\s*:|\.mv\s*\(\s*[^)]*\.name\b|originalname\b[^;]*(writeFile|rename|createWriteStream|path\.join)", R),
         "upload stored without a file filter or under the client's filename; confirm a type allowlist, a "
         "generated name, and a non-executable location", "file-upload", re.compile(r"fileFilter|uuid|randomUUID", R)),
    # ---- exposed debug and recon surface (config files)
    rule("exposed-debug-surface", "A05", "CWE-215", "API9:2023", "high", {"cfg"},
         re.compile(r"management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?\*|"
                    r"management\.security\.enabled\s*[=:]\s*false|"
                    r"endpoints\.\w+\.sensitive\s*[=:]\s*false", R),
         "every Spring Boot actuator endpoint exposed (env, heapdump, configprops leak secrets; some allow "
         "changes)", "exposed-surface"),
    rule("exposed-debug-surface", "A05", "CWE-215", "API9:2023", "medium", {"cfg", "js", "py", "java"},
         re.compile(r"graphiql\s*[:=]\s*(true|True|1)\b|\bintrospection\s*:\s*true|playground\s*:\s*true|"
                    r"spring\.graphql\.graphiql\.enabled\s*[=:]\s*true|productionBrowserSourceMaps\s*:\s*true|"
                    r"^\s*(APP_DEBUG|DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*=\s*[\"']?(true|1|on|True)|"
                    r"\bautoindex\s+on\b|springdoc\.(swagger-ui|api-docs)\.enabled\s*[=:]\s*true", R),
         "a debug or discovery surface turned on (GraphQL introspection/GraphiQL, production source maps, debug "
         "mode, directory listing, API docs); attackers map the app from it in minutes", "exposed-surface"),
    rule("hardcoded-secret", "A02", "CWE-798", None, "high", {"cfg"},
         re.compile(r"^\s*[\w.-]*(secret|password|passwd|api[_-]?key|token|private[_-]?key|access[_-]?key)[\w.-]*\s*[=:]\s*[\"']?[^\s\"'${}<>]{8,}", R),
         "secret value in a config file; anyone with the repo has it", "secrets",
         re.compile(r"\$\{|\{\{|%\(|ENC\(|vault:|arn:aws:secretsmanager|" + PLACEHOLDER + r"|your[_-]|xxx|\*{3,}|"
                    r"(_file|_path|_url|_name|_header|_type|_env|_length|_ttl|_expiry|_field)\s*[=:]", R)),
]

# ---- Go (net/http, gin, echo, chi, fiber)
RULES += [
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"go"},
         re.compile(r"\.(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Where|Select)\w*\s*\(\s*(ctx\s*,\s*)?"
                    r"(fmt\.Sprintf\s*\(\s*\"[^\"]*" + SQL + r"|\"[^\"]*" + SQL + r"[^\"]*\"\s*\+)", R),
         "SQL built with fmt.Sprintf or + and passed to a query; SQL injection. Use placeholders ($1, ?)",
         "sql-injection", ml=True),
    rule("command-injection", "A03", "CWE-78", None, "critical", {"go"},
         re.compile(r"exec\.Command(Context)?\s*\(\s*(ctx\s*,\s*)?\"(sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)\"\s*,\s*"
                    r"\"(-c|/c|-Command)\"|exec\.Command(Context)?\s*\([^)]*" + REQ_GO, 0),
         "a shell run with a command string, or a command built from request input; command injection",
         "command-injection", taint=True, ml=True),
    rule("ssrf-fetch", "A10", "CWE-918", "API7:2023", "high", {"go"},
         re.compile(r"\bhttp\.(Get|Post|Head|PostForm)\s*\(\s*" + REQ_GO + r"|http\.NewRequest(WithContext)?\s*\([^,]*,\s*"
                    r"\"?[A-Z]*\"?\s*,\s*" + REQ_GO, 0),
         "outbound request to a URL from request input; SSRF to internal services and cloud metadata", "ssrf",
         taint=True, ml=True),
    rule("path-traversal", "A01", "CWE-22", None, "high", {"go"},
         re.compile(r"(os\.(Open|ReadFile|OpenFile|Create|Remove)|ioutil\.ReadFile|http\.ServeFile\s*\(\s*\w+\s*,\s*\w+)\s*\(?"
                    r"[^)]*" + REQ_GO, 0),
         "file opened with a path from request input; path traversal", "path-traversal",
         re.compile(r"filepath\.(Base|Rel)|strings\.HasPrefix\([^)]*(Separator|\"/\")|securejoin|os\.Root", 0),
         taint=True),
    rule("open-redirect", "A01", "CWE-601", None, "medium", {"go"},
         re.compile(r"http\.Redirect\s*\(\s*\w+\s*,\s*\w+\s*,\s*" + REQ_GO + r"|\bc\.Redirect\s*\(\s*\w+\s*,\s*" + REQ_GO, 0),
         "redirect target taken from request input; open redirect", "access-control", taint=True),
    rule("jwt-none-or-unverified", "A07", "CWE-347", "API2:2023", "critical", {"go"},
         re.compile(r"\.ParseUnverified\s*\(|SigningMethodNone|UnsafeAllowNoneSignatureType", 0),
         "JWT parsed without verifying the signature (ParseUnverified, alg none); token forgery", "jwt"),
    rule("jwt-verify-no-algorithms", "A07", "CWE-347", "API2:2023", "high", {"go"},
         re.compile(r"jwt\.Parse(WithClaims)?\s*\([^)]*func\s*\(\s*\w+\s*\*jwt\.Token\s*\)", 0),
         "jwt.Parse key function; confirm it checks token.Method (or pass jwt.WithValidMethods), or an RS256 public "
         "key can be used as an HS256 secret", "jwt", re.compile(r"WithValidMethods|\.Method\.\(|SigningMethodHMAC|"
                                                                r"SigningMethodRSA|Method\.Alg\(\)", 0), ml=True),
    rule("exposed-debug-surface", "A05", "CWE-215", "API9:2023", "high", {"go"},
         re.compile(r"_\s+\"net/http/pprof\"|\bpprof\.(Index|Handler|Register)\b|gin\.SetMode\(\s*gin\.DebugMode", 0),
         "Go profiling (net/http/pprof) or debug mode registered; /debug/pprof leaks memory and goroutine dumps "
         "and is a DoS lever", "exposed-surface"),
    rule("weak-hash-algorithm", "A02", "CWE-328", None, "medium", {"go"},
         re.compile(r"\b(md5|sha1)\.(New|Sum)\s*\(", 0),
         "MD5/SHA-1 in use; fine for non-security checksums, never for passwords, signatures or tokens",
         "password-hashing", re.compile(r"checksum|etag|cache|fingerprint", re.I)),
    rule("weak-password-hash", "A02", "CWE-916", None, "high", {"go"},
         re.compile(r"\b(md5|sha1|sha256)\.(Sum\w*)\s*\(\s*\[\]byte\s*\(\s*\w*(pass|pwd)", R),
         "password hashed with a fast hash; use bcrypt, scrypt or argon2id", "password-hashing"),
    # ---- regular-expression denial of service: a nested quantifier lets one crafted string pin a CPU
    rule("redos", "A04", "CWE-1333", "API4:2023", "medium", {"py"},
         re.compile(r"\bre\.(compile|match|search|fullmatch|findall|finditer|sub|subn|split)\s*\(\s*r?[\"'].*" + NESTED_Q, 0),
         "regular expression with a nested quantifier ((a+)+, ([x]*y)*) applied to input; a crafted string takes "
         "exponential time (ReDoS)", "redos", ml=True),
    rule("redos", "A04", "CWE-1333", "API4:2023", "medium", {"js"},
         re.compile(r"(^|[=(,:!&|?]\s*)/(?![*/])[^/\n]*?" + NESTED_Q + r"[^/\n]*/[dgimsuy]*|new\s+RegExp\s*\(\s*[\"'`].*" + NESTED_Q),
         "regular expression with a nested quantifier ((a+)+, ([x]*y)*); a crafted string takes exponential time "
         "(ReDoS)", "redos"),
    rule("redos", "A04", "CWE-1333", "API4:2023", "medium", {"java"},
         re.compile(r"(Pattern\.compile|\.matches|\.replaceAll|\.split)\s*\(\s*\".*" + NESTED_Q),
         "regular expression with a nested quantifier; a crafted string takes exponential time (ReDoS)", "redos"),
]

REQ_ANY = (r"(req\.(params|query|body|file|files|headers)|request\.(args|form|values|files|GET|POST|FILES|data|json)|"
           + WEBIN + r"|getParameter|" + REQ_GO + r")")
ORIGIN_IN = (r"(req\.(headers?\.origin|headers?\[\s*[\"']origin[\"']\s*\]|get\s*\(\s*[\"']origin[\"'])|"
             r"request\.(headers|META)\.?(get)?\s*[\(\[]\s*[\"'](HTTP_)?origin[\"']|getHeader\s*\(\s*\"Origin\"|"
             r"r\.Header\.Get\s*\(\s*\"Origin\"|\$_SERVER\s*\[\s*[\"']HTTP_ORIGIN[\"'])")
RULES += [
    # ---- SQLAlchemy text()/literal_column() built by interpolation: the ORM doesn't parameterize a raw string
    rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"py"},
         re.compile(r"\b(text|literal_column)\s*\(\s*(f\"[^\"]*\{|f'[^']*\{|\"[^\"]*\"\s*(%\s*[(\w]|\.format\s*\(|\+\s*\w)|"
                    r"'[^']*'\s*(%\s*[(\w]|\.format\s*\(|\+\s*\w))", 0),
         "raw SQL text() built with %, .format, + or an f-string; SQL injection (bind parameters with :name)",
         "sql-injection"),
    # ---- file writes and uploads: a traversal in a write overwrites code, config or keys (RCE, not a leak)
    rule("path-traversal-write", "A01", "CWE-22", None, "critical", {"php", "py", "js", "java", "go"},
         re.compile(r"(writeFile\w*|appendFile\w*|createWriteStream|file_put_contents|FileOutputStream|"
                    r"FileWriter|Files\.(write\w*|copy|move|newOutputStream)|shutil\.(copy\w*|move)|os\.(WriteFile|Create|"
                    r"OpenFile|Rename)|ioutil\.WriteFile|\bopen\s*\([^)]*,\s*[\"'][wa]b?\+?[\"'])\s*\(?[^)]*" + REQ_ANY, R),
         "file written to a path from request input; a ../ path overwrites code, templates, config or SSH keys (RCE)",
         "path-traversal", re.compile(r"realpath|basename|secure_filename|commonpath|safe_join|filepath\.Base|"
                                      r"uuid|randomUUID|startsWith\s*\([^)]*(sep|[\"']/[\"']|File\.separator)|"
                                      r"strings\.HasPrefix\([^)]*(Separator|\"/\")", R), ml=True),
    # (no cross-line taint: variables derived from a session lookup or an allowlisted extension made it noisy on
    # Juice Shop; request input in the call itself, or the agent's review, covers the rest)
    rule("upload-client-filename", "A01", "CWE-22", None, "high", {"py", "js", "java"},
         re.compile(r"\.save\s*\([^)]*\.filename\b|(path\.(join|resolve)|os\.path\.join|Paths?\.(get|of)|new\s+File)\s*\("
                    r"[^)]*(\.originalname|\.originalFilename|\.filename|getOriginalFilename\s*\(\s*\)|"
                    r"getSubmittedFileName\s*\(\s*\))", R),
         "an uploaded file stored under the name the client sent; ../ in the name writes outside the upload "
         "directory, and a .php/.jsp/.html name can become executable", "file-upload",
         re.compile(r"secure_filename|basename|uuid|randomUUID|sanitize", R)),
    # ---- CORS: echoing the Origin header (or a suffix/substring check) is the same as allowing every site
    rule("cors-origin-reflected", "A05", "CWE-942", "API8:2023", "high", {"py", "js", "java", "php", "go"},
         re.compile(r"Access-Control-Allow-Origin[\"']?\s*[,:=]\s*\(?\s*" + ORIGIN_IN + r"|"
                    r"origin\s*:\s*\(?\s*\w*\s*,\s*(callback|cb)\s*\)?\s*=>\s*(callback|cb)\s*\(\s*null\s*,\s*true\s*\)|"
                    r"CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowOriginFunc\s*:\s*func\s*\("
                    r"[^)]*\)\s*bool\s*\{\s*return\s+true", R),
         "CORS echoes the request's Origin (or allows all origins by setting); with Access-Control-Allow-Credentials "
         "any website can read a logged-in user's responses", "misconfig"),
    rule("cors-origin-check-weak", "A05", "CWE-942", "API8:2023", "medium", {"py", "js", "java", "php", "go"},
         re.compile(r"origin\w*\s*\.\s*(endsWith|endswith|includes|indexOf|contains|startsWith|startswith)\s*\(\s*[\"']"
                    r"(?![.])(https?://)?[\w-]+\.[\w.-]+[\"']|strings\.(HasSuffix|Contains|HasPrefix)\s*\(\s*\w*[oO]rigin\w*\s*,"
                    r"\s*\"(?![.])(https?://)?[\w-]+\.[\w.-]+\"|str_contains\s*\(\s*\$\w*origin\w*", R),
         "allowed CORS origin checked by suffix or substring: evilexample.com passes endsWith('example.com') and "
         "example.com.evil.net passes includes/startsWith; compare against an exact allowlist", "misconfig"),
]

# Existing rules that also run with request-tainted variables substituted, or across a joined statement.
TAINT_IDS = {"lfi-include", "xss-reflected", "open-redirect", "ssrf-fetch", "path-traversal",
             "code-eval", "command-injection", "sqli-string-built", "xss-template-unescaped"}
ML_IDS = {"sqli-string-built", "command-injection", "jwt-verify-no-algorithms", "jwt-none-or-unverified",
          "ssrf-fetch", "path-traversal", "jwt-hardcoded-secret", "jwt-claims-not-checked", "mass-assignment",
          "insecure-deserialization"}
# A tainted match for these must also be in an output context, so `stripos($name, "<script")` isn't XSS.
TAINT_CONTEXT = {("xss-reflected", "php"): re.compile(r"\b(echo|print|printf|exit|die)\b|\$\w+\s*\.=|^\s*<|\?>")}
for _r in RULES:
    _r["taint"] = _r["taint"] or _r["id"] in TAINT_IDS
    _r["ml"] = _r["ml"] or _r["id"] in ML_IDS
    _r["taint_ctx"] = next((v for (rid, lang), v in TAINT_CONTEXT.items() if rid == _r["id"] and lang in _r["langs"]),
                           None)

# ---------------------------------------------------------------------------------------------------------------
# Languages

LANG_BY_EXT = {".php": "php", ".py": "py", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js",
               ".tsx": "js", ".mts": "js", ".cts": "js", ".vue": "js", ".svelte": "js", ".java": "java",
               ".html": "html", ".htm": "html",
               ".ejs": "tpl", ".hbs": "tpl", ".handlebars": "tpl", ".mustache": "tpl", ".pug": "tpl",
               ".twig": "tpl", ".j2": "tpl", ".jinja": "tpl", ".jinja2": "tpl", ".njk": "tpl", ".jsp": "tpl",
               ".yml": "cfg", ".yaml": "cfg", ".properties": "cfg", ".conf": "cfg", ".toml": "cfg",
               ".go": "go", ".pem": "key", ".key": "key"}
ENV_NAME = re.compile(r"^\.env(\.[\w-]+)?$")
ENV_EXAMPLE = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)
CFG_NAMES = {"nginx.conf", "default.conf", "httpd.conf", ".htaccess"}


def lang_for(path) -> str | None:
    """The scanner language for a file, or None if it isn't covered."""
    name = path.name
    if ENV_NAME.match(name):
        return None if ENV_EXAMPLE.search(name) else "cfg"
    if name in CFG_NAMES:
        return "cfg"
    return LANG_BY_EXT.get(path.suffix.lower())


# ---------------------------------------------------------------------------------------------------------------
# Cross-line taint: variables assigned from request input earlier in the same file. Approximate on purpose: no
# scopes, no reassignment tracking. An assignment wrapped in a sanitizer doesn't taint.

# GraphQL resolver arguments are request input: graphene resolve_x/mutate(self, info, <args>), Strawberry and
# Ariadne resolvers (obj, info, <args>). Every parameter after `info` comes from the query.
GQL_PY_ARGS = re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(\s*\w+\s*,\s*info\s*(?::\s*[\w.\[\]]+)?\s*,\s*([^)]*)\)")
TAINT_SOURCES = {
    "php": [re.compile(r"^\s*(\$\w+)\s*=\s*[^;]*\$_(GET|POST|REQUEST|COOKIE|FILES)\b")],
    "py": [re.compile(r"^\s*(\w+)\s*(?::\s*\w+)?\s*=\s*[^#\n]*" + REQ_PY)],
    "js": [re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*[^;]*\b" + REQ_JS),
           re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*" + REQ_JS),
           # Next.js route handlers and pages: the request object, its body, search params and route params
           re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*[^;]*\b" + NEXT_IN),
           re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*" + NEXT_IN)],
    "java": [re.compile(r"\b(?:String|var|Object|String\[\])\s+(\w+)\s*=\s*[^;]*\.getParameter(Values)?\s*\(")],
    "go": [re.compile(r"^\s*(\w+)\s*(?:,\s*\w+\s*)?:?=\s*[^\n]*" + REQ_GO)],
}
# x = tainted["k"], tainted.get("k"), tainted.attr, tainted + "...", f"...{tainted}..." keeps the taint
ASSIGN = {"py": re.compile(r"^\s*(\w+)\s*(?::\s*[\w\[\], ]+)?\s*=(?!=)\s*(.+)$"),
          "php": re.compile(r"^\s*(\$\w+)\s*=(?!=)\s*(.+)$"),
          "js": re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=(?!=)\s*(.+)$"),
          "java": re.compile(r"\b(?:String|var|Object|URL|URI)\s+(\w+)\s*=(?!=)\s*(.+)$"),
          "go": re.compile(r"^\s*(\w+)\s*:?=(?!=)\s*(.+)$")}
SANITIZERS = re.compile(r"intval|\(int\)|int\s*\(|parseInt|Number\(|Integer\.parseInt|Long\.parseLong|"
                        r"htmlspecialchars|htmlentities|escapeshellarg|basename|realpath|secure_filename|"
                        r"filter_var|filter_input|escape\s*\(|bleach|uuid|in_array|allow(ed)?[_-]?list", re.I)
# A default for a missing value (.get("x") or "", ?? "home") is not a sanitizer: when the attacker sends the
# value, it passes through unchanged. Don't add that idiom here.
CANON_INPUT = {"php": "$_GET['{v}']", "py": "request.args['{v}']", "js": "req.query.{v}",
               "java": "req.getParameter(\"{v}\")", "go": "r.FormValue(\"{v}\")"}

# SQL assembled into a variable, then executed on a later line: q = f"SELECT ... {x}"; cur.execute(q)
SQL_VAR = {
    "py": re.compile(r"^\s*(\w+)\s*=\s*(f\"[^\"]*" + SQL + r"[^\"]*\{|f'[^']*" + SQL + r"[^']*\{|\"[^\"]*" + SQL +
                     r"[^\"]*\"\s*(%|\+|\.format)|'[^']*" + SQL + r"[^']*'\s*(%|\+|\.format))", R),
    "js": re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(`[^`]*" + SQL + r"[^`]*\$\{|[\"'][^\"']*" + SQL + r"[^\"']*[\"']\s*\+)", R),
    "java": re.compile(r"\bString\s+(\w+)\s*=\s*\"[^\"]*" + SQL + r"[^\"]*\"\s*\+", R),
    "go": re.compile(r"^\s*(\w+)\s*:?=\s*(fmt\.Sprintf\s*\(\s*\"[^\"]*" + SQL + r"|\"[^\"]*" + SQL + r"[^\"]*\"\s*\+)", R),
}
SQL_SINK = (r"(\bexecute\w*|executemany|\.raw|\btext|\bquery|\bQuery\w*|\bExec\w*|executeQuery|executeUpdate|"
            r"createNativeQuery|createQuery|prepareStatement|sequelize\.query|\$queryRawUnsafe|\$executeRawUnsafe)"
            r"\s*\(\s*(ctx\s*,\s*)?{v}\b")
BSON_MAP = re.compile(r"\b(\w+)\s*(?::=\s*bson\.M\s*\{\s*\}|\s+bson\.M\b|\s*:=\s*make\s*\(\s*bson\.M|"
                      r"\s+map\[string\]interface\{\})")

# ---------------------------------------------------------------------------------------------------------------
# File rules: need the whole file. Each returns [(rule, line_number)].

FILE_RULE_META = {
    "xxe-java": rule("xxe", "A05", "CWE-611", "API8:2023", "high", {"java"}, None,
                     "XML parser factory created without disabling DTDs/external entities anywhere in this file; "
                     "the JDK default resolves them (XXE)", "xxe"),
    "server-action-no-auth": rule("server-action-no-auth", "A01", "CWE-862", "API5:2023", "high", {"js"}, None,
                                  "Next.js server actions ('use server') in a file with no session or auth check; "
                                  "every exported action is a public POST endpoint", "access-control"),
    "actuator-yaml": rule("exposed-debug-surface", "A05", "CWE-215", "API9:2023", "high", {"cfg"}, None,
                          "every Spring Boot actuator endpoint exposed (management.endpoints.web.exposure.include: "
                          "'*'); env, heapdump and configprops leak secrets", "exposed-surface"),
    "zip-slip": rule("zip-slip", "A01", "CWE-22", None, "high", {"py", "js", "java", "go"}, None,
                     "archive entries extracted using the names stored in the archive, with no check that each "
                     "path stays inside the target directory (Zip Slip); an uploaded archive with ../ entries "
                     "overwrites files anywhere the process can write", "path-traversal"),
    "graphql-no-limits": rule("graphql-no-depth-limit", "A04", "CWE-770", "API4:2023", "medium", {"js", "py", "java"},
                              None, "GraphQL server set up without a query depth or cost limit; a nested query "
                              "or batch exhausts the server, and batching brute-forces logins", "graphql"),
}
XML_FACTORY = re.compile(r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|"
                         r"SchemaFactory|SAXReader|SAXBuilder)\s*\.\s*newInstance\s*\(|new\s+(SAXReader|SAXBuilder)\s*\(")
XML_HARDENED = re.compile(r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD|ACCESS_EXTERNAL_(DTD|SCHEMA|"
                          r"STYLESHEET)|external-general-entities|setExpandEntityReferences\s*\(\s*false|"
                          r"IS_SUPPORTING_EXTERNAL_ENTITIES")
USE_SERVER = re.compile(r"^\s*[\"']use server[\"']\s*;?\s*$")
AUTH_CALL = re.compile(r"\b(auth|getServerSession|getSession|currentUser|requireUser|requireAuth|verifySession|"
                       r"getUser|validateRequest|checkAuth|authorize|withAuth|protect|clerkClient|getAuth|"
                       r"supabase\.auth|session)\b")
GQL_SERVER = re.compile(r"new\s+ApolloServer\s*\(|createYoga\s*\(|graphqlHTTP\s*\(|createHandler\s*\(\s*\{\s*schema|"
                        r"mercurius|GraphQLView\.as_view|strawberry\.(fastapi|flask|django)|graphene_django|"
                        r"@QueryMapping|GraphQlSource")
GQL_LIMIT = re.compile(r"depthLimit|depth_limit|graphql-depth-limit|costAnalysis|createComplexityLimitRule|"
                       r"QueryDepthLimiter|MaxQueryDepthInstrumentation|MaxQueryComplexity|maxDepth|max_depth|"
                       r"validationRules|query_cost|QueryComplexity|armor|graphql-armor", re.I)


# Zip Slip per language: (the file handles archives, the line that extracts by entry name, a containment check).
# Python's zipfile strips ../ itself; tarfile doesn't unless extractall gets filter="data" (3.12+).
ZIP_SLIP = {
    "py": (re.compile(r"\btarfile\b"), re.compile(r"\.extract(all)?\s*\((?![^)]*filter\s*=)"),
           re.compile(r"filter\s*=\s*[\"'](data|tar)[\"']|commonpath|is_relative_to|\.resolve\(\)\.(is_relative_to|"
                      r"relative_to)|os\.path\.realpath[^\n]*startswith|abspath[^\n]*startswith")),
    "js": (re.compile(r"adm-zip|unzipper|yauzl|jszip|decompress|node-stream-zip"),
           re.compile(r"(path\.(join|resolve))\s*\([^)]*\b\w+\.(entryName|path|fileName|name)\b|extractAllTo\s*\("),
           # a containment check on a path: startsWith against a resolved directory or with path.sep, not any
           # startsWith in the file (req.path.startsWith('/api') would otherwise switch the rule off)
           re.compile(r"\.startsWith\s*\([^)]*(path\.(resolve|join|normalize)|path\.sep|\bsep\b|\w*(dest|dir|root|base|"
                      r"target|out)\w*\s*\+)|path\.relative\s*\(|isAbsolute|includes\s*\(\s*[\"']\.\.[\"']")),
    "java": (re.compile(r"\b(ZipEntry|ZipInputStream|ZipFile|TarArchiveEntry|ArchiveEntry|JarEntry)\b"),
             re.compile(r"(new\s+File|\.resolve|Paths\.get|Path\.of)\s*\([^)]*\.getName\s*\(\s*\)"),
             re.compile(r"getCanonicalPath|normalize\s*\(\s*\)\s*\.startsWith|\.startsWith\s*\(")),
    "go": (re.compile(r"\"archive/(zip|tar)\""), re.compile(r"filepath\.Join\s*\([^)]*\b\w+\.(Name|Header\.Name)\b"),
           re.compile(r"strings\.HasPrefix|filepath\.Rel|filepath\.IsLocal|securejoin|os\.Root|\.\.\s*\)")),
}


SQL_VAR_RULE = rule("sqli-string-built", "A03", "CWE-89", None, "critical", {"py", "js", "java", "go"}, None,
                    "SQL assembled into a variable with interpolation or +, then executed; SQL injection", "sql-injection")
BSON_RULE = rule("nosql-injection", "A03", "CWE-943", None, "high", {"go"}, None,
                 "request JSON decoded into a bson.M/map and used as a MongoDB filter; the client chooses the "
                 "operators ($ne, $gt, $regex)", "sql-injection")


def file_rules(text: str, lang: str, code: list[str]) -> list[tuple[dict, int]]:
    out = []
    joined = "\n".join(code)
    rx = SQL_VAR.get(lang)
    if rx:
        built = {}
        for i, line in enumerate(code, 1):
            m = rx.search(line)
            if m:
                built.setdefault(m.group(1), i)
        for name, at in built.items():
            sink = re.compile(SQL_SINK.replace("{v}", re.escape(name)))
            for i, line in enumerate(code[at:], at + 1):
                if sink.search(line):
                    out.append((dict(SQL_VAR_RULE, message=f"{SQL_VAR_RULE['message']} ({name}, built on line {at})"), i))
                    break
    if lang == "go":
        maps = {m.group(1) for m in BSON_MAP.finditer(joined)}
        for i, line in enumerate(code, 1):
            m = re.search(r"(json\.Unmarshal\s*\([^,]+,\s*&|\.Decode\s*\(\s*&|\.(ShouldBind\w*|Bind\w*)\s*\(\s*&)(\w+)", line)
            # the filter is often used in another file (a model helper), so passing it on to any call counts
            if m and m.group(3) in maps and re.search(r"r\.Body|\bc\.(Bind|ShouldBind)|ctx\.Request\.Body", joined) and \
                    re.search(r"\w\s*\([^)]*\b" + re.escape(m.group(3)) + r"\b\s*[,)]", "\n".join(code[i:])):
                out.append((BSON_RULE, i))
    if lang == "cfg":
        # YAML form of the actuator setting: `include: "*"` directly under an `exposure:` key (any other
        # include: "*" in CI, Helm or build YAML is unrelated)
        prev = ""
        for i, line in enumerate(code, 1):
            if re.match(r"^\s*include\s*:\s*[\"']?\*[\"']?\s*$", line) and re.match(r"^\s*exposure\s*:\s*$", prev):
                out.append((FILE_RULE_META["actuator-yaml"], i))
            if line.strip():
                prev = line
    zs = ZIP_SLIP.get(lang)
    if zs and zs[0].search(joined) and not zs[2].search(joined):
        for i, line in enumerate(code, 1):
            if zs[1].search(line):
                out.append((FILE_RULE_META["zip-slip"], i))
                break
    if lang == "java":
        for i, line in enumerate(code, 1):
            if XML_FACTORY.search(line) and not XML_HARDENED.search(joined):
                out.append((FILE_RULE_META["xxe-java"], i))
    if lang == "js":
        first = next((i for i, line in enumerate(code[:5], 1) if USE_SERVER.match(line)), None)
        if first and re.search(r"export\s+(async\s+)?(function|const)", joined) and not AUTH_CALL.search(joined):
            out.append((FILE_RULE_META["server-action-no-auth"], first))
    if lang in ("js", "py", "java"):
        for i, line in enumerate(code, 1):
            if GQL_SERVER.search(line) and not GQL_LIMIT.search(joined):
                out.append((FILE_RULE_META["graphql-no-limits"], i))
                break
    return out


FILE_RULES = file_rules


# ---------------------------------------------------------------------------------------------------------------
# Remediation handoff (SKILL.md "Output contract"; the remediation-plan/v1 contract shared by the security skills).
# autonomy: agent = an automated tool may apply the fix under CI with no person reviewing the change; human = a
#   person reviews it. agent only where a deterministic fixer exists, and only on the instances it handles.
# draft: deterministic = the skill computes the exact edit; agent = an LLM agent may draft a patch for review;
#   none = nothing to draft in the repo (rotate a key, review a suppression, investigate planted text).
# change_class: local, key, remote, dependency, architecture (combined with +), as the cookbooks say.

HUMAN = "a person reviews the change: it touches security logic, a trust decision or behavior users depend on"
KEY = "the secret must be rotated by its owner, and moving it to the environment or a secret store changes deployment"
FIX = {
    "debug-enabled": ("agent", "deterministic", "local", "turning a debug flag off removes the debugger and verbose "
                      "errors and changes no application logic; the fixer only flips an unconditional True on a "
                      "debug keyword or setting, outside development config, and a rescan proves it"),
    "cookie-insecure": ("agent", "deterministic", "local", "setting a framework session-cookie flag (or Secure on "
                        "a one-line cookie call) to True only stops the browser sending or exposing the cookie "
                        "where it shouldn't; nothing in the app reads it, and a rescan proves it"),
    "hardcoded-secret": ("human", "agent", "local+key", KEY),
    "jwt-hardcoded-secret": ("human", "agent", "local+key", KEY + "; rotating it also ends every issued token"),
    "private-key-in-source": ("human", "agent", "local+key", KEY),
    "client-exposed-secret": ("human", "agent", "local+key", "the value is already public in the bundle: rotate it "
                              "and move the call that needs it to the server"),
    "exposed-debug-surface": ("human", "agent", "local+remote", HUMAN + "; what's already deployed is closed at the "
                              "proxy or the deployment"),
    "vulnerable-dependency": ("human", "agent", "dependency", "an upgrade can change behavior; the lockfile is "
                              "regenerated by the package manager and the app's tests run in CI"),
    "suppression-file-changed": ("human", "none", "local", "a person reviews each added or extended suppression; "
                                 "there is no code to change"),
    "prompt-injection-in-repo": ("human", "none", "local", "text aimed at an AI was found in the repo: find out who "
                                 "added it and what else they changed before deleting it"),
}
# companion-tool findings carry the tool in the rule id (semgrep:..., gitleaks:...)
TOOL_FIX = {
    "gitleaks": ("human", "agent", "local+key", KEY),
    "gitleaks-history": ("human", "none", "key", "the secret was deleted but is still in the git history: rotate "
                         "it; there is nothing left to change in the working tree"),
}


def fix_meta(rule: str) -> dict:
    a, d, c, why = FIX.get(rule) or TOOL_FIX.get(rule.split(":", 1)[0]) or ("human", "agent", "local", HUMAN)
    return {"autonomy": a, "draft": d, "change_class": c, "why": why}


# hidden or invisible characters a fix must never write: format (bidi, zero-width, Tag), private use, unassigned,
# line/paragraph separators and control characters other than tab
def hidden_chars(s: str) -> bool:
    import unicodedata
    return any(unicodedata.category(c) in ("Cf", "Co", "Cn", "Cs", "Zl", "Zp") or
               (unicodedata.category(c) == "Cc" and c != "\t") for c in s)


DEV_PATH = re.compile(r"(^|[/_.-])(dev|devel|development|local|test|tests|testing|example|sample)([/_.-]|$)", re.I)
DEV_CLASS = re.compile(r"dev|local|test", re.I)
# Python settings the cookie fixer may set to True (framework session and CSRF cookies; never a cookie JS reads)
PY_COOKIE_SETTINGS = {"SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE",
                      "REMEMBER_COOKIE_SECURE", "REMEMBER_COOKIE_HTTPONLY"}
PY_FLIP = {"debug-enabled": (re.compile(r"\b(debug)(\s*=\s*)True\b", re.I), True),
           "cookie-insecure": (re.compile(r"\b(" + "|".join(sorted(PY_COOKIE_SETTINGS)) + r"|secure)(\s*=\s*)False\b"),
                               False)}
JS_SECURE = re.compile(r"\bsecure(\s*:\s*)false\b")
JS_COOKIE_CALL = re.compile(r"\.(cookie|setCookie)\s*\(|\bcookies(\(\))?\.set\s*\(")
STR_MASK = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")
# splitlines() (what an applier uses) breaks on these too; a file with them would number lines differently
ODD_BREAKS = re.compile("[\v\f\x1c\x1d\x1e\x85\u2028\u2029]")


def _py_comment_lines(text: str) -> set | None:
    import io
    import tokenize
    try:
        return {t.start[0] for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.COMMENT}
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return None


def _py_flip_ok(rule: str, before: str, after: str, lineno: int) -> bool:
    """The edit changes exactly one constant, on this line, from the flag's unsafe value to its safe one, and that
    constant is a debug or cookie flag the fixer knows (a keyword argument or a plain assignment), set
    unconditionally, outside a development or test config class."""
    import ast
    try:
        t0, t1 = ast.parse(before), ast.parse(after)
    except (SyntaxError, ValueError):
        return False
    n0, n1 = list(ast.walk(t0)), list(ast.walk(t1))
    if len(n0) != len(n1):
        return False
    diffs = []
    for a, b in zip(n0, n1):
        if type(a) is not type(b):
            return False
        if isinstance(a, ast.Constant) and a.value is not b.value and a.value != b.value:
            diffs.append(a)
    unsafe = PY_FLIP[rule][1]
    if len(diffs) != 1 or diffs[0].lineno != lineno or diffs[0].value is not unsafe:
        return False
    node = diffs[0]
    parent = {c: p for p in n0 for c in ast.iter_child_nodes(p)}
    up = parent.get(node)
    if isinstance(up, ast.keyword) and isinstance(parent.get(up), ast.Call):
        name, call = up.arg or "", parent[up]
        if rule == "debug-enabled":
            ok = name.lower() == "debug"
        else:
            ok = name in PY_COOKIE_SETTINGS or (name == "secure" and isinstance(call.func, ast.Attribute) and
                                                call.func.attr == "set_cookie")
    elif isinstance(up, (ast.Assign, ast.AnnAssign)) and up.value is node:
        targets = up.targets if isinstance(up, ast.Assign) else [up.target]
        if len(targets) != 1:
            return False
        tg = targets[0]
        name = tg.id if isinstance(tg, ast.Name) else tg.attr if isinstance(tg, ast.Attribute) else ""
        ok = name.lower() == "debug" if rule == "debug-enabled" else name in PY_COOKIE_SETTINGS
        if ok and rule == "debug-enabled" and name == "DEBUG" and parent.get(up) is t0 and "INSTALLED_APPS" in before:
            # Django refuses to serve with DEBUG off and no ALLOWED_HOSTS: only flip when hosts are configured
            hosts = [s for s in t0.body if isinstance(s, ast.Assign) and any(isinstance(x, ast.Name) and
                     x.id == "ALLOWED_HOSTS" for x in s.targets)]
            ok = bool(hosts) and all(isinstance(s.value, (ast.List, ast.Tuple)) and s.value.elts for s in hosts)
    else:
        return False
    if not ok:
        return False
    p = parent.get(node)
    while p is not None:
        if isinstance(p, ast.If):
            main_guard = isinstance(p.test, ast.Compare) and isinstance(p.test.left, ast.Name) and \
                p.test.left.id == "__name__"
            if not main_guard:
                return False  # set conditionally: whoever wrote the condition meant something by it
        elif isinstance(p, (ast.Try, ast.For, ast.While, ast.AsyncFor, ast.IfExp, ast.Lambda)) or \
                (hasattr(ast, "TryStar") and isinstance(p, ast.TryStar)):
            return False
        elif isinstance(p, ast.ClassDef) and DEV_CLASS.search(p.name):
            return False  # DevelopmentConfig.DEBUG = True is development config, not a production leak
        p = parent.get(p)
    return True


def _js_secure_new(lines: list[str], i: int, old: str) -> str | None:
    """Secure on a cookie set by a one-line res.cookie / setCookie / cookies.set call. Session-middleware options
    (express-session behind a proxy without `trust proxy` stops sending the cookie) and httpOnly (scripts may
    read a non-session cookie on purpose) are left to a person."""
    if "`" in old or "".join(lines[:i]).count("`") % 2:
        return None  # a template literal could be open around this line
    masked = STR_MASK.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], old)
    if "//" in masked or "/*" in masked or "*/" in masked:
        return None  # a comment on the line: the fix would carry repo prose
    if not JS_COOKIE_CALL.search(masked) or masked.count("(") != masked.count(")") or \
            re.search(r"(httponly|http_only)\s*:\s*false", masked, re.I):
        return None
    hits = list(JS_SECURE.finditer(masked))
    if len(hits) != 1:
        return None
    m = hits[0]
    return old[:m.start()] + "secure" + m.group(1) + "true" + old[m.end():]


def deterministic_fix(f: dict, path) -> dict | None:
    """The exact one-line edit for an instance the fixer handles, or None. The file is read again here as strict
    UTF-8 and split the way an applier splits it; the whole file must still parse after the edit (Python), the
    new line must have no hidden characters, and the current line travels only as its SHA-256."""
    import hashlib
    rule, rel = f["rule"], f["file"]
    if rule not in PY_FLIP or path is None or f.get("multiline") or f.get("exposure_hint") == "non_runtime" or \
            DEV_PATH.search(rel.replace("\\", "/")):
        return None
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if ODD_BREAKS.search(text):
        return None
    lines = text.splitlines(keepends=True)
    i = int(f["line"]) - 1
    if not 0 <= i < len(lines):
        return None
    old = lines[i].rstrip("\r\n")
    new = None
    if rel.endswith(".py"):
        rx = PY_FLIP[rule][0]
        comments = _py_comment_lines(text)
        if len(rx.findall(old)) != 1 or comments is None or i + 1 in comments:
            return None
        new = rx.sub(lambda m: m.group(1) + m.group(2) + ("False" if rule == "debug-enabled" else "True"), old)
        after = "".join(lines[:i]) + new + lines[i][len(old):] + "".join(lines[i + 1:])
        if not _py_flip_ok(rule, text, after, i + 1):
            return None
    elif rule == "cookie-insecure" and lang_for(path) == "js" and path.suffix in (".js", ".mjs", ".cjs", ".ts",
                                                                                  ".jsx", ".tsx", ".mts", ".cts"):
        new = _js_secure_new(lines, i, old)
    if new is None or new == old or hidden_chars(new):
        return None
    return {"file": rel, "line": i + 1, "old_sha256": hashlib.sha256(old.encode("utf-8")).hexdigest(), "new": new}


# Exact fixes a person approves one at a time (autonomy human, draft deterministic): each one can break something
# legitimate, said in review_risk (this skill's words, never repo text).
REVIEW_RISK = {
    "tls": "fails against servers with self-signed or private-CA certificates; trust that CA instead "
           "(verify='/path/ca.pem', NODE_EXTRA_CA_CERTS, a RootCAs pool) rather than turning the check off",
    "yaml": "fails on YAML that relies on Python-specific tags (!!python/object, !!python/name) or custom "
            "constructors; plain YAML loads the same",
    "cookie": "HttpOnly hides the cookie from the page's scripts, so code that reads it stops working; Secure stops "
              "it being sent over plain http, and express-session behind a TLS proxy also needs "
              "app.set('trust proxy', 1)",
}
JS_TLS = re.compile(r"\b(rejectUnauthorized)(\s*:\s*)false\b")
GO_TLS = re.compile(r"\b(InsecureSkipVerify)(\s*:\s*)true\b")
JS_COOKIE_FLAG = re.compile(r"\b(httpOnly|httponly|secure)(\s*:\s*)false\b")


def _masked_line(lines, i, old):
    """The line with string contents blanked, or None when a template literal could be open around it or the line
    holds a comment (the fix would carry repo prose)."""
    if "`" in old or "".join(lines[:i]).count("`") % 2:
        return None
    masked = STR_MASK.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], old)
    if "//" in masked or "/*" in masked or "*/" in masked:
        return None
    return masked


def _flip_once(old, masked, rx, value):
    hits = list(rx.finditer(masked))
    if len(hits) != 1:
        return None
    m = hits[0]
    return old[:m.start()] + m.group(1) + m.group(2) + value + old[m.end():]


def _py_one_change(before: str, after: str, lineno: int, check) -> bool:
    """The two Python texts parse to the same tree except for one node on `lineno`, which check(a, b, parent)
    accepts."""
    import ast
    try:
        t0, t1 = ast.parse(before), ast.parse(after)
    except (SyntaxError, ValueError):
        return False
    n0, n1 = list(ast.walk(t0)), list(ast.walk(t1))
    if len(n0) != len(n1):
        return False
    parent = {c: p for p in n0 for c in ast.iter_child_nodes(p)}
    diffs = []
    for a, b in zip(n0, n1):
        if type(a) is not type(b):
            return False
        if isinstance(a, ast.Constant) and (a.value is not b.value and a.value != b.value):
            diffs.append((a, b))
        elif isinstance(a, ast.Attribute) and a.attr != b.attr:
            diffs.append((a, b))
    return len(diffs) == 1 and getattr(diffs[0][0], "lineno", 0) == lineno and \
        check(diffs[0][0], diffs[0][1], parent)


def review_fix(f: dict, path) -> tuple[dict | None, str | None]:
    """(fix, review_risk) for the instances a person approves, or (None, None)."""
    import ast
    import hashlib
    rule, rel = f["rule"], f["file"]
    if rule not in ("tls-verify-off", "insecure-deserialization", "cookie-insecure") or path is None or \
            f.get("multiline") or f.get("exposure_hint") == "non_runtime" or DEV_PATH.search(rel.replace("\\", "/")):
        return None, None
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None, None
    if ODD_BREAKS.search(text):
        return None, None
    lines = text.splitlines(keepends=True)
    i = int(f["line"]) - 1
    if not 0 <= i < len(lines):
        return None, None
    old = lines[i].rstrip("\r\n")
    new, risk = None, None
    if rel.endswith(".py"):
        comments = _py_comment_lines(text)
        if comments is None or i + 1 in comments:
            return None, None
        if rule == "tls-verify-off" and "jwt" not in old.lower() and len(re.findall(r"\bverify\s*=\s*False\b", old)) == 1:
            new, risk = re.sub(r"\b(verify\s*=\s*)False\b", r"\1True", old), "tls"

            def ok(a, b, parent):
                up = parent.get(a)
                return a.value is False and b.value is True and isinstance(up, ast.keyword) and up.arg == "verify"
        elif rule == "insecure-deserialization" and old.count("yaml.load(") == 1 and "Loader" not in old:
            new, risk = old.replace("yaml.load(", "yaml.safe_load(", 1), "yaml"

            def ok(a, b, parent):
                call = parent.get(a)
                return a.attr == "load" and b.attr == "safe_load" and isinstance(a.value, ast.Name) and \
                    a.value.id == "yaml" and isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords
        else:
            return None, None
        after = "".join(lines[:i]) + new + lines[i][len(old):] + "".join(lines[i + 1:])
        if not _py_one_change(text, after, i + 1, ok):
            return None, None
    elif lang_for(path) == "js" or path.suffix == ".go":
        masked = _masked_line(lines, i, old)
        if masked is None:
            return None, None
        if rule == "tls-verify-off" and path.suffix == ".go":
            new, risk = _flip_once(old, masked, GO_TLS, "false"), "tls"
        elif rule == "tls-verify-off":
            new, risk = _flip_once(old, masked, JS_TLS, "true"), "tls"
        elif rule == "cookie-insecure" and masked.count("(") == masked.count(")") and \
                len(re.findall(r"(?i)(httponly|http_only|secure)\s*:\s*false", masked)) == 1:
            new, risk = _flip_once(old, masked, JS_COOKIE_FLAG, "true"), "cookie"
    if new is None or new == old or hidden_chars(new):
        return None, None
    return {"file": rel, "line": i + 1, "old_sha256": hashlib.sha256(old.encode("utf-8")).hexdigest(),
            "new": new}, REVIEW_RISK[risk]


def related_locations(f: dict) -> list[dict]:
    """Other lines that change with this fix, from what the scan already knows: where the SQL string was built
    for a query executed later, or where the request input entered a tainted flow."""
    src = f.get("source_line")
    if not src or src == f["line"]:
        return []
    role = "query built" if re.search(r"built on line \d+", f.get("message", "")) else "request input"
    return [{"role": role, "where": f"{f['file']}:{src}"}]


def remediation(f: dict, path=None) -> dict:
    """autonomy / draft / change_class for this instance, its deterministic fix, and related locations. A rule's
    `agent` autonomy holds only where the fixer produced an edit; elsewhere the instance is `human`."""
    m = fix_meta(f["rule"])
    out = {"autonomy": m["autonomy"], "autonomy_reason": m["why"], "draft": m["draft"],
           "change_class": m["change_class"]}
    if m["draft"] == "deterministic":
        fx = deterministic_fix(f, path)
        if fx:
            out["fix"] = fx
        else:
            out.update(autonomy="human", draft="agent", autonomy_reason="this instance isn't one the deterministic "
                       "fixer handles (a PHP or multi-line setting, a conditional or development config, a cookie "
                       "scripts may read, a comment on the line, or the result wouldn't parse); a person reviews "
                       "the change")
    if "fix" not in out:
        fx, risk = review_fix(f, path)
        if fx:
            out.update(fix=fx, autonomy="human", draft="deterministic", review_risk=risk,
                       autonomy_reason="the skill computed the exact edit, but it can break something legitimate: "
                                       "a person approves this one (review_risk)")
    rel = related_locations(f)
    if rel:
        out["related"] = rel
    return out
