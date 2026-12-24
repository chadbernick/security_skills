"""Offline tests for the web-app-hardening scanner.
Run: python3 -m unittest discover -s skills/web-app-hardening/tests"""
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import scan  # noqa: E402
import fixture_src  # noqa: E402

TMP = None
VULN = HARD = None


def setUpModule():
    global TMP, VULN, HARD
    TMP = Path(tempfile.mkdtemp(prefix="wah-test-"))
    VULN = fixture_src.write(TMP / "vulnerable", fixture_src.VULNERABLE)
    HARD = fixture_src.write(TMP / "hardened", fixture_src.HARDENED)


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


def rules(path):
    findings, _ = scan.scan([str(path)])
    return {f["rule"] for f in findings}


def scan_snippet(text, lang):
    return {f["rule"] for f in scan.scan_text("x", text, lang)}


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = scan.main(list(argv))
    return code, out.getvalue(), err.getvalue()


EXPECTED = {
    "app.php": {"sqli-string-built", "xss-reflected", "command-injection", "lfi-include", "insecure-deserialization",
                "weak-password-hash", "upload-no-validation", "open-redirect", "hardcoded-secret"},
    "app.py": {"sqli-string-built", "command-injection", "insecure-deserialization", "weak-password-hash",
               "ssrf-fetch", "jwt-none-or-unverified", "tls-verify-off", "xss-template-unescaped",
               "debug-enabled", "hardcoded-secret"},
    "app.js": {"sqli-string-built", "command-injection", "code-eval", "xss-dom-sink", "nosql-injection",
               "path-traversal", "jwt-verify-no-algorithms", "jwt-decode-only", "jwt-hardcoded-secret",
               "tls-verify-off", "cors-wildcard", "open-redirect"},
    "App.java": {"sqli-string-built", "command-injection", "insecure-deserialization", "weak-password-hash"},
    "views/profile.ejs": {"xss-template-unescaped"},
    "views/page.hbs": {"xss-template-unescaped"},
}


class VulnerableFixtures(unittest.TestCase):
    def test_each_language_finds_expected_classes(self):
        for fn, expected in EXPECTED.items():
            got = rules(VULN / fn)
            missing = expected - got
            self.assertFalse(missing, f"{fn} missed {sorted(missing)}")

    def test_has_critical(self):
        findings, _ = scan.scan([str(VULN)])
        self.assertTrue(any(f["severity"] == "critical" for f in findings))

    def test_every_finding_maps_to_owasp_cwe_and_cookbook(self):
        findings, _ = scan.scan([str(VULN)])
        for f in findings:
            self.assertRegex(f["owasp"], r"^A\d\d$")
            self.assertRegex(f["cwe"], r"^CWE-\d+$")
            self.assertTrue(f["owasp_api"] is None or f["owasp_api"].startswith("API"))
            self.assertTrue((HERE.parent / "cookbook" / f"{f['cookbook']}.md").exists(), f["cookbook"])

    def test_output_contract_keys(self):
        findings, _ = scan.scan([str(VULN)])
        for key in ("rule", "owasp", "severity", "file", "line", "message", "cookbook", "snippet", "tag"):
            self.assertIn(key, findings[0])


class HardenedFixtures(unittest.TestCase):
    def test_zero_findings(self):
        findings, n = scan.scan([str(HARD)])
        self.assertEqual(n, len(fixture_src.HARDENED))
        self.assertEqual([(f["file"], f["line"], f["rule"]) for f in findings], [])


class SecretsNeverPrinted(unittest.TestCase):
    """SKILL.md: give file and line, never the value."""

    def test_jsonl_and_md_redact_secret_values(self):
        for fmt in ("jsonl", "md"):
            _, out, _ = run_main("--repo", str(VULN), "--format", fmt)
            for name in ("PHP_KEY", "PY_KEY", "JWT_KEY"):
                self.assertNotIn(fixture_src.T[name], out, f"{name} leaked in {fmt}")
            self.assertIn("[REDACTED]", out)

    def test_private_key_line_redacted(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        f = scan.scan_text("k.js", f"const k = `{header}\nMIIEow`;", "js")
        self.assertEqual([x["rule"] for x in f], ["private-key-in-source"])
        self.assertEqual(f[0]["snippet"], "[REDACTED: private key]")

    def test_secret_on_a_line_flagged_for_something_else(self):
        line = "db.query(`SELECT * FROM u WHERE a=${x}`); const password = 'Hunter2" + "Hunter2';"
        f = scan.scan_text("x.js", line, "js")
        self.assertIn("sqli-string-built", {x["rule"] for x in f})
        for x in f:
            self.assertNotIn("Hunter2Hunter2", x["snippet"])

    def test_known_token_formats_redacted_everywhere(self):
        token = "AKIA" + "ABCDEFGHIJKLMNOP"
        s = scan.redact("sqli-string-built", f"cur.execute(f'SELECT {{x}}') # {token}")
        self.assertNotIn(token, s)


class CommentHandling(unittest.TestCase):
    def test_comment_lines_skipped(self):
        self.assertEqual(scan_snippet("// el.innerHTML = req.query.x", "js"), set())
        self.assertEqual(scan_snippet("# os.system(cmd)", "py"), set())

    def test_block_comment_skipped(self):
        self.assertEqual(scan_snippet("/*\n eval(req.body.x)\n*/", "js"), set())
        self.assertEqual(scan_snippet("/**\n * eval(req.body.x)\n */\nfoo()", "js"), set())

    def test_wildcard_strings_do_not_blind_the_file(self):
        # '/api/*' and 'image/*' used to start a block comment and hide the rest of the file
        for opener in ("app.use('/api/*', auth);", "const accept = 'image/*';", 'String glob = "src/**";'):
            lang = "java" if opener.startswith("String") else "js"
            sink = "eval(req.body.x)" if lang == "js" else 'stmt.executeQuery("SELECT * FROM t WHERE id = " + id);'
            self.assertTrue(scan_snippet(f"{opener}\n{sink}\n", lang), opener)

    def test_url_in_string_is_not_a_line_comment(self):
        self.assertIn("code-eval", scan_snippet("const u = 'https://x.example'; eval(req.body.x)", "js"))

    def test_hash_in_python_string_is_not_a_comment(self):
        self.assertIn("command-injection", scan_snippet("q = '#'; os.system(cmd)", "py"))

    def test_inline_block_comment(self):
        self.assertIn("code-eval", scan_snippet("a(); /* note */ eval(req.body.x)", "js"))

    def test_php_attribute_is_not_a_comment(self):
        self.assertIn("command-injection", scan_snippet("#[Route('/x')] shell_exec('a ' . $x);", "php"))

    def test_line_numbers_survive_multiline_comments(self):
        f = scan.scan_text("x.js", "/* a\n b\n c */\nfoo();\neval(req.body.x)", "js")
        self.assertEqual([x["line"] for x in f], [5])

    def test_template_comments_skipped(self):
        self.assertEqual(scan_snippet("<%-- <%- x %> --%>", "tpl"), set())
        self.assertEqual(scan_snippet("{# {{ x|safe }} #}", "tpl"), set())


class SkipPatternsAreRealGuards(unittest.TestCase):
    def test_prepared_php_not_flagged(self):
        self.assertEqual(scan_snippet('$s = $db->prepare("SELECT * FROM t WHERE id = :id");', "php"), set())
        self.assertEqual(scan_snippet('DB::select("select * from u where id = ?", [$_GET["id"]]);', "php"), set())

    def test_prepare_with_interpolation_still_flagged(self):
        self.assertIn("sqli-string-built", scan_snippet('$s = $db->prepare("SELECT * FROM t WHERE id = $id");', "php"))
        self.assertIn("sqli-string-built", scan_snippet('$s = $db->prepare("SELECT * FROM t WHERE id = " . $id);', "php"))

    def test_php_static_call_url_and_ternary_do_not_hide_sqli(self):
        for line in ("$r = mysqli_query($db, \"SELECT * FROM t WHERE id=\" . User::clean($_GET['id']));",
                     "$r = mysqli_query($db, \"SELECT * FROM t WHERE u='$id'\"); $u = 'http://x';",
                     "$r = mysqli_query($db, \"SELECT * FROM t WHERE id = '$id'\" . ($a ? $b : $c));"):
            self.assertIn("sqli-string-built", scan_snippet(line, "php"), line)

    def test_interpolated_php_sql_flagged(self):
        self.assertIn("sqli-string-built", scan_snippet('$q = "SELECT * FROM users WHERE user_id = $id;";', "php"))

    def test_escapeshellcmd_is_not_a_guard(self):
        self.assertIn("command-injection", scan_snippet("shell_exec(escapeshellcmd('tar ' . $_GET['a']));", "php"))

    def test_escapeshellarg_is(self):
        self.assertEqual(scan_snippet("shell_exec('ping -c 1 ' . escapeshellarg($ip));", "php"), set())

    def test_resolve_normalize_and_bare_startswith_are_not_guards(self):
        for line in ("res.sendFile(path.resolve('/uploads', req.params.f))",
                     "fs.readFile(path.normalize(req.query.f), cb)",
                     "if (p.startsWith(base)) fs.readFile(req.query.f, cb)"):
            self.assertIn("path-traversal", scan_snippet(line, "js"), line)

    def test_containment_checks_are_guards(self):
        self.assertEqual(scan_snippet("if (p.startsWith(base + path.sep)) fs.readFile(req.query.f, cb)", "js"), set())
        self.assertEqual(scan_snippet("res.sendFile(req.params.f, { root: BASE })", "js"), set())
        self.assertEqual(scan_snippet("return send_from_directory(BASE, request.args['f'])", "py"), set())

    def test_placeholder_words_need_boundaries(self):
        fake = "Zx81kLm" + "N0pQr77"  # split so secret scanners don't flag the test file
        for line in (f'API_KEY = "latest-{fake}"', f'API_KEY = "{fake}"  # attestation', f'API_KEY = "contest-{fake}"'):
            self.assertIn("hardcoded-secret", scan_snippet(line, "py"), line)
        for line in ('API_KEY = "test_key_' + '123456"', 'API_KEY = "example-key-' + '1234"',
                     'password = "change' + 'me123"'):
            self.assertNotIn("hardcoded-secret", scan_snippet(line, "py"), line)

    def test_jwt_named_url_does_not_hide_tls_off(self):
        self.assertIn("tls-verify-off", scan_snippet("r = requests.get(jwt_jwks_url, verify=False)", "py"))
        self.assertNotIn("tls-verify-off", scan_snippet("jwt.decode(t, verify=False)", "py"))

    def test_escaped_echo_not_flagged(self):
        self.assertNotIn("xss-reflected", scan_snippet("echo htmlspecialchars($_GET['n']);", "php"))

    def test_server_remote_addr_not_flagged(self):
        self.assertNotIn("xss-reflected", scan_snippet("$ip = $_SERVER['REMOTE_ADDR'];", "php"))

    def test_safe_yaml_and_json_not_flagged(self):
        self.assertEqual(scan_snippet("d = yaml.safe_load(s)", "py"), set())
        self.assertEqual(scan_snippet("d = yaml.load(s, Loader=yaml.SafeLoader)", "py"), set())

    def test_js_yaml_load_not_flagged(self):
        self.assertEqual(scan_snippet("const c = yaml.load(text)", "js"), set())

    def test_jwt_with_algorithms_not_flagged(self):
        self.assertNotIn("jwt-verify-no-algorithms", scan_snippet("jwt.verify(t, key, { algorithms: ['RS256'] })", "js"))

    def test_env_secret_not_flagged(self):
        self.assertNotIn("hardcoded-secret", scan_snippet('SECRET = os.environ["SECRET"]', "py"))

    def test_checksum_md5_not_flagged(self):
        self.assertNotIn("weak-hash-algorithm", scan_snippet("etag = md5(content)  # cache etag", "php"))


class Noise(unittest.TestCase):
    def test_assert_is_only_dangerous_in_php(self):
        self.assertEqual(scan_snippet("assert(x, 'msg')", "py"), set())
        self.assertEqual(scan_snippet("assert(value)", "js"), set())
        self.assertIn("code-eval", scan_snippet("assert($code);", "php"))

    def test_new_function_with_only_literals_not_flagged(self):
        self.assertEqual(scan_snippet("const f = new Function('specifier', 'return import(specifier)')", "js"), set())
        self.assertIn("code-eval", scan_snippet("const f = new Function('a', body)", "js"))

    def test_backticks_inside_php_sql_are_not_shell(self):
        self.assertEqual(scan_snippet('$q = "SELECT * FROM `users` WHERE id = 1";', "php"), set())
        self.assertIn("command-injection", scan_snippet("$o = `ping $ip`;", "php"))

    def test_java_md5_checksum_fires_once_at_medium(self):
        f = scan.scan_text("x", 'MessageDigest md = MessageDigest.getInstance("MD5");', "java")
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("weak-hash-algorithm", "medium")])

    def test_password_hash_does_not_double_fire(self):
        f = scan.scan_text("x", "$h = md5($password);", "php")
        self.assertEqual([x["rule"] for x in f], ["weak-password-hash"])


class Files(unittest.TestCase):
    def test_unsupported_file_is_skipped_with_a_warning(self):
        p = TMP / "main.rb"
        p.write_text("puts 1\n")
        code, out, err = run_main("--file", str(p))
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)
        self.assertEqual(out, "")

    def test_new_extensions(self):
        for ext, lang in ((".mts", "js"), (".cts", "js"), (".jsp", "tpl"), (".twig", "tpl"), (".j2", "tpl"),
                          (".pug", "tpl"), (".njk", "tpl"), (".svelte", "js")):
            self.assertEqual(scan.LANG_BY_EXT[ext], lang)

    def test_template_rules(self):
        for line in ("<%- user.bio %>", "{{{ body }}}", "{{ bio|safe }}", "{{ bio|raw }}", "${param.q}",
                     "{% autoescape false %}", "p!= bio"):
            self.assertIn("xss-template-unescaped", scan_snippet(line, "tpl"), line)
        for line in ("<%= user.bio %>", "{{ bio }}", '<c:out value="${param.q}"/>'):
            self.assertEqual(scan_snippet(line, "tpl"), set(), line)

    def test_skip_dirs_excludes_tests_by_default(self):
        files = [rel for _, rel in scan.iter_files([str(HERE.parent)])]
        self.assertTrue(files)
        self.assertFalse([f for f in files if f.startswith("tests")], files)

    def test_no_vulnerable_sample_is_stored_in_the_repo(self):
        # keeps the skill shareable over Slack and email: fixtures are generated at test time
        self.assertFalse((HERE / "fixtures").exists())


if __name__ == "__main__":
    unittest.main()
