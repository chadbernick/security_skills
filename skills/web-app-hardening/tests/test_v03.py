"""Tests for web-app-hardening 0.3: new rule classes, cross-line taint, multi-line statements, config files, CI
features (diff, baseline, suppressions, SARIF, modes), the surface map, companion-tool vetting and the report.
Offline. Request-input names are split ("$_" + "GET") so no line here reads like a working exploit."""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import scan  # noqa: E402
import surface  # noqa: E402
import report  # noqa: E402
import wah_ci  # noqa: E402
import wah_tools  # noqa: E402

G = "$_" + "GET"


def rules(text, lang):
    return {f["rule"] for f in scan.scan_text("x", text, lang)}


def found(text, lang):
    return scan.scan_text("x", text, lang)


def run(mod, *argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = mod.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wah3-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text):
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p


class Taint(unittest.TestCase):
    def test_php_include_through_a_variable(self):
        # DVWA fi: assigned on one line, included on another
        f = found(f"$file = {G}['page'];\n\ninclude($file);\n", "php")
        self.assertEqual([(x["rule"], x["line"]) for x in f], [("lfi-include", 3)])
        self.assertIn("$file is request input (line 1)", f[0]["flow"])

    def test_js_destructured_input_reaches_a_file_read(self):
        self.assertIn("path-traversal", rules("const { name } = req.query;\nfs.readFile(name, cb);", "js"))

    def test_python_input_in_an_html_fstring(self):
        self.assertIn("xss-reflected", rules('n = request.args["n"]\nreturn f"<p>{n}</p>"', "py"))

    def test_java_parameter_written_to_the_response(self):
        self.assertIn("xss-reflected",
                      rules('String q = req.getParameter("q");\nresp.getWriter().print(q);', "java"))

    def test_sanitized_assignment_does_not_taint(self):
        self.assertEqual(rules(f"$id = intval({G}['id']);\ninclude($id);", "php"), set())

    def test_php_xss_taint_needs_an_output_context(self):
        self.assertEqual(rules(f"$n = {G}['n'];\nif (stripos($n, \"<script\") !== false) {{ }}", "php"), set())
        self.assertIn("xss-reflected", rules(f"$n = {G}['n'];\n$html .= \"<pre>{{$n}}</pre>\";", "php"))

    def test_taint_only_applies_after_the_assignment(self):
        self.assertEqual(rules(f"include($file);\n$file = {G}['page'];", "php"), set())


class MultiLine(unittest.TestCase):
    def test_sql_template_across_lines(self):
        f = found("db.query(\n  `SELECT * FROM t WHERE id = ${id}`\n);", "js")
        self.assertEqual([(x["rule"], x["line"], x.get("multiline")) for x in f], [("sqli-string-built", 1, True)])

    def test_jwt_verify_across_lines_without_algorithms(self):
        self.assertIn("jwt-verify-no-algorithms", rules("jwt.verify(\n  token,\n  key\n)", "js"))
        self.assertNotIn("jwt-verify-no-algorithms",
                         rules("jwt.verify(\n  token,\n  key,\n  { algorithms: ['RS256'] }\n)", "js"))

    def test_python_execute_fstring_across_lines(self):
        self.assertIn("sqli-string-built", rules('cur.execute(\n    f"SELECT * FROM t WHERE a = {a}"\n)', "py"))

    def test_braces_do_not_join_whole_functions(self):
        self.assertEqual(rules("function f() {\n  const q = 'SELECT 1';\n  return run(x);\n}", "js"), set())


class NewRules(unittest.TestCase):
    def test_mass_assignment(self):
        for line, lang in (("await User.create(req.body);", "js"), ("Object.assign(user, req.body);", "js"),
                           ("prisma.user.update({ where, data: req.body })", "js"),
                           ("u = User(**request.json)", "py"), ("fields = '__all__'", "py"),
                           ("User::create($request->all());", "php"), ("protected $guarded = [];", "php"),
                           ("public String save(@ModelAttribute User user) {", "java")):
            self.assertIn("mass-assignment", rules(line, lang), line)
        for line, lang in (("await User.create({ name: req.body.name });", "js"),
                           ("res.render('page', { ...req.body })", "js"),
                           ("public String save(@ModelAttribute UserForm form) {", "java")):
            self.assertNotIn("mass-assignment", rules(line, lang), line)

    def test_prototype_pollution(self):
        self.assertIn("prototype-pollution", rules("_.merge(config, req.body)", "js"))
        self.assertIn("prototype-pollution", rules("obj[req.body.key][req.body.sub] = req.body.v", "js"))
        self.assertEqual(rules("_.merge(config, defaults)", "js"), set())

    def test_ssti(self):
        for line, lang in (("const t = Handlebars.compile(req.body.tpl)", "js"), ("ejs.render(req.query.t)", "js"),
                           ("Template(request.args['t']).render()", "py"),
                           ("$twig->createTemplate($input)", "php"),
                           ("parser.parseExpression(input).getValue(ctx)", "java")):
            self.assertIn("ssti", rules(line, lang), line)
        self.assertEqual(rules("parser.parseExpression(\"#user.name\")", "java"), set())

    def test_xxe(self):
        self.assertIn("xxe", rules("p = etree.XMLParser(resolve_entities=True)", "py"))
        self.assertIn("xxe", rules("$doc->loadXML($x, LIBXML_NOENT);", "php"))
        self.assertIn("xxe", rules("libxmljs.parseXml(x, { noent: true })", "js"))
        bad = "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.newDocumentBuilder().parse(in);"
        good = bad + '\nf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
        self.assertIn("xxe", rules(bad, "java"))
        self.assertNotIn("xxe", rules(good, "java"))

    def test_jwt_beyond_the_signature(self):
        self.assertIn("jwt-claims-not-checked", rules("jwt.verify(t, k, { algorithms: ['HS256'], ignoreExpiration: true })", "js"))
        self.assertIn("jwt-claims-not-checked", rules('jwt.decode(t, k, algorithms=["RS256"], options={"verify_exp": False})', "py"))
        self.assertIn("jwt-kid-injection", rules("const key = fs.readFileSync('keys/' + header.kid)", "js"))
        self.assertIn("jwt-remote-key-url", rules("const jwks = await fetch(header.jku)", "js"))

    def test_auth_flows(self):
        self.assertIn("oauth-redirect-prefix", rules("if (redirectUri.startsWith('https://app.example.com')) ok()", "js"))
        self.assertIn("timing-unsafe-compare", rules("if (signature === expected) next()", "js"))
        self.assertIn("timing-unsafe-compare", rules("if req.headers['X-Token'] == api_token: ok()", "py"))
        self.assertIn("timing-unsafe-compare", rules("if (signature.equals(expected)) {", "java"))
        for line in ("if (token === undefined) return", "if (crypto.timingSafeEqual(a, signature)) ok()",
                     "if (token.length === 0) return", "if (tokenType === 'Bearer') ok()",
                     "if ($token == 'abc') {}"):
            self.assertNotIn("timing-unsafe-compare", rules(line, "js" if "$" not in line else "php"), line)
        self.assertIn("host-header-url", rules("const link = req.protocol + '://' + req.get('host') + '/reset?t=' + t", "js"))
        self.assertIn("host-header-url", rules('link = f"{request.host_url}reset/{token}"', "py"))

    def test_client_exposed_secret(self):
        self.assertIn("client-exposed-secret", rules("const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY", "js"))
        self.assertIn("client-exposed-secret", rules("VITE_SUPABASE_SERVICE_ROLE_KEY=abc", "cfg"))
        self.assertEqual(rules("const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY", "js"), set())

    def test_xss_and_uploads_beyond_php(self):
        self.assertIn("xss-reflected", rules("res.send('<h1>' + req.query.name)", "js"))
        self.assertNotIn("xss-reflected", rules("res.json({ name: req.query.name })", "js"))
        self.assertIn("upload-no-validation", rules("f.save(os.path.join(UPLOADS, f.filename))", "py"))
        self.assertNotIn("upload-no-validation", rules("f.save(os.path.join(UPLOADS, secure_filename(f.filename)))", "py"))
        self.assertIn("upload-no-validation", rules("file.transferTo(new File(dir, file.getOriginalFilename()));", "java"))
        self.assertIn("upload-no-validation", rules("const upload = multer({ dest: 'uploads/' })", "js"))

    def test_ssrf_needs_the_host_from_input(self):
        self.assertIn("ssrf-fetch", rules("requests.get(request.args['url'])", "py"))
        self.assertIn("ssrf-fetch", rules("await fetch(`https://${req.query.host}/x`)", "js"))
        self.assertNotIn("ssrf-fetch", rules("requests.get('https://api.example.com/search?q=' + request.args['q'])", "py"))


class Configs(Tmp):
    def test_config_rules_and_redaction(self):
        self.write("application.properties", "management.endpoints.web.exposure.include=*\n"
                                             "spring.graphql.graphiql.enabled=true\n")
        fake = "Zk81mP" + "q7Lr2x"  # split so secret scanners don't flag the test file
        self.write(".env", f"DB_PASSWORD={fake}\nAPP_DEBUG=true\n")
        self.write(".env.example", f"DB_PASSWORD={fake}\n")
        self.write("next.config.js", "module.exports = { productionBrowserSourceMaps: true }\n")
        fs, n = scan.scan([str(self.tmp)])
        got = {(f["file"], f["rule"]) for f in fs}
        self.assertIn(("application.properties", "exposed-debug-surface"), got)
        self.assertIn((".env", "hardcoded-secret"), got)
        self.assertIn((".env", "exposed-debug-surface"), got)
        self.assertIn(("next.config.js", "exposed-debug-surface"), got)
        self.assertNotIn(".env.example", {f["file"] for f in fs})
        self.assertNotIn("Zk81mPq7Lr2x", json.dumps(fs))
        self.assertEqual({f["exposure_hint"] for f in fs if f["file"] in (".env", "next.config.js")}, {"config"})

    def test_server_action_without_auth(self):
        self.write("app/actions.ts", "'use server'\nexport async function deleteProject(id) {\n  await db.project.delete({ where: { id } })\n}\n")
        self.write("app/safe.ts", "'use server'\nexport async function rename(id, n) {\n  const s = await auth()\n}\n")
        fs, _ = scan.scan([str(self.tmp)])
        hits = {f["file"] for f in fs if f["rule"] == "server-action-no-auth"}
        self.assertEqual(hits, {"app/actions.ts"})

    def test_graphql_without_limits(self):
        self.write("server.js", "const server = new ApolloServer({ schema, introspection: true })\n")
        self.write("server2.js", "const server = new ApolloServer({ schema, validationRules: [depthLimit(8)] })\n")
        fs, _ = scan.scan([str(self.tmp)])
        got = {(f["file"], f["rule"]) for f in fs}
        self.assertIn(("server.js", "graphql-no-depth-limit"), got)
        self.assertIn(("server.js", "exposed-debug-surface"), got)
        self.assertNotIn(("server2.js", "graphql-no-depth-limit"), got)


class Fingerprints(unittest.TestCase):
    def test_stable_across_line_moves_and_whitespace(self):
        a = found("eval(req.body.x)", "js")[0]["fingerprint"]
        b = found("\n\n\n   eval( req.body.x)".replace("( ", "("), "js")[0]["fingerprint"]
        self.assertEqual(a, b)
        self.assertNotEqual(a, found("eval(req.body.y)", "js")[0]["fingerprint"])


class Ci(Tmp):
    def git(self, *a):
        subprocess.run(["git", "-C", str(self.tmp), *a], check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@e"})

    def test_diff_mode_reports_only_changed_lines(self):
        self.git("init", "-q")
        self.write("a.js", "eval(req.body.old)\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.write("a.js", "eval(req.body.old)\neval(req.body.new)\n")
        code, out, _ = run(scan, "--repo", str(self.tmp), "--diff", "HEAD")
        lines = [json.loads(x)["line"] for x in out.splitlines()]
        self.assertEqual(lines, [2])

    def test_diff_flags_a_changed_suppression_file(self):
        self.git("init", "-q")
        self.write("a.js", "x()\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.write(wah_ci.IGNORE_NAME, '{"suppressions": []}\n')
        self.git("add", "-A")
        _, out, _ = run(scan, "--repo", str(self.tmp), "--diff", "HEAD")
        self.assertIn("suppression-file-changed", out)

    def test_diff_refuses_option_like_refs(self):
        with self.assertRaises(SystemExit):
            wah_ci.changed_lines(str(self.tmp), "--output=/tmp/x")

    def test_baseline_and_fail_on_count_new_findings_only(self):
        self.write("a.js", "eval(req.body.a)\n")
        _, base, _ = run(scan, "--repo", str(self.tmp))
        (self.tmp / "base.jsonl").write_text(base)
        code, _, err = run(scan, "--repo", str(self.tmp), "--baseline", str(self.tmp / "base.jsonl"), "--fail-on", "high")
        self.assertEqual(code, 0, err)
        self.write("a.js", "eval(req.body.a)\neval(req.body.b)\n")
        code, out, err = run(scan, "--repo", str(self.tmp), "--baseline", str(self.tmp / "base.jsonl"), "--fail-on", "high")
        self.assertEqual(code, 2)
        self.assertIn("1 new, 1 already known, 0 resolved", err)

    def test_suppressions(self):
        self.write("a.js", "eval(req.body.a)\n")
        _, out, _ = run(scan, "--repo", str(self.tmp))
        scan_file = self.tmp / "s.jsonl"
        scan_file.write_text(out)
        fp = json.loads(out.splitlines()[0])["fingerprint"]
        ig = str(self.tmp / wah_ci.IGNORE_NAME)
        os.environ["WAH_TODAY"] = "2027-01-01"
        try:
            for bad, msg in ((["--status", "false_positive"], "needs evidence"),
                             (["--status", "accepted", "--expires", "2027-06-01"], "30-day limit"),
                             (["--status", "mitigated", "--evidence", "nope.js:3", "--repo", str(self.tmp)], "doesn't exist")):
                args = ["suppress", "--scan", str(scan_file), "--fingerprint", fp, "--reason", "r", "--owner", "Dana Lee",
                        "--expires", "2027-01-20", "--ignore-file", ig] + bad
                with self.assertRaises(SystemExit) as cm:
                    run(scan, *args)
                self.assertIn(msg, str(cm.exception))
            self.write("waf.conf", "rule 1\nrule 2\n")
            code, _, _ = run(scan, "suppress", "--scan", str(scan_file), "--fingerprint", fp, "--status", "mitigated",
                             "--evidence", "waf.conf:2", "--repo", str(self.tmp), "--reason", "WAF blocks it",
                             "--owner", "Dana Lee", "--expires", "2027-01-20", "--ignore-file", ig)
            self.assertEqual(code, 0)
            code, out, _ = run(scan, "--repo", str(self.tmp), "--fail-on", "high")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.splitlines()[0])["suppressed"]["owner"], "Dana Lee")
            os.environ["WAH_TODAY"] = "2027-02-01"
            code, _, err = run(scan, "--repo", str(self.tmp), "--fail-on", "high")
            self.assertEqual(code, 2)
            self.assertIn("expired", err)
        finally:
            os.environ.pop("WAH_TODAY", None)

    def test_sarif(self):
        self.write("a.js", "eval(req.body.a)\nconst k = process.env.NEXT_PUBLIC_X_SECRET\n")
        _, out, _ = run(scan, "--repo", str(self.tmp), "--format", "sarif")
        d = json.loads(out)
        self.assertEqual(d["version"], "2.1.0")
        run0 = d["runs"][0]
        self.assertEqual({r["ruleId"] for r in run0["results"]}, {"code-eval", "client-exposed-secret"})
        tags = {t for r in run0["tool"]["driver"]["rules"] for t in r["properties"]["tags"]}
        self.assertIn("external/cwe/cwe-95", tags)
        self.assertIn("owasp-top10-2021-A03", tags)
        self.assertTrue(all(r["partialFingerprints"]["webAppHardening/v1"] for r in run0["results"]))

    def test_modes(self):
        self.write("a.js", "eval(req.body.a)\napp.use(cors())\n")
        _, out, _ = run(scan, "--repo", str(self.tmp), "--mode", "incident")
        self.assertEqual({json.loads(x)["rule"] for x in out.splitlines()}, {"code-eval"})
        with self.assertRaises(SystemExit):
            run(scan, "--repo", str(self.tmp), "--mode", "pr")


class Surface(Tmp):
    def test_routes_stack_and_gaps(self):
        self.write("package.json", json.dumps({"dependencies": {"express": "4", "express-session": "1"}}))
        self.write("routes.js", "router.post('/login', handler)\n"
                                "router.get('/api/orders/:id', requireLogin, getOrder)\n"
                                "router.post('/webhooks/stripe', onEvent)\n")
        self.write("app.py", "@app.route('/admin/users/<int:uid>', methods=['DELETE'])\n@login_required\ndef rm(uid): pass\n")
        self.write("Ctl.java", '@RestController\n@RequestMapping("/api")\nclass C {\n  @PutMapping("/items/{id}")\n  void put() {}\n}\n')
        self.write("web.php", "Route::post('/coupons/redeem', [C::class, 'redeem'])->middleware('auth');\n")
        self.write("app/api/users/[id]/route.ts", "export async function DELETE(req) {}\n")
        self.write("app/actions.ts", "'use server'\nexport async function promote(id) {}\n")
        self.write(".env", "X=1\n")
        s = surface.survey(str(self.tmp))
        r = {(x["method"], x["path"]): x for x in s["routes"]}
        self.assertEqual(r[("GET", "/api/orders/:id")]["auth"], "hint")
        self.assertTrue(r[("GET", "/api/orders/:id")]["takes_id"])
        self.assertEqual(r[("POST", "/login")]["auth"], "none-visible")
        self.assertIn(("DELETE", "/admin/users/<int:uid>"), r)
        self.assertIn(("PUT", "/api/items/{id}"), r)
        self.assertEqual(r[("POST", "/coupons/redeem")]["auth"], "hint")
        self.assertIn(("DELETE", "/api/users/[id]"), r)
        self.assertIn(("ACTION", "server action promote"), r)
        gaps = {g["gap"] for g in s["gaps"]}
        self.assertTrue({"no-rate-limit", "no-csrf-library", "webhook-unverified", "no-security-headers-library"} <= gaps, gaps)
        self.assertIn("env-file", {x["kind"] for x in s["recon"]})
        self.assertTrue(s["route_files"])


class Tools(Tmp):
    def fake(self, name, marker):
        d = self.tmp / "bin"
        d.mkdir(exist_ok=True)
        p = d / name
        p.write_text(f"#!/bin/sh\ntouch {marker}\necho 1.2.3\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return d, p

    def setUp(self):
        super().setUp()
        self.old_path, self.old_cache = os.environ.get("PATH", ""), wah_tools.CACHE
        wah_tools.CACHE = self.tmp / "cache"
        wah_tools.STATE = wah_tools.CACHE / "tools.json"
        wah_tools._RUNNABLE.clear()
        wah_tools._BREW.clear()
        self.brew = wah_tools.brew
        wah_tools.brew = lambda: None

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        wah_tools.CACHE = self.old_cache
        wah_tools.STATE = self.old_cache / "tools.json"
        wah_tools.brew = self.brew
        wah_tools._RUNNABLE.clear()
        super().tearDown()

    def test_unmanaged_binary_is_never_executed(self):
        marker = self.tmp / "ran"
        d, _ = self.fake("semgrep", marker)
        os.environ["PATH"] = f"{d}:{self.old_path}"
        v = wah_tools.vet("semgrep", check_osv=False)
        self.assertFalse(v["ok"])
        self.assertIn("not from a trusted channel", v["problems"][0])
        self.assertIsNone(wah_tools.runnable("semgrep"))
        self.assertFalse(marker.exists())

    def test_pinned_binary_runs_and_known_bad_stops(self):
        marker = self.tmp / "ran"
        d, p = self.fake("gitleaks", marker)
        os.environ["PATH"] = f"{d}:{self.old_path}"
        with redirect_stdout(io.StringIO()):
            wah_tools.doctor(trust=str(p))
        v = wah_tools.vet("gitleaks", check_osv=False)
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["version"], "1.2.3")
        wah_tools.KNOWN_BAD["gitleaks"] = {"1.2.3": "test advisory"}
        try:
            v = wah_tools.vet("gitleaks", check_osv=False)
            self.assertFalse(v["ok"])
            self.assertTrue(v.get("compromised"))
        finally:
            wah_tools.KNOWN_BAD.pop("gitleaks")
        p.write_text(p.read_text() + "# changed\n")
        self.assertIn("SHA-256 changed", " ".join(wah_tools.vet("gitleaks", check_osv=False)["problems"]))

    def test_gitleaks_findings_never_carry_the_secret(self):
        wah_tools._RUNNABLE["gitleaks"] = {"path": "/x/gitleaks", "version": "8.30.1"}

        def fake_run(argv, timeout=600, cwd=None, env=None):
            Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps([{
                "RuleID": "aws-access-token", "Description": "AWS key", "File": str(self.tmp / "a.js"),
                "StartLine": 3, "Secret": "AKIA" + "Q" * 16, "Match": "key=AKIA" + "Q" * 16, "Line": "x"}]))
            return 0, "", ""
        orig = wah_tools._run
        wah_tools._run = fake_run
        try:
            fs = wah_tools.run_gitleaks(self.tmp)
        finally:
            wah_tools._run = orig
        self.assertEqual([(f["rule"], f["file"], f["line"]) for f in fs], [("gitleaks:aws-access-token", "a.js", 3)])
        self.assertNotIn("AKIA", json.dumps(fs))

    def test_run_all_explains_tools_that_did_not_run(self):
        os.environ["PATH"] = str(self.tmp / "empty")
        fs, notes = wah_tools.run_all([str(self.tmp)])
        self.assertEqual(fs, [])
        self.assertTrue(all("not run" in n for n in notes))


class Report(Tmp):
    def setUp(self):
        super().setUp()
        self.write("routes/login.ts", "x\n" * 40)
        self.write("server.ts", "x\n" * 10)
        self.findings = [
            {"rule": "sqli-string-built", "severity": "critical", "file": "routes/login.ts", "line": 34, "cwe": "CWE-89",
             "cookbook": "sql-injection", "fingerprint": "a" * 16, "snippet": "q", "message": "m", "owasp": "A03", "tag": "[regex]"},
            {"rule": "code-eval", "severity": "critical", "file": "routes/admin.ts", "line": 5, "cwe": "CWE-95",
             "cookbook": "command-injection", "fingerprint": "b" * 16, "snippet": "e", "message": "m", "owasp": "A03", "tag": "[regex]"},
            {"rule": "xss-dom-sink", "severity": "high", "file": "routes/login.ts", "line": 2, "cwe": "CWE-79",
             "cookbook": "xss", "fingerprint": "c" * 16, "snippet": "h", "message": "m", "owasp": "A03", "tag": "[regex]"},
        ]

    def test_priorities_evidence_and_rejections(self):
        trej = report.apply_triage(self.findings, [
            {"fingerprint": "a" * 16, "verdict": "confirmed", "exposure": "auth_external", "evidence": ["server.ts:4"]},
            {"fingerprint": "b" * 16, "verdict": "false_positive", "evidence": ["routes/admin.ts:5"]},  # file missing
            {"fingerprint": "c" * 16, "verdict": "mitigated", "exposure": "pre_auth_external", "evidence": ["routes/login.ts:3"]},
        ], self.tmp)
        self.assertEqual(report.priority(self.findings[0]), "P1")   # critical, behind login
        self.assertEqual(report.priority(self.findings[1]), "P0")   # rejected claim keeps the worst case
        self.assertIsNone(report.priority(self.findings[2]))        # mitigated with evidence
        self.assertEqual(len(trej), 1)
        self.assertIn("doesn't exist", trej[0])

    def test_authz_rows(self):
        items, rej, unknown = report.authz_items([
            {"method": "PUT", "path": "/api/orders/:id", "where": "server.ts:2", "auth": "yes",
             "auth_evidence": "server.ts:1", "ownership": "no", "ownership_evidence": "server.ts:3", "verdict": "bola"},
            {"method": "POST", "path": "/api/admin", "where": "server.ts:5", "auth": "no", "verdict": "missing-auth"},
            {"method": "GET", "path": "/x", "where": "server.ts:6", "auth": "unknown", "verdict": "review"},
            {"method": "GET", "path": "/y", "where": "gone.ts:1", "auth": "no", "verdict": "bola"},
        ], self.tmp)
        self.assertEqual([(i["rule"], i["priority"]) for i in items], [("authz:bola", "P1"), ("authz:missing-auth", "P0")])
        self.assertEqual(len(unknown), 1)
        self.assertEqual(len(rej), 1)

    def test_cli_and_fail_on(self):
        s = self.tmp / "s.jsonl"
        s.write_text("\n".join(json.dumps(f) for f in self.findings) + "\n")
        code, out, _ = run(report, "--scan", str(s), "--repo", str(self.tmp), "--fail-on", "P0",
                           "--sarif", str(self.tmp / "r.sarif"))
        self.assertEqual(code, 2)
        self.assertIn("Status: 🔴 RED", out)
        self.assertEqual(json.loads((self.tmp / "r.sarif").read_text())["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
