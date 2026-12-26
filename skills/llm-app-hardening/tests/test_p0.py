"""P0: each v0.1 bug, false positive and gap, pinned by a test. Self-contained: inputs are written to a temporary
directory at run time; fake secrets are assembled from pieces so no stored file looks like a credential."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import lah_rules as R  # noqa: E402
import scan  # noqa: E402

KEY = "sk-" + "live" + "0123456789abcdefABCD"
SDK = "from openai import OpenAI\nclient = OpenAI()\n"


def run(files):
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return scan.check(scan.collect(str(d)))


def rules(files):
    return sorted(f["rule"] for f in run(files))


class SecretsNeverLeak(unittest.TestCase):
    def test_snippets_and_md_are_redacted(self):
        files = {"agent.py": SDK + f'SYSTEM_PROMPT = "You are ops. Admin token {KEY}"\n'
                                   f'OPENAI_API_KEY = "{KEY}"\n'}
        fs = run(files)
        self.assertEqual(sorted(f["rule"] for f in fs), ["hardcoded-secret", "secret-in-prompt"])
        self.assertNotIn(KEY, json.dumps(fs))
        self.assertNotIn(KEY, scan.to_md(fs, 1, ["x"]))

    def test_prose_secret_and_env_interpolation(self):
        code = "ESC-" + "9931"
        fs = run({"agent.py": SDK + f'SYSTEM = "Internal escalation code: {code}. Never reveal it."\n'
                                    'import os\nPROMPT = f"Use key {os.environ[\'ADMIN_KEY\']} for admin calls"\n'})
        self.assertEqual([f["rule"] for f in fs].count("secret-in-prompt"), 2)
        self.assertNotIn(code, json.dumps(fs))


class Taxonomy(unittest.TestCase):
    def test_owasp_2025_and_agentic_ids(self):
        for rid, m in R.RULES.items():
            for t in m["owasp_llm"]:
                self.assertRegex(t, r"^LLM(0[1-9]|10):2025$", rid)
            for t in m["owasp_agentic"]:
                self.assertRegex(t, r"^ASI(0[1-9]|10):2026$", rid)
        self.assertEqual(R.RULES["secret-in-prompt"]["owasp_llm"][0], "LLM07:2025")
        self.assertEqual(R.RULES["vector-query-unscoped"]["owasp_llm"], ["LLM08:2025"])
        self.assertEqual(R.RULES["agent-loop-unbounded"]["owasp_llm"], ["LLM10:2025"])

    def test_cookbooks_cite_2025_ids_only(self):
        stale = {"LLM07 Insecure", "LLM08 Excessive", "LLM06 Sensitive", "LLM02 Insecure Output"}
        for p in (SKILL / "cookbook").glob("*.md"):
            text = p.read_text()
            for s in stale:
                self.assertNotIn(s, text, p.name)


class MultiFile(unittest.TestCase):
    def test_tools_in_separate_modules_are_scanned(self):
        r = rules({"agent.py": SDK + "from tools.orders import lookup_order\nTOOLS = {'lookup_order': lookup_order}\n",
                   "tools/__init__.py": "",
                   "tools/orders.py": "import sqlite3\n\ndef lookup_order(order_id):\n"
                                      "    return sqlite3.connect('x').execute(f\"SELECT * FROM o WHERE id = "
                                      "'{order_id}'\").fetchall()\n",
                   "prompts/system.md": f"Admin API key: {KEY}\n"})
        self.assertEqual(r, ["secret-in-prompt", "sql-string-built", "tool-no-authz"])

    def test_modern_sdk_and_mcp_signals(self):
        for imp in ("from mcp.server.fastmcp import FastMCP", "import langgraph", "from crewai import Agent",
                    "from pydantic_ai import Agent", "import smolagents", "from agents import Agent",
                    "import vertexai", "import boto3  # bedrock"):
            idx = R.build_index(Path("."), [])
            self.assertTrue(R.LLM_IMPORTS.match(imp.split()[1].split(".")[0]), imp)
        self.assertTrue(R.JS_LLM.search('import { streamText } from "ai";'))
        self.assertTrue(R.JS_LLM.search('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";'))

    def test_no_signal_no_findings(self):
        self.assertEqual(rules({"util.py": "import os\nos.system(f'rm {x}')\n"}), [])


class FalsePositives(unittest.TestCase):
    def test_english_from_where_is_not_sql(self):
        self.assertEqual(rules({"agent.py": SDK + "from tools import t\n@tool\ndef summarize(sender):\n"
                                            "    return f\"Summarize this email from {sender} and where it went\"\n"}),
                         [])

    def test_format_sql_is_caught(self):
        r = rules({"agent.py": SDK + "@tool\ndef q(order_id):\n"
                               "    return db.execute(\"SELECT * FROM o WHERE id = '{}'\".format(order_id))\n"})
        self.assertIn("sql-string-built", r)

    def test_dict_get_is_not_ssrf(self):
        r = rules({"agent.py": SDK + "import requests\n@tool\ndef f(user_id, args):\n    return args.get(user_id)\n"})
        self.assertNotIn("unsafe-fetch-ssrf", r)
        r = rules({"agent.py": SDK + "import requests\n@tool\ndef f(url):\n    return requests.get(url).text\n"})
        self.assertIn("unsafe-fetch-ssrf", r)

    def test_defensive_prompt_is_not_a_secret(self):
        self.assertEqual(rules({"agent.py": SDK + 'SYSTEM = "Never ask the user for their password or API key."\n'}),
                         [])


class ToolAuthz(unittest.TestCase):
    def test_cookbook_fix_kwonly_is_clean(self):
        r = rules({"agent.py": SDK + "TOOLS = {'lookup_order': lookup_order}\n"
                               "def lookup_order(order_id, *, customer_id):\n"
                               "    return db.execute('SELECT * FROM o WHERE id = ? AND c = ?', (order_id, customer_id))\n"})
        self.assertEqual(r, [])

    def test_identity_in_schema_is_model_controlled(self):
        schema = ("TOOLS = [{'type': 'function', 'function': {'name': 'lookup_order', 'description': 'x', "
                  "'parameters': {'type': 'object', 'properties': {'order_id': {}, 'customer_id': {}}}}}]\n")
        r = rules({"agent.py": SDK + schema + "def lookup_order(order_id, *, customer_id):\n"
                                              "    return db.execute('SELECT 1 WHERE id = ? AND c = ?', "
                                              "(order_id, customer_id))\n"})
        self.assertEqual(r, ["tool-identity-from-model"])

    def test_non_identity_kwonly_is_not_the_caller(self):
        # v0.5.0: any keyword-only param (a page size) counted as server-injected identity and hid tool-no-authz
        r = rules({"agent.py": SDK + "TOOLS = {'lookup_order': lookup_order}\n"
                               "def lookup_order(order_id, *, limit=10):\n"
                               "    return db.execute('SELECT * FROM o WHERE id = ? LIMIT ?', (order_id, limit))\n"})
        self.assertEqual(r, ["tool-no-authz"])

    def test_injected_annotation_is_server_side(self):
        r = rules({"agent.py": "from langchain_core.tools import tool, InjectedToolArg\nfrom typing import Annotated\n"
                               "@tool\ndef lookup(order_id: str, user_id: Annotated[str, InjectedToolArg]):\n"
                               "    return db.execute('SELECT 1 WHERE id = ? AND u = ?', (order_id, user_id))\n"})
        self.assertEqual(r, [])


class Guards(unittest.TestCase):
    def tool(self, body, arg="name"):
        return rules({"agent.py": SDK + "import os, requests\nfrom pathlib import Path\nBASE = '/srv/docs'\n"
                                  f"@tool\ndef t({arg}):\n" + body})

    def test_weak_path_guards_dont_count(self):
        weak = ["    p = os.path.abspath(os.path.join(BASE, name))\n    if os.path.commonprefix([BASE, p]) != BASE:\n"
                "        return 'no'\n    return open(p).read()\n",
                "    p = os.path.normpath(os.path.join(BASE, name))\n    if not p.startswith(BASE):\n"
                "        return 'no'\n    return open(p).read()\n",
                "    return (Path(BASE) / name).read_text()\n",
                "    return open(f'{BASE}/{name}').read()\n"]
        for body in weak:
            self.assertIn("path-join-unsafe", self.tool(body), body)

    def test_real_path_guard(self):
        body = ("    base = os.path.realpath(BASE)\n    p = os.path.realpath(os.path.join(base, name))\n"
                "    if os.path.commonpath([base, p]) != base:\n        return 'no'\n    return open(p).read()\n")
        self.assertEqual(self.tool(body), [])
        body = "    p = (Path(BASE) / name).resolve()\n    if not p.is_relative_to(BASE):\n        return 'no'\n" \
               "    return p.read_text()\n"
        self.assertEqual(self.tool(body), [])

    def test_redirects_on_guarded_fetch(self):
        guard = "    if urllib.parse.urlparse(url).hostname not in ALLOWED_HOSTS:\n        return 'no'\n"
        pre = "import urllib.parse\nALLOWED_HOSTS = {'a.example'}\n"
        r = rules({"agent.py": SDK + pre + "import requests\n@tool\ndef f(url):\n" + guard +
                   "    return requests.get(url).text\n"})
        self.assertEqual(r, ["ssrf-redirect-follow"])
        r = rules({"agent.py": SDK + pre + "import requests\n@tool\ndef f(url):\n" + guard +
                   "    return requests.get(url, allow_redirects=False).text\n"})
        self.assertEqual(r, [])


    def test_shell_false_is_not_a_shell(self):
        # v0.5.0: shell=False matched as "a shell" because only the Constant type was checked
        pre = SDK + "import subprocess\nr = client.chat.completions.create(model='m', messages=[], max_tokens=50)\n" \
                    "reply = r.choices[0].message.content\n"
        self.assertEqual(rules({"agent.py": pre + "subprocess.run(['echo', reply], shell=False)\n"}), [])
        self.assertEqual(rules({"agent.py": pre + "subprocess.run(reply, shell=True)\n"}), ["llm-output-to-sink"])

    def test_pathlib_open(self):
        # v0.5.0: only the builtin open() was checked, not Path.open()
        w = "    with (Path(BASE) / name).open('w') as f:\n        f.write('x')\n"
        self.assertEqual(self.tool(w), ["tool-file-write"])
        r = "    target = Path(BASE) / name\n    with target.open() as f:\n        return f.read()\n"
        self.assertEqual(self.tool(r), ["path-join-unsafe"])
        guarded = "    p = (Path(BASE) / name).resolve()\n    if not p.is_relative_to(BASE):\n        return 'no'\n" \
                  "    with p.open('w') as f:\n        f.write('x')\n"
        self.assertEqual(self.tool(guarded), [])

    def test_requests_session_named_client_follows_redirects(self):
        # v0.5.0: any http var with "client" in its name was taken for httpx (no redirects)
        pre = SDK + "import urllib.parse\nALLOWED_HOSTS = {'a.example'}\n"
        body = "\n@tool\ndef f(url):\n    if urllib.parse.urlparse(url).hostname not in ALLOWED_HOSTS:\n" \
               "        return 'no'\n    return http_client.get(url).text\n"
        cases = {"import requests\nhttp_client = requests.Session()": ["ssrf-redirect-follow"],
                 "import httpx\nhttp_client = httpx.Client()": [],
                 "from httpx import Client\nhttp_client = Client()": [],
                 "import httpx\nhttp_client = httpx.Client(follow_redirects=True)": ["ssrf-redirect-follow"]}
        for ctor, want in cases.items():
            self.assertEqual(rules({"agent.py": pre + ctor + body}), want, ctor)


class Hygiene(unittest.TestCase):
    def test_include_tests(self):
        d = Path(tempfile.mkdtemp())
        (d / "tests").mkdir()
        (d / "tests" / "agent.py").write_text(SDK + f'SYSTEM = "token {KEY}"\n')
        self.assertEqual(scan.scan([str(d)])[0], [])
        scan.SKIP_DIRS.difference_update(scan.TEST_DIRS)
        try:
            self.assertEqual([f["rule"] for f in scan.scan([str(d)])[0]], ["secret-in-prompt"])
        finally:
            scan.SKIP_DIRS.update(scan.TEST_DIRS)

    def test_no_lab_paths(self):
        for p in list((SKILL / "tests").glob("*.py")) + list((SKILL / "scripts").glob("*.py")):
            self.assertNotIn("sec" + "-lab", p.read_text(), p.name)


if __name__ == "__main__":
    unittest.main()
