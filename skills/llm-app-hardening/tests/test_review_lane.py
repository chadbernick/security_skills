"""0.9.0 review lane: exact edits a person approves one at a time (autonomy human, draft deterministic) with a
review_risk sentence. Each edit must close its finding on rescan and open nothing. Inputs are written to a
temporary directory at run time."""
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import lah_rules as R  # noqa: E402
import scan  # noqa: E402

AGENT = '''import requests, torch, numpy as np
from openai import OpenAI
from transformers import AutoModel
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from urllib.parse import urlparse
from langchain.agents import AgentExecutor
client = OpenAI(base_url="http://llm.example.com/v1")
m = AutoModel.from_pretrained("org/model", trust_remote_code=True)
ck = torch.load("/srv/ck.pt", weights_only=False)
arr = np.load("/srv/emb.npy", allow_pickle=True)
mcp = FastMCP("x", transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
ex = AgentExecutor(agent=a, tools=t, max_iterations=None)
ALLOWED_HOSTS = {"api.example.com"}


@mcp.tool()
def fetch_page(url: str) -> str:
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("no")
    return requests.get(url, timeout=5).text


mcp.run(transport="streamable-http")
'''
MCP_JSON = '{\n  "mcpServers": {\n    "kb": {\n      "url": "http://kb.example.com/mcp"\n    }\n  }\n}\n'
REVIEWED = {"model-endpoint-cleartext", "model-remote-code", "model-unsafe-load", "mcp-localhost-rebinding",
            "agent-loop-unbounded", "ssrf-redirect-follow", "mcp-remote-cleartext"}


def write(files) -> Path:
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def check(d):
    return scan.check(scan.collect(str(d)))


class ReviewLane(unittest.TestCase):
    def setUp(self):
        self.d = write({"agent.py": AGENT, ".cursor/mcp.json": MCP_JSON})
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.fs = check(self.d)

    def test_each_rule_gets_an_exact_edit_a_person_approves(self):
        got = {f["rule"] for f in self.fs if f.get("draft") == "deterministic" and f["autonomy"] == "human"}
        self.assertEqual(got, REVIEWED)
        for f in self.fs:
            if f["rule"] in REVIEWED:
                self.assertIn(f["review_risk"], R.REVIEW_RISK.values())
                self.assertNotIn("_review", f["fix"])

    def test_the_edits_close_their_findings_and_open_nothing(self):
        fixes = sorted((f["fix"] for f in self.fs if f.get("review_risk")), key=lambda x: (x["file"], -x["line"]))
        for x in fixes:
            p = self.d / x["file"]
            lines = p.read_text().splitlines(keepends=True)
            i = x["line"] - 1
            self.assertEqual(hashlib.sha256(lines[i].rstrip("\n").encode()).hexdigest(), x["old_sha256"])
            lines[i] = x["new"] + "\n"
            p.write_text("".join(lines))
        before = {(f["rule"], f["file"]) for f in self.fs}
        after = {(f["rule"], f["file"]) for f in check(self.d)}
        self.assertFalse(after & {(r, fl) for r, fl in before if r in REVIEWED})
        self.assertLessEqual(after, before)
        text = (self.d / "agent.py").read_text()
        for s in ("trust_remote_code=False", "weights_only=True", "allow_pickle=False", "max_iterations=20",
                  "enable_dns_rebinding_protection=True", "allow_redirects=False", "https://llm.example.com"):
            self.assertIn(s, text)

    def test_ambiguous_or_multi_line_instances_get_no_edit(self):
        fs = check(write({"a.py": "from transformers import AutoModel\nfrom openai import OpenAI\n"
                                  "m = AutoModel.from_pretrained(\n    'org/m',\n    trust_remote_code=True)\n"
                                  "import requests\n"}))
        f = next(x for x in fs if x["rule"] == "model-remote-code")
        self.assertEqual((f["autonomy"], f["draft"]), ("human", "agent"))
        self.assertNotIn("fix", f)

    def test_the_auto_safe_torch_fix_stays_agent(self):
        fs = check(write({"a.py": "import torch\nfrom openai import OpenAI\nh = torch.load('/a.pt')\n"}))
        f = next(x for x in fs if x["rule"] == "model-unsafe-load")
        self.assertEqual((f["autonomy"], f["draft"]), ("agent", "deterministic"))
        self.assertNotIn("review_risk", f)


if __name__ == "__main__":
    unittest.main()
