"""0.7.0 review lane: exact edits a person approves one at a time (autonomy human, draft deterministic) with a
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
import scan  # noqa: E402
import wah_rules as R  # noqa: E402

API = '''import requests, yaml
from flask import Flask, request
app = Flask(__name__)


@app.route("/x")
def x():
    r = requests.get("https://partner.example.com/data", verify=False)
    cfg = yaml.load(request.data)
    return r.text + str(cfg)
'''
SERVER = '''const express = require("express");
const https = require("https");
const app = express();
const agent = new https.Agent({ rejectUnauthorized: false });
app.get("/login", (req, res) => {
  res.cookie("sid", "x", { httpOnly: false, secure: true });
  res.send("ok");
});
app.listen(3000);
'''
GO = 'package main\n\nimport "crypto/tls"\n\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n'


def write(files) -> Path:
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def check(d):
    return scan.scan([str(d)])[0]


class ReviewLane(unittest.TestCase):
    def setUp(self):
        self.d = write({"api.py": API, "server.js": SERVER, "tls.go": GO})
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.fs = check(self.d)

    def test_each_instance_gets_an_exact_edit_a_person_approves(self):
        got = sorted((f["rule"], f["file"]) for f in self.fs if f.get("review_risk"))
        self.assertEqual(got, [("cookie-insecure", "server.js"), ("insecure-deserialization", "api.py"),
                               ("tls-verify-off", "api.py"), ("tls-verify-off", "server.js"),
                               ("tls-verify-off", "tls.go")])
        for f in self.fs:
            if f.get("review_risk"):
                self.assertEqual((f["autonomy"], f["draft"]), ("human", "deterministic"))
                self.assertIn(f["review_risk"], R.REVIEW_RISK.values())

    def test_the_edits_close_their_findings_and_open_nothing(self):
        for x in sorted((f["fix"] for f in self.fs if f.get("review_risk")), key=lambda x: (x["file"], -x["line"])):
            p = self.d / x["file"]
            lines = p.read_text().splitlines(keepends=True)
            i = x["line"] - 1
            self.assertEqual(hashlib.sha256(lines[i].rstrip("\n").encode()).hexdigest(), x["old_sha256"])
            lines[i] = x["new"] + "\n"
            p.write_text("".join(lines))
        self.assertEqual(check(self.d), [])
        self.assertIn("yaml.safe_load(request.data)", (self.d / "api.py").read_text())

    def test_what_gets_no_edit(self):
        for code in ("import yaml\ncfg = yaml.load(open('c.yml'), Loader=yaml.FullLoader)\n",  # a Loader to remove
                     "import requests\nr = requests.get(u, verify=False)  # self-signed lab box\n"):  # repo prose
            f = [x for x in check(write({"a.py": code})) if x["rule"] in ("insecure-deserialization", "tls-verify-off")]
            self.assertEqual(len(f), 1, code)
            self.assertNotIn("fix", f[0], code)
            self.assertEqual(f[0]["autonomy"], "human")

    def test_a_go_config_that_already_verifies_is_not_a_finding(self):
        good = 'package main\n\nimport "crypto/tls"\n\nvar cfg = &tls.Config{InsecureSkipVerify: false}\n'
        self.assertEqual(check(write({"tls.go": good})), [])


if __name__ == "__main__":
    unittest.main()
