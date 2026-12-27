"""0.8.0 review lane: exact edits a person approves one at a time (autonomy human, draft deterministic) with a
review_risk sentence: read_only / readOnlyRootFilesystem, and cap_drop: [ALL] on a service that may run as root.
Inputs are written to a temporary directory at run time."""
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import ch_fix as FX  # noqa: E402
import scan  # noqa: E402

D = "@sha256:" + "ab" * 32
COMPOSE = (f'services:\n  web:\n    image: nginx:1.27{D}\n    user: "10001"\n    security_opt: ["no-new-privileges:true"]\n'
           f'    cap_drop: [ALL]\n  db:\n    image: postgres:16{D}\n    security_opt: ["no-new-privileges:true"]\n'
           '    read_only: false\n')
DEPLOY = ('apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: shop\nspec:\n  template:\n'
          '    spec:\n      containers:\n        - name: api\n          image: ghcr.io/acme/api' + D + '\n'
          '          securityContext:\n            allowPrivilegeEscalation: false\n            runAsNonRoot: true\n'
          '            capabilities:\n              drop: [ALL]\n            seccompProfile:\n'
          '              type: RuntimeDefault\n')
REVIEWED = {("cap-drop-missing", "compose:db"), ("writable-rootfs", "compose:db"), ("writable-rootfs", "compose:web"),
            ("writable-rootfs", "Deployment/shop/api")}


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
        self.d = write({"compose.yaml": COMPOSE, "deploy.yaml": DEPLOY})
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.fs = check(self.d)

    def test_each_target_gets_an_exact_edit_a_person_approves(self):
        got = {(f["rule"], f["workload"]) for f in self.fs if f.get("review_risk")}
        self.assertEqual(got, REVIEWED)
        for f in self.fs:
            if f.get("review_risk"):
                self.assertEqual((f["autonomy"], f["draft"]), ("human", "deterministic"))

    def test_the_edits_close_exactly_their_findings(self):
        before = {(f["rule"], f["workload"]) for f in self.fs}
        for x in sorted((f["fix"] for f in self.fs if f.get("review_risk")), key=lambda x: (x["file"], -x["line"])):
            p = self.d / x["file"]
            lines = p.read_text().split("\n")
            self.assertEqual(hashlib.sha256(lines[x["line"] - 1].encode()).hexdigest(), x["old_sha256"])
            lines[x["line"] - 1] = x["new"]
            p.write_text("\n".join(lines))
        after = {(f["rule"], f["workload"]) for f in check(self.d)}
        self.assertEqual(after, before - REVIEWED)
        self.assertIn("    read_only: true\n", (self.d / "compose.yaml").read_text())
        self.assertIn("readOnlyRootFilesystem: true", (self.d / "deploy.yaml").read_text())

    def test_what_gets_no_edit(self):
        fs = check(write({"compose.yaml": f"services:\n  app:\n    image: x:1{D}\n    cap_add: [NET_ADMIN]\n"
                                          "    read_only: ${{RO:-false}}\n"}))
        for rule in ("cap-drop-missing", "writable-rootfs"):
            f = next(x for x in fs if x["rule"] == rule)
            self.assertNotIn("review_risk", f, rule)  # cap_add would become the whole list; a variable isn't false

    def test_auto_safe_fixes_are_unchanged(self):
        fs = check(write({"compose.yaml": f'services:\n  web:\n    image: nginx:1.27{D}\n    user: "10001"\n'}))
        self.assertEqual({f["rule"] for f in fs if f["autonomy"] == "agent"},
                         {"no-new-privileges-missing", "cap-drop-missing"})
        self.assertIn(FX.ROFS_RISK, {f.get("review_risk") for f in fs})


if __name__ == "__main__":
    unittest.main()
