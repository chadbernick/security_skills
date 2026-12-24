"""P0: the v0.1 bypasses, false positives and parser gaps, each pinned by a test. Self-contained: every input
is written to a temporary directory at run time, and fake secrets are assembled from pieces so no stored file
looks like a real credential."""
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import ch_rules as R  # noqa: E402
import ch_yaml as Y  # noqa: E402
import scan  # noqa: E402

DIGEST = "sha256:" + "ab" * 32
FAKE_KEY = "sk-" + "live" + "0123456789abcdefghij"   # split so secret scanners don't flag this file
FAKE_PW = "s3cr3t-" + "real-value-here"


def run(files: dict[str, str]) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        findings, _, _ = scan.scan([d])
        return findings


def rules(files) -> list[str]:
    return sorted(f["rule"] for f in run(files))


HARD = ("    user: \"10001\"\n    read_only: true\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n"
        "    mem_limit: 256m\n    pids_limit: 200\n")


def compose(extra: str, image=f"app:1.2.3@{DIGEST}") -> dict:
    return {"compose.yaml": f"services:\n  a:\n    image: {image}\n{HARD}{extra}"}


class Bypasses(unittest.TestCase):
    def test_cap_prefix_does_not_evade(self):
        self.assertIn("dangerous-capability", rules(compose("    cap_add: [CAP_SYS_ADMIN]\n")))
        self.assertIn("dangerous-capability", rules(compose("    cap_add: [cap_sys_ptrace]\n")))
        # defaults restored after cap_drop: [ALL] aren't an escalation
        self.assertNotIn("dangerous-capability", rules(compose("    cap_add: [CHOWN, DAC_OVERRIDE, SETUID, SETGID]\n")))

    def test_no_new_privileges_false_is_not_hardened(self):
        r = rules({"compose.yaml": f"services:\n  a:\n    image: app:1@{DIGEST}\n    user: \"1\"\n    read_only: true\n"
                                   "    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:false\"]\n"
                                   "    mem_limit: 1g\n    pids_limit: 10\n"})
        self.assertEqual(r, ["no-new-privileges-missing"])

    def test_no_new_privileges_forms_accepted(self):
        for form in ('"no-new-privileges:true"', '"no-new-privileges=true"', "no-new-privileges"):
            r = rules({"compose.yaml": f"services:\n  a:\n    image: app:1@{DIGEST}\n    user: \"1\"\n"
                                       f"    read_only: true\n    cap_drop: [ALL]\n    security_opt: [{form}]\n"
                                       "    mem_limit: 1g\n    pids_limit: 10\n"})
            self.assertEqual(r, [], form)

    def test_compose_image_and_user_checked(self):
        r = rules({"compose.yaml": "services:\n  a:\n    image: nginx:latest\n    user: root\n    read_only: true\n"
                                   "    cap_drop: [ALL]\n    security_opt: [no-new-privileges]\n    mem_limit: 1g\n"
                                   "    pids_limit: 10\n"})
        self.assertEqual(r, ["image-unpinned", "runs-as-root"])
        for u in ('"0"', '"0:0"', "root:root", '"0:1000"'):
            self.assertIn("runs-as-root", rules(compose(f"    user: {u}\n").copy() | {
                "compose.yaml": f"services:\n  a:\n    image: x:1@{DIGEST}\n    user: {u}\n    read_only: true\n"}))


class CookbookConsistency(unittest.TestCase):
    """The cookbooks' own hardened snippets must pass the rules they teach."""

    def test_flow_mapping_merge_from_privileges_cookbook(self):
        text = (SKILL / "cookbook" / "privileges.md").read_text()
        blocks = [b for b in re.findall(r"```yaml\n(.*?)```", text, re.S) if "<<: *hardening" in b]
        self.assertTrue(blocks, "privileges.md lost its x-hardening example")
        doc = Y.load(blocks[0])
        app = doc["services"]["app"]
        self.assertEqual(app["cap_drop"], ["ALL"])
        self.assertEqual(app["security_opt"], ["no-new-privileges:true"])
        r = rules({"compose.yaml": blocks[0]})
        self.assertNotIn("no-new-privileges-missing", r)
        self.assertNotIn("cap-drop-missing", r)

    def test_secrets_cookbook_file_pattern_is_clean(self):
        r = rules(compose("    environment:\n      DB_PASSWORD_FILE: /run/secrets/db_password\n"
                          "    secrets: [db_password]\nsecrets:\n  db_password:\n    file: ./secrets/db_password\n"))
        self.assertNotIn("secret-in-env", r)


class Parser(unittest.TestCase):
    def test_k8s_list_at_key_indent_and_multidoc(self):
        docs = Y.load_all("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: a\n    image: x\n---\n"
                          "apiVersion: v1\nkind: Service\n...\n")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["spec"]["containers"][0]["image"], "x")
        self.assertEqual(docs[0]["spec"]["containers"][0].lc["image"], 6)

    def test_multiline_flow_and_alias_in_flow(self):
        d = Y.load("b: &b {x: 1}\nl: [\n  a,\n  *b,  # c\n  'q, r'\n]\nm: { <<: [*b], y: 2 }\n")
        self.assertEqual(d["l"], ["a", {"x": 1}, "q, r"])
        self.assertEqual(d["m"], {"y": 2, "x": 1})

    def test_block_scalars(self):
        d = Y.load("a: |\n  line1\n  # not a comment\nb: >-\n  one\n  two\nc: x\n")
        self.assertEqual(d["a"], "line1\n# not a comment\n")
        self.assertEqual(d["b"], "one two")
        self.assertEqual(d["c"], "x")

    def test_explicit_key_beats_merge_regardless_of_order(self):
        d = Y.load("x: &x {read_only: false}\ns:\n  read_only: true\n  <<: *x\n")
        self.assertIs(d["s"]["read_only"], True)

    def test_quotes_comments_tags(self):
        d = Y.load("a: \"x # y\"  # z\nb: 'it''s'\nc: !!str 123\nd: http://h/#f\n")
        self.assertEqual(d, {"a": "x # y", "b": "it's", "c": "123", "d": "http://h/#f"})

    def test_short_volume_stays_scalar(self):
        d = Y.load("services:\n  w:\n    volumes:\n      - /a/docker.sock:/b:ro\n")
        self.assertEqual(d["services"]["w"]["volumes"], ["/a/docker.sock:/b:ro"])


class Dockerfile(unittest.TestCase):
    def test_platform_scratch_and_stage_refs_not_unpinned(self):
        r = rules({"Dockerfile": "FROM --platform=linux/amd64 golang:1.22 AS builder\nRUN go build\n"
                                 "FROM builder AS test\nRUN go test\nFROM scratch\nCOPY --from=builder /a /a\n"
                                 "USER 10001\n"})
        self.assertEqual(r, [])

    def test_root_user_forms(self):
        for u in ("root:root", "0:1000", "root:app", "0"):
            self.assertIn("runs-as-root", rules({"Dockerfile": f"FROM python:3.12\nUSER {u}\n"}), u)
        self.assertNotIn("runs-as-root", rules({"Dockerfile": "FROM python:3.12\nUSER app:root\n"}))

    def test_nonroot_bases_and_inherited_user(self):
        for base in ("gcr.io/distroless/static-debian12:nonroot", "gcr.io/distroless/python3:debug-nonroot",
                     "cgr.dev/chainguard/static:latest@" + DIGEST):
            self.assertNotIn("runs-as-root", rules({"Dockerfile": f"FROM {base}\nCOPY a /a\n"}), base)
        self.assertNotIn("runs-as-root", rules({"Dockerfile": "FROM python:3.12 AS base\nUSER 10001\n"
                                                              "FROM base\nCOPY a /a\n"}))
        self.assertIn("runs-as-root", rules({"Dockerfile": "FROM cgr.dev/chainguard/python:latest-dev\n"}))

    def test_comment_inside_run_does_not_hide_pipe(self):
        r = rules({"Dockerfile": "FROM python:3.12\nRUN apt-get update && \\\n    # fetch installer\n\n"
                                 "    curl -fsSL https://x.example/i.sh | bash\nUSER 1\n"})
        self.assertEqual(r, ["pipe-to-shell"])

    def test_pipe_variants(self):
        for cmd in ("curl -s https://x | /bin/sh", "wget -qO- https://x | sudo -E bash -", "curl https://x | python3",
                    'sh -c "$(curl -fsSL https://x)"', "bash <(curl -s https://x)", "curl x | dash"):
            self.assertIn("pipe-to-shell", rules({"Dockerfile": f"FROM python:3.12\nRUN {cmd}\nUSER 1\n"}), cmd)
        self.assertNotIn("pipe-to-shell", rules({"Dockerfile": "FROM python:3.12\nRUN curl -o /t x && "
                                                               "sha256sum -c s && sh /t\nUSER 1\n"}))

    def test_heredoc_is_read(self):
        r = rules({"Dockerfile": "FROM python:3.12\nRUN <<EOF\nset -e\ncurl -s https://x | sh\nEOF\nUSER 1\n"})
        self.assertIn("pipe-to-shell", r)

    def test_add_url_credentials_redacted(self):
        fs = run({"Dockerfile": "FROM python:3.12\nADD https://bob:" + "hunter2tok" + "@example.com/x.tgz /x\nUSER 1\n"})
        blob = json.dumps(fs)
        self.assertNotIn("hunter2tok", blob)
        self.assertIn("add-remote-url", blob)

    def test_secret_names_and_placeholders(self):
        df = ("FROM python:3.12\nENV AUTH_PROVIDER=okta AUTH_ENABLED=true AUTH_URL=https://id.example.com\n"
              "ENV DB_PASSWORD_FILE=/run/secrets/db SECRET_KEY_PATH=/etc/k API_TOKEN=${API_TOKEN}\n"
              "ENV STRIPE=" + "sk_live_" + "abcdefghijklmnop1234 attestation_secret=" + FAKE_PW + "\nUSER 1\n")
        fs = [f for f in run({"Dockerfile": df}) if f["rule"] == "secret-in-image"]
        self.assertEqual(sorted(f["subject"] for f in fs), ["STRIPE", "attestation_secret"])
        self.assertNotIn("abcdefghijklmnop1234", json.dumps(fs))

    def test_new_dockerfile_rules(self):
        df = ("FROM python:3.12\nARG NPM_TOKEN\nRUN echo //r/:_authToken=${NPM_TOKEN} > .npmrc\n"
              "ADD vendor.tar.gz /opt/\nCOPY id_rsa /root/.ssh/id_rsa\nRUN chmod 777 /app && chmod u+s /bin/x\n"
              "RUN apt-get install -y openssh-server\nUSER 1\n")
        r = rules({"Dockerfile": df})
        for x in ("secret-build-arg", "add-local-archive", "secret-file-in-image", "world-writable", "setuid-added",
                  "sudo-or-sshd-installed"):
            self.assertIn(x, r)


class ComposeHost(unittest.TestCase):
    def test_sockets_host_paths_devices(self):
        r = run(compose("    volumes:\n      - /run/containerd/containerd.sock:/c.sock:ro\n      - /:/host\n"
                        "      - /etc:/hostetc:ro\n      - ~/.aws:/root/.aws\n      - ./data:/data\n"
                        "      - /etc/localtime:/etc/localtime:ro\n    devices:\n      - /dev/sda:/dev/sda\n"))
        got = sorted((f["rule"], f["severity"]) for f in r)
        self.assertEqual(got, [("host-device", "high"), ("runtime-socket-mount", "critical"),
                               ("sensitive-host-mount", "critical"), ("sensitive-host-mount", "high"),
                               ("sensitive-host-mount", "high")])

    def test_profiles_namespaces_ports(self):
        r = rules(compose("    security_opt: [\"no-new-privileges:true\", \"seccomp:unconfined\"]\n    uts: host\n"
                          "    ports: [\"5432:5432\", \"127.0.0.1:6379:6379\", \"8080:80\"]\n"))
        self.assertEqual(r, ["host-uts", "port-exposed-all-interfaces", "security-profile-disabled"])

    def test_include_tests_flag(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "tests").mkdir()
            (Path(d) / "tests" / "Dockerfile").write_text("FROM python:latest\n")
            self.assertEqual(scan.main(["--repo", d, "--out", str(Path(d) / "o.jsonl")]), 0)
            self.assertEqual((Path(d) / "o.jsonl").read_text(), "")
            scan.main(["--repo", d, "--include-tests", "--out", str(Path(d) / "o.jsonl")])
            scan.SKIP_DIRS.update(scan.TEST_DIRS)
            self.assertIn("image-unpinned", (Path(d) / "o.jsonl").read_text())


class Correlation(unittest.TestCase):
    def test_compose_root_over_nonroot_dockerfile(self):
        fs = run({"app/Dockerfile": f"FROM python:3.12@{DIGEST}\nCOPY app.py /a\nUSER 10001\n",
                  "compose.yaml": "services:\n  a:\n    build: ./app\n    user: root\n    read_only: true\n"})
        msg = next(f["message"] for f in fs if f["rule"] == "runs-as-root")
        self.assertIn("overrides the non-root USER 10001 set at app/Dockerfile:3", msg)

    def test_dockerignore(self):
        files = {"app/Dockerfile": f"FROM python:3.12@{DIGEST}\nCOPY . /app\nUSER 10001\n", "app/.env": "A=1\n",
                 "app/main.py": "print(1)\n"}
        fs = run(files)
        self.assertEqual([(f["rule"], f["severity"]) for f in fs], [("dockerignore-missing", "high")])
        self.assertIn(".env", fs[0]["message"])
        self.assertEqual(rules(files | {"app/.dockerignore": ".git\n.env*\n"}), [])
        self.assertEqual(rules(files | {"app/.dockerignore": ".git\n"}), ["dockerignore-incomplete"])
        self.assertEqual(rules(files | {"app/.dockerignore": "*\n!main.py\n"}), [])


if __name__ == "__main__":
    unittest.main()
