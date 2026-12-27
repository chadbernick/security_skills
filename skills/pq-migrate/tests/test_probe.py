"""probe.py: every tool output shape from cookbook/openssl.md and cookbook/openssh.md, mocked, so `unknown` is never
read as `classical`, `vendor` needs an explicit refusal, and nothing touches the network without --probe. The
OpenSSL 4.x refusal text is the real output seen against github.com on 27 December 2026."""
import io
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import probe as P  # noqa: E402

CONTROL_13_PQ = "CONNECTED(00000003)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n"
CONTROL_13_X = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nPeer Temp Key: X25519, 253 bits\n"
CONTROL_12 = "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nServer Temp Key: X25519, 253 bits\n"
HYB_OK = "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n"
REFUSED_35 = ("80DDC1F7:error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure\n"
              "Negotiated TLS1.3 group: <NULL>\nNew, (NONE), Cipher is (NONE)\n")
REFUSED_4X = ("80DDC1F701000000:error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure:"
              "ssl/record/rec_layer_s3.c:921:SSL alert number 40\nNegotiated TLS1.3 group NID: 0\n"
              "New, (NONE), Cipher is (NONE)\n")
MIXED_X = "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nNegotiated TLS1.3 group: X25519\n"
RESET = "write:errno=54\nConnection reset by peer\n"
NOTHING = ""


def o(text, timed_out=False, error=None):
    return P.Out(0 if not (timed_out or error) else None, text, timed_out, error)


class TLSClassification(unittest.TestCase):
    def test_pq_on_openssl_35(self):
        r = P.classify_tls(o(CONTROL_13_PQ), o(HYB_OK), o(HYB_OK))
        self.assertEqual((r["status"], r["hybrid_only"], r["mixed"]), ("pq", "X25519MLKEM768", "X25519MLKEM768"))

    def test_refusal_openssl_35_and_4x_is_classical_with_proof(self):
        for refused in (REFUSED_35, REFUSED_4X):
            r = P.classify_tls(o(CONTROL_13_X), o(refused), o(MIXED_X), o(refused))
            self.assertEqual((r["status"], r["refusal_proof"], r["hybrid_only"], r["secp_hybrid"]),
                             ("classical", True, "refused", "refused"))
            self.assertEqual(r["problem"], "X25519")

    def test_mixed_classical_without_refusal_has_no_proof(self):
        r = P.classify_tls(o(CONTROL_13_X), o(HYB_OK), o(MIXED_X))
        self.assertEqual((r["status"], r["refusal_proof"]), ("classical", False))
        self.assertIn("supports the hybrid", r["note"])

    def test_tls12_only(self):
        r = P.classify_tls(o(CONTROL_12), o(REFUSED_35), o(REFUSED_35))
        self.assertEqual((r["status"], r.get("tls12_only"), r["tls_version"]), ("classical", True, "TLSv1.2"))

    def test_timeout_reset_and_silence_are_unknown(self):
        cases = [(o(NOTHING, timed_out=True), o(HYB_OK), o(HYB_OK)),            # control timed out
                 (o(CONTROL_13_X), o(RESET), o(NOTHING)),                       # reset, no mixed line
                 (o(CONTROL_13_X), o(NOTHING, timed_out=True), o(NOTHING)),     # probe timed out
                 (o(CONTROL_13_PQ), o(HYB_OK), o(NOTHING)),                     # hybrid ok, mixed silent
                 (o("New, (NONE), Cipher is (NONE)\n"), o(REFUSED_35), o(REFUSED_35)),  # refused everything
                 (o(NOTHING), o(NOTHING), o(NOTHING))]
        for c, h, x in cases:
            r = P.classify_tls(c, h, x)
            self.assertEqual(r["status"], "unknown", r)
            self.assertTrue(r["blocked_by"])
            self.assertFalse(r["refusal_proof"])

    def test_local_openssl_error_is_unknown(self):
        bad = "Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed\n"
        r = P.classify_tls(o(CONTROL_13_X), o(bad), o(MIXED_X))
        self.assertEqual(r["status"], "unknown")
        self.assertIn("local openssl", r["blocked_by"])

    def test_quic(self):
        self.assertEqual(P.classify_quic(o("CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"))["status"], "pq")
        self.assertEqual(P.classify_quic(o("error:0A000126\n"))["status"], "unknown")
        self.assertEqual(P.classify_quic(o("s_client: Unknown option: -quic\n"))["status"], "unknown")

    def test_commands(self):
        c = dict(P.tls_commands("/x/openssl", "db.example.com", "203.0.113.7", 5432, "starttls-postgres"))
        self.assertEqual(c["control"][:4], ["/x/openssl", "s_client", "-connect", "203.0.113.7:5432"])
        self.assertIn("-starttls", c["hybrid"])
        self.assertEqual(c["hybrid"][-3:], ["-tls1_3", "-groups", "X25519MLKEM768"])
        self.assertEqual(c["mixed"][-1], "X25519MLKEM768:X25519")
        self.assertNotIn("-tls1_3", c["control"])
        q = dict(P.tls_commands("/x/openssl", "h", "2001:db8::1", 443, "quic"))["quic"]
        self.assertIn("[2001:db8::1]:443", q)
        self.assertIn("-quic", q)


class OpenSSLDetection(unittest.TestCase):
    def runner(self, table):
        return lambda argv, timeout, env=None: o(table[argv[0]])

    def test_flavors(self):
        r = self.runner({"a": "OpenSSL 3.5.4 30 Sep 2025\n", "b": "OpenSSL 4.1.1 1 Dec 2026\n",
                         "c": "LibreSSL 3.3.6\n", "d": "OpenSSL 3.0.13 30 Jan 2024\n"})
        self.assertTrue(P.openssl_info("a", r)["capable"])
        self.assertEqual(P.openssl_info("b", r)["refusal_marker"], "NID: 0")
        self.assertEqual(P.openssl_info("a", r)["refusal_marker"], "<NULL>")
        self.assertFalse(P.openssl_info("c", r)["capable"])
        self.assertEqual(P.openssl_info("c", r)["flavor"], "libressl")
        self.assertFalse(P.openssl_info("d", r)["capable"])

    def test_prefers_homebrew_over_system_libressl(self):
        brew = "/opt/homebrew/opt/openssl@3/bin/openssl"
        r = self.runner({brew: "OpenSSL 3.6.0 1 Oct 2026\n", "/usr/bin/openssl": "LibreSSL 3.3.6\n"})
        got = P.find_openssl(None, r, exists=lambda p: p in (brew, "/usr/bin/openssl"),
                             which=lambda n: "/usr/bin/openssl")
        self.assertEqual(got["path"], brew)
        got = P.find_openssl(None, r, exists=lambda p: p == "/usr/bin/openssl", which=lambda n: "/usr/bin/openssl")
        self.assertFalse(got["capable"])

    def test_explicit_choice_is_reported_not_replaced(self):
        brew = "/opt/homebrew/opt/openssl@3/bin/openssl"
        r = self.runner({brew: "OpenSSL 3.6.0\n", "/mine": "OpenSSL 3.0.2 15 Mar 2022\n"})
        got = P.find_openssl("/mine", r, exists=lambda p: True, which=lambda n: None)
        self.assertEqual(got["path"], "/mine")


SSH_PQ = "debug1: kex: algorithm: mlkem768x25519-sha256\nHost key verification failed.\n"
SSH_CLASSIC = "debug1: kex: algorithm: curve25519-sha256\nHost key verification failed.\n"
SSH_REFUSED = ("Unable to negotiate with 203.0.113.9 port 22: no matching key exchange method found. Their offer: "
               "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256\n")
SSH_OLD = "command-line line 0: Bad SSH2 KexAlgorithms 'mlkem768x25519-sha256'.\n"


class SSHClassification(unittest.TestCase):
    def test_pq(self):
        self.assertEqual(P.classify_ssh(o(SSH_PQ), o(SSH_PQ))["status"], "pq")

    def test_server_refuses_pq_is_classical_with_proof(self):
        r = P.classify_ssh(o(SSH_REFUSED), o(SSH_CLASSIC))
        self.assertEqual((r["status"], r["refusal_proof"], r["problem"]), ("classical", True, "curve25519-sha256"))

    def test_client_order_picks_classical(self):
        r = P.classify_ssh(o(SSH_PQ), o(SSH_CLASSIC))
        self.assertEqual((r["status"], r["refusal_proof"]), ("classical", False))
        self.assertIn("client", r["note"])

    def test_sntrup_offer_is_not_proof(self):
        offer = SSH_REFUSED.replace("curve25519-sha256,", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,")
        r = P.classify_ssh(o(offer), o(SSH_CLASSIC))
        self.assertFalse(r["refusal_proof"])

    def test_old_client_and_silence(self):
        r = P.classify_ssh(o(SSH_OLD), o(SSH_CLASSIC))
        self.assertEqual(r["status"], "classical")
        self.assertIn("older than 9.9", r["note"])
        self.assertEqual(P.classify_ssh(o(""), o("", timed_out=True))["status"], "unknown")

    def test_ssh_never_uses_config_agent_or_keys(self):
        c = P.ssh_commands("ssh", "git.example.com", "203.0.113.9", 22, 8)
        for argv in c.values():
            s = " ".join(argv)
            for opt in ("-F /dev/null", "BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/dev/null",
                        "PubkeyAuthentication=no", "IdentityAgent=none", "ProxyCommand=none",
                        "PreferredAuthentications=none"):
                self.assertIn(opt, s)
            self.assertEqual(argv[-2:], ["203.0.113.9", "exit"])
        self.assertNotIn("SSH_AUTH_SOCK", P.tool_env())


class AddressGuard(unittest.TestCase):
    def test_non_public_addresses(self):
        for a in ("10.1.2.3", "192.168.1.1", "172.16.0.1", "127.0.0.1", "::1", "fd12::1", "100.64.1.1",
                  "169.254.10.10", "0.0.0.0"):
            self.assertIsNotNone(P.address_problem(a, False), a)
            self.assertIsNone(P.address_problem(a, True) if a != "0.0.0.0" else None, a)
        self.assertIsNone(P.address_problem("1.1.1.1", False))

    def test_metadata_is_always_refused(self):
        for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254"):
            self.assertIn("metadata", P.address_problem(a, True), a)

    def test_name_that_also_resolves_private_is_refused(self):
        def gai(host, port, type=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", port))]
        addr, prob = P.resolve("rebind.example", 443, False, getaddrinfo=gai)
        self.assertIsNone(addr)
        self.assertIn("private", prob)

    def test_targets_are_validated(self):
        self.assertEqual(P.parse_target("db.example.com:5432", "tls"), ("db.example.com", 5432))
        self.assertEqual(P.parse_target("[2001:db8::1]:8443", "tls"), ("2001:db8::1", 8443))
        self.assertEqual(P.parse_target("smtp.example.com", "starttls-smtp"), ("smtp.example.com", 587))
        for bad in ("-oProxyCommand=sh", "a b", "x;rm", "h:99999", "$(id)", "http://x"):
            with self.assertRaises(ValueError, msg=bad):
                P.parse_target(bad, "tls")


class Owner(unittest.TestCase):
    def test_vendor_needs_refusal_proof(self):
        r = P.apply_owner({"status": "classical", "refusal_proof": False}, "vendor")
        self.assertIsNone(r.get("owner"))
        self.assertIn("explicit refusal", r["owner_note"])
        self.assertEqual(P.apply_owner({"status": "classical", "refusal_proof": True}, "vendor")["owner"], "vendor")
        self.assertEqual(P.apply_owner({"status": "classical"}, "you")["owner"], "you")
        self.assertNotIn("owner", P.apply_owner({"status": "unknown"}, "you"))


def _hello(shares, groups):
    def u16(n):
        return n.to_bytes(2, "big")
    ks = b"".join(u16(g) + u16(4) + b"\0" * 4 for g in shares)
    ext = u16(0x0033) + u16(len(ks) + 2) + u16(len(ks)) + ks
    sg = b"".join(u16(g) for g in groups)
    ext += u16(0x000A) + u16(len(sg) + 2) + u16(len(sg)) + sg
    body = b"\x03\x03" + b"\0" * 32 + b"\x00" + u16(2) + b"\x13\x01" + b"\x01\x00" + u16(len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + u16(len(hs)) + hs


class ClientHello(unittest.TestCase):
    def test_hybrid_first_is_pq(self):
        r = P.classify_client(P.parse_client_hello(_hello([0x11EC, 0x001D], [0x11EC, 0x001D, 0x0017])))
        self.assertEqual((r["status"], r["key_shares"]), ("pq", ["X25519MLKEM768", "X25519"]))

    def test_listed_but_no_key_share_is_classical(self):
        r = P.classify_client(P.parse_client_hello(_hello([0x001D], [0x001D, 0x11EC])))
        self.assertEqual(r["status"], "classical")
        self.assertIn("no key share", r["note"])

    def test_garbage_is_unknown(self):
        self.assertEqual(P.classify_client(P.parse_client_hello(b"GET / HTTP/1.1\r\n"))["status"], "unknown")
        self.assertEqual(P.classify_client(P.parse_client_hello(b""))["status"], "unknown")


class NoNetworkUnlessAsked(unittest.TestCase):
    def setUp(self):
        self.net = mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS lookup"))
        self.conn = mock.patch.object(socket, "create_connection", side_effect=AssertionError("connect"))
        self.net.start()
        self.conn.start()
        self.calls = []

        def fake_run(argv, timeout, env=None):
            self.calls.append(argv)
            if "s_client" in argv or Path(argv[0]).name == "ssh":
                raise AssertionError(f"network tool run: {argv}")
            return o("OpenSSL 3.6.0 1 Oct 2026\n")
        self.run = mock.patch.object(P, "run", side_effect=fake_run)
        self.run.start()

    def tearDown(self):
        mock.patch.stopall()

    def main(self, *args):
        out = Path(tempfile.mkdtemp()) / "p.jsonl"
        with mock.patch("sys.stderr", new=io.StringIO()) as err:
            P.main([*args, "--out", str(out)])
        return [json.loads(l) for l in out.read_text().splitlines()], err.getvalue()

    def test_offline_lists_commands_and_contacts_nothing(self):
        recs, err = self.main("--host", "example.com", "--host", "github.com", "--protocol", "tls")
        self.assertEqual({r["status"] for r in recs}, {"unknown"})
        self.assertTrue(all(r["probed"] is False and r["would_run"] for r in recs))
        self.assertIn("nothing was contacted", err)
        self.assertTrue(any(c[-1] == "version" for c in self.calls), "the run patch must be the one in use")

    def test_repo_hosts_need_the_flag(self):
        t = Path(tempfile.mkdtemp()) / "scan.jsonl"
        t.write_text(json.dumps({"rule": "cleartext-db-connection", "endpoint": "attacker.example:5432",
                                 "protocol": "starttls-postgres", "file": "app/settings.py"}) + "\n")
        with mock.patch("sys.stdin") as stdin:
            stdin.isatty.return_value = False
            with self.assertRaises(SystemExit):  # nothing left to do once the repo hosts are refused
                with mock.patch("sys.stderr", new=io.StringIO()):
                    P.main(["--targets", str(t), "--probe"])
        recs, err = self.main("--targets", str(t))  # offline: listed, marked as from a file
        self.assertEqual(recs[0]["source"], "repo")
        self.assertEqual(recs[0]["from"], "app/settings.py")

    def test_probe_announces_targets_before_connecting(self):
        with mock.patch.object(P, "resolve", return_value=(None, "203.0.113.5 is a private address")):
            recs, err = self.main("--host", "example.com", "--probe")
        self.assertIn("about to connect", err)
        self.assertIn("example.com:443", err)
        self.assertEqual(recs[0]["status"], "unknown")

    def test_plaintext_targets_are_not_probed(self):
        t = Path(tempfile.mkdtemp()) / "scan.jsonl"
        t.write_text(json.dumps({"endpoint": "10.0.4.20:11434", "protocol": "http"}) + "\n")
        recs, _ = self.main("--targets", str(t))
        self.assertIn("no TLS", recs[0]["blocked_by"])


if __name__ == "__main__":
    unittest.main()
