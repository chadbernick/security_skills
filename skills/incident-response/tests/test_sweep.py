"""Offline tests for scripts/sweep.py: cross-file aggregation, gzip, streaming, redaction, markdown safety, Okta.
Run: python3 -m unittest discover -s skills/incident-response/tests"""
import datetime as dt
import gzip
import json
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import sweep  # noqa: E402

T0 = dt.datetime(2026, 12, 20, 3, 0, 0, tzinfo=dt.timezone.utc)
ATTACKER = "203.0.113.9"
# Real IOC values are kept defanged in source so AV and chat scanners don't flag this file; refanged at runtime.
FBI_IP = sweep.refang("144[.]172[.]64[.]60")
XCAI = sweep.refang("xcai[.]pro")


def z(t):
    return t.isoformat().replace("+00:00", "Z")


def acc_line(i, ip, method, path, status, ua="Mozilla/5.0", step=0.2):
    t = (T0 + dt.timedelta(seconds=i * step)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def agentic_log():
    L = [acc_line(i, ATTACKER, "GET", f"/p{i}", 404) for i in range(400)]
    L.append(acc_line(401, ATTACKER, "GET", "/.env", 200, "norma/0.3"))
    L += [acc_line(410 + i, ATTACKER, "GET", f"/api/orders/{1000 + i}", 200) for i in range(40)]
    L += [acc_line(460 + i, ATTACKER, "POST", "/rest/user/login", 401, "curl/8.5") for i in range(35)]
    L += [acc_line(500 + i, ATTACKER, "GET", f"/uploads/s{i + 1}.php?cmd=id", 200, "curl/8.5") for i in range(3)]
    return L


def ct(name, secs=0, err=None, region="us-east-1", arn="arn:aws:iam::111122223333:user/ci", **rp):
    r = {"eventTime": z(T0 + dt.timedelta(seconds=secs)), "eventSource": "ec2.amazonaws.com", "eventName": name,
         "awsRegion": region, "sourceIPAddress": "1.2.3.4", "userIdentity": {"type": "IAMUser", "arn": arn},
         "requestParameters": rp}
    if err:
        r["errorCode"] = err
    return r


def okta(event_type, who="admin@corp.com", ip="198.51.100.20", result="SUCCESS", secs=0, country="United States",
         ua="Mozilla/5.0", **extra):
    r = {"uuid": f"u-{event_type}-{who}-{secs}", "published": z(T0 + dt.timedelta(seconds=secs)),
         "eventType": event_type, "displayMessage": event_type,
         "actor": {"id": "00u1", "type": "User", "alternateId": who, "displayName": who},
         "client": {"ipAddress": ip, "userAgent": {"rawUserAgent": ua},
                    "geographicalContext": {"country": country}},
         "outcome": {"result": result}, "target": [{"alternateId": "target@corp.com", "type": "User"}]}
    r.update(extra)
    return r


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.addCleanup(sweep.WINDOW.__setitem__, slice(None), [None, None])

    def write(self, name, content, gz=False):
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        data = content if isinstance(content, (str, bytes)) else json.dumps(content)
        data = data.encode() if isinstance(data, str) else data
        p.write_bytes(gzip.compress(data) if gz else data)
        return p

    def rules(self, r):
        return {f["rule"] for f in r["findings"]}

    def find(self, r, rule):
        return next(f for f in r["findings"] if f["rule"] == rule)


class CrossFile(Base):
    def test_cloudtrail_regions_across_files(self):
        ps = [self.write(f"ct/{reg}.json", {"Records": [ct("RunInstances", secs=i, region=reg, instanceType="t3.micro")]})
              for i, reg in enumerate(["us-east-1", "eu-west-1", "ap-south-1"])]
        for p in ps:  # each file alone is below the threshold
            self.assertNotIn("aws-mining-pattern", self.rules(sweep.sweep([p])))
        r = sweep.sweep([self.tmp / "ct"])
        f = self.find(r, "aws-mining-pattern")
        self.assertEqual(f["regions"], ["ap-south-1", "eu-west-1", "us-east-1"])
        self.assertEqual(len(r["files"]), 3)
        self.assertTrue(all(x["format"] == "cloudtrail" for x in r["files"]))

    def test_machine_speed_split_across_files(self):
        a = self.write("a.json", {"Records": [ct(n, secs=10 + i) for i, n in
                                              enumerate(["CreateAccessKey", "AttachUserPolicy", "AllocateAddress"])]})
        b = self.write("b.jsonl", "\n".join(json.dumps(ct(n, secs=60 + i)) for i, n in
                                            enumerate(["ImportKeyPair", "StopLogging"])))
        self.assertNotIn("aws-machine-speed", self.rules(sweep.sweep([a])))
        r = sweep.sweep([a, b])
        self.assertEqual(self.find(r, "aws-machine-speed")["count"], 5)
        refs = [e for f in r["findings"] for e in f["evidence"]]
        self.assertTrue(any(e.startswith(f"{a}:") for e in refs))
        self.assertTrue(any(e.startswith(f"{b}:") for e in refs))

    def test_http_burst_across_rotated_and_iis(self):
        L = [acc_line(i, ATTACKER, "GET", f"/x{i % 5}", 200, step=0.1) for i in range(120)]
        a = self.write("access.log.1", "\n".join(L[:60]) + "\n")
        b = self.write("access.log", "\n".join(L[60:]) + "\n")
        self.assertNotIn("burst", self.rules(sweep.sweep([a])))
        r = sweep.sweep([a, b])
        self.assertEqual(self.find(r, "burst")["count"], 120)
        # IIS joins the same HTTP group as access logs
        rows = ["#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)"]
        rows += [f"2026-12-20 03:00:{i:02d} {ATTACKER} GET /api/account/{i} - 200 Mozilla" for i in range(15)]
        iis = self.write("u_ex.log", "\n".join(rows) + "\n")
        acc = self.write("web2.log", "\n".join(acc_line(100 + i, ATTACKER, "GET", f"/api/account/{100 + i}", 200)
                                               for i in range(15)) + "\n")
        r = sweep.sweep([iis, acc])
        self.assertEqual(self.find(r, "enum")["count"], 30)


class Gzip(Base):
    def test_gz_cloudtrail_and_access(self):
        recs = [ct("GetSecretValue", secs=i, secretId=f"prod/db{i}") for i in range(25)]
        c = self.write("ct.json.gz", {"Records": recs}, gz=True)
        a = self.write("access.log.gz", "\n".join(agentic_log()) + "\n", gz=True)
        n = self.write("noext", "\n".join(json.dumps(x) for x in recs), gz=True)  # magic bytes, no extension
        self.assertEqual([sweep.detect_format(p) for p in (c, a, n)], ["cloudtrail", "access", "cloudtrail"])
        r = sweep.sweep([c, a])
        self.assertTrue({"aws-secret-burst", "burst", "fuzz", "agentic-pattern"} <= self.rules(r))
        self.assertEqual(len(sweep.sweep([n])["findings"][0]["secrets"]), 25)

    def test_corrupt_gz(self):
        bad = self.write("bad.log.gz", b"\x1f\x8b\x08\x00garbage-not-deflate" * 4)
        good = self.write("ok.log", acc_line(0, ATTACKER, "GET", "/.env", 200) + "\n")
        r = sweep.sweep([bad, good])
        fmts = {Path(f["path"]).name: f["format"] for f in r["files"]}
        self.assertEqual(fmts, {"bad.log.gz": "unreadable", "ok.log": "access"})
        f = self.find(r, "unreadable-file")
        self.assertEqual(f["severity"], "info")
        self.assertEqual(f["actor"], str(bad))
        self.assertIn("sensitive-probe", self.rules(r))

    def test_truncated_gz_mid_stream(self):
        rnd = random.Random(1)
        L = [acc_line(i, f"198.51.100.{rnd.randrange(250)}", "GET", f"/r/{rnd.getrandbits(64):x}", 200, step=5)
             for i in range(20000)]
        data = gzip.compress(("\n".join(L) + "\n").encode())
        p = self.write("big.log.gz", data[: len(data) // 2])
        self.assertEqual(sweep.detect_format(p), "access")  # the head decompresses fine
        r = sweep.sweep([p])
        f = self.find(r, "unreadable-file")
        self.assertIn("partly", f["title"])
        self.assertEqual(r["files"][0]["format"], "access")


class Redaction(Base):
    def test_query_secret_not_in_result(self):
        secret = "SuperSecretTok3nValue"
        L = [acc_line(i, ATTACKER, "GET", f"/api/x?id={100 + i}&token={secret}", 200) for i in range(30)]
        r = sweep.sweep([self.write("access.log", "\n".join(L) + "\n")])
        f = self.find(r, "enum")
        self.assertIn("/api/x?id={n}&token={v}", f["title"])
        self.assertEqual(f["count"], 30)
        self.assertNotIn(secret, json.dumps(r))
        self.assertNotIn(secret, sweep.to_md(r))

    def test_route_template(self):
        rt = sweep._route_template
        self.assertEqual(rt("/api/x?id=12&token=abc"), "/api/x?id={n}&token={v}")
        self.assertEqual(rt("/u/42/orders/7#frag"), "/u/{n}/orders/{n}")
        self.assertEqual(rt("/reset/9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"), "/reset/{t}")
        self.assertEqual(rt("/cb?eyJhbGciOiJIUzI1NiJ9"), "/cb?{v}")
        self.assertEqual(rt("/a?flag&x="), "/a?flag&x=")

    def test_query_id_enumeration_detected(self):
        L = [acc_line(i, ATTACKER, "GET", f"/item?id={i}", 200) for i in range(30)]
        r = sweep.sweep([self.write("access.log", "\n".join(L) + "\n")])
        f = self.find(r, "enum")
        self.assertIn("/item?id={n}", f["title"])
        self.assertEqual(f["ids_2xx"], 30)

    def test_long_template_clipped(self):
        long = "/a" + "/seg" * 100
        L = [acc_line(i, ATTACKER, "GET", f"{long}/{i}", 200) for i in range(30)]
        f = self.find(sweep.sweep([self.write("access.log", "\n".join(L) + "\n")]), "enum")
        self.assertLess(len(f["title"]), 200)


class Counts(Base):
    def test_counts_positive(self):
        r = sweep.sweep([self.write("access.log", "\n".join(agentic_log()) + "\n")])
        for rule in ("burst", "fuzz", "agentic-pattern"):
            self.assertGreater(self.find(r, rule)["count"], 0, rule)
        self.assertEqual(self.find(r, "agentic-pattern")["count"], len(agentic_log()))
        self.assertEqual(self.find(r, "fuzz")["count"], 400 + 1 + 40 + 1 + 3)  # distinct paths
        self.assertTrue(all(f["count"] > 0 for f in r["findings"]))


class Robustness(Base):
    def test_window_reset(self):
        p = self.write("access.log", "\n".join(agentic_log()) + "\n")
        r = sweep.sweep([p], since="2026-12-20T00:00:00Z", until="2026-12-20T23:00:00Z")
        self.assertIn("burst", self.rules(r))
        self.assertEqual(sweep.WINDOW, [None, None])
        with self.assertRaises(Exception):
            sweep.sweep([p], since="2026-12-21T00:00:00Z", ioc_file=self.tmp / "missing.json")
        self.assertEqual(sweep.WINDOW, [None, None])

    def test_non_integer_fields(self):
        recs = [ct("CreateVolume", size="lots"), ct("CreateVolume", secs=1, size={"x": 1}),
                ct("CreateVolume", secs=2, size="250.0")]
        r = sweep.sweep([self.write("ct.json", {"Records": recs})])
        sev = {f["severity"] for f in r["findings"] if f["rule"] == "aws-foothold"}
        self.assertEqual(sev, {"high"})  # merged into one finding; the 250 GB one raised it
        eve = json.dumps({"timestamp": "2026-12-20T03:00:00.000000+0000", "event_type": "http", "src_ip": "1.2.3.4",
                          "http": {"url": "/", "status": "n/a"}})
        sweep.sweep([self.write("eve.json", eve + "\n")])
        rows = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status\n2026-12-20 03:00:00 1.2.3.4 GET / - x\n"
        sweep.sweep([self.write("u_ex.log", rows)])
        gcp = {"timestamp": "2026-12-20T03:00:00Z", "protoPayload": {"methodName": "x.y", "status": {"code": "seven"},
                                                                     "authenticationInfo": {}}}
        sweep.sweep([self.write("gcp.json", [gcp])])

    def test_safe_int(self):
        self.assertEqual([sweep._int(x) for x in ("12", 12.7, "3.0", "x", None, {}, float("inf"), True)],
                         [12, 12, 3, 0, 0, 0, 0, 0])


class TextMatching(Base):
    def test_artifact_word_boundaries(self):
        r = sweep.sweep([self.write("a.txt", "the chiseled statue\nresearch notes on vshells\n")])
        self.assertNotIn("ioc-artifact", self.rules(r))
        r = sweep.sweep([self.write("b.txt", "C:\\tmp\\chisel.exe client 1.2.3.4:443\nrunning chisel\n"
                                             "ls /home/x/opt/artex/bin\n")])
        titles = {f["title"]: f["count"] for f in r["findings"]}
        self.assertEqual(titles.get("Known artifact: chisel"), 2)
        self.assertIn("Known artifact: /opt/artex/", titles)

    def test_domain_tokens(self):
        r = sweep.sweep([self.write("a.txt", f"GET https://myapi.x.aim.com/v1\nconnect not{XCAI}\n")])
        self.assertEqual(r["findings"], [])
        r = sweep.sweep([self.write("b.txt", "dns query foo.api.x.ai A\nPOST https://api.x.ai/v1 and api.x.ai again\n"
                                             f"beacon to c2.{XCAI}\n")])
        ew = self.find(r, "egress-watch")
        self.assertEqual(ew["count"], 2)  # one per line, not per mention
        self.assertIn("ioc-domain", self.rules(r))


class Markdown(Base):
    def test_md_cell(self):
        self.assertEqual(sweep.md_cell("a|b\r\nc\nd`e"), "a\\|b c d'e")
        self.assertEqual(sweep.md_cell("x\\|y"), "x\\\\\\|y")  # an attacker's backslash can't un-escape the pipe
        self.assertEqual(len(sweep.md_cell("x" * 1000)), 300)
        self.assertEqual(sweep.md_cell(None), "")
        self.assertEqual(sweep.md_cell(5), "5")

    def test_to_md_escapes_attacker_values(self):
        L = [acc_line(i, "evil|`src`", "GET", f"/p{i}", 404) for i in range(400)]
        r = sweep.sweep([self.write("a|b.log", "\n".join(L) + "\n")])
        md = sweep.to_md(r)
        self.assertNotIn("`src`", md)
        rows = [ln for ln in md.splitlines() if ln.startswith("| ") and "evil" in ln]
        self.assertTrue(rows)
        for line in rows:
            self.assertEqual(line.replace("\\|", "").count("|"), 7)  # 6 cells, no injected columns
        self.assertIn("a\\|b.log", md)


class Okta(Base):
    def test_detect(self):
        recs = [okta("user.session.start")]
        a = self.write("okta.json", recs)
        b = self.write("okta.jsonl", "\n".join(json.dumps(okta("user.session.start", secs=i)) for i in range(3)))
        self.assertEqual([sweep.detect_format(p) for p in (a, b)], ["okta", "okta"])
        c = self.write("ct.json", {"Records": [dict(ct("ListUsers"), eventType="AwsApiCall")]})
        self.assertEqual(sweep.detect_format(c), "cloudtrail")

    def test_spray_and_success(self):
        recs = [okta("user.session.start", who=f"u{i}@corp.com", ip=ATTACKER, result="FAILURE", secs=i * 30)
                for i in range(12)]
        recs.append(okta("user.authentication.auth_via_mfa", who="u0@corp.com", ip=ATTACKER, result="FAILURE"))
        recs.append(okta("user.session.start", who="u7@corp.com", ip=ATTACKER, secs=900))
        recs.append(okta("user.session.start", who="ok@corp.com", ip="192.0.2.1"))
        r = sweep.sweep([self.write("okta.json", recs)])
        sp = self.find(r, "okta-spray")
        self.assertEqual((sp["severity"], sp["actor"], sp["count"]), ("high", ATTACKER, 12))
        succ = [f for f in r["findings"] if f["rule"] == "okta-spray-success"]
        self.assertEqual(len(succ), 1)
        self.assertEqual(succ[0]["severity"], "critical")
        self.assertIn("u7@corp.com", succ[0]["actor"])

    def test_spray_needs_60_min_window(self):
        recs = [okta("user.session.start", who=f"u{i}@corp.com", ip=ATTACKER, result="FAILURE", secs=i * 900)
                for i in range(12)]  # 12 users over ~3 h: never 10 in one hour
        self.assertNotIn("okta-spray", self.rules(sweep.sweep([self.write("okta.json", recs)])))

    def test_admin_changes_and_machine_speed(self):
        evs = ["system.api_token.create", "user.account.privilege.grant", "policy.rule.deactivate",
               "system.idp.lifecycle.create", "zone.update"]
        recs = [okta(e, secs=i * 60) for i, e in enumerate(evs)]
        recs.append(okta("group.privilege.grant", who="other@corp.com", result="FAILURE"))
        r = sweep.sweep([self.write("okta.jsonl", "\n".join(json.dumps(x) for x in recs))])
        ch = {f["title"].rsplit(": ", 1)[-1]: f["severity"] for f in r["findings"] if f["rule"] == "okta-admin-change"}
        self.assertEqual(ch, {"system.api_token.create": "critical", "user.account.privilege.grant": "high",
                              "policy.rule.deactivate": "critical", "system.idp.lifecycle.create": "critical",
                              "zone.update": "high"})
        ms = self.find(r, "okta-machine-speed")
        self.assertEqual((ms["severity"], ms["count"], ms["actor"]), ("critical", 5, "admin@corp.com"))
        self.assertNotIn("other@corp.com", {f["actor"] for f in r["findings"]})

    def test_threat_insight_ioc_ua_roaming(self):
        recs = [okta("security.threat.detected", ip="192.0.2.66", result="DENY"),
                okta("user.session.start", result="FAILURE",
                     debugContext={"debugData": {"threatSuspected": "true"}}, ip="192.0.2.77"),
                okta("user.session.start", ip=FBI_IP, ua="norma/0.3")]
        recs += [okta("user.session.start", who="roam@corp.com", country=c, secs=i * 600)
                 for i, c in enumerate(["United States", "Brazil", "Romania"])]
        r = sweep.sweep([self.write("okta.json", recs)])
        ti = {f["actor"] for f in r["findings"] if f["rule"] == "okta-threat-insight"}
        self.assertEqual(ti, {"192.0.2.66", "192.0.2.77"})
        self.assertTrue({"ioc-ip", "artex-ua", "okta-session-roaming"} <= self.rules(r))


class Streaming(Base):
    def test_large_jsonl(self):
        recs = (json.dumps(ct("GetObject", secs=i * 0.01, bucketName="b", key=f"k{i}")) for i in range(30000))
        p = self.write("ct.jsonl", "\n".join(recs) + "\n")
        r = sweep.sweep([p])
        f = self.find(r, "aws-s3-mass-read")
        self.assertEqual(f["count"], 30000)

    def test_record_locations(self):
        recs = [ct("StopLogging", secs=i) for i in range(2)]
        jl = self.write("a.jsonl", "\n\n".join(json.dumps(x) for x in recs))  # blank line between records
        pretty = self.write("b.json", json.dumps({"Records": recs}, indent=2))
        got = list(sweep._json_records(jl)), list(sweep._json_records(pretty))
        self.assertEqual([loc for loc, _ in got[0]], [f"{jl}:1", f"{jl}:3"])
        self.assertEqual([loc for loc, _ in got[1]], [f"{pretty}:1", f"{pretty}:2"])
        one = self.write("c.json", json.dumps(recs[0]))  # a single object on one line is one record
        self.assertEqual(len(list(sweep._json_records(one))), 1)


def graph_si(secs, who, ip, code):
    return {"createdDateTime": z(T0 + dt.timedelta(seconds=secs)), "userPrincipalName": who, "ipAddress": ip,
            "status": {"errorCode": code}}


def la_si(secs, who, ip, code, table="SigninLogs"):
    return {"TimeGenerated": z(T0 + dt.timedelta(seconds=secs)) .replace("Z", ".1234567Z"), "Type": table,
            "UserPrincipalName": who, "IPAddress": ip, "ResultType": str(code), "AppDisplayName": "Office 365",
            "OperationName": "Sign-in activity", "Category": "SignInLogs", "ServicePrincipalId": ""}


DAY = 86400


class EntraSpray(Base):
    def test_slow_failures_over_30_days_are_not_a_spray(self):
        si = [graph_si(i * 3 * DAY, f"u{i}@c.com", "198.51.100.7", 50126) for i in range(10)]
        si.append(graph_si(29 * DAY, "u3@c.com", "198.51.100.7", 0))
        r = sweep.sweep([self.write("si.json", {"value": si})])
        self.assertNotIn("entra-spray", self.rules(r))
        self.assertNotIn("entra-spray-success", self.rules(r))

    def test_spray_within_30_min_and_success(self):
        si = [graph_si(i * 180, f"u{i}@c.com", "198.51.100.7", 50126) for i in range(10)]
        si.append(graph_si(1900, "u3@c.com", "198.51.100.7", 0))
        r = sweep.sweep([self.write("si.json", {"value": si})])
        sp = self.find(r, "entra-spray")
        self.assertIn("10 identities", sp["title"])
        self.assertEqual(sp["first_seen"], z(T0))
        self.assertTrue(sp["evidence"])
        succ = self.find(r, "entra-spray-success")
        self.assertEqual((succ["severity"], succ["actor"]), ("critical", "u3@c.com from 198.51.100.7"))

    def test_success_long_after_spray_is_not_spray_success(self):
        si = [graph_si(i * 60, f"u{i}@c.com", "198.51.100.7", 50126) for i in range(10)]
        si.append(graph_si(-60, "early@c.com", "198.51.100.7", 0))   # before the spray window
        si.append(graph_si(20 * 3600, "late@c.com", "198.51.100.7", 0))  # within 24 h after it
        si.append(graph_si(3 * DAY, "u3@c.com", "198.51.100.7", 0))   # days later: unrelated
        r = sweep.sweep([self.write("si.json", {"value": si})])
        self.assertIn("entra-spray", self.rules(r))
        actors = {f["actor"] for f in r["findings"] if f["rule"] == "entra-spray-success"}
        self.assertEqual(actors, {"late@c.com from 198.51.100.7"})

    def test_okta_spray_success_uses_same_window(self):
        recs = [okta("user.session.start", who=f"u{i}@corp.com", ip=ATTACKER, result="FAILURE", secs=i * 30)
                for i in range(12)]
        recs.append(okta("user.session.start", who="u7@corp.com", ip=ATTACKER, secs=3 * DAY))
        r = sweep.sweep([self.write("okta.json", recs)])
        self.assertIn("okta-spray", self.rules(r))
        self.assertNotIn("okta-spray-success", self.rules(r))


class AgenticWindow(Base):
    def lines(self, gap):
        L = [acc_line(i, ATTACKER, "GET", f"/x{i % 5}", 200, step=0.1) for i in range(40)]  # burst
        L.append(acc_line(50, ATTACKER, "GET", "/.env", 404))                                   # recon
        L.append(acc_line(60 + gap, ATTACKER, "GET", "/q?id=1'%20or%201=1", 500))               # exploit
        L.append(acc_line(70 + 2 * gap, ATTACKER, "GET", "/x?cmd=whoami", 200))                 # execution
        return L

    def test_categories_spread_over_days(self):
        r = sweep.sweep([self.write("access.log", "\n".join(self.lines(DAY * 10)) + "\n")])
        self.assertTrue({"sensitive-probe", "injection-probe", "shell-cmd"} <= self.rules(r))
        self.assertNotIn("agentic-pattern", self.rules(r))

    def test_categories_within_10_min(self):
        r = sweep.sweep([self.write("access.log", "\n".join(self.lines(1000)) + "\n")])  # 0.2 s step -> ~7 min
        ag = self.find(r, "agentic-pattern")
        self.assertEqual(ag["categories"], ["execution", "exploit", "recon"])
        self.assertEqual(ag["severity"], "critical")
        self.assertTrue(ag["evidence"])

    def test_summary_categories_have_times(self):
        # fuzz and enum on day 1, login on day 3: fuzz+enum+login span is beyond 30 min
        L = [acc_line(i, ATTACKER, "GET", f"/p{i}", 404) for i in range(400)]
        L += [acc_line(410 + i, ATTACKER, "GET", f"/api/orders/{1000 + i}", 200) for i in range(40)]
        L += [acc_line(3 * DAY * 5 + i, ATTACKER, "POST", "/rest/user/login", 401) for i in range(35)]
        r = sweep.sweep([self.write("access.log", "\n".join(L) + "\n")])
        self.assertTrue({"fuzz", "enum", "login"} <= self.rules(r))
        self.assertNotIn("agentic-pattern", self.rules(r))
        L += [acc_line(450 + i, ATTACKER, "POST", "/rest/user/login", 401) for i in range(35)]
        r = sweep.sweep([self.write("access2.log", "\n".join(L) + "\n")])
        self.assertEqual(self.find(r, "agentic-pattern")["categories"], ["credential", "idor", "recon"])


class LogAnalyticsEntra(Base):
    def summary(self, r):
        return sorted((f["rule"], f["actor"], f["severity"], f["count"]) for f in r["findings"])

    def test_signin_pascalcase_matches_graph(self):
        spec = [(i * 60, f"u{i}@c.com", "198.51.100.7", 50126) for i in range(12)]
        spec += [(900, "u3@c.com", "198.51.100.7", 0), (0, "ok@c.com", "192.0.2.1", 0)]
        g = self.write("graph.json", {"value": [graph_si(*x) for x in spec]})
        la = self.write("la.json", [la_si(*x) for x in spec])
        lajl = self.write("la.jsonl", "\n".join(json.dumps(la_si(*x, table="AADNonInteractiveUserSignInLogs"))
                                                 for x in spec))
        self.assertEqual([sweep.detect_format(p) for p in (g, la, lajl)], ["entra-signin"] * 3)
        rg, rla, rjl = (sweep.sweep([p]) for p in (g, la, lajl))
        self.assertTrue({"entra-spray", "entra-spray-success"} <= self.rules(rg))
        self.assertEqual(self.summary(rg), self.summary(rla))
        self.assertEqual(self.summary(rg), self.summary(rjl))

    def test_no_type_column_and_sp_table(self):
        rows = [{k: v for k, v in la_si(i * 10, "", "203.0.113.5", 7000215).items() if k != "Type"}
                for i in range(3)]
        self.assertEqual(sweep.detect_format(self.write("a.json", rows)), "entra-signin")
        sp = [dict(la_si(i * 10, "", "203.0.113.5", 7000215, table="AADServicePrincipalSignInLogs"),
                   ServicePrincipalName="backup-app", ServicePrincipalId="sp-1") for i in range(12)]
        for x in sp:
            del x["UserPrincipalName"]
        p = self.write("sp.json", sp)
        self.assertEqual(sweep.detect_format(p), "entra-signin")
        f = self.find(sweep.sweep([p]), "entra-sp-fail-burst")
        self.assertEqual((f["actor"], f["count"]), ("backup-app", 12))
        self.assertTrue(f["evidence"])

    def test_audit_pascalcase_matches_graph(self):
        acts = ["Add service principal credentials", "Add owner to application", "Consent to application",
                "Add member to role", "Update conditional access policy"]
        ib = {"user": {"userPrincipalName": "x@c.com", "ipAddress": "10.0.0.1"}}
        tr = [{"displayName": "Backup", "id": "app-1", "type": "Application"}]
        graph = [{"activityDateTime": z(T0 + dt.timedelta(seconds=i * 30)), "activityDisplayName": a,
                  "result": "success", "initiatedBy": ib, "targetResources": tr} for i, a in enumerate(acts)]
        graph.append({"activityDateTime": z(T0), "activityDisplayName": acts[0], "result": "failure",
                      "initiatedBy": {"user": {"userPrincipalName": "y@c.com"}}})
        la = [{"TimeGenerated": x["activityDateTime"], "Type": "AuditLogs", "OperationName": x["activityDisplayName"],
               "ActivityDisplayName": x["activityDisplayName"], "Category": "ApplicationManagement",
               "Result": x["result"], "InitiatedBy": json.dumps(x["initiatedBy"]),
               "TargetResources": json.dumps(x.get("targetResources", []))} for x in graph]
        la_obj = [dict(x, InitiatedBy=json.loads(x["InitiatedBy"]), TargetResources=json.loads(x["TargetResources"]))
                  for x in la]
        la_notype = [{k: v for k, v in x.items() if k not in ("Type", "ActivityDisplayName")} for x in la]
        ps = [self.write(n, d) for n, d in (("g.json", {"value": graph}), ("la.json", la), ("lo.json", la_obj),
                                             ("ln.json", la_notype))]
        self.assertEqual([sweep.detect_format(p) for p in ps], ["entra-audit"] * 4)
        rs = [sweep.sweep([p]) for p in ps]
        self.assertIn("entra-machine-speed", self.rules(rs[0]))
        self.assertNotIn("y@c.com", {f["actor"] for f in rs[0]["findings"]})
        for r in rs[1:]:
            self.assertEqual(self.summary(rs[0]), self.summary(r))
        self.assertIn("-> Backup", self.find(rs[1], "entra-add-member-to-role")["evidence"][0])


class SummaryEvidence(Base):
    def test_fuzz_enum_webshell_burst_login(self):
        r = sweep.sweep([self.write("access.log", "\n".join(agentic_log()) + "\n")])
        for rule in ("fuzz", "enum", "webshell-iter", "burst", "login", "agentic-pattern"):
            f = self.find(r, rule)
            self.assertTrue(f["first_seen"], rule)
            self.assertTrue(f["evidence"], rule)
            self.assertLessEqual(len(f["evidence"]), 5)
            self.assertTrue(all(":" in e for e in f["evidence"]), rule)
        self.assertEqual(self.find(r, "fuzz")["first_seen"], z(T0))
        self.assertEqual(self.find(r, "enum")["first_seen"], z(T0 + dt.timedelta(seconds=82)))
        self.assertGreater(self.find(r, "fuzz")["last_seen"], self.find(r, "fuzz")["first_seen"])

    def test_enum_text_is_generic(self):
        r = sweep.sweep([self.write("access.log", "\n".join(agentic_log()) + "\n")])
        nxt = self.find(r, "enum")["next"]
        self.assertIn("route and its siblings", nxt)
        self.assertNotIn("hardening", json.dumps(r))

    def test_aws_mining_and_window_rules(self):
        recs = [ct("RunInstances", secs=10 + i, region=reg, instanceType="t3.micro")
                for i, reg in enumerate(["us-east-1", "eu-west-1", "ap-south-1"])]
        recs += [ct("DescribeInstances", secs=100 + i, err="Client.DryRunOperation") for i in range(12)]
        p = self.write("ct.json", {"Records": recs})
        r = sweep.sweep([p])
        f = self.find(r, "aws-mining-pattern")
        self.assertEqual(f["first_seen"], z(T0 + dt.timedelta(seconds=10)))
        self.assertEqual(f["last_seen"], z(T0 + dt.timedelta(seconds=12)))
        self.assertEqual(len(f["evidence"]), 3)
        self.assertTrue(all(e.startswith(f"{p}:") for e in f["evidence"]))
        self.assertTrue(self.find(r, "aws-dryrun-mapping")["evidence"])

    def test_okta_and_gcp_summary_evidence(self):
        recs = [okta("user.session.start", who=f"u{i}@corp.com", ip=ATTACKER, result="FAILURE", secs=i * 30)
                for i in range(12)]
        f = self.find(sweep.sweep([self.write("okta.json", recs)]), "okta-spray")
        self.assertTrue(f["first_seen"] and f["evidence"])
        e = [{"timestamp": z(T0 + dt.timedelta(seconds=i)), "protoPayload": {
            "methodName": f"svc.m{i}", "status": {"code": 7}, "authenticationInfo": {"principalEmail": "a@p"}}}
             for i in range(25)]
        f = self.find(sweep.sweep([self.write("gcp.json", e)]), "gcp-denied-enum")
        self.assertTrue(f["first_seen"] and f["evidence"])


if __name__ == "__main__":
    unittest.main()
