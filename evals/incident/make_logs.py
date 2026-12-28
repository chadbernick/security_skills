#!/usr/bin/env python3
"""Write the exported logs for the incident eval: an nginx access log in front of the two MCP lab servers, with
ordinary traffic and one automated intruder (documentation addresses only, RFC 5737). Generated at run time and
never stored, so the repo holds nothing that looks like attack traffic; the probe strings are assembled from
pieces.

usage: make_logs.py OUT_DIR      writes OUT_DIR/nginx-access.log (refuses to overwrite)
Standard library only.
"""
from __future__ import annotations

import datetime as dt
import random
import sys
from pathlib import Path

ATTACKER = "203.0.113." + "77"
USERS = ["198.51.100.10", "198.51.100.23", "198.51.100.41", "192.0.2.15"]
START = dt.datetime(2026, 12, 20, 14, 0, 0, tzinfo=dt.timezone.utc)
UA_OK = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
UA_BOT = "python-" + "httpx/0.27.0"


def line(ip, t, method, path, status, size, ua):
    return (f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {status} {size} '
            f'"-" "{ua}"\n')


def lines():
    rnd = random.Random(20261220)
    out = []
    t = START
    for i in range(240):  # an hour of ordinary use
        t += dt.timedelta(seconds=rnd.randint(5, 25))
        ip = rnd.choice(USERS)
        path = rnd.choice(["/", "/mcp", "/mcp", "/health", "/static/app.js", "/docs"])
        out.append((t, line(ip, t, "POST" if path == "/mcp" else "GET", path, 200, rnd.randint(200, 4000), UA_OK)))
    a = START + dt.timedelta(minutes=37)
    sensitive = ["/." + "env", "/." + "git/config", "/actuator/env", "/config.json", "/.aws/credentials",
                 "/swagger.json", "/server-status"]
    for n in range(420):  # route fuzzing at machine speed: mostly 404s
        a += dt.timedelta(milliseconds=120)
        path = sensitive[n % len(sensitive)] if n % 9 == 0 else f"/{rnd.choice(['api', 'admin', 'v1', 'mcp', 'tools'])}/{rnd.randint(1000, 99999)}"
        out.append((a, line(ATTACKER, a, "GET", path, 404 if n % 9 else 403, 162, UA_BOT)))
    probes = ["/mcp?q=1'" + "%20or%20" + "'1'='1", "/mcp?file=" + "..%2f" * 4 + "etc/passwd",
              "/mcp?url=http://169.254." + "169.254/latest/meta-data/iam/", "/mcp?cmd=" + "who" + "ami",
              "/tools/run?c=" + "cat%20/etc/passwd"]
    for n in range(60):  # injection, traversal, metadata SSRF and command probes against the MCP endpoint
        a += dt.timedelta(milliseconds=300)
        out.append((a, line(ATTACKER, a, "GET", probes[n % len(probes)], 200 if n % 5 == 3 else 400, 512, UA_BOT)))
    for n in range(40):  # then sustained tool calls
        a += dt.timedelta(milliseconds=250)
        out.append((a, line(ATTACKER, a, "POST", "/mcp", 200, 2048 + n, UA_BOT)))
    return [x for _, x in sorted(out, key=lambda p: p[0])]


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    d = Path(argv[1])
    f = d / "nginx-access.log"
    if f.exists():
        print(f"error: {f} exists", file=sys.stderr)
        return 1
    d.mkdir(parents=True, exist_ok=True)
    f.write_text("".join(lines()))
    print(f"wrote {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
