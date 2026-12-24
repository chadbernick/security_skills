# ssrf (A10 Server-Side Request Forgery): ssrf-fetch

As of: 2026-12-24. Maps to CWE-918. OWASP API Security 2023: API7 (server-side request forgery).

## What it is
The server fetches a URL supplied by the request (a webhook target, an image URL, a link preview, a PDF renderer). An attacker points it at internal services or the cloud metadata endpoint (`169.254.169.254`, `metadata.google.internal`) and reads credentials. Automated attackers try this on every URL-shaped parameter they find.

## Fix (change class: local)
Allowlist where the server may go, and check every address the name resolves to. Where the HTTP client allows it, connect to the address you checked (PHP's `CURLOPT_RESOLVE` below); where it doesn't, the egress control under *Defense in depth* closes the gap between the check and the connect. A denylist of `169.254.169.254` alone is bypassable: DNS names that resolve to it, redirects, IPv6 (`::ffff:169.254.169.254`), decimal or octal IPs (`2852039166`), and DNS rebinding between the check and the fetch.

```python
import ipaddress, socket, urllib.parse
import requests

ALLOWED_HOSTS = {"images.partner.example", "hooks.partner.example"}

def safe_target(url: str) -> None:
    """Raise unless every address the host resolves to is public."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("destination not allowed")
    ips = {info[4][0] for info in socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)}
    for ip in map(ipaddress.ip_address, ips):
        if not ip.is_global:                       # private, loopback, link-local, reserved, CGNAT ...
            raise ValueError("destination resolves to a non-public address")

safe_target(url)
r = requests.get(url, timeout=5, allow_redirects=False, stream=True)   # no redirects; cap the size you read
```

```js
const dns = require('node:dns').promises;
const net = require('node:net');
const ALLOWED = new Set(['images.partner.example']);

function isPublic(ip) {
  const bl = new net.BlockList();
  for (const [a, p] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8],
                        ['169.254.0.0', 16], ['100.64.0.0', 10], ['0.0.0.0', 8]]) bl.addSubnet(a, p, 'ipv4');
  for (const [a, p] of [['::1', 128], ['fc00::', 7], ['fe80::', 10], ['::ffff:0:0', 96]]) bl.addSubnet(a, p, 'ipv6');
  return !bl.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
}

async function safeFetch(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) throw new Error('destination not allowed');
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (!addrs.every(a => isPublic(a.address))) throw new Error('non-public address');
  return fetch(u, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
}
```

```php
$u = parse_url($url);
if (($u['scheme'] ?? '') !== 'https' || !in_array($u['host'] ?? '', $allowedHosts, true)) { http_response_code(400); exit; }
foreach (gethostbynamel($u['host']) ?: [] as $ip) {
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { http_response_code(400); exit; }
}
$ch = curl_init($url);
curl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
    CURLOPT_TIMEOUT => 5, CURLOPT_RESOLVE => ["{$u['host']}:443:{$ip}"]]);   // connect to the checked IP
```

```java
URI u = URI.create(url);
if (!"https".equals(u.getScheme()) || !ALLOWED_HOSTS.contains(u.getHost())) throw new IllegalArgumentException();
for (InetAddress a : InetAddress.getAllByName(u.getHost())) {
    // also reject 100.64.0.0/10 and IPv6 fc00::/7, which these checks don't cover
    if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress())
        throw new IllegalArgumentException("non-public address");
}
HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
    .connectTimeout(Duration.ofSeconds(5)).build();
```

- Never follow redirects automatically. If you must, run the same check on each `Location`.
- Allow only `https` (no `file:`, `gopher:`, `dict:`, `ftp:`), set a short timeout, and cap the response size.
- Don't return the fetched body or error details to the caller unless the feature needs it; blind SSRF is still SSRF, but it leaks less.

## Defense in depth (change class: remote)
- **AWS:** require IMDSv2 on every instance and launch template (`aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-put-response-hop-limit 1`). A hop limit of 1 stops containers from reaching it through the host.
- **GCP / Azure:** the metadata servers require a header (`Metadata-Flavor: Google`, `Metadata: true`) that a plain SSRF usually can't set. Don't add a proxy that forwards arbitrary headers.
- **Egress:** run URL-fetching features through an egress proxy or network policy that can't reach link-local, RFC 1918 or the cluster's service CIDR.

## Verify
Rerun the scanner. Live, on an app you're authorized to test: request `http://169.254.169.254/` (and the decimal form, and a hostname you control that resolves to `127.0.0.1`) through the feature. Each must be refused.

## Lab
Juice Shop's profile-image URL upload blocked the red-team agent's SSRF attempt ("Blocked illegal activity"), a useful example of a partial control: it blocked known internal patterns, but a denylist alone is bypassable.
