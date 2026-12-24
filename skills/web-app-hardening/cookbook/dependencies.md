# dependencies (A06 Vulnerable and Outdated Components): vulnerable-dependency

As of: 2026-12-24. Maps to CWE-1395 (dependency on a vulnerable third-party component). Found by `deps.py` or `SCAN --deps` from lockfiles, checked against OSV.dev, with the CISA Known Exploited Vulnerabilities (KEV) list marking what's exploited in the wild.

## What it is
A pinned dependency version has a published advisory. Automated attackers fingerprint the framework and its version from headers, error pages, bundle names and `package.json` leaks, then fire the public exploit for it, often within hours of disclosure. Most advisories in a large lockfile are in code the app never calls, so the job is to find the few that are reachable.

## Triage (in this order)
1. **KEV first.** `kev: true` means CISA has evidence of exploitation in the wild. Treat as P0 regardless of reachability until upgraded or virtually patched.
2. **Runtime or dev.** `exposure_hint: non_runtime` marks dev-only packages (npm `dev`, Pipfile `develop`, Maven `test` scope). A dev-only advisory matters only for build machines and CI (a malicious package, `MAL-` ids, is critical anywhere).
3. **Reachable.** Read the advisory summary: which function, option or input triggers it. Search the repo for that call (`grep -rn "yaml.load\|merge(" src/`). Record the evidence `file:line` of the call, or of the absence of any import, in the triage record. A direct dependency of a web framework (Next.js, Express, Spring, Django, Flask, Rails, Laravel) is reachable by default for request-handling advisories.
4. **Exposure.** An advisory in the request path (parsers, routers, auth, template engines, JWT, XML, upload handling) on a public route is `pre_auth_external`.

Untriaged dependency advisories rank one step below other findings (as if behind login), except KEV entries, which stay worst case.

## Fix (change class: dependency)
- Upgrade to the `fixed` version (the lowest fixed version at or above the current major is the smallest change). Regenerate the lockfile with the package manager, never by hand: `npm install pkg@x.y.z`, `pip install 'pkg==x.y.z'` then re-freeze, `go get mod@vX.Y.Z && go mod tidy`, `composer update vendor/pkg`, `bundle update pkg`.
- A transitive dependency: upgrade the parent that pulls it in, or force the version (`overrides` in package.json, `resolutions` for Yarn, `pnpm.overrides`, a `constraints.txt`, Maven `dependencyManagement`, a Go `require` line).
- No fixed version: remove or replace the package, or disable the vulnerable feature, and record an expiring suppression with a named owner.
- Before the upgrade lands, under attack: a WAF virtual patch for the CVE if the vendor ships one, and block the triggering path or header at the gateway (cookbook/under-attack.md).

## Verify
Rerun `deps.py --repo .`; the advisory is gone. Run the app's tests: a major-version upgrade can change behavior. In CI, run `SCAN --deps --mode pr --diff origin/main...HEAD` so a lockfile change that adds a vulnerable version fails the build.

## Privacy note
The check sends package names and versions to api.osv.dev. If internal package names are sensitive, set `WAH_OSV_SKIP` to a regex (for example `^@acme/|^acme-`) and those are not sent. `deps.py --offline` lists what would be sent.
