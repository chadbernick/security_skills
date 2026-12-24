# images (image-vulnerability)

As of: 2026-12-24.

## What it is
Known vulnerabilities in the OS and language packages inside a built image, from grype (`SCAN --image <ref>`, after `TOOLS doctor` vets it). This is the one place the skill looks at built artifacts instead of source. Grype downloads its vulnerability database from grype.anchore.io; ask before the first run. The image is read from the local Docker daemon, or pulled from the registry if it isn't local.

SCAN lists every high and critical CVE, plus any CVE on CISA's Known Exploited Vulnerabilities list whatever its severity (a KEV high counts as critical), and counts the rest in a note. Untriaged, a KEV entry ranks as internet-exposed and the others as internal: most CVEs in an image are in packages the app never loads, but a KEV entry is one attackers already use.

## Fix (change class: local)
1. Rebuild on a current base: most image CVEs are fixed by bumping the base digest (`FROM …@sha256:<new>`).
2. Upgrade the named package where the advisory gives a fixed version.
3. Shrink the image: distroless or Chainguard bases, multi-stage builds that leave compilers and package managers behind. Every package you don't ship is a CVE you don't track.
4. For a KEV entry you can't fix today: contain the exposed path (cookbook/under-attack.md) and record a suppression with an owner and an expiry.

Trivy is a common alternative. If you use it, pin a vetted version: `trivy` 0.69.4, `trivy-action` before 0.35.0 and `setup-trivy` before 0.2.6 were the March 2026 compromise (GHSA-69fq-xp46-6x23), and `TOOLS doctor` stops on 0.69.4.

## Verify
Rebuild, rescan with `SCAN --image <new ref>`, and compare. Pass the CVE IDs to the cve-triage skill for exploitability and patch planning.
