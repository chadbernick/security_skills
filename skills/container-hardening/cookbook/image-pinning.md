# image-pinning (image-unpinned)

As of: 2026-12-26. CIS-Docker-4.2.

## What it is
An image referenced as `:latest` or with no tag, in a Dockerfile `FROM`, a Compose `image:` or a Kubernetes container. A tag can be moved: builds and deploys aren't reproducible, a rollback may not roll back, and a hijacked or typo-squatted tag ships whatever its owner pushed. Not flagged: `scratch`, a `FROM` that names an earlier build stage, `$ARG`-based images (resolved when the ARG has a default), and a Compose `image:` that names what `build:` produces.

## Fix (change class: local)
Pin a tag and a digest:
```dockerfile
FROM python:3.12-slim-bookworm@sha256:<digest>
```
```yaml
image: myapp:1.2.3@sha256:<digest>          # Compose and Kubernetes
```
- Get the digest: `docker buildx imagetools inspect python:3.12-slim-bookworm` or `crane digest <ref>`.
- The remediation plan marks this `autonomy: human`, `draft: none`: the digest comes from the registry, which the skill never contacts, and no agent should write one from memory. A person, or a tool that pulls the image and reads its digest, pins it.
- Let Renovate or Dependabot update digests, so pinning doesn't freeze you on a vulnerable base.
- Prefer small maintained bases (distroless, Chainguard, `-slim`, Alpine) to shrink what `grype` finds (cookbook/images.md).
- In Kubernetes, enforce it: an admission policy (Kyverno `require-image-digest`, Gatekeeper, or a ValidatingAdmissionPolicy) that rejects tags without digests, and image signature verification (cosign, Kyverno `verifyImages`) for your own images.

SCAN flags only `:latest` and untagged images; a tag without a digest is allowed to limit noise. Digest-pinning every image is still the stronger practice.

## Verify
Rerun SCAN. `kubectl get pods -o jsonpath='{..imageID}'` shows the digests that actually run.
