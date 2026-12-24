# non-root (runs-as-root, run-as-non-root-missing, sudo-or-sshd-installed)

As of: 2026-12-24. CIS-Docker-4.1, 5.6; CIS-K8s-5.2.7.

## What it is
The container runs as uid 0. An RCE then has root inside the container, which most escapes need: writing to a mounted host path, loading anything that needs capabilities, exploiting a runtime bug like CVE-2019-5736 (runc overwrite).

How SCAN decides:
- **Dockerfile:** the final stage's last `USER`, inherited through `FROM <earlier stage>`. Root in any form counts: `root`, `0`, `0:0`, `root:app`, `0:1000`. Bases that default to non-root are recognized: distroless `:nonroot` tags, Chainguard images (not `-dev`), `nginx-unprivileged`, Bitnami.
- **Compose:** `user: root` (or `"0"`) is reported, and when the service builds a Dockerfile whose `USER` is non-root, the finding says it overrides that line. A service that builds a `target:` stage is judged by that stage's user.
- **Kubernetes:** `runAsUser: 0` is high. Neither `runAsNonRoot: true` nor a non-zero `runAsUser` is medium: the image's user decides, and for most images that's root.

## Fix (change class: local)
```dockerfile
# Debian/Ubuntu
RUN useradd --uid 10001 --gid 0 --no-create-home --shell /usr/sbin/nologin app
# Alpine: RUN adduser -D -u 10001 -G root app
COPY --chown=10001:0 . /app
USER 10001
```
```yaml
# Kubernetes, pod level, as a second layer
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
```
- Use a high fixed uid (10001) that maps to no host account. Make writable paths group-writable for gid 0 (`chmod -R g+rwX`) so the image also runs under OpenShift's random uid.
- A build stage may run as root; only the final stage ships.
- Remove `sudo` and SSH servers from the runtime image. `sudo` undoes `USER`, and `sshd` is a second way in that bypasses your ingress. Debug with `kubectl debug` or `docker exec`.
- Ports below 1024 don't need root: listen on 8080 and map it.

## Verify
Rerun SCAN. At runtime: `docker exec <ctr> id` or `kubectl exec <pod> -- id` shows a non-zero uid.
