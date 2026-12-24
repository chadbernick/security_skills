# filesystem (writable-rootfs, world-writable, setuid-added)

As of: 2026-12-24. CIS-Docker-4.8, 5.12; CIS-K8s-5.7.3.

## writable-rootfs (low)
A writable root filesystem lets a compromise drop tools, replace binaries and persist across process restarts. A read-only root makes the container close to immutable. On its own this is defense in depth (low), but it removes the attacker's easiest next step.

```yaml
# Compose
services:
  app:
    read_only: true
    tmpfs: [/tmp]                      # scratch in memory
    volumes: [app-data:/var/lib/app]   # only what must persist
```
```yaml
# Kubernetes
securityContext: { readOnlyRootFilesystem: true }
volumeMounts: [{ name: tmp, mountPath: /tmp }]
volumes: [{ name: tmp, emptyDir: { sizeLimit: 64Mi } }]
```
Find what the app writes (logs, cache, pid files, upload temp) and give each path a tmpfs or volume. Everything else stays read-only.

## world-writable (medium) and setuid-added (medium)
`chmod 777`, `chmod -R a+w` or `o+w` in a Dockerfile lets any uid replace code there. `chmod u+s`, `+s` or `4755` adds a setuid bit, a ready privilege escalation for anyone in the container.
- **Fix:** own the paths by the app's uid and gid 0 with `chmod -R g+rwX` (group-writable only), and remove setuid bits: `RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + || true` in the final stage.

## Verify
Rerun SCAN. At runtime `touch /x` fails and `touch /tmp/x` succeeds; `find / -xdev -perm /6000 -type f` lists nothing unexpected.
