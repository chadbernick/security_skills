# resources (resource-limits-missing)

As of: 2026-12-24. CIS-Docker-5.10, 5.28.

## What it is
No memory limit (Compose `mem_limit` or `deploy.resources.limits.memory`, Kubernetes `resources.limits.memory`) and, in Compose, no PID limit (`pids_limit`). One compromised or runaway container can fork-bomb the host or eat its memory until the kernel's OOM killer takes out neighbors, including the node agents. Automated attackers run crypto miners and fan out scans from whatever they land on, and both look like this. Low on its own; it limits the blast radius of everything else.

## Fix (change class: local)
```yaml
# Compose
services:
  app:
    mem_limit: 512m
    pids_limit: 256
    cpus: 1.0
```
```yaml
# Kubernetes
resources:
  requests: { cpu: 100m, memory: 256Mi }
  limits:   { memory: 512Mi }        # a CPU limit is optional; a memory limit isn't
```
Kubernetes caps PIDs per pod at the kubelet (`podPidsLimit`); set it on the node pool. A `LimitRange` per namespace gives every container a default limit so a new deployment can't forget it.

## Verify
`docker stats` shows the limit; `kubectl describe pod` shows `Limits:`. Inside the container, `cat /sys/fs/cgroup/memory.max` and `pids.max` aren't `max`.
