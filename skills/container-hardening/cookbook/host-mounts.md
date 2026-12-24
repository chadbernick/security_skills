# host-mounts (runtime-socket-mount, sensitive-host-mount, host-path-mount, host-device)

As of: 2026-12-24. CIS-Docker-5.5, 5.17, 5.31; CIS-K8s-5.2.12.

## What it is
A path from the host mounted into the container. After an RCE, this is the shortest way out:

| Mount | What the attacker does with it |
| --- | --- |
| `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `/run/containerd` (critical) | starts a new privileged container with the host's `/` mounted. Read-only doesn't help: `:ro` only stops writes to the socket file, not API calls through it |
| `/` (critical) | reads `/etc/shadow`, SSH keys and cloud credentials; writes a cron job or an SSH key |
| `/proc`, `/sys` (critical) | `core_pattern` and `release_agent` run a command on the host |
| `/etc`, `/root`, `/boot`, `/lib/modules`, `/etc/kubernetes` (critical) | host config, cluster credentials, static pod manifests (a file there becomes a pod on the control plane) |
| `/var/lib/kubelet`, `/var/lib/docker`, `/var/lib/containerd` (critical) | every pod's service account token and mounted secrets on the node, every container's filesystem |
| `/var/log` (high) | logs; with a symlink placed there, the kubelet's log endpoint reads any host file |
| `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker` (high) | the developer's or node's credentials |
| `devices: /dev/sda`, `/dev/mem`, `/dev/kvm`, `/dev/fuse`, `device_cgroup_rules: ['a *:* rwm']` (high) | the raw disk (mount it), physical memory, the hypervisor |

A read-only mount of a sensitive path is one level less (reading `/etc/shadow` still hurts). `/etc/localtime`, `/etc/timezone`, `/etc/hosts` and `/etc/resolv.conf` are ignored. Any other Kubernetes `hostPath` is medium (`host-path-mount`): it pins the pod to the node, and a writable host directory plus symlinks is a known escape primitive.

## Fix (change class: local)
- **Socket:** remove it. A CI runner that builds images should use rootless BuildKit, Kaniko or a remote builder. A container that only needs to list containers can use a socket proxy (`tecnativa/docker-socket-proxy` with `CONTAINERS=1` and everything else 0) on an internal network.
- **Host paths:** give the app its own volume (`emptyDir`, a PVC, a named volume). A log shipper or node agent that genuinely needs host paths gets read-only mounts of exactly the paths it reads, a dedicated namespace and node pool, and no other privileges.
- **Devices:** pass the one device node the workload needs (a GPU uses the device plugin, not `/dev`).

```yaml
# Kubernetes: replace hostPath with emptyDir or a PVC
volumes:
  - name: scratch
    emptyDir: { sizeLimit: 256Mi }
```

## Verify
Rerun SCAN. `docker inspect <ctr> --format '{{json .Mounts}}'`, or `kubectl get pod <p> -o jsonpath='{.spec.volumes}'` shows no host path. Enforce it with the Pod Security `baseline` level, which rejects hostPath and host namespaces (cookbook/kubernetes.md).
