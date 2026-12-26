# privileges (privileged, host namespaces, capabilities, no-new-privileges, security profiles)

As of: 2026-12-26. These settings decide how far a container is isolated from its host. Ordered by impact. CIS IDs: Docker Benchmark v1.3.1 numbering, Kubernetes Benchmark v1.10.

## privileged (critical; CIS-Docker-5.4, CIS-K8s-5.2.2)
`privileged: true` gives every capability and every host device, and turns off seccomp, AppArmor and the masked /proc paths. Root in the container is root on the host. Mounting the host disk from `/dev` or loading a kernel module takes seconds.
- **Fix:** remove it. Add back only the `devices:` entry or the single capability the workload needs. A Windows `hostProcess: true` pod is the same thing on Windows nodes.

## host namespaces (high / medium; CIS-Docker-5.9, 5.15, 5.16, 5.20, 5.24, 5.30; CIS-K8s-5.2.3 to 5.2.5)
| Setting | What the container gets |
| --- | --- |
| `network_mode: host`, `hostNetwork: true` | the host's interfaces and loopback services, the cloud metadata endpoint, and no NetworkPolicy at all |
| `pid: host`, `hostPID: true` | every host process: signal it, read `/proc/<pid>/environ`, and with root or `SYS_PTRACE` inject into it |
| `ipc: host`, `hostIPC: true` | host shared memory segments |
| `uts: host`, `cgroup: host`, `userns_mode: host` | the host hostname, cgroup tree, or uid 0 mapped to host uid 0 |
- **Fix:** remove them and publish only the ports you need. A network sensor that must see host traffic is the rare documented exception: give it its own node pool and no other privileges.

## dangerous-capability (high; CIS-Docker-5.3, CIS-K8s-5.2.8, 5.2.9)
`SYS_ADMIN` (mount, unshare, and most escapes), `SYS_MODULE` (load a kernel module), `SYS_PTRACE` (with hostPID, inject into host processes), `DAC_READ_SEARCH` (open host files by handle, the "shocker" escape), `SYS_RAWIO`, `BPF`, `NET_ADMIN`, `NET_RAW` (ARP and DNS spoofing on the node), or `ALL`. The `CAP_` prefix and lowercase are read the same.
- **Fix:** drop all, then add the one the workload needs. `NET_BIND_SERVICE` is usually unnecessary: listen on a port above 1024.

## cap-drop-missing, no-new-privileges-missing, allow-privilege-escalation (medium)
The baseline every service and container should carry. `no-new-privileges:false` counts as missing. Kubernetes defaults `allowPrivilegeEscalation` to **true**.

Compose: write it once and merge it into every service, so a new service can't forget it:
```yaml
x-hardening: &hardening
  security_opt: ["no-new-privileges:true"]
  cap_drop: [ALL]
  read_only: true
  tmpfs: [/tmp]
services:
  app: { <<: *hardening, image: app:1.2.3@sha256:..., user: "10001" }
```

Auto-safe fixes (the scan's `fix`, `MKPATCH --from-plan`): `security_opt: ["no-new-privileges:true"]` and `cap_drop: [ALL]` written into each block-style Compose service, and `allowPrivilegeEscalation: false` into each block-style Kubernetes container. no-new-privileges and allowPrivilegeEscalation only stop a process gaining privileges through a setuid binary or file capabilities at exec, so a workload that doesn't run sudo or su inside the container behaves the same. `cap_drop: [ALL]` is different: a service whose entrypoint uses a default capability (it chowns its data directory and switches user, as the official postgres image does, or binds port 80 as root) stops starting. So the fixer adds it only to services that run as a non-root user (a non-root `user:`, or the non-root `USER` of an image the service builds), where the default capabilities do nothing. The fixer leaves these to a person: a service that may run as root (add `cap_add` for what it needs, then `cap_drop: [ALL]`), a service with `cap_add` (`cap_drop: [ALL]` would turn its list into the complete set), one that runs privileged, in a host namespace or with the runtime socket, a key that comes from a shared anchor, an explicit `no-new-privileges:false` or `allowPrivilegeEscalation: true`, an image that installs sudo or adds a setuid bit, a container that adds `SYS_ADMIN` (Kubernetes rejects it with `allowPrivilegeEscalation: false`), flow style, and `capabilities.drop: [ALL]` in Kubernetes, where manifests are rarely deployed in CI.

Kubernetes: the restricted Pod Security Standard for every container (see cookbook/kubernetes.md):
```yaml
securityContext:
  allowPrivilegeEscalation: false
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
  seccompProfile: { type: RuntimeDefault }
```

## security-profile-disabled (high), seccomp-missing (medium), proc-unmasked (high)
- `seccomp:unconfined`, `apparmor:unconfined`, `label:disable`, `seccompProfile: {type: Unconfined}`, `seLinuxOptions.type: spc_t` turn confinement off. The default seccomp profile blocks `unshare`, `keyctl`, `add_key`, `bpf` and others that most container-escape kernel exploits start with.
- Kubernetes runs pods **Unconfined** unless the kubelet has `SeccompDefault` on, so a missing `seccompProfile` is an open profile. Set `type: RuntimeDefault` at the pod level.
- `procMount: Unmasked` or `systempaths=unconfined` exposes `/proc/sys`, `/proc/sysrq-trigger` and `/proc/kcore`.
- **Fix:** remove the override; set `RuntimeDefault`. If a syscall is genuinely needed, ship a `Localhost` profile that allows only that.

## Verify
Rerun SCAN. At runtime: `docker inspect <ctr> --format '{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}}'`; in Kubernetes `kubectl get pod <p> -o jsonpath='{.spec.containers[*].securityContext}'`, and inside the container `grep -E 'Cap(Eff|Bnd)|NoNewPrivs|Seccomp' /proc/1/status` (Seccomp `2` means filtered).
