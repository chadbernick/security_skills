"""container-hardening rules: rule metadata, the Dockerfile / Compose / Kubernetes checks, and the inventory
they share with surface.py. Standard library only. Read-only: the only file access is reading the repo.
"""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import ch_yaml as Y

# ============================================================ rule metadata
# CIS IDs: CIS Docker Benchmark v1.3.1 numbering (Docker-x.y) and CIS Kubernetes Benchmark v1.10 (K8s-x.y.z).
# NSA: the NSA/CISA Kubernetes Hardening Guide v1.2 section the control belongs to.

NSA_POD = "NSA-K8s: Pod security"
NSA_NET = "NSA-K8s: Network separation and hardening"
NSA_AUTHZ = "NSA-K8s: Authentication and authorization"
NSA_IMG = "NSA-K8s: Building secure container images"
NSA_SA = "NSA-K8s: Protecting Pod service account tokens"
NSA_SECRETS = "NSA-K8s: Secrets"
NSA_RES = "NSA-K8s: Resource policies"


def _r(sev, cwe, cookbook, title, docker=(), k8s=(), nsa=None):
    return {"severity": sev, "cwe": cwe, "cookbook": cookbook, "title": title,
            "cis": [f"CIS-Docker-{x}" for x in docker] + [f"CIS-K8s-{x}" for x in k8s], "nsa": nsa}


RULES = {
    # isolation from the host
    "privileged": _r("critical", "CWE-250", "privileges", "container runs privileged: all capabilities, every "
                     "device, no seccomp/AppArmor confinement; root in it is root on the host", ["5.4"], ["5.2.2"],
                     NSA_POD),
    "runtime-socket-mount": _r("critical", "CWE-668", "host-mounts", "a container runtime socket (docker, "
                               "containerd, CRI-O, podman) is mounted; whoever reaches it starts a privileged "
                               "container on the host", ["5.31"], ["5.2.12"], NSA_POD),
    "sensitive-host-mount": _r("high", "CWE-668", "host-mounts", "a sensitive host path is mounted (host root, "
                               "/etc, /proc, /sys, /var/lib/kubelet, credentials); reading or writing it reaches "
                               "the host", ["5.5"], ["5.2.12"], NSA_POD),
    "host-path-mount": _r("medium", "CWE-668", "host-mounts", "a hostPath volume ties the pod to the node's "
                          "filesystem; prefer an emptyDir, a PVC or a CSI volume", [], ["5.2.12"], NSA_POD),
    "host-device": _r("high", "CWE-668", "host-mounts", "a host device is passed into the container (disks, "
                      "/dev/mem, fuse, kvm) or the device cgroup is opened up", ["5.17"], [], NSA_POD),
    "host-network": _r("high", "CWE-653", "privileges", "shares the host network namespace: binds host ports, "
                       "reaches host-local services and the cloud metadata endpoint, bypasses NetworkPolicy",
                       ["5.9"], ["5.2.5"], NSA_POD),
    "host-pid": _r("high", "CWE-653", "privileges", "shares the host PID namespace: sees and signals every host "
                   "process, and with ptrace or root reads their memory and environment", ["5.15"], ["5.2.3"],
                   NSA_POD),
    "host-ipc": _r("high", "CWE-653", "privileges", "shares the host IPC namespace (shared memory of host "
                   "processes)", ["5.16"], ["5.2.4"], NSA_POD),
    "host-uts": _r("medium", "CWE-653", "privileges", "shares the host UTS namespace (can change the host's "
                   "hostname)", ["5.20"], [], NSA_POD),
    "host-cgroup": _r("medium", "CWE-653", "privileges", "shares the host cgroup namespace", ["5.24"], [], NSA_POD),
    "host-userns": _r("medium", "CWE-653", "privileges", "turns off user-namespace remapping for this container "
                      "(userns_mode: host), so root in it is host uid 0", ["5.30"], [], NSA_POD),
    "ipc-shareable": _r("low", "CWE-653", "privileges", "ipc: shareable lets other containers join this "
                        "container's IPC namespace", ["5.16"], [], NSA_POD),
    "proc-unmasked": _r("high", "CWE-653", "privileges", "/proc is unmasked (procMount: Unmasked or "
                        "systempaths=unconfined); kernel interfaces like /proc/sys and /proc/sysrq-trigger become "
                        "reachable", [], ["5.2.2"], NSA_POD),
    "dangerous-capability": _r("high", "CWE-250", "privileges", "adds a Linux capability that breaks isolation "
                               "(SYS_ADMIN, SYS_MODULE, SYS_PTRACE, DAC_READ_SEARCH, NET_ADMIN, BPF, ALL...)",
                               ["5.3"], ["5.2.8", "5.2.9"], NSA_POD),
    "cap-drop-missing": _r("medium", "CWE-250", "privileges", "doesn't drop all Linux capabilities and add back "
                           "only what it needs", ["5.3"], ["5.2.10"], NSA_POD),
    "no-new-privileges-missing": _r("medium", "CWE-269", "privileges", "no-new-privileges isn't set to true, so "
                                    "a setuid binary can raise privileges inside the container", ["5.25"], [],
                                    NSA_POD),
    "allow-privilege-escalation": _r("medium", "CWE-269", "privileges", "allowPrivilegeEscalation isn't false "
                                     "(Kubernetes defaults it to true), so setuid binaries and file capabilities "
                                     "work", [], ["5.2.6"], NSA_POD),
    "security-profile-disabled": _r("high", "CWE-693", "privileges", "seccomp, AppArmor or SELinux confinement is "
                                    "explicitly turned off (unconfined, label:disable, spc_t)", ["5.1", "5.2",
                                                                                                "5.21"],
                                    ["5.7.2"], NSA_POD),
    "seccomp-missing": _r("medium", "CWE-693", "privileges", "no seccomp profile; Kubernetes runs pods "
                          "Unconfined unless the kubelet's SeccompDefault is on, so every syscall (unshare, "
                          "keyctl, bpf) is open to kernel exploits", [], ["5.7.2"], NSA_POD),
    "runs-as-root": _r("high", "CWE-250", "non-root", "the container runs as root (uid 0)", ["4.1"], ["5.2.7"],
                       NSA_POD),
    "run-as-non-root-missing": _r("medium", "CWE-250", "non-root", "runAsNonRoot isn't true and no non-zero "
                                  "runAsUser is set, so the image's user (often root) decides", [], ["5.2.7"],
                                  NSA_POD),
    "sudo-or-sshd-installed": _r("medium", "CWE-250", "non-root", "sudo or an SSH server is installed in the "
                                 "runtime image", ["5.6"], [], NSA_IMG),
    "writable-rootfs": _r("low", "CWE-732", "filesystem", "the root filesystem is writable; read-only (with tmpfs "
                          "for scratch) stops dropped binaries and persistence", ["5.12"], ["5.7.3"], NSA_POD),
    "world-writable": _r("medium", "CWE-732", "filesystem", "chmod makes files world-writable (777, o+w)", [], [],
                         NSA_IMG),
    "setuid-added": _r("medium", "CWE-269", "filesystem", "chmod adds a setuid/setgid bit; a setuid binary is a "
                       "ready privilege escalation", ["4.8"], [], NSA_IMG),
    # secrets
    "secret-in-image": _r("high", "CWE-798", "secrets", "a secret in a Dockerfile ENV/ARG is baked into an image "
                          "layer, readable with docker history", ["4.10"], [], NSA_IMG),
    "secret-build-arg": _r("medium", "CWE-214", "secrets", "a secret passed as a build ARG and used in RUN is "
                           "recorded in the image history; use RUN --mount=type=secret", ["4.10"], [], NSA_IMG),
    "secret-file-in-image": _r("high", "CWE-538", "secrets", "a key, credential or .env file is copied into the "
                               "image; deleting it in a later layer doesn't remove it", ["4.10"], [], NSA_IMG),
    "secret-in-env": _r("high", "CWE-798", "secrets", "a secret value is written into the container environment "
                        "(visible in the file, docker inspect, kubectl get, /proc/*/environ and crash logs)",
                        [], ["5.4.1"], NSA_SECRETS),
    "env-file-committed": _r("high", "CWE-538", "secrets", "the env_file the service loads is committed to git",
                             [], [], NSA_SECRETS),
    "secret-manifest-committed": _r("high", "CWE-798", "secrets", "a Kubernetes Secret with real values is "
                                    "committed (base64 is encoding, not encryption)", [], ["5.4.2"], NSA_SECRETS),
    "secret-in-configmap": _r("high", "CWE-798", "secrets", "a secret-looking value is stored in a ConfigMap, "
                              "which any pod or user with ConfigMap read can see", [], ["5.4.1"], NSA_SECRETS),
    # build context and supply chain
    "dockerignore-missing": _r("high", "CWE-538", "build-context", "COPY/ADD of the whole build context with no "
                               ".dockerignore bakes .git, .env and local keys into the image", ["4.10"], [],
                               NSA_IMG),
    "dockerignore-incomplete": _r("medium", "CWE-538", "build-context", "the .dockerignore doesn't exclude "
                                  "sensitive files that exist in the build context", ["4.10"], [], NSA_IMG),
    "image-unpinned": _r("medium", "CWE-1357", "image-pinning", "the image is :latest or has no tag; builds and "
                         "deploys aren't reproducible and a moved tag can ship a different image", ["4.2"], [],
                         NSA_IMG),
    "add-remote-url": _r("low", "CWE-494", "supply-chain", "ADD fetches a remote URL without an integrity check",
                         ["4.9"], [], NSA_IMG),
    "add-local-archive": _r("low", "CWE-22", "supply-chain", "ADD of a local archive auto-extracts it; use COPY "
                            "and extract explicitly", ["4.9"], [], NSA_IMG),
    "pipe-to-shell": _r("medium", "CWE-494", "supply-chain", "a downloaded script is piped or substituted "
                        "straight into an interpreter at build time", [], [], NSA_IMG),
    # network exposure and resources
    "port-exposed-all-interfaces": _r("medium", "CWE-1327", "network-exposure", "a database, cache or admin port "
                                      "is published on every host interface; Docker's iptables rules bypass "
                                      "ufw/firewalld INPUT rules", ["5.13"], [], NSA_NET),
    "host-port": _r("medium", "CWE-1327", "network-exposure", "hostPort binds the port on the node's own "
                    "interfaces, outside Service and NetworkPolicy control", [], ["5.2.13"], NSA_NET),
    "nodeport-service": _r("low", "CWE-1327", "network-exposure", "a NodePort Service opens the port on every "
                           "node's IP", [], [], NSA_NET),
    "networkpolicy-missing": _r("medium", "CWE-653", "network-policy", "no NetworkPolicy covers the namespace; "
                                "every pod can reach every other pod, and anything outside", [], ["5.3.2"],
                                NSA_NET),
    "egress-unrestricted": _r("medium", "CWE-653", "network-policy", "NetworkPolicies exist but none restricts "
                              "egress; a compromised pod reaches the cloud metadata endpoint and every internal "
                              "service", [], ["5.3.2"], NSA_NET),
    "egress-allows-metadata": _r("medium", "CWE-918", "network-policy", "an egress rule allows 0.0.0.0/0 without "
                                 "excepting 169.254.169.254, so SSRF or RCE reaches the cloud metadata endpoint",
                                 [], ["5.3.2"], NSA_NET),
    "resource-limits-missing": _r("low", "CWE-770", "resources", "no memory or PID limit; one compromised or "
                                  "runaway container can exhaust the host", ["5.10", "5.28"], [], NSA_RES),
    # identity and RBAC
    "cloud-identity": _r("low", "CWE-250", "cloud-identity", "the pod runs as a cloud IAM identity (IRSA, EKS Pod "
                         "Identity, GKE or Azure Workload Identity, kube2iam); an RCE in it gets that role's cloud "
                         "credentials, whatever its Kubernetes RBAC", [], [], NSA_SA),
    "sa-token-automount": _r("medium", "CWE-522", "kubernetes", "the service account token is mounted into the "
                             "pod; any RCE reads it and calls the Kubernetes API as that account", [],
                             ["5.1.5", "5.1.6"], NSA_SA),
    "rbac-wildcard": _r("high", "CWE-269", "rbac", "a Role or ClusterRole grants * verbs or * resources", [],
                        ["5.1.3"], NSA_AUTHZ),
    "rbac-secrets-read": _r("high", "CWE-269", "rbac", "a role can read Secrets (get/list/watch); every credential "
                            "in scope is one API call away", [], ["5.1.2"], NSA_AUTHZ),
    "rbac-privilege-escalation": _r("high", "CWE-269", "rbac", "a role can escalate: create pods or workloads, "
                                    "exec/attach, impersonate, bind, escalate, nodes/proxy or mint tokens", [],
                                    ["5.1.4", "5.1.8", "5.1.10", "5.1.13"], NSA_AUTHZ),
    "rbac-cluster-admin-binding": _r("critical", "CWE-269", "rbac", "a binding grants cluster-admin (or admin/edit "
                                     "cluster-wide) to a workload or broad subject", [], ["5.1.1"], NSA_AUTHZ),
    "rbac-anonymous-binding": _r("critical", "CWE-306", "rbac", "a binding grants permissions to "
                                 "system:anonymous, system:unauthenticated or every authenticated identity", [],
                                 ["5.1.1"], NSA_AUTHZ),
    # meta
    "parse-error": _r("low", None, "triage", "the file couldn't be parsed; it was not checked"),
}

# Docker's default set (CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, SETFCAP, SYS_CHROOT, ...) isn't listed:
# adding one back after cap_drop: [ALL] restores a default, it doesn't widen it. NET_RAW is a default too, but
# CIS-K8s-5.2.8 calls it out (ARP and DNS spoofing on the node network).
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO",
                  "BPF", "PERFMON", "NET_RAW", "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE", "SYSLOG",
                  "LINUX_IMMUTABLE", "SYS_RESOURCE", "IPC_OWNER", "CHECKPOINT_RESTORE"}
# capabilities that turn an RCE into a host escape on their own (used for the blast radius); SYS_PTRACE only
# reaches the host together with the host PID namespace
ESCAPE_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"}


def cap_name(c) -> str:
    c = str(c).strip().upper()
    return c[4:] if c.startswith("CAP_") else c


# ============================================================ remediation handoff (rule metadata)
# The remediation-plan/v1 contract shared by the security skills (SKILL.md "Output contract").
# autonomy: agent = an automated tool may apply the fix under CI with no person reviewing the change; human = a
#   person reviews it. agent only where ch_fix.py has a deterministic fixer, and only on the instances it handles.
# draft: deterministic = the skill computes the exact edit; agent = an LLM agent may draft a patch for review;
#   none = nothing an agent should write in the repo (rotate a key, change infrastructure, a value only the
#   registry knows, investigate).
# change_class: local, key, remote, dependency, architecture (combined with +), as in the cookbooks.
HUMAN = "a person reviews the change: it can alter what the workload is able to do, or behavior it depends on"
NNP_WHY = ("no-new-privileges only stops a process gaining privileges through setuid binaries or file "
           "capabilities at exec; a workload that doesn't run sudo or su inside the container behaves the same, "
           "and a rescan proves the setting is there")
FIX = {
    "no-new-privileges-missing": ("agent", "deterministic", "local", NNP_WHY),
    "allow-privilege-escalation": ("agent", "deterministic", "local", "allowPrivilegeEscalation: false is "
                                   "Kubernetes' no-new-privileges: " + NNP_WHY),
    "cap-drop-missing": ("agent", "deterministic", "local", "cap_drop: [ALL] on a Compose service with no cap_add "
                         "removes capabilities most services never use; one that needs a default capability "
                         "(CHOWN, SETUID) fails at start, which CI's compose up catches"),
    "privileged": ("human", "agent", "local", "removing privileged changes what the workload can do on the host; a "
                   "person confirms the one device or capability it really needs"),
    "runtime-socket-mount": ("human", "agent", "local", "the workload may depend on the socket (a CI runner, a "
                             "monitoring agent); a person picks the replacement (a narrow API proxy)"),
    "sensitive-host-mount": ("human", "agent", "local", "the workload may read or write that host path; a person "
                             "picks the replacement (a volume, a narrower read-only path)"),
    "host-path-mount": ("human", "agent", "local", "the workload may depend on node files; a person picks an "
                        "emptyDir, PVC or CSI volume"),
    "host-device": ("human", "agent", "local", "the workload may need the device; a person confirms which"),
    "host-network": ("human", "agent", "local", "leaving the host network changes how the service is reached and "
                     "what it reaches; ports have to be published instead"),
    "host-pid": ("human", "agent", "local", HUMAN),
    "host-ipc": ("human", "agent", "local", HUMAN),
    "host-uts": ("human", "agent", "local", HUMAN),
    "host-cgroup": ("human", "agent", "local", HUMAN),
    "host-userns": ("human", "agent", "local", HUMAN),
    "ipc-shareable": ("human", "agent", "local", "other containers may join this IPC namespace on purpose"),
    "proc-unmasked": ("human", "agent", "local", HUMAN),
    "dangerous-capability": ("human", "agent", "local", "the workload may use the capability; a person confirms "
                             "which single one it needs"),
    "security-profile-disabled": ("human", "agent", "local", "the profile was turned off on purpose; a person "
                                  "checks which syscall or path the workload needs (a Localhost profile)"),
    "seccomp-missing": ("human", "agent", "local", "RuntimeDefault blocks syscalls some workloads use (unshare, "
                        "keyctl); a person checks it starts"),
    "runs-as-root": ("human", "agent", "local", "a non-root uid needs every path the app writes owned by it, and "
                     "ports below 1024 moved; MKPATCH --suggest writes a starting edit for review"),
    "run-as-non-root-missing": ("human", "agent", "local", "the image may run as root; runAsNonRoot then stops it "
                                "starting"),
    "sudo-or-sshd-installed": ("human", "agent", "local", "something in the image may call sudo or ssh"),
    "writable-rootfs": ("human", "agent", "local", "a read-only root needs a tmpfs or volume for every path the "
                        "app writes; a person lists them"),
    "world-writable": ("human", "agent", "local", HUMAN),
    "setuid-added": ("human", "agent", "local", "the binary may need the bit to work"),
    "secret-in-image": ("human", "agent", "local+key", "the secret must be rotated by its owner; it is in every "
                        "pushed image layer"),
    "secret-build-arg": ("human", "agent", "local+key", "the secret must be rotated; moving it to a build secret "
                         "changes the build command"),
    "secret-file-in-image": ("human", "agent", "local+key", "the file's credentials must be rotated; it is in every "
                             "pushed image layer"),
    "secret-in-env": ("human", "agent", "local+key", "the secret must be rotated by its owner; moving it to a secret "
                      "store changes deployment"),
    "env-file-committed": ("human", "agent", "local+key", "every value in the file must be rotated, and it has to "
                           "leave git history"),
    "secret-manifest-committed": ("human", "agent", "local+key", "the values must be rotated, and the Secret has to "
                                  "come from a secret manager or sealed secret"),
    "secret-in-configmap": ("human", "agent", "local+key", "the value must be rotated and moved to a Secret"),
    "dockerignore-missing": ("human", "agent", "local+key", "excluding files can break a build that needs them, and "
                             "anything already in the context must be rotated; MKPATCH --suggest writes a starting "
                             ".dockerignore"),
    "dockerignore-incomplete": ("human", "agent", "local+key", "excluding files can break a build that needs them, "
                                "and anything already in the context must be rotated"),
    "image-unpinned": ("human", "none", "local", "the digest has to come from the registry, which this skill never "
                       "contacts, and no agent should guess one; a person (or a tool that pulls the image) pins it"),
    "add-remote-url": ("human", "agent", "local", "the checksum has to be checked against the publisher's"),
    "add-local-archive": ("human", "agent", "local", HUMAN),
    "pipe-to-shell": ("human", "agent", "local", "the installer's checksum has to be checked against the "
                      "publisher's"),
    "port-exposed-all-interfaces": ("human", "agent", "local", "binding to 127.0.0.1 cuts off any other host that "
                                    "connects today; MKPATCH --suggest writes a starting edit"),
    "host-port": ("human", "agent", "local", "clients may reach the node port directly"),
    "nodeport-service": ("human", "agent", "local", "clients may reach the node port directly"),
    "networkpolicy-missing": ("human", "agent", "local", "a default-deny policy needs every real traffic flow "
                              "allowed first; a person lists them"),
    "egress-unrestricted": ("human", "agent", "local", "an egress allow list needs every real destination"),
    "egress-allows-metadata": ("human", "agent", "local", "the workload may use the metadata endpoint on purpose"),
    "resource-limits-missing": ("human", "agent", "local", "the right limit depends on the workload's real usage"),
    "cloud-identity": ("human", "none", "remote", "the role and its policy live in the cloud account, not the repo"),
    "sa-token-automount": ("human", "agent", "local", "an app that calls the Kubernetes API breaks without the "
                           "token; MKPATCH --suggest writes a starting edit"),
    "rbac-wildcard": ("human", "agent", "local+remote", HUMAN + "; live bindings and tokens are cluster state"),
    "rbac-secrets-read": ("human", "agent", "local+remote", HUMAN + "; live bindings and tokens are cluster state"),
    "rbac-privilege-escalation": ("human", "agent", "local+remote", HUMAN + "; live bindings and tokens are "
                                  "cluster state"),
    "rbac-cluster-admin-binding": ("human", "agent", "local+remote", HUMAN + "; live bindings and tokens are "
                                   "cluster state"),
    "rbac-anonymous-binding": ("human", "agent", "local+remote", HUMAN + "; the API server's anonymous auth is "
                               "cluster configuration"),
    "parse-error": ("human", "none", "local", "fix the file so it can be checked"),
    "suppression-file-changed": ("human", "none", "local", "a person checks the pull request isn't hiding its own "
                                 "findings"),
}


def fix_meta(rule: str) -> dict:
    a, d, c, why = FIX.get(rule, ("human", "agent", "local", HUMAN))
    return {"autonomy": a, "draft": d, "change_class": c, "why": why}


def hidden_chars(s: str) -> bool:
    """Characters a reader can't see (bidi controls, zero-width, Unicode Tags, other format/control characters).
    Tab and newline are allowed: a multi-line fix joins its lines with \\n."""
    import unicodedata
    return any(unicodedata.category(c) in ("Cf", "Cc", "Co", "Cs", "Zl", "Zp") and c not in "\t\n" for c in s)


# ============================================================ findings

class Finding(dict):
    def __init__(self, rule, file, line, subject, message, *, severity=None, snippet="", key=None, kind="",
                 workload=None, span=None, scope=None, hint=None, **extra):
        meta = RULES[rule]
        super().__init__(rule=rule, severity=severity or meta["severity"], cwe=meta["cwe"], cis=meta["cis"],
                         nsa=meta["nsa"], file=file, line=int(line or 1), subject=redact(str(subject)),
                         message=redact(message), cookbook=meta["cookbook"], snippet=redact(snippet.strip())[:240],
                         tag="[ch]", kind=kind)
        if workload:
            self["workload"] = workload
        if span:
            self["span"] = [int(span[0] or 1), int(span[1] or span[0] or 1)]
        if scope:
            self["scope"] = scope
        if hint:
            self["exposure_hint"] = hint
        self["_key"] = key if key is not None else f"{subject}|{snippet.strip()}"
        self.update(extra)


# ============================================================ secrets and redaction

TOKEN_FORMATS = re.compile(
    r"(sk-(?:live|proj|ant)?[-_]?[A-Za-z0-9]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{30,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)")
URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@'\"]+):([^/\s@'\"]+)@")
SECRET_NAME = re.compile(r"(?i)(passw(or)?d|passwd|(^|_)pwd($|_)|secret|api[_-]?key|apikey|access[_-]?key|"
                         r"private[_-]?key|signing[_-]?key|token|credential|auth[_-]?(token|key|secret|pass)|"
                         r"client[_-]?secret|(^|_)dsn$|conn(ection)?[_-]?string)")
# names that hold a reference to a secret, or a setting about one, not the secret
NOT_SECRET_NAME = re.compile(r"(?i)(_FILE|_PATH|_DIR|_NAME|_REF|_ARN|_ID|_ENABLED|_ENABLE|_TTL|_EXPIRY|_EXPIRES|"
                             r"_EXPIRATION|_LENGTH|_SIZE|_TYPE|_HEADER|_ALGORITHM|_ALG|_ISSUER|_AUDIENCE|_PROVIDER|"
                             r"_MODE|_ENDPOINT|_URL|_URI|_HOST|_PORT|_VERSION|_LIFETIME|_TIMEOUT|_KIND|_FORMAT)$")
PLACEHOLDER = re.compile(r"(?i)^(change[_-]?me.*|<[^>]*>|x{3,}|\*{3,}|\.{3,}|example.*|.*[_-]example|placeholder|"
                         r"dummy|redacted|\[redacted\]|todo|tbd|none|null|nil|n/a|test|testing|fixme|lab-only.*|"
                         r"your[_-].*|replace[_-]?me.*|insert[_-].*|set[_-]?me.*|fill[_-]?me.*|secret-here|"
                         r"some[_-]?secret|my[_-]?secret)$")
INTERPOLATED = re.compile(r"\$\{|\$\(|\{\{|^\$[A-Za-z_]|%\(|#\{")
BOOLISH = re.compile(r"(?i)^(true|false|yes|no|on|off|enabled?|disabled?|required|optional|\d{1,5})$")


def redact(text: str) -> str:
    if not text:
        return text
    text = URL_CREDS.sub(lambda m: f"{m.group(1)}[REDACTED]@", text)
    text = TOKEN_FORMATS.sub("[REDACTED]", text)
    # KEY=value and key: value where the key names a secret
    text = re.sub(r"(?i)\b([\w.-]*(?:passw(?:or)?d|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
                  r"private[_-]?key|credential|client[_-]?secret)[\w.-]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,}\]]+)",
                  lambda m: m.group(0) if (NOT_SECRET_NAME.search(m.group(1)) or m.group(3) in ("|", ">", "")
                                           or INTERPOLATED.search(m.group(3)))
                  else f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    return text


def secret_value(name: str, value) -> str | None:
    """Why this name/value pair is a committed secret, or None. Values that reference a secret (a file path, a
    ${VAR}, a placeholder) aren't."""
    if value is None or isinstance(value, bool):
        return None
    v = str(value).strip().strip("\"'")
    if not v:
        return None
    if URL_CREDS.search(v) and not INTERPOLATED.search(URL_CREDS.search(v).group(3)) and \
            not PLACEHOLDER.match(URL_CREDS.search(v).group(3)):
        return "a URL with an embedded password"
    if TOKEN_FORMATS.search(v):
        return "a value in a known token or key format"
    name = str(name)
    if not SECRET_NAME.search(name) or NOT_SECRET_NAME.search(name):
        return None
    if INTERPOLATED.search(v) or PLACEHOLDER.match(v) or BOOLISH.match(v) or len(v) < 4:
        return None
    if v.startswith(("/", "./", "~/", "file:", "vault:", "arn:", "sm://", "projects/")) or \
            re.match(r"(?i)^[a-z][a-z0-9+.-]*://", v):
        return None  # a path or a reference, not the secret
    return "a secret-named variable with a literal value"


SECRET_FILE = re.compile(
    r"(?i)(^|/)(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|\.env(\.(?!example|sample|template|dist)[\w.-]+)?|\.npmrc|\.pypirc|"
    r"\.netrc|\.git-credentials|\.dockercfg|\.docker/config\.json|\.aws(/|$)|\.ssh(/|$)|credentials(\.json)?|"
    r"kubeconfig|\.kube(/|$)|[\w.-]*\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx)|secrets?(\.\w+)?|"
    r"[\w.-]*secret[\w.-]*\.(txt|json|ya?ml|env)|service[-_]?account[\w.-]*\.json|gcp[-_][\w.-]*\.json)$")


def secret_file(src: str) -> bool:
    s = src.strip().strip("\"'").rstrip("/")
    if not s or s in (".", "*") or "://" in s:
        return False
    return bool(SECRET_FILE.search(s)) and not s.endswith((".example", ".sample", ".template", ".pub"))


# ============================================================ exposure hints

DEV_PATH = re.compile(r"(?i)(^|/)((docker-)?compose[.-](dev|development|local|override|test|ci|debug)\.ya?ml$|"
                      r"\.devcontainer/|(dev|local|examples?|samples?|demo|sandbox)/|"
                      r"([\w.-]*\.)?dev\.dockerfile$|dockerfile\.(dev|local|debug|test)$)")


def path_hint(rel: str) -> str | None:
    return "dev_only" if DEV_PATH.search(rel.replace(os.sep, "/")) else None


# ============================================================ Dockerfile

@dataclass
class Instr:
    line: int
    end: int
    instr: str
    arg: str


@dataclass
class Stage:
    index: int
    base: str
    alias: str | None
    line: int
    instrs: list = field(default_factory=list)


def parse_dockerfile(text: str) -> list[Instr]:
    """Instructions with continuations joined. Comment and blank lines inside a continued instruction are
    skipped (as BuildKit does), so a comment in the middle of a RUN doesn't hide the lines after it. Heredocs
    (RUN <<EOF ... EOF) are joined into the instruction's argument."""
    lines = text.splitlines()
    esc = "\\"
    for ln in lines[:5]:
        m = re.match(r"^\s*#\s*escape\s*=\s*(\S)\s*$", ln, re.I)
        if m:
            esc = m.group(1)
        elif ln.strip() and not ln.lstrip().startswith("#"):
            break
    out, i = [], 0
    while i < len(lines):
        raw = lines[i]
        start = i + 1
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        buf = raw.rstrip()
        while buf.endswith(esc) and i + 1 < len(lines):
            buf = buf[:-1]
            i += 1
            while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")) and i + 1 < len(lines):
                i += 1
            buf += " " + lines[i].strip()
            buf = buf.rstrip()
        parts = buf.strip().split(None, 1)
        instr, arg = parts[0].upper(), (parts[1] if len(parts) > 1 else "")
        # heredocs: <<EOF, <<-EOF, <<"EOF"
        for m in re.finditer(r"<<(-?)[\"']?([A-Za-z_]\w*)[\"']?", arg):
            dash, word = m.group(1), m.group(2)
            body = []
            while i + 1 < len(lines):
                i += 1
                ln = lines[i]
                if (ln.strip() if dash else ln) == word:
                    break
                body.append(ln)
            arg += "\n" + "\n".join(body)
        out.append(Instr(start, i + 1, instr, arg))
        i += 1
    return out


def _from_parts(arg: str) -> tuple[str, str | None]:
    toks = [t for t in arg.split() if not t.startswith("--")]
    img = toks[0] if toks else ""
    alias = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
    return img, alias


def stages_of(instrs: list[Instr]) -> tuple[list[Stage], dict]:
    """Stages in order, and the global ARG defaults declared before the first FROM."""
    stages, gargs = [], {}
    for ins in instrs:
        if ins.instr == "FROM":
            img, alias = _from_parts(ins.arg)
            img = _subst(img, gargs)
            stages.append(Stage(len(stages), img, alias, ins.line))
        elif not stages:
            if ins.instr == "ARG":
                for k, v in kv_pairs(ins.arg):
                    gargs[k] = v
            continue
        if stages:
            stages[-1].instrs.append(ins)
    return stages, gargs


def _subst(s: str, args: dict) -> str:
    return re.sub(r"\$\{?(\w+)(?::?-([^}]*))?\}?", lambda m: args.get(m.group(1)) or m.group(2) or m.group(0), s)


def kv_pairs(arg: str) -> list[tuple[str, str]]:
    """ENV/ARG argument -> [(key, value)]. 'K=V K2="V 2"', 'K V' (legacy ENV) and bare 'ARG K'."""
    arg = arg.strip()
    if not arg:
        return []
    first = arg.split(None, 1)[0]
    if "=" in first:
        return [(m.group(1), m.group(2).strip("\"'")) for m in
                re.finditer(r'([\w.\-]+)=("(?:\\.|[^"])*"|\'[^\']*\'|\S*)', arg)]
    p = arg.split(None, 1)
    return [(p[0], p[1].strip("\"'") if len(p) > 1 else "")]


def image_unpinned(img: str) -> bool:
    if not img or "@sha256:" in img or img.lower() == "scratch" or "$" in img:
        return False
    last = img.split("/")[-1]
    return ":" not in last or last.rsplit(":", 1)[1] in ("latest", "")


NONROOT_BASE = re.compile(r"(?i)(distroless/[^:@]+:(?:[\w.-]*-)?nonroot|:[\w.-]*nonroot|cgr\.dev/chainguard/(?![^:]*:[^@]*-dev)|"
                          r"nginx-unprivileged|/bitnami/|^bitnami/|-rootless\b)")
ROOT_USERS = ("root", "0")


def user_is_root(u) -> bool | None:
    """True for root (uid 0) in any form (root, 0, 0:0, root:app, 0:1000), False for a named or numeric non-root
    user, None when it's a variable we can't resolve."""
    s = str(u).strip().strip("\"'")
    if not s:
        return None
    name = s.split(":", 1)[0]
    if "$" in name:
        return None
    return name in ROOT_USERS


@dataclass
class DockerInfo:
    rel: str
    path: Path
    instrs: list
    stages: list
    final_user: tuple | None   # (user, line, from_stage_or_base) of the effective user of the last stage
    final_root: bool | None


def effective_user(stages: list[Stage], idx: int, seen=None) -> tuple:
    """(user, line, source) for stage idx: its last USER, or inherited from the stage it builds FROM, or the
    base image's known default (distroless :nonroot and friends), else (None, ...) meaning root by default."""
    seen = seen or set()
    st = stages[idx]
    users = [(i.line, i.arg.strip()) for i in st.instrs if i.instr == "USER"]
    if users:
        return users[-1][1], users[-1][0], "USER"
    parent = next((s for s in stages[:idx] if s.alias and s.alias.lower() == st.base.lower()), None)
    if parent and parent.index not in seen:
        seen.add(parent.index)
        return effective_user(stages, parent.index, seen)
    if NONROOT_BASE.search(st.base):
        return "nonroot", st.line, f"base image {st.base}"
    return None, st.line, "default"


def docker_info(rel: str, path: Path, text: str) -> DockerInfo:
    instrs = parse_dockerfile(text)
    stages, _ = stages_of(instrs)
    fu, fr = None, None
    if stages:
        fu = effective_user(stages, len(stages) - 1)
        fr = True if fu[0] is None else user_is_root(fu[0])
    return DockerInfo(rel, path, instrs, stages, fu, fr)


PIPE_SHELL = re.compile(
    r"(?i)(\b(curl|wget|fetch|iwr|invoke-webrequest|irm)\b[^|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+(\S+=\S+\s+)*)?"
    r"((/usr)?(/local)?/bin/)?(ba|da|z|k|a|fi)?sh\b|"
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?((/usr)?(/local)?/bin/)?(python[23]?(\.\d+)?|perl|ruby|node|php|iex)\b|"
    r"\b(ba|da|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b|"
    r"\b(ba|da|z)?sh\s+<\(\s*(curl|wget)\b|\b(source|\.)\s+<\(\s*(curl|wget)\b|"
    r"\beval\s+[\"']?\$\(\s*(curl|wget)\b)")
ARCHIVE = re.compile(r"(?i)\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst)$")
WORLD_WRITABLE = re.compile(r"\bchmod\s+(-\S+\s+)*([0-7]?[0-7][0-7][2367]|[ugo]*a[ugo]*\+[rwxX]*w|o\+[rwxX]*w|"
                            r"a\+rwx|ugo\+rwx|\+w)\b")
SETUID = re.compile(r"\bchmod\s+(-\S+\s+)*([ugoa]*\+[rwxXt]*s[rwxXt]*|[2467][0-7]{3})\b")
PKG_INSTALL = re.compile(r"\b(apt-get|apt|apk|yum|dnf|microdnf|zypper|tdnf)\s+(-\S+\s+)*(install|add)\b(.*)",
                         re.I | re.S)


def check_dockerfile(info: DockerInfo) -> list[Finding]:
    rel, out = info.rel, []
    stages = info.stages
    hint_file = path_hint(rel)
    aliases = {s.alias.lower() for s in stages if s.alias}
    final_idx = len(stages) - 1
    for st in stages:
        final = st.index == final_idx
        hint = hint_file or (None if final else "build_only")
        stage_note = "" if final else f" (build stage {st.alias or st.index}; it doesn't ship, but its layers sit " \
                                      "in the build cache and in any pushed cache or builder image)"
        if st.base.lower() not in aliases and image_unpinned(st.base):
            out.append(Finding("image-unpinned", rel, st.line, st.base,
                               f"base image '{st.base}' isn't pinned to a tag and digest; a moved or hijacked tag "
                               f"changes what ships{stage_note}", snippet=f"FROM {st.base}", kind="dockerfile",
                               hint=hint))
        args = {}
        for ins in st.instrs:
            a = ins.arg
            if ins.instr in ("ENV", "ARG"):
                for k, v in kv_pairs(a):
                    if ins.instr == "ARG" and not v:
                        args[k] = ins
                        continue
                    why = secret_value(k, v)
                    if why:
                        out.append(Finding("secret-in-image", rel, ins.line, k,
                                           f"{ins.instr} '{k}' holds {why}; it is readable in the image layer "
                                           f"and `docker history`{stage_note}. Rotate it and use a build secret "
                                           "or runtime injection", snippet=f"{ins.instr} {k}=…", kind="dockerfile",
                                           key=f"{ins.instr}|{k}", hint=hint))
            elif ins.instr == "ADD":
                srcs = _copy_sources(a)
                for s in srcs:
                    if re.match(r"(?i)https?://", s):
                        out.append(Finding("add-remote-url", rel, ins.line, s,
                                           "ADD downloads a remote file without checking its digest; use ADD "
                                           "--checksum=sha256:..., or RUN curl + sha256sum -c", snippet=f"ADD {a}",
                                           kind="dockerfile", hint=hint))
                    elif ARCHIVE.search(s) and not re.search(r"--checksum", a):
                        out.append(Finding("add-local-archive", rel, ins.line, s,
                                           f"ADD auto-extracts the local archive '{s}'; use COPY and extract it "
                                           "explicitly so a crafted archive can't surprise you", snippet=f"ADD {a}",
                                           kind="dockerfile", hint=hint))
            if ins.instr in ("COPY", "ADD"):
                for s in _copy_sources(a):
                    if secret_file(s):
                        later_rm = any(i2.instr == "RUN" and re.search(r"\brm\b[^;&|]*" + re.escape(
                            Path(s.rstrip("/")).name), i2.arg) for i2 in st.instrs if i2.line > ins.line)
                        out.append(Finding("secret-file-in-image", rel, ins.line, s,
                                           f"{ins.instr} puts '{s}' into an image layer" +
                                           (" and a later RUN deletes it, but the earlier layer still holds it "
                                            "(docker save | tar x recovers it)" if later_rm else "") + stage_note +
                                           ". Use RUN --mount=type=secret, or keep it out of the image",
                                           snippet=f"{ins.instr} {a}", kind="dockerfile", hint=hint))
            if ins.instr == "RUN":
                if PIPE_SHELL.search(a):
                    out.append(Finding("pipe-to-shell", rel, ins.line, "RUN",
                                       "a downloaded script runs straight from the network at build time; "
                                       "download it, check a pinned digest, then run it",
                                       snippet=PIPE_SHELL.search(a).group(0)[:160], kind="dockerfile",
                                       span=(ins.line, ins.end), hint=hint))
                m = SETUID.search(a)
                if m:
                    out.append(Finding("setuid-added", rel, ins.line, m.group(0),
                                       "chmod adds a setuid/setgid bit; anyone in the container can use it to "
                                       "gain that file owner's privileges", snippet=m.group(0), kind="dockerfile",
                                       span=(ins.line, ins.end), hint=hint))
                m = WORLD_WRITABLE.search(a)
                if m and not (SETUID.search(a) and SETUID.search(a).group(0) == m.group(0)):
                    out.append(Finding("world-writable", rel, ins.line, m.group(0),
                                       "chmod makes paths world-writable; any process (or a different uid after a "
                                       "partial compromise) can replace code there", snippet=m.group(0),
                                       kind="dockerfile", span=(ins.line, ins.end), hint=hint))
                for k, aisn in args.items():
                    if (SECRET_NAME.search(k) and not NOT_SECRET_NAME.search(k)) and \
                            re.search(r"\$\{?" + re.escape(k) + r"\b", a):
                        out.append(Finding("secret-build-arg", rel, aisn.line, k,
                                           f"build arg '{k}' is used by RUN at line {ins.line}; build args are "
                                           "recorded in the image history. Use RUN --mount=type=secret,id=... "
                                           "instead", snippet=f"ARG {k}", kind="dockerfile", key=f"ARG|{k}",
                                           hint=hint))
                        args = {kk: vv for kk, vv in args.items() if kk != k}
                        break
                if final:
                    m = PKG_INSTALL.search(a)
                    if m and re.search(r"(?<![\w-])(sudo|openssh-server|dropbear)(?![\w-])", m.group(4)):
                        what = re.search(r"(?<![\w-])(sudo|openssh-server|dropbear)(?![\w-])", m.group(4)).group(1)
                        out.append(Finding("sudo-or-sshd-installed", rel, ins.line, what,
                                           f"the runtime image installs {what}; sudo undoes a non-root USER and an "
                                           "SSH server is a second way in. Use docker exec / kubectl exec for "
                                           "debugging", snippet=f"RUN ... {what}", kind="dockerfile",
                                           span=(ins.line, ins.end), hint=hint_file))
    if stages:
        u, ln, src = info.final_user
        root = info.final_root
        if root:
            msg = ("the final stage runs as root: no USER is set and the base image's default is root"
                   if u is None else f"the final stage's user is '{u}' (uid 0)")
            out.append(Finding("runs-as-root", rel, ln, "USER", msg + "; an RCE then has root in the container, "
                               "which most escapes need. Add USER 10001 (cookbook/non-root.md)",
                               snippet=f"USER {u}" if u else f"FROM {stages[-1].base}", kind="dockerfile",
                               key="final-user", scope="file", hint=hint_file))
    return out


def _copy_sources(arg: str) -> list[str]:
    a = arg.strip()
    if a.startswith("["):
        try:
            import json
            items = json.loads(a)
            return [str(x) for x in items[:-1]]
        except ValueError:
            pass
    toks = [t for t in a.split("\n", 1)[0].split() if not t.startswith("--")]
    return toks[:-1] if len(toks) >= 2 else []


def copies_whole_context(info: DockerInfo) -> Instr | None:
    """The first COPY/ADD (without --from) whose source is the whole build context."""
    for ins in info.instrs:
        if ins.instr in ("COPY", "ADD") and "--from" not in ins.arg:
            for s in _copy_sources(ins.arg):
                if s.rstrip("/") in (".", "./", "*", "./*", "") or s in (".", "./"):
                    return ins
    return None


# ------------------------------------------------------------ .dockerignore

SENSITIVE_IN_CONTEXT = [".git", ".env", ".env.*", "*.pem", "*.key", "id_rsa", "id_ed25519", ".npmrc", ".pypirc",
                        ".netrc", ".aws", ".ssh", ".kube", "secrets", "credentials", "*.p12", "*.pfx",
                        ".git-credentials", "terraform.tfstate", "*.tfstate", ".docker"]
CONTEXT_SKIP = {"node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build", ".tox", ".next",
                "vendor"}


def sensitive_files(ctx: Path, limit: int = 4000) -> list[str]:
    """Sensitive files and dirs that exist in a build context (relative paths), without following symlinks."""
    found, n = [], 0
    for dirpath, dirnames, filenames in os.walk(ctx):
        n += len(filenames) + len(dirnames)
        if n > limit:
            break
        rel_dir = os.path.relpath(dirpath, ctx)
        for d in list(dirnames):
            rp = d if rel_dir == "." else f"{rel_dir}/{d}"
            if d in (".git", ".aws", ".ssh", ".kube", "secrets", ".docker"):
                found.append(rp)
                dirnames.remove(d)
            elif d in CONTEXT_SKIP:
                dirnames.remove(d)
        for f in filenames:
            rp = f if rel_dir == "." else f"{rel_dir}/{f}"
            if f.endswith((".example", ".sample", ".template", ".pub", ".dist")):
                continue
            if any(fnmatch.fnmatch(f, p) for p in SENSITIVE_IN_CONTEXT if "*" in p or "." in p) or \
                    f in ("id_rsa", "id_ed25519", "credentials", ".git-credentials"):
                found.append(rp)
    return sorted(set(found))[:50]


def _ignore_rx(pat: str):
    p = pat.strip().lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    rx, i = "", 0
    while i < len(p):
        c = p[i]
        if p[i:i + 3] == "**/":
            rx += "(?:.*/)?"
            i += 3
            continue
        if p[i:i + 2] == "**":
            rx += ".*"
            i += 2
            continue
        rx += {"*": "[^/]*", "?": "[^/]"}.get(c, re.escape(c))
        i += 1
    return re.compile(rf"^{rx}(?:/.*)?$")


def dockerignore_excludes(lines: list[str], path: str) -> bool:
    """Whether a .dockerignore (Go filepath.Match plus **, with ! exceptions, last match wins) excludes path."""
    excluded = False
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        neg = s.startswith("!")
        pat = s[1:].strip() if neg else s
        if _ignore_rx(pat).match(path):
            excluded = not neg
    return excluded


def check_build_context(info: DockerInfo, ctx: Path, repo: Path, via: str = "") -> list[Finding]:
    ins = copies_whole_context(info)
    if ins is None or not ctx.is_dir():
        return []
    rel = info.rel
    ignore = None
    for cand in (info.path.parent / f"{info.path.name}.dockerignore", ctx / ".dockerignore"):
        if cand.is_file():
            ignore = cand
            break
    found = sensitive_files(ctx)
    ctx_rel = os.path.relpath(ctx, repo).replace(os.sep, "/")
    ctx_label = "the repo root" if ctx_rel == "." else ctx_rel + "/"
    if ignore is None:
        sev = "high" if found else "medium"
        what = (f"; it holds {', '.join(found[:6])}" + (" …" if len(found) > 6 else "")) if found else ""
        return [Finding("dockerignore-missing", rel, ins.line, ctx_label,
                        f"{ins.instr} copies the whole build context ({ctx_label}{via}) and there is no .dockerignore"
                        f"{what}. Everything in it lands in an image layer: git history, .env files, keys. Add a "
                        ".dockerignore (cookbook/build-context.md)", severity=sev, snippet=f"{ins.instr} {ins.arg}",
                        kind="dockerfile", key=f"context|{ctx_rel}", scope="file", hint=path_hint(rel))]
    lines = ignore.read_text(errors="ignore").splitlines()
    leaks = [f for f in found if not dockerignore_excludes(lines, f)]
    if not leaks:
        return []
    ig_rel = os.path.relpath(ignore, repo).replace(os.sep, "/")
    return [Finding("dockerignore-incomplete", rel, ins.line, ", ".join(leaks[:4]),
                    f"{ins.instr} copies the whole build context ({ctx_label}{via}) and {ig_rel} doesn't exclude "
                    f"{', '.join(leaks[:6])}" + (" …" if len(leaks) > 6 else "") + "; they land in an image layer",
                    snippet=f"{ins.instr} {ins.arg}", kind="dockerfile", key=f"context|{ctx_rel}", scope="file",
                    hint=path_hint(rel), dockerignore=ig_rel)]


# ============================================================ host paths, ports

RUNTIME_SOCKET = re.compile(r"(?i)(docker|containerd|crio|cri-dockerd|podman|dockershim|kubelet|buildkitd|"
                            r"cri)\.sock$|^/(var/)?run/(containerd|crio|docker|podman)/?$|^/(var/)?run/?$")
SENSITIVE_HOST = [
    ("/", "critical", "the host's root filesystem"),
    ("/etc", "critical", "host configuration (shadow, sudoers, cron, kubelet and CNI config)"),
    ("/proc", "critical", "host /proc (core_pattern and sysrq lead to code execution on the host)"),
    ("/sys", "critical", "host /sys (cgroup release_agent, kernel tunables)"),
    ("/root", "critical", "root's home (SSH keys, cloud credentials)"),
    ("/boot", "critical", "the host kernel and bootloader"),
    ("/lib/modules", "critical", "host kernel modules"),
    ("/var/lib/kubelet", "critical", "kubelet state, including every pod's service account tokens and secrets"),
    ("/var/lib/docker", "critical", "every container's filesystem and Docker state"),
    ("/var/lib/containerd", "critical", "every container's filesystem and containerd state"),
    ("/etc/kubernetes", "critical", "cluster credentials and static pod manifests"),
    ("/dev", "high", "host device nodes"),
    ("/var/log", "high", "host logs (and a symlink trick in /var/log reads any host file through the kubelet)"),
    ("/home", "high", "users' home directories"),
    ("/var/run", "high", "runtime sockets and pid files"),
    ("/run", "high", "runtime sockets and pid files"),
    ("/usr", "high", "host binaries"),
    ("/bin", "high", "host binaries"),
    ("/sbin", "high", "host binaries"),
    ("/opt", "medium", "host /opt"),
]
CRED_DIR = re.compile(r"(^|/)(\.ssh|\.aws|\.kube|\.docker|\.gnupg|\.azure|\.config/gcloud|\.netrc)(/|$)")


def classify_host_path(path: str, read_only: bool = False):
    """(rule, severity, what) for a host path mounted into a container, or None for an ordinary data path.
    A read-only mount of a sensitive path is one level less, except runtime sockets: read-only doesn't stop
    talking to a socket."""
    p = str(path or "").strip().strip("\"'")
    if not p or p.startswith("$"):
        return None
    if RUNTIME_SOCKET.search(p.rstrip("/") or "/") and (p.endswith(".sock") or "/run" in p):
        if p.endswith(".sock") or re.match(r"^/(var/)?run/(containerd|crio|docker|podman)/?$", p):
            return "runtime-socket-mount", "critical", f"the container runtime socket {p}"
    if CRED_DIR.search(p) or p.startswith("~"):
        if CRED_DIR.search(p):
            return "sensitive-host-mount", "high", f"credentials ({p})"
        return None
    norm = "/" + p.strip("/") if p != "/" else "/"
    for base, sev, what in SENSITIVE_HOST:
        if norm == base or (base != "/" and norm.startswith(base + "/") and base in
                            ("/etc", "/proc", "/sys", "/root", "/boot", "/var/lib/kubelet", "/var/lib/docker",
                             "/var/lib/containerd", "/etc/kubernetes", "/lib/modules")):
            if norm.startswith(("/etc/localtime", "/etc/timezone", "/sys/fs/cgroup")) and read_only:
                return None
            if norm in ("/etc/localtime", "/etc/timezone", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf",
                        "/etc/machine-id", "/etc/ssl/certs", "/etc/ca-certificates"):
                return None
            if read_only:
                sev = {"critical": "high", "high": "medium", "medium": "low"}[sev]
            return "sensitive-host-mount", sev, what + (" (read-only)" if read_only else "")
    return None


SENSITIVE_PORTS = {22: "SSH", 23: "telnet", 2375: "Docker API (unauthenticated)", 2376: "Docker API",
                   2379: "etcd", 2380: "etcd peer", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
                   1521: "Oracle", 6379: "Redis", 6380: "Redis", 27017: "MongoDB", 27018: "MongoDB",
                   9200: "Elasticsearch", 9300: "Elasticsearch transport", 5601: "Kibana", 11211: "memcached",
                   5984: "CouchDB", 8086: "InfluxDB", 9042: "Cassandra", 7000: "Cassandra", 9092: "Kafka",
                   2181: "ZooKeeper", 5672: "RabbitMQ", 15672: "RabbitMQ admin", 4369: "Erlang epmd",
                   8500: "Consul", 8200: "Vault", 10250: "kubelet", 6443: "Kubernetes API", 9000: "admin console",
                   9001: "MinIO console", 9090: "Prometheus", 9093: "Alertmanager", 3000: "Grafana", 8025: "MailHog",
                   1025: "SMTP", 8081: "admin UI", 9443: "Portainer", 8001: "kube proxy", 50000: "Jenkins agent",
                   4040: "Spark UI", 8888: "Jupyter", 6006: "TensorBoard", 8265: "Ray dashboard", 5000: "registry"}
CRITICAL_PORTS = {2375, 2376, 10250, 2379}


def parse_port(p):
    """Compose port entry -> list of (host_ip, published, target) for every published port."""
    out = []
    if isinstance(p, dict):
        tgt, pub, ip = p.get("target"), p.get("published"), p.get("host_ip")
        if pub is None:
            return []
        for a, b in _ranges(str(pub), str(tgt)):
            out.append((ip, a, b))
        return out
    s = str(p).split("/")[0].strip()
    if not s:
        return []
    ip = None
    m = re.match(r"^\[([^\]]+)\]:(.*)$", s)
    if m:
        ip, s = m.group(1), m.group(2)
    parts = s.rsplit(":", 2) if s.count(":") >= 2 and not m else s.split(":")
    if len(parts) == 3:
        ip, host, tgt = parts
    elif len(parts) == 2:
        host, tgt = parts
    else:
        return []  # target only: a random host port on all interfaces, but not a stable exposure
    if not host:
        return []
    return [(ip, a, b) for a, b in _ranges(host, tgt)]


def _ranges(host: str, tgt: str):
    def rng(x):
        x = x.strip()
        if "-" in x:
            a, b = x.split("-", 1)
            try:
                return list(range(int(a), int(b) + 1))[:50]
            except ValueError:
                return []
        try:
            return [int(x)]
        except ValueError:
            return []
    h, t = rng(host), rng(tgt) if tgt and tgt != "None" else []
    if not t:
        t = h
    if len(h) == len(t):
        return list(zip(h, t))
    return [(a, t[0]) for a in h]


def all_interfaces(ip) -> bool:
    return ip in (None, "", "0.0.0.0", "::", "[::]", "*")


def truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "yes", "on", "1")


def falsy(v) -> bool:
    return v is False or str(v).strip().lower() in ("false", "no", "off", "0")


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


# ============================================================ Compose

COMPOSE_NAME = re.compile(r"(?i)^(docker-)?compose([.-][\w-]+)*\.ya?ml$")


@dataclass
class ComposeService:
    file: str
    name: str
    svc: dict
    line: int
    end: int
    context: Path | None = None
    dockerfile: str | None = None      # repo-relative Dockerfile this service builds
    target: str | None = None


def compose_services(rel: str, path: Path, doc, repo: Path) -> list[ComposeService]:
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return []
    out = []
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        cs = ComposeService(rel, str(name), svc, services.lc.get(name, getattr(svc, "line", 1)) if hasattr(
            services, "lc") else 1, getattr(svc, "end", 0) or 0)
        b = svc.get("build")
        if b is not None:
            ctx, dfile = (b, None) if not isinstance(b, dict) else (b.get("context", "."), b.get("dockerfile"))
            if isinstance(b, dict):
                cs.target = b.get("target")
            ctx = str(ctx or ".")
            if "://" not in ctx and not ctx.startswith("git@"):
                cdir = (path.parent / ctx).resolve()
                cs.context = cdir
                df = (cdir / str(dfile or "Dockerfile")).resolve()
                if df.is_file() and df.is_relative_to(repo):
                    cs.dockerfile = os.path.relpath(df, repo).replace(os.sep, "/")
        out.append(cs)
    return out


def security_opts(svc) -> dict:
    """security_opt list -> {'no-new-privileges': bool, 'seccomp': str, 'apparmor': str, 'label': [..],
    'systempaths': str}. Accepts key:value, key=value and bare no-new-privileges (which means true)."""
    out = {"label": []}
    for s in _as_list(svc.get("security_opt")):
        s = str(s).strip()
        m = re.match(r"^([\w-]+)\s*[:=]\s*(.*)$", s)
        k, v = (m.group(1).lower(), m.group(2).strip()) if m else (s.lower(), "")
        if k == "no-new-privileges":
            out[k] = v == "" or truthy(v)
        elif k == "label":
            out["label"].append(v.lower())
        else:
            out[k] = v.lower()
    return out


def check_compose_service(cs: ComposeService, docker: dict, tracked=None) -> list[Finding]:
    """One Compose service. `docker` maps repo-relative Dockerfile paths to DockerInfo, for the cross-file
    checks. `tracked(path)` says whether a file is committed to git."""
    svc, rel, name = cs.svc, cs.file, cs.name
    lc = getattr(svc, "lc", {})
    sl = cs.line
    wl = f"compose:{name}"
    hint = path_hint(rel)
    out = []

    def at(k):
        return lc.get(k, sl)

    def F(rule, line, subject, msg, key, **kw):
        kw.setdefault("hint", hint)
        out.append(Finding(rule, rel, line, subject, msg, kind="compose", workload=wl, key=f"{wl}|{key}", **kw))

    if truthy(svc.get("privileged")):
        F("privileged", at("privileged"), name, f"service '{name}' runs privileged: every capability, every host "
          "device, no seccomp or AppArmor; a shell in it is a shell on the host", "privileged",
          snippet="privileged: true")
    nm = str(svc.get("network_mode") or "")
    if nm == "host":
        F("host-network", at("network_mode"), name, f"service '{name}' uses the host network: it binds host ports, "
          "reaches services on the host's loopback and the cloud metadata endpoint", "network_mode",
          snippet="network_mode: host")
    for key, rule in (("pid", "host-pid"), ("ipc", "host-ipc"), ("uts", "host-uts"), ("cgroup", "host-cgroup"),
                      ("userns_mode", "host-userns")):
        if str(svc.get(key) or "").lower() == "host":
            F(rule, at(key), name, f"service '{name}' sets {key}: host; {RULES[rule]['title']}", key,
              snippet=f"{key}: host")
    if str(svc.get("ipc") or "").lower() == "shareable":
        F("ipc-shareable", at("ipc"), name, f"service '{name}' sets ipc: shareable; other containers can join its "
          "IPC namespace", "ipc", snippet="ipc: shareable")
    # mounts
    for idx, vol in enumerate(_as_list(svc.get("volumes"))):
        src, ro = None, False
        if isinstance(vol, dict):
            if str(vol.get("type", "bind")) == "bind" or vol.get("type") is None:
                src, ro = vol.get("source"), truthy(vol.get("read_only"))
        else:
            parts = str(vol).split(":")
            if len(parts) >= 2:
                src = parts[0]
                ro = len(parts) >= 3 and "ro" in parts[2].split(",")
        if not src or not (str(src).startswith(("/", "~", "\\\\.\\pipe")) or "docker_engine" in str(src)):
            continue
        if "docker_engine" in str(src):
            c = ("runtime-socket-mount", "critical", "the Docker named pipe")
        else:
            c = classify_host_path(src, ro)
        if c:
            rule, sev, what = c
            vl = getattr(svc.get("volumes"), "lc", [])
            F(rule, vl[idx] if idx < len(vl) else at("volumes"), f"{name}:{src}",
              f"service '{name}' mounts {what}" + ("" if rule != "runtime-socket-mount" else
                                                   "; that is root on the host, read-only or not") +
              ". Remove it, or use a narrow API proxy (cookbook/host-mounts.md)", f"volume|{src}", severity=sev,
              snippet=str(vol) if not isinstance(vol, dict) else f"source: {src}")
    for idx, d in enumerate(_as_list(svc.get("devices"))):
        host = (d.get("source") if isinstance(d, dict) else str(d).split(":")[0]) or ""
        bad = re.search(r"^/dev/(mem|kmem|port|sd[a-z]|nvme|xvd|vd[a-z]|hd[a-z]|disk|dm-|mapper|loop|fuse|kvm|"
                        r"vhost|mapper)", str(host))
        dl = getattr(svc.get("devices"), "lc", [])
        F("host-device", dl[idx] if idx < len(dl) else at("devices"), f"{name}:{host}",
          f"service '{name}' passes host device {host} into the container" +
          (" (raw disk, memory or hypervisor access reaches the host)" if bad else ""), f"device|{host}",
          severity="high" if bad else "medium", snippet=f"devices: {host}")
    for r in _as_list(svc.get("device_cgroup_rules")):
        if re.match(r"^\s*a\b|\*:\*", str(r)):
            F("host-device", at("device_cgroup_rules"), name, f"service '{name}' opens the device cgroup ('{r}'); "
              "any device node it can create is usable", f"devcgroup|{r}", snippet=str(r))
    caps_add = {cap_name(c) for c in _as_list(svc.get("cap_add"))}
    caps_drop = {cap_name(c) for c in _as_list(svc.get("cap_drop"))}
    bad = sorted(caps_add & DANGEROUS_CAPS)
    if bad:
        F("dangerous-capability", at("cap_add"), name, f"service '{name}' adds {', '.join(bad)}; grant only the one "
          "capability the workload needs", "cap_add", snippet=f"cap_add: {sorted(caps_add)}",
          severity="high", caps=bad)
    opts = security_opts(svc)
    if opts.get("seccomp") == "unconfined" or opts.get("apparmor") == "unconfined" or "disable" in opts["label"] \
            or any("type:spc_t" in x for x in opts["label"]):
        which = [x for x, c in (("seccomp", opts.get("seccomp") == "unconfined"),
                                ("AppArmor", opts.get("apparmor") == "unconfined"),
                                ("SELinux", "disable" in opts["label"] or any("spc_t" in x for x in opts["label"])))
                 if c]
        F("security-profile-disabled", at("security_opt"), name, f"service '{name}' turns off {' and '.join(which)} "
          "confinement; kernel attack surface and file access controls the default profile blocks are open",
          "security_opt|profile", snippet="security_opt: unconfined")
    if opts.get("systempaths") == "unconfined":
        F("proc-unmasked", at("security_opt"), name, f"service '{name}' sets systempaths=unconfined, unmasking "
          "/proc and /sys paths Docker hides", "systempaths", snippet="systempaths=unconfined")
    if not opts.get("no-new-privileges"):
        F("no-new-privileges-missing", at("security_opt") if "security_opt" in svc else sl, name,
          f"service '{name}' doesn't set security_opt no-new-privileges:true" +
          (" (it is set to false)" if opts.get("no-new-privileges") is False else "") +
          "; a setuid binary can raise privileges inside the container", "nnp", span=(sl, cs.end))
    if "ALL" not in caps_drop and not truthy(svc.get("privileged")):
        F("cap-drop-missing", at("cap_drop") if "cap_drop" in svc else sl, name,
          f"service '{name}' doesn't drop all capabilities (cap_drop: [ALL]) and add back only what it needs",
          "cap_drop", span=(sl, cs.end))
    if not truthy(svc.get("read_only")):
        F("writable-rootfs", at("read_only") if "read_only" in svc else sl, name,
          f"service '{name}' doesn't set read_only: true; a read-only root filesystem (tmpfs for scratch) stops "
          "dropped tools and persistence", "read_only", span=(sl, cs.end))
    # user, with the Dockerfile it builds
    info = docker.get(cs.dockerfile) if cs.dockerfile else None
    user = svc.get("user")
    if user is not None and user_is_root(user):
        over = ""
        if info and info.final_root is False:
            over = f"; this overrides the non-root USER {info.final_user[0]} set at {info.rel}:{info.final_user[1]}"
        F("runs-as-root", at("user"), name, f"service '{name}' runs as '{user}' (uid 0){over}. Use a non-root uid "
          "(user: \"10001\")", "user", snippet=f"user: {user}")
    elif user is None and info and cs.target:
        st = next((s for s in info.stages if s.alias and s.alias.lower() == str(cs.target).lower()), None)
        if st:
            u, uln, _ = effective_user(info.stages, st.index)
            if (u is None or user_is_root(u)) and info.final_root is False:
                F("runs-as-root", at("build"), name, f"service '{name}' builds target stage '{cs.target}' of "
                  f"{info.rel}, which runs as root (the file's last stage is non-root, but this service doesn't "
                  "ship it)", "target-user", snippet=f"target: {cs.target}")
    img = svc.get("image")
    if img and "build" not in svc and image_unpinned(str(img)):
        F("image-unpinned", at("image"), str(img), f"service '{name}' uses image '{img}' with no tag or :latest; "
          "pin a tag and digest (image: name:1.2.3@sha256:...)", "image", snippet=f"image: {img}")
    # environment
    env = svc.get("environment")
    items = []
    if isinstance(env, dict):
        items = [(k, v, getattr(env, "lc", {}).get(k, at("environment"))) for k, v in env.items()]
    else:
        el = getattr(env, "lc", []) if env is not None else []
        for i, e in enumerate(_as_list(env)):
            if "=" in str(e):
                k, v = str(e).split("=", 1)
                items.append((k, v, el[i] if i < len(el) else at("environment")))
    for k, v, ln in items:
        why = secret_value(k, v)
        if why:
            F("secret-in-env", ln, f"{name}.{k}", f"service '{name}' sets environment '{k}' to {why}; it is in the "
              "file, in `docker inspect` and in every process's environment. Rotate it, then use Compose secrets "
              "or an env_file kept out of git", f"env|{k}", snippet=f"{k}: …")
    for ef in _as_list(svc.get("env_file")):
        p = ef.get("path") if isinstance(ef, dict) else ef
        if p and tracked and tracked(str(p)):
            F("env-file-committed", at("env_file"), f"{name}:{p}", f"service '{name}' loads env_file '{p}', and that "
              "file is committed to git; treat every value in it as leaked and rotate", f"env_file|{p}",
              snippet=f"env_file: {p}")
    # ports
    for idx, p in enumerate(_as_list(svc.get("ports"))):
        for ip, pub, tgt in parse_port(p):
            label = SENSITIVE_PORTS.get(tgt) or SENSITIVE_PORTS.get(pub)
            if label and all_interfaces(ip):
                pl = getattr(svc.get("ports"), "lc", [])
                F("port-exposed-all-interfaces", pl[idx] if idx < len(pl) else at("ports"), f"{name}:{pub}",
                  f"service '{name}' publishes {label} (port {tgt}) on every host interface as {pub}; bind it to "
                  f"127.0.0.1 (\"127.0.0.1:{pub}:{tgt}\") or drop the mapping. Docker's NAT rules bypass "
                  "ufw/firewalld INPUT rules", f"port|{pub}",
                  severity="high" if tgt in CRITICAL_PORTS else "medium", snippet=f"ports: {p}")
                break
    # limits
    dep = svc.get("deploy") if isinstance(svc.get("deploy"), dict) else {}
    lim = ((dep.get("resources") or {}).get("limits") or {}) if isinstance(dep.get("resources"), dict) else {}
    missing = []
    if not (svc.get("mem_limit") or lim.get("memory")):
        missing.append("memory")
    if not (svc.get("pids_limit") or lim.get("pids")):
        missing.append("PIDs")
    if missing:
        F("resource-limits-missing", sl, name, f"service '{name}' has no {' or '.join(missing)} limit (mem_limit, "
          "pids_limit or deploy.resources.limits); a fork bomb or memory leak in it takes the host down",
          "limits", span=(sl, cs.end))
    return out


# ============================================================ Kubernetes

WORKLOAD_KINDS = {"Pod": ("spec",), "Deployment": ("spec", "template", "spec"),
                  "StatefulSet": ("spec", "template", "spec"), "DaemonSet": ("spec", "template", "spec"),
                  "ReplicaSet": ("spec", "template", "spec"), "ReplicationController": ("spec", "template", "spec"),
                  "Job": ("spec", "template", "spec"), "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
                  "Rollout": ("spec", "template", "spec"), "DeploymentConfig": ("spec", "template", "spec")}
TEMPLATE_LABELS = {k: v[:-1] + ("metadata",) if len(v) > 1 else ("metadata",) for k, v in WORKLOAD_KINDS.items()}


CLUSTER_SCOPED = {"ClusterRole", "ClusterRoleBinding", "Namespace", "Node", "PersistentVolume", "StorageClass",
                  "CustomResourceDefinition", "PriorityClass", "MutatingWebhookConfiguration",
                  "ValidatingWebhookConfiguration", "CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy",
                  "AdminNetworkPolicy", "BaselineAdminNetworkPolicy"}


@dataclass
class K8sObj:
    file: str
    doc: dict
    kind: str
    name: str
    namespace: str | None
    line: int
    end: int

    @property
    def ns(self) -> str:
        return self.namespace or "default"

    @property
    def ident(self) -> str:
        if self.kind in CLUSTER_SCOPED:
            return f"{self.kind}/{self.name}"
        return f"{self.kind}/{self.ns}/{self.name}"


def _get(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def k8s_objects(rel: str, docs: list, default_ns: str | None = None) -> list[K8sObj]:
    out = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "List" and isinstance(d.get("items"), list):
            out += k8s_objects(rel, d["items"], default_ns)
            continue
        if not d.get("apiVersion") or not d.get("kind"):
            continue
        md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        out.append(K8sObj(rel, d, str(d["kind"]), str(md.get("name") or "?"), md.get("namespace") or default_ns,
                          getattr(d, "line", 1), getattr(d, "end", 0)))
    return out


def pod_spec(o: K8sObj):
    path = WORKLOAD_KINDS.get(o.kind)
    return _get(o.doc, *path) if path else None


def pod_labels(o: K8sObj) -> dict:
    path = TEMPLATE_LABELS.get(o.kind)
    if o.kind == "Pod":
        return _get(o.doc, "metadata", "labels") or {}
    return _get(o.doc, *path, "labels") or {} if path else {}


def pod_annotations(o: K8sObj) -> dict:
    if o.kind == "Pod":
        return _get(o.doc, "metadata", "annotations") or {}
    path = TEMPLATE_LABELS.get(o.kind)
    return (_get(o.doc, *path, "annotations") or {}) if path else {}


def containers(spec) -> list[tuple[str, dict]]:
    out = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in _as_list(spec.get(key)) if isinstance(spec, dict) else []:
            if isinstance(c, dict):
                out.append((key, c))
    return out


def _l(m, k, default):
    return getattr(m, "lc", {}).get(k, default) if isinstance(m, dict) else default


def check_k8s_workload(o: K8sObj, sa_automount: dict | None = None, cloud: dict | None = None) -> list[Finding]:
    """Pod-spec checks for one workload. sa_automount maps (ns, serviceaccount) to its automount setting; cloud
    maps (ns, serviceaccount) to the cloud identities bound to it (cloud_identities())."""
    spec = pod_spec(o)
    if not isinstance(spec, dict):
        return []
    rel, out = o.file, []
    psc = spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {}
    hint = path_hint(rel)
    sline = getattr(spec, "line", o.line)
    pspan = (sline, getattr(spec, "end", 0) or o.end or sline)

    def F(rule, line, subject, msg, key, **kw):
        kw.setdefault("hint", hint)
        out.append(Finding(rule, rel, line, subject, msg, kind="k8s", workload=o.ident, key=f"{o.ident}|{key}",
                           **kw))

    for k, rule in (("hostNetwork", "host-network"), ("hostPID", "host-pid"), ("hostIPC", "host-ipc")):
        if truthy(spec.get(k)):
            F(rule, _l(spec, k, sline), o.ident, f"{o.ident} sets {k}: true; {RULES[rule]['title']}", k,
              snippet=f"{k}: true")
    # volumes; a hostPath counts as read-only when every container mounts it readOnly
    mounts: dict = {}
    for _, c in containers(spec):
        for vm in _as_list(c.get("volumeMounts")):
            if isinstance(vm, dict):
                mounts.setdefault(vm.get("name"), []).append(truthy(vm.get("readOnly")))
    for i, v in enumerate(_as_list(spec.get("volumes"))):
        if not isinstance(v, dict):
            continue
        hp = v.get("hostPath")
        if isinstance(hp, dict) and hp.get("path"):
            p = str(hp["path"])
            ro = bool(mounts.get(v.get("name"))) and all(mounts[v.get("name")])
            c = classify_host_path(p, ro)
            vl = getattr(spec.get("volumes"), "lc", [])
            ln = vl[i] if i < len(vl) else _l(spec, "volumes", sline)
            if c:
                rule, sev, what = c
                F(rule, ln, f"{o.ident}:{p}", f"{o.ident} mounts {what} from the node (hostPath {p}); "
                  + ("whoever reaches the socket starts privileged containers on the node" if
                     rule == "runtime-socket-mount" else "a compromised container reads or rewrites the node"),
                  f"hostPath|{p}", severity=sev, snippet=f"hostPath: {p}")
            else:
                F("host-path-mount", ln, f"{o.ident}:{p}", f"{o.ident} mounts hostPath {p}; it ties the pod to "
                  "the node and is a common escape primitive (symlinks, writable host dirs). Prefer emptyDir, a "
                  "PVC or CSI", f"hostPath|{p}", snippet=f"hostPath: {p}")
    # identity
    sa = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
    pod_am = spec.get("automountServiceAccountToken")
    sa_am = (sa_automount or {}).get((o.ns, sa))
    if not falsy(pod_am) and not (pod_am is None and falsy(sa_am)):
        F("sa-token-automount", _l(spec, "automountServiceAccountToken", _l(spec, "serviceAccountName", sline)),
          f"{o.ident}:{sa}", f"{o.ident} mounts the token of service account '{sa}' at "
          "/var/run/secrets/kubernetes.io/serviceaccount; an RCE in any container reads it and calls the API "
          "server as that account. Set automountServiceAccountToken: false unless the app calls the API",
          "automount", serviceaccount=sa, span=pspan)
    ann = pod_annotations(o)
    for ci in pod_cloud_identities(o, sa, cloud or {}):
        F("cloud-identity", _l(spec, "serviceAccountName", sline), f"{o.ident}:{ci['identity']}",
          f"{o.ident} runs as {ci['provider']} identity {ci['identity']} ({ci['via']}, {ci['where']}). The "
          "credentials are injected whether or not the Kubernetes token is automounted, so an RCE here acts in "
          "the cloud account as that role" + (f"; it holds {ci['admin']}" if ci.get("admin") else
                                              "; check what the role can do (its policy isn't in this repo)"),
          f"cloud|{ci['provider']}|{ci['identity']}", severity="high" if ci.get("admin") else None,
          cloud=ci, span=pspan)
    seccomp_pod = _get(psc, "seccompProfile", "type") or ann.get("seccomp.security.alpha.kubernetes.io/pod")
    for ckey, c in containers(spec):
        cname = str(c.get("name") or "?")
        csc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        cl = getattr(c, "line", sline)
        cspan = (cl, getattr(c, "end", 0) or cl)
        who = f"{o.ident} container '{cname}'"
        ck = f"{ckey}/{cname}"

        def cline(k, d=None):
            return _l(csc, k, _l(c, "securityContext", cl)) if k in csc else (d or cl)

        priv = truthy(csc.get("privileged"))
        if priv:
            F("privileged", cline("privileged"), who, f"{who} runs privileged: all capabilities and host devices, "
              "no seccomp or AppArmor; root in it is root on the node", f"{ck}|privileged",
              snippet="privileged: true")
        if truthy(_get(csc, "windowsOptions", "hostProcess")) or truthy(_get(psc, "windowsOptions", "hostProcess")):
            F("privileged", cline("windowsOptions"), who, f"{who} is a Windows HostProcess container, which runs "
              "directly on the node", f"{ck}|hostProcess", snippet="hostProcess: true")
        if str(csc.get("procMount") or "").lower() == "unmasked":
            F("proc-unmasked", cline("procMount"), who, f"{who} sets procMount: Unmasked", f"{ck}|procMount",
              snippet="procMount: Unmasked")
        if not priv and not falsy(csc.get("allowPrivilegeEscalation")):
            F("allow-privilege-escalation", cline("allowPrivilegeEscalation"), who,
              f"{who} " + ("sets allowPrivilegeEscalation: true" if truthy(csc.get("allowPrivilegeEscalation"))
                           else "doesn't set allowPrivilegeEscalation: false (the default is true)") +
              "; setuid binaries and file capabilities can raise privileges", f"{ck}|ape", span=cspan)
        uid = csc.get("runAsUser", psc.get("runAsUser"))
        nonroot = csc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        if uid is not None and str(uid).strip() == "0":
            F("runs-as-root", cline("runAsUser", _l(psc, "runAsUser", cl)), who, f"{who} sets runAsUser: 0 (root)",
              f"{ck}|uid", snippet="runAsUser: 0")
        elif not truthy(nonroot) and (uid is None or str(uid).strip() == ""):
            F("run-as-non-root-missing", cl, who, f"{who} sets neither runAsNonRoot: true nor a non-zero "
              "runAsUser, so it runs as the image's user, which is root unless the Dockerfile says otherwise",
              f"{ck}|nonroot", span=cspan)
        if not truthy(csc.get("readOnlyRootFilesystem")):
            F("writable-rootfs", cline("readOnlyRootFilesystem"), who, f"{who} doesn't set "
              "readOnlyRootFilesystem: true (mount an emptyDir for scratch paths)", f"{ck}|rofs", span=cspan)
        caps = csc.get("capabilities") if isinstance(csc.get("capabilities"), dict) else {}
        add = {cap_name(x) for x in _as_list(caps.get("add"))}
        drop = {cap_name(x) for x in _as_list(caps.get("drop"))}
        bad = sorted(add & DANGEROUS_CAPS)
        if bad:
            F("dangerous-capability", _l(caps, "add", cline("capabilities")), who, f"{who} adds {', '.join(bad)}",
              f"{ck}|capadd", snippet=f"add: {sorted(add)}", caps=bad)
        if "ALL" not in drop and not priv:
            F("cap-drop-missing", cline("capabilities"), who, f"{who} doesn't drop ALL capabilities "
              "(capabilities: {drop: [ALL]})", f"{ck}|capdrop", span=cspan)
        sc = _get(csc, "seccompProfile", "type") or ann.get(f"container.seccomp.security.alpha.kubernetes.io/{cname}") \
            or seccomp_pod
        aa = _get(csc, "appArmorProfile", "type") or _get(psc, "appArmorProfile", "type") or \
            ann.get(f"container.apparmor.security.beta.kubernetes.io/{cname}")
        se = _get(csc, "seLinuxOptions", "type") or _get(psc, "seLinuxOptions", "type")
        off = [x for x, cond in (("seccomp", str(sc or "").lower() == "unconfined"),
                                 ("AppArmor", str(aa or "").lower() == "unconfined"),
                                 ("SELinux (spc_t)", str(se or "") == "spc_t")) if cond]
        if off and not priv:
            F("security-profile-disabled", cline("seccompProfile", _l(psc, "seccompProfile", cl)), who,
              f"{who} runs {' and '.join(off)} unconfined", f"{ck}|profile", snippet="type: Unconfined")
        elif not sc and not priv:
            F("seccomp-missing", cl, who, f"{who} has no seccomp profile (pod or container seccompProfile: "
              "{type: RuntimeDefault})", f"{ck}|seccomp", span=cspan)
        img = c.get("image")
        if img and image_unpinned(str(img)):
            F("image-unpinned", _l(c, "image", cl), str(img), f"{who} uses image '{img}' with no tag or :latest; "
              "pin name:tag@sha256:...", f"{ck}|image", snippet=f"image: {img}")
        for i, e in enumerate(_as_list(c.get("env"))):
            if isinstance(e, dict) and "value" in e:
                why = secret_value(e.get("name"), e.get("value"))
                if why:
                    el = getattr(c.get("env"), "lc", [])
                    F("secret-in-env", el[i] if i < len(el) else _l(c, "env", cl), f"{who}:{e.get('name')}",
                      f"{who} sets env '{e.get('name')}' to {why}; it is in the manifest, `kubectl get -o yaml` "
                      "and the process environment. Rotate it; use secretKeyRef, a mounted Secret volume or the "
                      "Secrets Store CSI driver", f"{ck}|env|{e.get('name')}", snippet=f"{e.get('name')}: …")
        for i, p in enumerate(_as_list(c.get("ports"))):
            if isinstance(p, dict) and p.get("hostPort"):
                F("host-port", _l(p, "hostPort", cl), f"{who}:{p.get('hostPort')}", f"{who} binds hostPort "
                  f"{p.get('hostPort')} on the node", f"{ck}|hostPort|{p.get('hostPort')}",
                  snippet=f"hostPort: {p.get('hostPort')}")
        if ckey == "containers":
            lim = _get(c, "resources", "limits") or {}
            if not (isinstance(lim, dict) and lim.get("memory")):
                F("resource-limits-missing", _l(c, "resources", cl), who, f"{who} has no memory limit; one "
                  "container can exhaust the node", f"{ck}|limits", span=cspan)
    return out


def check_k8s_config(o: K8sObj) -> list[Finding]:
    """Secrets and ConfigMaps committed with real values."""
    out = []
    if o.kind == "Secret":
        if str(o.doc.get("type") or "") == "kubernetes.io/service-account-token":
            return []
        keys = []
        for section in ("data", "stringData"):
            d = o.doc.get(section)
            if not isinstance(d, dict):
                continue
            for k, v in d.items():
                val = str(v or "")
                if section == "data":
                    try:
                        val = base64.b64decode(val + "=" * (-len(val) % 4), validate=False).decode("utf-8", "ignore")
                    except (ValueError, TypeError):
                        pass
                val = val.strip()
                if val and not INTERPOLATED.search(str(v)) and not PLACEHOLDER.match(val) and len(val) >= 4:
                    keys.append((k, getattr(d, "lc", {}).get(k, o.line)))
        if keys:
            out.append(Finding("secret-manifest-committed", o.file, keys[0][1], o.ident,
                               f"{o.ident} is committed with values for {', '.join(k for k, _ in keys[:6])}; base64 "
                               "is not encryption. Rotate them, then use Sealed Secrets, SOPS, External Secrets or "
                               "the Secrets Store CSI driver", kind="k8s", workload=o.ident, key=o.ident,
                               span=(o.line, o.end), hint=path_hint(o.file)))
    elif o.kind == "ConfigMap":
        d = o.doc.get("data")
        if isinstance(d, dict):
            for k, v in d.items():
                why = secret_value(k, v)
                if why:
                    out.append(Finding("secret-in-configmap", o.file, getattr(d, "lc", {}).get(k, o.line),
                                       f"{o.ident}:{k}", f"{o.ident} stores '{k}' as {why}; ConfigMaps aren't "
                                       "access-controlled like Secrets. Rotate it and move it to a Secret or an "
                                       "external store", snippet=f"{k}: …", kind="k8s", workload=o.ident,
                                       key=f"{o.ident}|{k}", span=(o.line, o.end), hint=path_hint(o.file)))
    elif o.kind == "Service" and str(_get(o.doc, "spec", "type") or "") == "NodePort":
        out.append(Finding("nodeport-service", o.file, _l(o.doc.get("spec"), "type", o.line), o.ident,
                           f"{o.ident} is a NodePort Service: the port is open on every node's IP, outside any "
                           "Ingress or load balancer controls", snippet="type: NodePort", kind="k8s",
                           workload=o.ident, key=o.ident, span=(o.line, o.end), hint=path_hint(o.file)))
    return out


# ------------------------------------------------------------ RBAC

READ = {"get", "list", "watch", "*"}
WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs",
             "replicationcontrollers"}


def rule_perms(rules) -> dict:
    """Summarize a role's rules: wildcard, secrets read, and escalation verbs (with the rule index)."""
    out = {"wildcard": [], "secrets": [], "escalation": [], "cluster_admin_like": False}
    for i, r in enumerate(_as_list(rules)):
        if not isinstance(r, dict):
            continue
        verbs = {str(v).lower() for v in _as_list(r.get("verbs"))}
        res = {str(v).lower() for v in _as_list(r.get("resources"))}
        groups = {str(v) for v in _as_list(r.get("apiGroups"))}
        names = _as_list(r.get("resourceNames"))
        if r.get("nonResourceURLs") and not res:
            continue
        if "*" in verbs or "*" in res:
            out["wildcard"].append(i)
            if "*" in verbs and "*" in res and ("*" in groups or not groups or "" in groups):
                out["cluster_admin_like"] = True
        if (("secrets" in res) or ("*" in res and ("" in groups or "*" in groups))) and verbs & READ and not names:
            out["secrets"].append(i)
        esc = []
        if res & {"pods/exec", "pods/attach", "pods/portforward"} and verbs & {"create", "get", "*"}:
            esc.append("exec/attach into pods")
        if verbs & {"impersonate", "escalate", "bind"}:
            esc.append("/".join(sorted(verbs & {"impersonate", "escalate", "bind"})))
        if res & {"nodes/proxy"}:
            esc.append("nodes/proxy (kubelet API)")
        if "serviceaccounts/token" in res and verbs & {"create", "*"}:
            esc.append("mint service account tokens")
        if (res & WORKLOADS or "*" in res) and verbs & {"create", "update", "patch", "*"}:
            esc.append("create or change workloads (a privileged pod is a node escape)")
        if res & {"mutatingwebhookconfigurations", "validatingwebhookconfigurations"} and \
                verbs & {"create", "update", "patch", "*"}:
            esc.append("rewrite admission webhooks")
        if "certificatesigningrequests/approval" in res and verbs & {"update", "patch", "*"}:
            esc.append("approve certificate requests")
        if esc:
            out["escalation"].append((i, esc))
    return out


def check_rbac(o: K8sObj) -> list[Finding]:
    out = []
    if o.kind in ("Role", "ClusterRole"):
        if o.kind == "ClusterRole" and (o.name.startswith("system:") or o.doc.get("aggregationRule")):
            return []
        rules = o.doc.get("rules")
        rl = getattr(rules, "lc", [])
        perms = rule_perms(rules)
        scope = "cluster-wide" if o.kind == "ClusterRole" else f"in namespace {o.ns}"

        def at(i):
            return rl[i] if i < len(rl) else o.line

        if perms["wildcard"]:
            out.append(Finding("rbac-wildcard", o.file, at(perms["wildcard"][0]), o.ident,
                               f"{o.ident} grants * verbs or resources {scope}; list the exact resources and verbs",
                               severity="high" if o.kind == "ClusterRole" else "medium", kind="k8s",
                               workload=o.ident, key=f"{o.ident}|wildcard", span=(o.line, o.end)))
        if perms["secrets"]:
            out.append(Finding("rbac-secrets-read", o.file, at(perms["secrets"][0]), o.ident,
                               f"{o.ident} can read Secrets {scope}; whoever holds it holds every credential there",
                               kind="k8s", workload=o.ident, key=f"{o.ident}|secrets", span=(o.line, o.end)))
        if perms["escalation"]:
            i, what = perms["escalation"][0]
            allw = sorted({w for _, ws in perms["escalation"] for w in ws})
            out.append(Finding("rbac-privilege-escalation", o.file, at(i), o.ident,
                               f"{o.ident} can {'; '.join(allw)} {scope}", kind="k8s", workload=o.ident,
                               key=f"{o.ident}|escalation", span=(o.line, o.end)))
    elif o.kind in ("RoleBinding", "ClusterRoleBinding"):
        ref = o.doc.get("roleRef") if isinstance(o.doc.get("roleRef"), dict) else {}
        role = str(ref.get("name") or "")
        subs = [s for s in _as_list(o.doc.get("subjects")) if isinstance(s, dict)]
        names = [f"{s.get('kind')}:{s.get('name')}" for s in subs]
        anon = [s for s in subs if str(s.get("name")) in ("system:anonymous", "system:unauthenticated")]
        broad = [s for s in subs if str(s.get("name")) in ("system:authenticated", "system:serviceaccounts")
                 or str(s.get("name", "")).startswith("system:serviceaccounts:")]
        if anon or broad:
            out.append(Finding("rbac-anonymous-binding", o.file, _l(o.doc, "subjects", o.line), o.ident,
                               f"{o.ident} binds {ref.get('kind')} '{role}' to "
                               f"{', '.join(str(s.get('name')) for s in anon + broad)}; "
                               + ("anyone who can reach the API server gets it" if anon else
                                  "every authenticated identity, including every pod's token, gets it"),
                               severity="critical" if anon else "high", kind="k8s", workload=o.ident,
                               key=f"{o.ident}|anon", span=(o.line, o.end)))
        if role == "cluster-admin" or (o.kind == "ClusterRoleBinding" and role in ("admin", "edit")):
            sa_subs = [s for s in subs if s.get("kind") == "ServiceAccount"]
            sev = "critical" if o.kind == "ClusterRoleBinding" and (sa_subs or broad or anon) else "high"
            out.append(Finding("rbac-cluster-admin-binding", o.file, _l(ref, "name", o.line), o.ident,
                               f"{o.ident} grants '{role}' " + ("cluster-wide" if o.kind == "ClusterRoleBinding"
                                                               else f"in namespace {o.ns}") +
                               f" to {', '.join(names) or 'nobody'}" +
                               ("; a pod running as that service account owns the cluster" if sa_subs and
                                o.kind == "ClusterRoleBinding" else ""), severity=sev, kind="k8s",
                               workload=o.ident, key=f"{o.ident}|admin", span=(o.line, o.end)))
    return out


# ------------------------------------------------------------ NetworkPolicy

GLOBAL_POLICY_KINDS = {"CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy", "AdminNetworkPolicy",
                       "BaselineAdminNetworkPolicy"}
NS_POLICY_KINDS = {"NetworkPolicy", "CiliumNetworkPolicy"}


def policy_has_egress(o: K8sObj) -> bool:
    spec = o.doc.get("spec") if isinstance(o.doc.get("spec"), dict) else {}
    types = [str(t) for t in _as_list(spec.get("policyTypes"))]
    if o.kind == "NetworkPolicy":
        return "Egress" in types or "egress" in spec
    return "egress" in spec or "egressDeny" in spec


IMDS = [ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")]


def _ports_reach_imds(ports) -> bool:
    """Whether an egress rule's ports allow 80/TCP, where every major cloud's metadata endpoint listens. No
    ports means every port; a named port or one without a number can't be ruled out."""
    ports = [p for p in _as_list(ports) if isinstance(p, dict)]
    if not ports:
        return True
    for p in ports:
        if str(p.get("protocol") or "TCP").upper() != "TCP":
            continue
        port = p.get("port")
        if port is None or not str(port).isdigit():
            return True
        lo, hi = int(port), int(p.get("endPort") or port)
        if lo <= 80 <= hi:
            return True
    return False


def metadata_open(o: K8sObj):
    """(line, why) when a NetworkPolicy egress rule lets pods reach the metadata endpoint, else None: a rule
    with no 'to' (every destination), or an ipBlock whose CIDR contains 169.254.169.254 (or AWS's IPv6
    fd00:ec2::254) with no except covering it, on ports that include 80."""
    if o.kind != "NetworkPolicy":
        return None
    spec = o.doc.get("spec") if isinstance(o.doc.get("spec"), dict) else {}
    eg = spec.get("egress")
    el = getattr(eg, "lc", [])
    for i, r in enumerate(_as_list(eg)):
        if not isinstance(r, dict) or not _ports_reach_imds(r.get("ports")):
            continue
        ln = el[i] if i < len(el) else o.line
        to = _as_list(r.get("to"))
        if not to:
            return ln, "an egress rule with no 'to' allows every destination" + (
                " on the ports it lists, including 80" if r.get("ports") else "")
        for t in to:
            ib = t.get("ipBlock") if isinstance(t, dict) else None
            if not isinstance(ib, dict):
                continue
            try:
                net = ipaddress.ip_network(str(ib.get("cidr")), strict=False)
                excepts = [ipaddress.ip_network(str(x), strict=False) for x in _as_list(ib.get("except"))]
            except ValueError:
                continue
            for ip in IMDS:
                if ip.version == net.version and ip in net and not any(ip.version == x.version and ip in x
                                                                       for x in excepts):
                    return ln, f"ipBlock {net} contains {ip} and no except covers it"
    return None


def check_network_policies(objs: list[K8sObj]) -> list[Finding]:
    workloads = [o for o in objs if o.kind in WORKLOAD_KINDS and isinstance(pod_spec(o), dict)]
    if not workloads:
        return []
    out = []
    has_global = any(o.kind in GLOBAL_POLICY_KINDS for o in objs)
    pols = [o for o in objs if o.kind in NS_POLICY_KINDS]
    by_ns: dict[str, list] = {}
    for p in pols:
        by_ns.setdefault(p.ns, []).append(p)
    seen = set()
    for w in workloads:
        if w.ns in seen or (w.kind == "Pod" and w.ns == "kube-system"):
            continue
        seen.add(w.ns)
        ps = by_ns.get(w.ns, [])
        if not ps and not has_global:
            out.append(Finding("networkpolicy-missing", w.file, w.line, w.ns,
                               f"no NetworkPolicy in this repo covers namespace '{w.ns}' (first workload: {w.ident}); "
                               "pods there accept traffic from every pod and reach everything, including "
                               "169.254.169.254. Add a default-deny policy and allow what's needed "
                               "(cookbook/network-policy.md)", kind="k8s", workload=w.ident, key=f"ns|{w.ns}",
                               scope="file", hint=path_hint(w.file)))
        elif ps and not has_global and not any(policy_has_egress(p) for p in ps):
            out.append(Finding("egress-unrestricted", ps[0].file, ps[0].line, w.ns,
                               f"the NetworkPolicies in namespace '{w.ns}' restrict ingress only; egress is open, "
                               "so an SSRF or RCE reaches the metadata endpoint and every internal service",
                               kind="k8s", workload=ps[0].ident, key=f"egress|{w.ns}", scope="file",
                               hint=path_hint(ps[0].file)))
    for p in pols:
        m = metadata_open(p)
        if m:
            out.append(Finding("egress-allows-metadata", p.file, m[0], p.ident,
                               f"{p.ident}: {m[1]}, so pods it selects reach the cloud metadata endpoint (IAM "
                               "credentials). Add except: [169.254.169.254/32] (and fd00:ec2::254/128)", kind="k8s",
                               workload=p.ident, key=f"{p.ident}|meta", span=(p.line, p.end),
                               hint=path_hint(p.file)))
    return out


# ------------------------------------------------------------ cloud workload identity

CLOUD_SA_ANNOTATIONS = {
    "eks.amazonaws.com/role-arn": ("aws", "IRSA (ServiceAccount annotation)"),
    "iam.gke.io/gcp-service-account": ("gcp", "GKE Workload Identity (ServiceAccount annotation)"),
    "azure.workload.identity/client-id": ("azure", "Azure Workload Identity (ServiceAccount annotation)"),
}
KUBE2IAM = ("iam.amazonaws.com/role", "kube2iam/kiam (pod annotation)")
# managed policies and roles that make the identity an administrator of the account or project
ADMIN_POLICY = re.compile(r"(?i)(AdministratorAccess|PowerUserAccess|IAMFullAccess|SecretsManagerReadWrite|"
                          r"AmazonS3FullAccess|roles/(owner|editor)|roles/iam\.|/Owner$|/Contributor$|"
                          r"User Access Administrator)")


def cloud_identities(objs: list[K8sObj]) -> dict:
    """(namespace, serviceaccount) -> [{provider, identity, via, where, admin}], from ServiceAccount annotations,
    ACK PodIdentityAssociation objects and eksctl ClusterConfig (iam.serviceAccounts, podIdentityAssociations).
    The cloud side (the role's trust policy and permissions) usually lives elsewhere; when an eksctl config in
    the repo attaches an admin-level managed policy, 'admin' names it."""
    out: dict = {}

    def add(ns, sa, **ci):
        if sa:
            out.setdefault((ns or "default", str(sa)), []).append(ci)

    for o in objs:
        if o.kind == "ServiceAccount":
            ann = _get(o.doc, "metadata", "annotations") or {}
            for k, (prov, via) in CLOUD_SA_ANNOTATIONS.items():
                if ann.get(k):
                    add(o.ns, o.name, provider=prov, identity=str(ann[k]), via=via,
                        where=f"{o.file}:{_l(_get(o.doc, 'metadata', 'annotations'), k, o.line)}", admin=None,
                        needs_pod_label=prov == "azure")
        elif o.kind == "PodIdentityAssociation":
            spec = o.doc.get("spec") if isinstance(o.doc.get("spec"), dict) else {}
            add(spec.get("namespace") or o.ns, spec.get("serviceAccount"), provider="aws",
                identity=str(spec.get("roleARN") or spec.get("roleArn") or "?"), via="EKS Pod Identity (ACK)",
                where=f"{o.file}:{o.line}", admin=None)
        elif o.kind == "ClusterConfig" and str(o.doc.get("apiVersion", "")).startswith("eksctl.io"):
            iam = o.doc.get("iam") if isinstance(o.doc.get("iam"), dict) else {}
            for i, sa in enumerate(_as_list(iam.get("serviceAccounts"))):
                if not isinstance(sa, dict):
                    continue
                md = sa.get("metadata") if isinstance(sa.get("metadata"), dict) else {}
                pols = [str(x) for x in _as_list(sa.get("attachPolicyARNs"))] + \
                    [str(x) for x in _as_list(sa.get("attachRoleARN"))]
                admin = next((x for x in pols if ADMIN_POLICY.search(x)), None)
                add(md.get("namespace"), md.get("name"), provider="aws",
                    identity=str(sa.get("roleName") or sa.get("attachRoleARN") or f"eksctl role for {md.get('name')}"),
                    via="IRSA (eksctl iam.serviceAccounts)", where=f"{o.file}:{getattr(sa, 'line', o.line)}",
                    admin=admin)
            for pa in _as_list(iam.get("podIdentityAssociations")):
                if not isinstance(pa, dict):
                    continue
                pols = [str(x) for x in _as_list(pa.get("permissionPolicyARNs"))]
                admin = next((x for x in pols if ADMIN_POLICY.search(x)), None)
                add(pa.get("namespace"), pa.get("serviceAccountName"), provider="aws",
                    identity=str(pa.get("roleARN") or pa.get("roleName") or f"eksctl role for {pa.get('serviceAccountName')}"),
                    via="EKS Pod Identity (eksctl)", where=f"{o.file}:{getattr(pa, 'line', o.line)}", admin=admin)
    return out


def pod_cloud_identities(o: K8sObj, sa: str, cloud: dict) -> list[dict]:
    """The cloud identities a workload's pods get: its ServiceAccount's, plus a kube2iam/kiam role annotation on
    the pod. Azure Workload Identity injects credentials only into pods labeled azure.workload.identity/use."""
    labels = pod_labels(o)
    out = []
    for ci in cloud.get((o.ns, sa), []):
        if ci.get("needs_pod_label") and str(labels.get("azure.workload.identity/use")).lower() != "true":
            continue
        out.append({k: v for k, v in ci.items() if k != "needs_pod_label"})
    role = pod_annotations(o).get(KUBE2IAM[0])
    if role:
        out.append({"provider": "aws", "identity": str(role), "via": KUBE2IAM[1], "where": f"{o.file}:{o.line}",
                    "admin": None})
    return out


def sa_automount_map(objs: list[K8sObj]) -> dict:
    return {(o.ns, o.name): o.doc.get("automountServiceAccountToken") for o in objs if o.kind == "ServiceAccount"}


# ============================================================ metadata for SARIF

SUPPRESSION_CHANGED = {"id": "suppression-file-changed", "cwe": "CWE-1188", "severity": "medium",
                       "cookbook": "triage", "cis": [], "nsa": None,
                       "message": "the pull request changes the suppression file; check that it isn't hiding its "
                                  "own findings"}


def rule_meta() -> list[dict]:
    out = [{"id": k, "cwe": v["cwe"], "severity": v["severity"], "cookbook": v["cookbook"], "message": v["title"],
            "cis": v["cis"], "nsa": v["nsa"]} for k, v in RULES.items()]
    return out + [SUPPRESSION_CHANGED]
