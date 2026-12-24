# Environment: Kubernetes (EKS, AKS, GKE, self-managed)

Plan env: `kubernetes`. Pair it with the cloud environment the cluster runs in. Pod credentials usually lead to cloud credentials (IRSA, Pod Identity, Workload Identity, node instance roles).

## Evidence

- **Control-plane audit log.** EKS: the CloudWatch log group `/aws/eks/<cluster>/cluster`, and only if audit logging was enabled. AKS: the `kube-audit` diagnostic category. Self-managed: the API server's `--audit-log-path`.
- **Workload and RBAC state** (`k8s-preserve`), and previous container logs (`--previous`). Container filesystems vanish when the pod is deleted, so snapshot the node volume first if a container was compromised.
- **Runtime detections:** GuardDuty EKS Runtime Monitoring, Defender for Containers, Falco.

## What to look for

- A web-facing pod with a shell (the web-compromise pattern), then `kubectl` use from inside the pod with its service account token, then secrets listed and read cluster-wide.
- New ClusterRoleBindings to `cluster-admin`, new privileged or hostPath pods, DaemonSets you didn't deploy, and images from registries you don't use.
- The metadata service reached from a pod. This is the node's instance role, which is why hop limit 1 and IMDSv2 matter on nodes.

## Traps

- **Deleting a pod destroys the evidence and the controller recreates it.** To get a clean replacement while keeping the compromised one for analysis, quarantine it: relabel it out of its Service and apply a deny-all NetworkPolicy (`k8s-quarantine`).
- **A NetworkPolicy does nothing without a CNI that enforces it.** Confirm yours does (Calico, Cilium, VPC CNI with network policy enabled, Azure NPM) before you rely on one.
- **Service account tokens:** projected tokens expire on their own, but legacy secret-based tokens don't. Delete those (`k8s-sa-revoke`), and revoke the cloud role's sessions too.
- Review the manifests afterward (a container scanner, or the optional `container-hardening` companion skill). Privileged pods, a missing `securityContext`, and mounted docker sockets are the usual escalation paths.
