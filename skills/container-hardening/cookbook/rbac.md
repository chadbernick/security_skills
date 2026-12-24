# rbac (rbac-cluster-admin-binding, rbac-anonymous-binding, rbac-wildcard, rbac-secrets-read, rbac-privilege-escalation)

As of: 2026-12-24. CIS-K8s-5.1.1 to 5.1.4, 5.1.8, 5.1.10, 5.1.13.

## What it is
RBAC decides what a stolen token does. AI-driven attackers go straight from RCE to `kubectl auth can-i --list` with the pod's token.

| Rule | Severity | Why it matters |
| --- | --- | --- |
| rbac-cluster-admin-binding | critical (ClusterRoleBinding to a ServiceAccount or broad group), high otherwise | `cluster-admin`, or `admin`/`edit` bound cluster-wide: the pod that runs as that account owns the cluster |
| rbac-anonymous-binding | critical for `system:anonymous`/`system:unauthenticated`, high for `system:authenticated`/`system:serviceaccounts` | anyone who reaches the API server, or every pod's token, gets the role |
| rbac-wildcard | high in a ClusterRole, medium in a Role | `*` verbs or resources grant everything that exists now and every resource added later, including Secrets |
| rbac-secrets-read | high | `get`/`list`/`watch` on Secrets: every credential in scope (`list` returns the values) |
| rbac-privilege-escalation | high | `create` on pods or workloads (a privileged pod is a node escape unless admission blocks it), `pods/exec`, `pods/attach`, `impersonate`, `bind`, `escalate`, `nodes/proxy` (the kubelet API), `serviceaccounts/token` (mint tokens), admission webhooks, CSR approval |

Built-in `system:` roles and aggregated ClusterRoles are skipped. SURFACE lists every binding and joins it to the workloads that run as the account; a mounted token plus one of these is a `namespace` or `cluster` blast radius, and an internet-exposed workload with that radius is an escape chain (P0).

## Fix (change class: local + remote)
- Replace wildcards with the exact resources and verbs. `resourceNames` narrows Secrets access to the one Secret the app reads.
- Bind with a RoleBinding in the app's namespace, not a ClusterRoleBinding, unless the controller genuinely works cluster-wide.
- Never bind roles to `system:anonymous`, `system:unauthenticated` or `system:authenticated`.
- Controllers that need `create pods` (CI runners, operators) run in their own namespace with admission policy enforcing `restricted` there.
- After narrowing a role that a compromised pod held: delete and recreate the ServiceAccount, which invalidates its tokens.
```yaml
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["web-db-credentials"]
    verbs: ["get"]
```

## Verify
`kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>` shows only what the app needs; `kubectl auth can-i get secrets -A --as=system:serviceaccount:<ns>:<sa>` says no.
