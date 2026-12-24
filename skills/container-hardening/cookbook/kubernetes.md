# kubernetes (sa-token-automount, the pod baseline, admission policy)

As of: 2026-12-24. CIS-K8s-5.1.5, 5.1.6, 5.2.1, 5.7.2 to 5.7.4; NSA/CISA Kubernetes Hardening Guide v1.2.

## What SCAN reads
Every YAML document with `apiVersion` and `kind`: Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, Argo Rollouts and OpenShift DeploymentConfigs (all containers, init containers and ephemeral containers), Services, Ingresses, HTTPRoutes, Roles and bindings, NetworkPolicies (including Cilium and Calico), ServiceAccounts, Secrets and ConfigMaps, and `kind: List`. A `kustomization.yaml` namespace applies to the manifests in its directory. Pod-level `securityContext` is inherited by containers where Kubernetes inherits it (`runAsUser`, `runAsNonRoot`, `seccompProfile`, `appArmorProfile`, `seLinuxOptions`).

Helm templates aren't rendered: run `helm template <release> <chart> -f values-prod.yaml > rendered.yaml` and scan `rendered.yaml` with `--file`. Do the same with `kustomize build` for overlays that patch security settings.

## sa-token-automount (medium)
Every pod gets its service account's token at `/var/run/secrets/kubernetes.io/serviceaccount/token` unless the pod or the account says otherwise. After an RCE, the attacker's first command is `cat` on that file, then calls to the API server. What the token can do is the account's RBAC (cookbook/rbac.md), and SURFACE joins the two: a mounted token whose account can read Secrets cluster-wide is a `cluster` blast radius.
- **Fix:** `automountServiceAccountToken: false` on the pod (or on the ServiceAccount, which pods inherit). Pods that call the API get their own ServiceAccount with a minimal Role, never `default`. For short-lived, audience-bound tokens, use a projected volume:
```yaml
volumes:
  - name: api-token
    projected:
      sources:
        - serviceAccountToken: { path: token, expirationSeconds: 600, audience: my-api }
```

## The pod baseline
The Pod Security Standards `restricted` profile, which the scanner's container rules follow:
```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: app
      image: registry.example.com/app:1.2.3@sha256:...
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources: { limits: { memory: 512Mi } }
```

## Enforce it (surface gap no-admission-policy)
Manifests get fixed one at a time; admission policy stops the next bad one. Label every application namespace:
```yaml
metadata:
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
```
Use `baseline` for namespaces that can't meet `restricted` yet, never `privileged` for application workloads. Kyverno, Gatekeeper or ValidatingAdmissionPolicy add rules PSA doesn't have (image digests, signatures, required NetworkPolicy). Keep workloads out of the `default` namespace (CIS-K8s-5.7.4).

## Verify
`kubectl label --dry-run=server --overwrite ns <ns> pod-security.kubernetes.io/enforce=restricted` lists the pods that would violate it. `kubectl exec <pod> -- ls /var/run/secrets/kubernetes.io/serviceaccount` fails when the token is off.
