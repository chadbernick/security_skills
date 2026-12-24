# network-policy (networkpolicy-missing, egress-unrestricted, egress-allows-metadata)

As of: 2026-12-24. CIS-K8s-5.3.2; NSA/CISA Kubernetes Hardening Guide, network separation.

## What it is
Without a NetworkPolicy, every pod accepts traffic from every other pod and reaches everything: other namespaces' databases, the API server, and the cloud metadata endpoint at `169.254.169.254`, which hands out the node's IAM credentials. An SSRF or RCE in any pod is a foothold in all of them.
- **networkpolicy-missing:** no policy in the repo covers the namespace. A cluster-wide policy in the repo (Cilium, Calico, AdminNetworkPolicy) counts as coverage.
- **egress-unrestricted:** policies exist in the namespace but they restrict ingress only.
- **egress-allows-metadata:** an egress rule reaches the metadata endpoint on port 80: no `to:` at all (a `ports:` list doesn't help unless it leaves out 80), or an `ipBlock` whose CIDR contains `169.254.169.254` or `fd00:ec2::254` (`0.0.0.0/0`, `128.0.0.0/1`, `169.254.0.0/16`, `::/0`) without an `except` covering it.

SCAN reads only the repo. Policies applied by another repo or by the platform team don't count, so confirm with `kubectl get networkpolicy -A` before treating this as confirmed. The CNI must enforce policies (Calico, Cilium, and cloud CNIs with policy enabled); some don't (CIS-K8s-5.3.1).

## Fix (change class: local)
Default deny in every namespace, then allow what's needed:
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny, namespace: shop }
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: web-egress, namespace: shop }
spec:
  podSelector: { matchLabels: { app: web } }
  policyTypes: [Egress]
  egress:
    - to: [{ podSelector: { matchLabels: { app: db } } }]
      ports: [{ port: 5432 }]
    - to: [{ namespaceSelector: {}, podSelector: { matchLabels: { k8s-app: kube-dns } } }]
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
    - to: [{ ipBlock: { cidr: 0.0.0.0/0, except: [169.254.169.254/32, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16] } }]
      ports: [{ port: 443 }]
```
Also block the metadata endpoint at the node: IMDSv2 with a hop limit of 1 on AWS, the GKE metadata server (Workload Identity) on GCP, and pod identity instead of node credentials.

## Verify
`kubectl exec <pod> -- curl -m 3 http://169.254.169.254/` times out; a request to another namespace's service fails; the allowed paths still work.
