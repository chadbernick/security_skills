# under-attack: contain a container or cluster compromise while fixes ship

As of: 2026-12-24. Use this for P0 rows and escape chains, or when the user reports active exploitation. Every command here changes production: say exactly what it does, ask before each one, and hand the incident to the incident-response skill (`ir.py open --type malware,credential-compromise`) so the steps are approved and logged. Collect evidence before you destroy it.

## First 5 minutes
1. **Preserve evidence.** `kubectl get pod <p> -o yaml > pod.yaml`, `kubectl logs <p> --all-containers --previous`, `kubectl debug` with a snapshot, or `docker inspect` / `docker diff <ctr>` / `docker export <ctr>`. Note the node. A pod that reached the host makes the node itself evidence.
2. **Cut its network, keep it running.** Apply a deny-all NetworkPolicy that selects only that pod, for example by adding the label `quarantine=true`:
   ```yaml
   apiVersion: networking.k8s.io/v1
   kind: NetworkPolicy
   metadata: { name: quarantine, namespace: <ns> }
   spec: { podSelector: { matchLabels: { quarantine: "true" } }, policyTypes: [Ingress, Egress] }
   ```
   Compose: `docker network disconnect <net> <ctr>`.
3. **Revoke what it held.** Delete and recreate its ServiceAccount, which invalidates its tokens. Rotate every secret mounted into or set in the environment of the pod, and the node's cloud role if the metadata endpoint was reachable (check CloudTrail or audit logs for the role's use from unexpected IPs).
4. **Isolate the node** if the chain reached the host (privileged, a runtime socket, a host mount): `kubectl cordon <node>`, then drain it once evidence is collected, and replace it. Don't reuse it.

## Contain by class (while the fix ships)
| Class | Containment |
| --- | --- |
| privileged, host namespaces, dangerous caps | patch the running workload (`kubectl patch`, or redeploy from the fixed manifest); label the namespace `pod-security.kubernetes.io/enforce=baseline` so it can't come back |
| runtime socket / host mount | remove the volume and redeploy; treat every container on that host as reachable |
| RBAC (cluster-admin, wildcard, Secrets read) | `kubectl delete clusterrolebinding <name>` (or rolebinding); recreate the ServiceAccount; review the API audit log for what the account did |
| sa-token-automount with strong RBAC | `automountServiceAccountToken: false`, restart the pods |
| egress open / metadata reachable | default-deny egress in the namespace; IMDSv2 with hop limit 1 (AWS), metadata concealment (GKE); block 169.254.169.254 in the CNI |
| ports published on all interfaces | bind to 127.0.0.1 or close the security group now; check the service's own logs for logins |
| secrets in images, env or git | rotate, then delete the image tags and purge the registry cache; check the provider's audit log |
| image CVE on KEV | block the vulnerable component's exposed path at the gateway; rebuild on a patched base |

## Escape chains
Contain the first step that the attacker hasn't passed yet: an internet-exposed pod with a mounted token and a Secrets-reading role is contained by the token (step 3), even before the RBAC fix ships. Then fix every step, since the next attacker may enter somewhere else.

## Detect a repeat
Alert on: `exec` into pods, new pods in kube-system, ServiceAccount token use from outside the cluster, calls to 169.254.169.254 from pods, privileged pod creation, and new ClusterRoleBindings (API audit log, Falco or Tetragon rules).
