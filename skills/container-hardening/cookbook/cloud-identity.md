# cloud-identity (pods that run as a cloud IAM role)

As of: 2026-12-24.

## What it is
The pod runs as a cloud identity. Its credentials are handed to every process in the pod, so an RCE there acts in your cloud account as that role. Kubernetes RBAC, `automountServiceAccountToken: false` and a NetworkPolicy that blocks `169.254.169.254` don't change that: IRSA and Azure inject their own projected token file, and the role is used against the cloud's public STS endpoints.

| Mechanism | Where SCAN reads it |
| --- | --- |
| AWS IRSA | ServiceAccount annotation `eks.amazonaws.com/role-arn`; eksctl `ClusterConfig` `iam.serviceAccounts` (with `attachPolicyARNs`) |
| AWS EKS Pod Identity | ACK `PodIdentityAssociation`; eksctl `iam.podIdentityAssociations` (with `permissionPolicyARNs`) |
| GKE Workload Identity | ServiceAccount annotation `iam.gke.io/gcp-service-account` |
| Azure Workload Identity | ServiceAccount annotation `azure.workload.identity/client-id`, for pods labeled `azure.workload.identity/use: "true"` |
| kube2iam / kiam | pod annotation `iam.amazonaws.com/role` |

The finding is **low** on its own: a narrowly scoped workload identity is the right design, and much better than a broad node role every pod can reach through the metadata endpoint. It's **high** when the repo attaches an admin-level policy (`AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`, `AmazonS3FullAccess`, `SecretsManagerReadWrite`, GCP `roles/owner` / `roles/editor` / `roles/iam.*`, Azure Owner, Contributor or User Access Administrator).

SURFACE puts the identity in the posture table's `cloud_identity` column and gives the workload a `cloud` blast radius when nothing reaches further (host and cluster rank above it: cluster-admin can run a pod as any ServiceAccount, and a host escape reaches every pod's credentials on the node). A workload with a cloud radius gets a chain: **high**, or **critical** with an admin-level policy, so an internet-exposed one is P1 or P0. With `--web-scan`, a web RCE or SSRF in that workload gets the same chain.

What SCAN can't see: the role's actual permissions and trust policy, which usually live in Terraform, CloudFormation or the cloud console. When you find them, judge the role by them. If the policy is admin-level or reaches production data, record a `{"kind": "chain"}` triage record with the policy file as evidence (critical). If it's narrow, close the `cloud-identity` finding as `mitigated` with the policy's `file:line`; that breaks the chain.

## Fix (change class: remote)
- Scope the role to the workload's needs: specific actions on specific resource ARNs, never `*:*` or a FullAccess managed policy.
- One ServiceAccount, and one role, per workload. Don't share a cloud-bound ServiceAccount across deployments.
- Restrict the trust policy to the exact `system:serviceaccount:<ns>:<name>` subject (IRSA `sub` condition, Pod Identity association, GKE `iam.workloadIdentityUser` on the one KSA, the Azure federated credential's subject).
- Add a permissions boundary or SCP so even a widened policy can't reach IAM, KMS key policies or other accounts.
- Under attack: break the trust or detach the policy, then search CloudTrail / Cloud Audit Logs / Azure activity logs for the role's calls since the compromise (cookbook/under-attack.md).

```yaml
# least-privilege IRSA, in eksctl
iam:
  withOIDC: true
  serviceAccounts:
    - metadata: { name: exporter, namespace: shop }
      attachPolicy:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: ["s3:PutObject"]
            Resource: ["arn:aws:s3:::shop-exports/*"]
```

## Verify
`kubectl exec <pod> -- env | grep -E 'AWS_ROLE_ARN|AZURE_CLIENT_ID'` shows which identity a pod gets. `aws iam simulate-principal-policy --policy-source-arn <role> --action-names iam:CreateUser s3:GetObject` (or `gcloud policy-intelligence query-activity`, Azure `az role assignment list --assignee`) shows what it can do.
