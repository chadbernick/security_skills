"""0.6.0: cloud workload identity (IRSA, EKS Pod Identity, GKE and Azure Workload Identity, kube2iam): the
finding, the cloud_identity posture column, the cloud blast radius and its chain, web links and the fleet board."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import report  # noqa: E402
import scan  # noqa: E402
import surface  # noqa: E402

D = "sha256:" + "ab" * 32
HARD = ("      securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}\n"
        "      containers:\n      - name: app\n        image: app:1@" + D + "\n"
        "        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, "
        "capabilities: {drop: [ALL]}}\n        resources: {limits: {memory: 64Mi}}\n")


def deploy(labels="{app: app}", sa="app", annotations=""):
    return ("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: app, namespace: shop}\nspec:\n  selector:\n"
            "    matchLabels: {app: app}\n  template:\n    metadata:\n      labels: " + labels + "\n" + annotations +
            "    spec:\n      serviceAccountName: " + sa + "\n      automountServiceAccountToken: false\n" + HARD +
            "---\napiVersion: v1\nkind: Service\nmetadata: {name: app, namespace: shop}\n"
            "spec: {type: LoadBalancer, selector: {app: app}}\n")


def sa(annotations):
    return ("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app\n  namespace: shop\n  annotations:\n" +
            "".join(f"    {k}: {v}\n" for k, v in annotations.items()))


def run(files):
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    fs = scan.check(scan.collect(str(d)))
    return d, fs, surface.posture(str(d), fs)


def row(s, wl="Deployment/shop/app"):
    return next(r for r in s["workloads"] if r["workload"] == wl)


class Mechanisms(unittest.TestCase):
    def test_each_provider(self):
        cases = {
            "aws": ({"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/app"}, "{app: app}"),
            "gcp": ({"iam.gke.io/gcp-service-account": "app@proj.iam.gserviceaccount.com"}, "{app: app}"),
            "azure": ({"azure.workload.identity/client-id": "00000000-0000-0000-0000-000000000001"},
                      "{app: app, azure.workload.identity/use: 'true'}"),
        }
        for prov, (ann, labels) in cases.items():
            _, fs, s = run({"k8s/sa.yaml": sa(ann), "k8s/app.yaml": deploy(labels)})
            f = [x for x in fs if x["rule"] == "cloud-identity"]
            self.assertEqual(len(f), 1, prov)
            self.assertEqual((f[0]["severity"], f[0]["cloud"]["provider"]), ("low", prov))
            self.assertEqual(row(s)["blast_radius"], "cloud", prov)
            self.assertIn(prov + ":", row(s)["cloud_identity"])
            ch = next(c for c in s["chains"] if c["workload"] == "Deployment/shop/app")
            self.assertEqual((ch["blast_radius"], ch["severity"], ch["requires"]), ("cloud", "high", "all"))

    def test_azure_needs_the_pod_label(self):
        _, fs, s = run({"k8s/sa.yaml": sa({"azure.workload.identity/client-id": "x"}), "k8s/app.yaml": deploy()})
        self.assertNotIn("cloud-identity", [f["rule"] for f in fs])
        self.assertIsNone(row(s)["cloud_identity"])

    def test_kube2iam_and_ack_pod_identity(self):
        _, fs, _ = run({"k8s/app.yaml": deploy(annotations="      annotations: {iam.amazonaws.com/role: app-role}\n")})
        self.assertEqual([f["cloud"]["via"] for f in fs if f["rule"] == "cloud-identity"],
                         ["kube2iam/kiam (pod annotation)"])
        ack = ("apiVersion: eks.services.k8s.aws/v1alpha1\nkind: PodIdentityAssociation\n"
               "metadata: {name: app, namespace: shop}\nspec: {clusterName: c, namespace: shop, serviceAccount: app, "
               "roleARN: 'arn:aws:iam::1:role/app'}\n")
        _, fs, _ = run({"k8s/pia.yaml": ack, "k8s/app.yaml": deploy()})
        self.assertEqual([f["cloud"]["via"] for f in fs if f["rule"] == "cloud-identity"],
                         ["EKS Pod Identity (ACK)"])

    def test_eksctl_admin_policy_is_high_and_critical_chain(self):
        cfg = ("apiVersion: eksctl.io/v1alpha5\nkind: ClusterConfig\nmetadata: {name: c, region: us-east-1}\niam:\n"
               "  podIdentityAssociations:\n  - namespace: shop\n    serviceAccountName: app\n"
               "    permissionPolicyARNs: ['arn:aws:iam::aws:policy/AdministratorAccess']\n")
        repo, fs, s = run({"eksctl.yaml": cfg, "k8s/app.yaml": deploy()})
        f = next(x for x in fs if x["rule"] == "cloud-identity")
        self.assertEqual(f["severity"], "high")
        self.assertIn("AdministratorAccess", f["message"])
        ch = next(c for c in s["chains"] if c["workload"] == "Deployment/shop/app")
        self.assertEqual(ch["severity"], "critical")
        items, _, _ = report.chain_items(s, fs, [], repo)
        self.assertEqual(next(i for i in items if i["workload"] == "Deployment/shop/app")["priority"], "P0")


class RadiusOrder(unittest.TestCase):
    def test_cloud_sits_between_namespace_and_cluster(self):
        self.assertEqual(surface.RADIUS_ORDER, ["container", "network", "namespace", "cloud", "cluster", "host"])
        ann = {"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/app"}
        priv = deploy().replace("allowPrivilegeEscalation: false", "privileged: true")
        _, _, s = run({"k8s/sa.yaml": sa(ann), "k8s/app.yaml": priv})
        self.assertEqual(row(s)["blast_radius"], "host")
        self.assertIn("aws:", row(s)["cloud_identity"])  # still shown

    def test_closing_the_finding_breaks_the_chain(self):
        repo, fs, s = run({"k8s/sa.yaml": sa({"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/app"}),
                           "k8s/app.yaml": deploy()})
        f = next(x for x in fs if x["rule"] == "cloud-identity")
        report.apply_triage(fs, [{"fingerprint": f["fingerprint"], "verdict": "mitigated",
                                  "exposure": "internet_exposed", "evidence": "k8s/sa.yaml:6"}], repo)
        items, broken, _ = report.chain_items(s, fs, [], repo)
        self.assertEqual([b["workload"] for b in broken], ["Deployment/shop/app"])
        self.assertFalse(items)


class ReportAndFleet(unittest.TestCase):
    def test_web_link_column_and_fleet(self):
        repo, fs, s = run({"k8s/sa.yaml": sa({"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/app"}),
                           "k8s/app.yaml": deploy()})
        s["workloads"][0]["context"] = "services/app"
        links = report.web_links(s, [{"rule": "ssrf-fetch", "severity": "high", "file": "services/app/x.js",
                                      "line": 2}])
        self.assertEqual((links[0]["radius"], links[0]["posture"]["cloud_identity"]),
                         ("cloud", "aws: arn:aws:iam::1:role/app"))
        md = report.build(fs, [], s, report.chain_items(s, fs, [], repo)[0], [], [], links)
        self.assertIn("| Cloud identity |", md)
        self.assertIn("**escape chain** to the cloud", md)
        d = Path(tempfile.mkdtemp())
        (d / "r.scan.jsonl").write_text("\n".join(json.dumps(f) for f in fs) + "\n")
        (d / "r.surface.json").write_text(json.dumps(s))
        _, rows = report.fleet(d)
        self.assertEqual((rows[0]["cloud_pivot"], rows[0]["status"]), (1, "AMBER"))


if __name__ == "__main__":
    unittest.main()
