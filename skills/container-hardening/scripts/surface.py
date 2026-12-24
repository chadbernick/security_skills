#!/usr/bin/env python3
"""container-hardening surface: map what runs, what is exposed, and how far an attacker gets from each workload.

Stage 1 of the skill. Read-only and local. For every Compose service and Kubernetes workload it records:

  exposure      internet_exposed (a LoadBalancer/NodePort Service, an Ingress or HTTPRoute, hostNetwork+hostPort,
                or a Compose port published on every interface), internal_cluster, dev_only (dev overlays,
                .devcontainer) or build_only, with the file:line that decides it
  posture       non_root, read_only, no_new_privileges, caps_dropped, privileged, host namespaces and mounts,
                service account token mounted, the RBAC the account holds, egress policy, secrets in env
  blast_radius  host (an escape primitive is present), cluster (the mounted token can take the cluster),
                cloud (the pod runs as a cloud IAM identity: IRSA, EKS Pod Identity, GKE or Azure Workload
                Identity, kube2iam), namespace, network (open egress reaches the metadata endpoint and every service) or container
  chains        exposure -> escape/pivot steps, each step a scan finding with its fingerprint

It also links Compose services to the Dockerfiles they build, lists dev overlays, Helm templates it couldn't
render, NetworkPolicy coverage per namespace and every RBAC binding, and reports surface gaps (no admission
policy engine, workloads in the default namespace, one flat Compose network).

The posture rows are the `container_posture` / blast-radius summary to put next to web-app-hardening's P0/P1
list: for a web RCE or SSRF in a service, they answer "what does the attacker get next".

Usage
  surface.py --repo DIR [--scan SCAN.jsonl] [--format json|md] [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ch_rules as R  # noqa: E402
import scan as S  # noqa: E402

HOST_ESCAPE = {"privileged", "runtime-socket-mount", "proc-unmasked"}
HOST_ESCAPE_SEV = {"sensitive-host-mount": "critical", "host-device": "high"}
# cloud sits below cluster: cluster-admin can run a pod as any ServiceAccount, cloud-bound ones included, and a
# host escape reaches every pod's credentials on the node
RADIUS_ORDER = ["container", "network", "namespace", "cloud", "cluster", "host"]
EXPOSURE_ORDER = ["build_only", "dev_only", "internal_cluster", "internet_exposed"]


def _is_escape(f: dict, host_pid: bool = False) -> bool:
    r = f["rule"]
    if r in HOST_ESCAPE:
        return True
    if r in HOST_ESCAPE_SEV:
        return S.SEV_ORDER[f["severity"]] >= S.SEV_ORDER[HOST_ESCAPE_SEV[r]]
    if r == "dangerous-capability":
        caps = set(f.get("caps") or [])
        return bool(caps & R.ESCAPE_CAPS) or ("SYS_PTRACE" in caps and host_pid)
    return False


def _selector_matches(sel: dict, labels: dict) -> bool:
    return bool(sel) and all(str(labels.get(k)) == str(v) for k, v in sel.items())


BROAD_GROUPS = ("system:authenticated", "system:serviceaccounts")


def rbac_index(objs, findings=()) -> tuple[dict, list]:
    """(ns, serviceaccount) -> [grant], and every binding as a row. A grant is {role, scope, perms, where,
    fingerprints}: the fingerprints of the scan findings on the role and the binding, so closing them with
    evidence breaks the chain they're in. Bindings to the built-in groups every pod token belongs to
    (system:authenticated, system:serviceaccounts, system:serviceaccounts:<ns>) are indexed under
    ('*', '*') or (ns, '*'); grants_for() merges them in."""
    by_wl: dict = {}
    for f in findings:
        if str(f.get("rule", "")).startswith("rbac-") and f.get("workload"):
            by_wl.setdefault(f["workload"], []).append(f["fingerprint"])
    roles = {}
    for o in objs:
        if o.kind in ("Role", "ClusterRole"):
            roles[(o.kind, o.ns if o.kind == "Role" else None, o.name)] = o
    grants: dict = {}
    rows = []
    for b in objs:
        if b.kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        ref = b.doc.get("roleRef") if isinstance(b.doc.get("roleRef"), dict) else {}
        rk, rn = str(ref.get("kind") or "ClusterRole"), str(ref.get("name") or "")
        role = roles.get((rk, b.ns if rk == "Role" else None, rn))
        if rn == "cluster-admin":
            perms = {"cluster_admin": True}
        elif role is not None:
            p = R.rule_perms(role.doc.get("rules"))
            perms = {"cluster_admin": p["cluster_admin_like"], "wildcard": bool(p["wildcard"]),
                     "secrets_read": bool(p["secrets"]),
                     "escalation": sorted({w for _, ws in p["escalation"] for w in ws})}
        else:
            perms = {"unknown_role": True}
        scope = "cluster" if b.kind == "ClusterRoleBinding" else f"namespace {b.ns}"
        role_ident = f"ClusterRole/{rn}" if rk == "ClusterRole" else f"Role/{b.ns}/{rn}"
        fps = by_wl.get(role_ident, []) + by_wl.get(b.ident, [])
        for s in R._as_list(b.doc.get("subjects")):
            if not isinstance(s, dict):
                continue
            subj = f"{s.get('kind')}:{s.get('namespace') or b.ns}/{s.get('name')}" if s.get("kind") == \
                "ServiceAccount" else f"{s.get('kind')}:{s.get('name')}"
            rows.append({"subject": subj, "role": f"{rk}/{rn}", "scope": scope, "perms": perms,
                         "where": f"{b.file}:{b.line}"})
            g = {"role": f"{rk}/{rn}", "scope": scope, "perms": perms, "where": f"{b.file}:{b.line}",
                 "fingerprints": fps}
            name = str(s.get("name") or "")
            if s.get("kind") == "ServiceAccount":
                grants.setdefault((s.get("namespace") or b.ns, name), []).append(g)
            elif s.get("kind") == "Group" and name in BROAD_GROUPS:
                grants.setdefault(("*", "*"), []).append({**g, "via": f"group {name}"})
            elif s.get("kind") == "Group" and name.startswith("system:serviceaccounts:"):
                grants.setdefault((name.split(":", 2)[2], "*"), []).append({**g, "via": f"group {name}"})
    return grants, rows


def grants_for(grants: dict, ns: str, sa: str) -> list:
    return grants.get((ns, sa), []) + grants.get((ns, "*"), []) + grants.get(("*", "*"), [])


def rbac_power(grants: list) -> tuple[str, str | None, list]:
    """('cluster'|'namespace'|'none', why, fingerprints) for a service account's grants."""
    best, why, fps = "none", None, []
    for g in grants:
        p = g["perms"]
        strong = p.get("cluster_admin") or p.get("wildcard") or p.get("secrets_read") or p.get("escalation")
        if not strong:
            continue
        what = ("cluster-admin" if p.get("cluster_admin") else "wildcard" if p.get("wildcard") else
                "Secrets read" if p.get("secrets_read") else ", ".join(p.get("escalation") or []))
        lvl = "cluster" if g["scope"] == "cluster" or p.get("cluster_admin") else "namespace"
        if RADIUS_ORDER.index(lvl) > RADIUS_ORDER.index(best if best != "none" else "container"):
            via = f", via {g['via']}" if g.get("via") else ""
            best, why, fps = lvl, f"{g['role']} ({what}, {g['scope']}{via}) at {g['where']}", g.get("fingerprints") or []
    return best, why, fps


def k8s_exposure(objs) -> dict:
    """workload ident -> (exposure, why) from Services, Ingresses and HTTPRoutes in the repo."""
    services = [o for o in objs if o.kind == "Service"]
    routed = {}
    for o in objs:
        if o.kind == "Ingress":
            spec = o.doc.get("spec") if isinstance(o.doc.get("spec"), dict) else {}
            names = set()
            db = R._get(spec, "defaultBackend", "service", "name") or R._get(spec, "backend", "serviceName")
            if db:
                names.add(str(db))
            for rule in R._as_list(spec.get("rules")):
                for p in R._as_list(R._get(rule, "http", "paths")):
                    n = R._get(p, "backend", "service", "name") or R._get(p, "backend", "serviceName")
                    if n:
                        names.add(str(n))
            for n in names:
                routed.setdefault((o.ns, n), f"{o.ident} at {o.file}:{o.line}")
        elif o.kind in ("HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute"):
            for rule in R._as_list(R._get(o.doc, "spec", "rules")):
                for br in R._as_list(rule.get("backendRefs") if isinstance(rule, dict) else None):
                    if isinstance(br, dict) and br.get("name"):
                        routed.setdefault((br.get("namespace") or o.ns, str(br["name"])),
                                          f"{o.ident} at {o.file}:{o.line}")
    out = {}
    for w in objs:
        if w.kind not in R.WORKLOAD_KINDS:
            continue
        spec = R.pod_spec(w)
        if not isinstance(spec, dict):
            continue
        labels = R.pod_labels(w)
        best = ("internal_cluster", "no Service, Ingress or route in the repo exposes it")
        if R.truthy(spec.get("hostNetwork")) or any(isinstance(p, dict) and p.get("hostPort") for _, c in
                                                    R.containers(spec) for p in R._as_list(c.get("ports"))):
            best = ("internet_exposed", f"binds ports on the node itself (hostNetwork/hostPort) at {w.file}:{w.line}")
        for s in services:
            if s.ns != w.ns:
                continue
            sel = R._get(s.doc, "spec", "selector") or {}
            if not _selector_matches(sel, labels):
                continue
            t = str(R._get(s.doc, "spec", "type") or "ClusterIP")
            if t in ("LoadBalancer", "NodePort"):
                best = ("internet_exposed", f"{s.ident} type {t} at {s.file}:{s.line}")
                break
            if (s.ns, s.name) in routed:
                best = ("internet_exposed", f"{routed[(s.ns, s.name)]} routes to {s.ident}")
                break
            if R.truthy(R._get(s.doc, "spec", "externalIPs")):
                best = ("internet_exposed", f"{s.ident} has externalIPs at {s.file}:{s.line}")
                break
        if R.path_hint(w.file) == "dev_only" and best[0] != "internet_exposed":
            best = ("dev_only", f"dev path {w.file}")
        out[w.ident] = best
    return out


def netpol_state(objs) -> dict:
    """namespace -> {'policies': n, 'egress': bool, 'metadata_open': [where], 'global': bool}."""
    has_global = any(o.kind in R.GLOBAL_POLICY_KINDS for o in objs)
    out: dict = {}
    for o in objs:
        if o.kind in R.NS_POLICY_KINDS:
            st = out.setdefault(o.ns, {"policies": 0, "egress": False, "metadata_open": [], "global": has_global})
            st["policies"] += 1
            st["egress"] = st["egress"] or R.policy_has_egress(o)
            m = R.metadata_open(o)
            if m:
                st["metadata_open"].append(f"{o.file}:{m[0]}")
    return out


def compose_exposure(cs) -> tuple[str, str]:
    if R.path_hint(cs.file) == "dev_only":
        return "dev_only", f"dev overlay {cs.file}"
    svc = cs.svc
    if str(svc.get("network_mode") or "") == "host":
        return "internet_exposed", f"network_mode: host at {cs.file}:{svc.lc.get('network_mode', cs.line)}"
    ports = R._as_list(svc.get("ports"))
    pl = getattr(svc.get("ports"), "lc", [])
    local = None
    for i, p in enumerate(ports):
        for ip, pub, tgt in R.parse_port(p):
            ln = pl[i] if i < len(pl) else cs.line
            if R.all_interfaces(ip):
                return "internet_exposed", f"publishes {pub}->{tgt} on every interface at {cs.file}:{ln}"
            local = local or f"publishes {pub} on {ip} only at {cs.file}:{ln}"
    return "internal_cluster", local or "publishes no ports"


def posture(repo: str, findings: list[dict] | None = None) -> dict:
    """The map. Posture is read from the absence of findings (no writable-rootfs finding means read-only), so it
    is always computed from a full, unfiltered check of the repo, never from a scan file that --mode incident,
    --min-severity or --diff may have trimmed. A scan file passed in is only compared: fingerprints are
    deterministic, so a mismatch means the scan is older than the working tree."""
    inv = S.collect(repo)
    given = findings
    findings = S.check(inv)
    stale = 0
    if given is not None:
        mine = {f["fingerprint"] for f in findings}
        stale = sum(1 for f in given if f.get("tag") == "[ch]" and f.get("fingerprint") not in mine)
    by_wl: dict = {}
    for f in findings:
        if f.get("workload"):
            by_wl.setdefault(f["workload"], []).append(f)
    grants, bindings = rbac_index(inv.k8s, findings)
    np = netpol_state(inv.k8s)
    has_global = any(o.kind in R.GLOBAL_POLICY_KINDS for o in inv.k8s)
    kexp = k8s_exposure(inv.k8s)
    rows, chains, links = [], [], []

    def summarize(wl, fs):
        rules = {f["rule"] for f in fs}
        return {"privileged": "privileged" in rules,
                "host_namespaces": sorted({f["rule"][5:] for f in fs if f["rule"] in
                                           ("host-network", "host-pid", "host-ipc", "host-uts", "host-cgroup",
                                            "host-userns")}),
                "host_mounts": sorted({f["subject"].split(":", 1)[-1] for f in fs if f["rule"] in
                                       ("runtime-socket-mount", "sensitive-host-mount", "host-path-mount",
                                        "host-device")}),
                "caps_added": sorted({c for f in fs if f["rule"] == "dangerous-capability" for c in f.get("caps", [])}),
                "caps_dropped": "cap-drop-missing" not in rules,
                "read_only": "writable-rootfs" not in rules,
                "secrets_in_env": sum(1 for f in fs if f["rule"] == "secret-in-env"),
                "escape": [f for f in fs if _is_escape(f, "host-pid" in rules)]}

    def radius_and_chain(wl, kind, file, line, exposure, why, s, sa_row, egress, fs):
        steps = [{"what": f"{f['rule']}: {f['subject']}", "where": f"{f['file']}:{f['line']}",
                  "fingerprint": f["fingerprint"], "rule": f["rule"]} for f in s["escape"]]
        radius = "host" if steps else "container"
        mode = "any"  # host escape: each primitive is enough on its own
        if radius != "host" and sa_row and sa_row[0] in ("cluster", "namespace"):
            tok = next((f for f in fs if f["rule"] == "sa-token-automount"), None)
            if tok:
                radius = sa_row[0]
                steps = [{"what": f"service account token mounted ({tok['subject'].split(':')[-1]})",
                          "where": f"{tok['file']}:{tok['line']}", "fingerprint": tok["fingerprint"],
                          "rule": tok["rule"]},
                         {"what": f"the account holds {sa_row[1]}", "where": sa_row[1].rsplit(" at ", 1)[-1],
                          "fingerprint": (sa_row[2] or [None])[0], "fingerprints": sa_row[2], "rule": "rbac"}]
                mode = "all"
        chain_sev = "critical"
        cloud_f = next((f for f in fs if f["rule"] == "cloud-identity"), None)
        if cloud_f and RADIUS_ORDER.index("cloud") > RADIUS_ORDER.index(radius):
            ci = cloud_f.get("cloud") or {}
            radius, mode = "cloud", "all"
            # the role's permissions are usually defined outside the repo: high unless an admin-level policy is
            # attached here; the agent records a chain with the role policy as evidence when it's broader
            chain_sev = "critical" if ci.get("admin") else "high"
            steps = [{"what": f"runs as {ci.get('provider')} identity {ci.get('identity')} ({ci.get('via')})" +
                      (f", which holds {ci['admin']}" if ci.get("admin") else ""),
                      "where": f"{cloud_f['file']}:{cloud_f['line']}", "fingerprint": cloud_f["fingerprint"],
                      "rule": cloud_f["rule"]}]
        if radius == "container" and egress in ("none", "ingress-only", "allows-metadata", "default network"):
            radius = "network"
        if radius in ("host", "cluster", "cloud"):
            chains.append({"workload": wl, "kind": kind, "exposure": exposure, "entry": why,
                           "blast_radius": radius, "severity": chain_sev, "steps": steps,
                           "requires": mode, "where": f"{file}:{line}"})
        return radius

    for cs in inv.services:
        wl = f"compose:{cs.name}"
        fs = by_wl.get(wl, [])
        s = summarize(wl, fs)
        exp, why = compose_exposure(cs)
        info = inv.dockerfiles.get(cs.dockerfile) if cs.dockerfile else None
        user = cs.svc.get("user")
        if user is not None:
            nonroot = "no" if R.user_is_root(user) else ("yes" if R.user_is_root(user) is False else "unknown")
        elif info:
            nonroot = "no" if info.final_root else "yes" if info.final_root is False else "unknown"
        elif cs.svc.get("image") and R.NONROOT_BASE.search(str(cs.svc.get("image"))):
            nonroot = "yes"
        else:
            nonroot = "unknown"
        opts = R.security_opts(cs.svc)
        nets = cs.svc.get("networks")
        egress = "none" if str(cs.svc.get("network_mode") or "") == "none" else "default network"
        if nets:
            egress = "named networks"
        radius = radius_and_chain(wl, "compose", cs.file, cs.line, exp, why, s, None, egress, fs)
        ctx = os.path.relpath(cs.context, inv.root).replace(os.sep, "/") if cs.context and \
            cs.context.is_relative_to(inv.root) else None
        rows.append({"workload": wl, "kind": "compose", "file": cs.file, "line": cs.line, "image": cs.svc.get("image"),
                     "dockerfile": cs.dockerfile, "context": ctx, "exposure": exp, "exposure_why": why,
                     "non_root": nonroot, "read_only": s["read_only"], "no_new_privileges": bool(opts.get(
                         "no-new-privileges")), "caps_dropped": s["caps_dropped"], "privileged": s["privileged"],
                     "caps_added": s["caps_added"], "host_namespaces": s["host_namespaces"],
                     "host_mounts": s["host_mounts"], "sa_token_mounted": "n/a", "rbac": None,
                     "cloud_identity": None, "cloud_admin": False, "egress": egress,
                     "secrets_in_env": s["secrets_in_env"], "blast_radius": radius})
        if cs.dockerfile:
            links.append({"service": wl, "compose_file": cs.file, "dockerfile": cs.dockerfile, "context": ctx,
                          "target": cs.target})
    # image name -> build context, to link Kubernetes workloads to the code they run (a heuristic; say so)
    ctx_by_image = {}
    for r in rows:
        if r["image"] and r["context"]:
            ctx_by_image[re.sub(r"[:@].*$", "", str(r["image"]))] = r["context"]
    dirs = {os.path.dirname(d) or ".": d for d in inv.dockerfiles}
    for o in inv.k8s:
        if o.kind not in R.WORKLOAD_KINDS or not isinstance(R.pod_spec(o), dict):
            continue
        wl = o.ident
        fs = by_wl.get(wl, [])
        spec = R.pod_spec(o)
        s = summarize(wl, fs)
        exp, why = kexp.get(wl, ("internal_cluster", ""))
        cs_ = [c for _, c in R.containers(spec)]
        psc = spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {}

        def nr(c):
            csc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
            uid = csc.get("runAsUser", psc.get("runAsUser"))
            if uid is not None and str(uid) == "0":
                return "no"
            if R.truthy(csc.get("runAsNonRoot", psc.get("runAsNonRoot"))) or (uid is not None and str(uid) != "0"):
                return "yes"
            return "unknown"
        vals = {nr(c) for c in cs_} or {"unknown"}
        nonroot = "no" if "no" in vals else "yes" if vals == {"yes"} else "unknown"
        sa = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
        tok = any(f["rule"] == "sa-token-automount" for f in fs)
        sa_row = rbac_power(grants_for(grants, o.ns, sa))
        st = np.get(o.ns)
        if R.truthy(spec.get("hostNetwork")):
            egress = "host network (NetworkPolicy doesn't apply)"
        elif has_global:
            egress = "cluster-wide policy present"
        elif not st:
            egress = "none"
        elif st["metadata_open"]:
            egress = "allows-metadata"
        elif not st["egress"]:
            egress = "ingress-only"
        else:
            egress = "restricted"
        if egress.startswith("host network"):
            egress_key = "none"
        else:
            egress_key = egress
        radius = radius_and_chain(wl, "k8s", o.file, o.line, exp, why, s, sa_row if tok else None, egress_key, fs)
        ctx, linked = None, None
        for c in cs_:
            base = re.sub(r"[:@].*$", "", str(c.get("image") or ""))
            if base in ctx_by_image:
                ctx, linked = ctx_by_image[base], "compose image name"
                break
            last = base.rsplit("/", 1)[-1]
            for d in dirs:
                bn = os.path.basename(d)
                if bn and bn not in (".", "") and (last == bn or last.endswith(("-" + bn, "_" + bn))):
                    ctx, linked = d, "image name matches the Dockerfile directory (heuristic: confirm it)"
                    break
            if ctx:
                break
        rows.append({"workload": wl, "kind": o.kind, "file": o.file, "line": o.line, "namespace": o.ns,
                     "image": ", ".join(str(c.get("image")) for c in cs_ if c.get("image")), "context": ctx,
                     "context_linked_by": linked, "exposure": exp, "exposure_why": why, "non_root": nonroot,
                     "read_only": s["read_only"],
                     "no_new_privileges": not any(f["rule"] == "allow-privilege-escalation" for f in fs),
                     "caps_dropped": s["caps_dropped"], "privileged": s["privileged"], "caps_added": s["caps_added"],
                     "host_namespaces": s["host_namespaces"], "host_mounts": s["host_mounts"],
                     "service_account": sa, "sa_token_mounted": "yes" if tok else "no",
                     "rbac": sa_row[1] if sa_row[0] != "none" else None,
                     "cloud_identity": "; ".join(f"{(f.get('cloud') or {}).get('provider')}: "
                                                 f"{(f.get('cloud') or {}).get('identity')}"
                                                 for f in fs if f["rule"] == "cloud-identity") or None,
                     "cloud_admin": any((f.get("cloud") or {}).get("admin") for f in fs if f["rule"] == "cloud-identity"),
                     "egress": egress,
                     "secrets_in_env": s["secrets_in_env"], "blast_radius": radius})
    gaps = []
    ns_labels = {o.name: R._get(o.doc, "metadata", "labels") or {} for o in inv.k8s if o.kind == "Namespace"}
    if any(r["kind"] != "compose" for r in rows):
        engine = any(o.kind in ("ClusterPolicy", "Policy", "ConstraintTemplate", "ValidatingAdmissionPolicy",
                                "K8sPSPPrivilegedContainer") or str(o.doc.get("apiVersion", "")).startswith(
            ("kyverno.io", "constraints.gatekeeper.sh", "templates.gatekeeper.sh")) for o in inv.k8s)
        psa = any(str(k).startswith("pod-security.kubernetes.io/enforce") for lb in ns_labels.values() for k in lb)
        if not engine and not psa:
            gaps.append({"gap": "no-admission-policy", "severity": "medium", "cookbook": "kubernetes",
                         "detail": "no Pod Security Admission labels (pod-security.kubernetes.io/enforce) and no "
                                   "Kyverno/Gatekeeper/ValidatingAdmissionPolicy in the repo; nothing stops the "
                                   "next privileged pod (CIS-K8s-5.2.1)"})
        dflt = [r["workload"] for r in rows if r.get("namespace") == "default"]
        if dflt:
            gaps.append({"gap": "default-namespace", "severity": "low", "cookbook": "kubernetes",
                         "detail": f"{len(dflt)} workload(s) in the default namespace (e.g. {', '.join(dflt[:3])}); "
                                   "use namespaces as boundaries for RBAC and NetworkPolicy (CIS-K8s-5.7.4)"})
    for rel, _, doc in inv.compose:
        svcs = doc.get("services") or {}
        if len(svcs) >= 3 and not any(isinstance(s, dict) and s.get("networks") for s in svcs.values()):
            gaps.append({"gap": "flat-compose-network", "severity": "low", "cookbook": "network-exposure",
                         "detail": f"{rel}: all {len(svcs)} services share one default network, so a compromise "
                                   "of any one reaches the databases and admin ports of all of them"})
    return {"repo": str(inv.root), "generated_by": f"container-hardening {S.VERSION}",
            "inventory": {"dockerfiles": [{"file": k, "stages": len(v.stages),
                                           "final_base": v.stages[-1].base if v.stages else None,
                                           "final_user": (v.final_user or [None])[0],
                                           "runs_as_root": v.final_root,
                                           "copies_context": bool(R.copies_whole_context(v))}
                                          for k, v in inv.dockerfiles.items()],
                          "compose_files": [r for r, _, _ in inv.compose],
                          "k8s_objects": len(inv.k8s), "helm_skipped": inv.helm_skipped,
                          "dev_overlays": sorted({r for r, _, _ in inv.compose if R.path_hint(r) == "dev_only"} |
                                                 {d for d in inv.dockerfiles if R.path_hint(d) == "dev_only"})},
            "workloads": rows, "links": links, "rbac_bindings": bindings,
            "network_policies": np, "chains": chains, "gaps": gaps,
            "scan_mismatch": stale}


def to_md(s: dict) -> str:
    rows = s["workloads"]
    L = ["# Container attack surface", "", f"{s['repo']}: {len(rows)} workload(s), "
         f"{len(s['inventory']['dockerfiles'])} Dockerfile(s), {len(s['inventory']['compose_files'])} Compose "
         f"file(s), {s['inventory']['k8s_objects']} Kubernetes object(s)."
         + (f" {len(s['inventory']['helm_skipped'])} Helm template(s) not rendered." if s['inventory']['helm_skipped']
            else ""), ""]
    by = {}
    for r in rows:
        by[r["blast_radius"]] = by.get(r["blast_radius"], 0) + 1
    L += ["Blast radius: " + ", ".join(f"{k} {by[k]}" for k in reversed(RADIUS_ORDER) if k in by), ""]
    if s["chains"]:
        L += [f"## Escape and pivot chains ({len(s['chains'])})", ""]
        for c in s["chains"]:
            L.append(f"- **{c['workload']}** ({c['exposure']}: {c['entry']}) → **{c['blast_radius']}**: " +
                     " → ".join(f"{x['what']} `{x['where']}`" for x in c["steps"]))
        L.append("")
    L += ["## Workload posture", "", "| Workload | Exposure | Non-root | RO rootfs | Privileged / escape | SA token | "
          "RBAC | Cloud identity | Egress | Blast radius |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    order = sorted(rows, key=lambda r: (-RADIUS_ORDER.index(r["blast_radius"]),
                                        -EXPOSURE_ORDER.index(r["exposure"]), r["workload"]))
    for r in order:
        esc = ", ".join(filter(None, ["privileged" if r["privileged"] else "", ", ".join(r["host_namespaces"]),
                                      ", ".join(r["host_mounts"][:3]), ", ".join(r["caps_added"])])) or "—"
        L.append(f"| {r['workload']} | {r['exposure']} | {r['non_root']} | {'yes' if r['read_only'] else 'no'} | {esc} "
                 f"| {r['sa_token_mounted']} | {(r.get('rbac') or '—').replace('|', '/')} | {r.get('cloud_identity') or '—'} | "
                 f"{r['egress']} | "
                 f"**{r['blast_radius']}** |")
    L.append("")
    if s["links"]:
        L += ["## Compose ↔ Dockerfile", ""] + [f"- `{x['service']}` builds `{x['dockerfile']}` (context "
                                               f"`{x['context']}`{', target ' + x['target'] if x['target'] else ''})"
                                               for x in s["links"]] + [""]
    if s["rbac_bindings"]:
        L += ["## RBAC bindings", ""] + [f"- {b['subject']} → {b['role']} ({b['scope']}) `{b['where']}`"
                                         for b in s["rbac_bindings"][:40]] + [""]
    if s["gaps"]:
        L += ["## Gaps", ""] + [f"- **{g['severity']}** {g['gap']}: {g['detail']}" for g in s["gaps"]] + [""]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--scan", help="reuse this scan.py JSONL (its fingerprints) instead of rescanning")
    ap.add_argument("--format", choices=["json", "md"], default="json")
    ap.add_argument("--out")
    ap.add_argument("--include-tests", action="store_true")
    a = ap.parse_args(argv)
    if a.include_tests:
        S.SKIP_DIRS.difference_update(S.TEST_DIRS)
    findings = None
    if a.scan:
        import ch_ci
        findings = [f for f in ch_ci.load_jsonl(a.scan) if f.get("tag") == "[ch]"]
    s = posture(a.repo, findings)
    if s["scan_mismatch"]:
        print(f"warn: {s['scan_mismatch']} finding(s) in {a.scan} aren't in the working tree any more; rescan so "
              "triage uses current fingerprints", file=sys.stderr)
    text = json.dumps(s, indent=2) + "\n" if a.format == "json" else to_md(s)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out}: {len(s['workloads'])} workloads, {len(s['chains'])} chains", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
