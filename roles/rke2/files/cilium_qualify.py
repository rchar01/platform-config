"""Fixed passive qualification reads; no lifecycle dispatcher, Pod exec or API writes."""

import json


ADMISSION = "/apis/admissionregistration.k8s.io/v1/"
CALICO = "/apis/crd.projectcalico.org/v1/"
RBAC = "/apis/rbac.authorization.k8s.io/v1/"
PATHS = {
    "Namespace": "/api/v1/namespaces",
    "Node": "/api/v1/nodes",
    "Pod": "/api/v1/pods",
    "Service": "/api/v1/services",
    "ServiceAccount": "/api/v1/serviceaccounts",
    "Role": RBAC + "roles",
    "RoleBinding": RBAC + "rolebindings",
    "ClusterRole": RBAC + "clusterroles",
    "ClusterRoleBinding": RBAC + "clusterrolebindings",
    "IngressClass": "/apis/networking.k8s.io/v1/ingressclasses",
    "PersistentVolume": "/api/v1/persistentvolumes",
    "PersistentVolumeClaim": "/api/v1/persistentvolumeclaims",
    "VolumeAttachment": "/apis/storage.k8s.io/v1/volumeattachments",
    "EndpointSlice": "/apis/discovery.k8s.io/v1/endpointslices",
    "Deployment": "/apis/apps/v1/deployments",
    "DaemonSet": "/apis/apps/v1/daemonsets",
    "StatefulSet": "/apis/apps/v1/statefulsets",
    "ReplicaSet": "/apis/apps/v1/replicasets",
    "Job": "/apis/batch/v1/jobs",
    "CronJob": "/apis/batch/v1/cronjobs",
    "PodDisruptionBudget": "/apis/policy/v1/poddisruptionbudgets",
    "ServiceCIDR": "/apis/networking.k8s.io/v1/servicecidrs",
    "NetworkPolicy": "/apis/networking.k8s.io/v1/networkpolicies",
    "HelmChart": "/apis/helm.cattle.io/v1/helmcharts",
    "HelmChartConfig": "/apis/helm.cattle.io/v1/helmchartconfigs",
    "Addon": "/apis/k3s.cattle.io/v1/addons",
    "Installation": "/apis/operator.tigera.io/v1/installations",
    "TigeraStatus": "/apis/operator.tigera.io/v1/tigerastatuses",
    "IPPool": CALICO + "ippools",
    "IPAMConfig": CALICO + "ipamconfigs",
    "IPAMBlock": CALICO + "ipamblocks",
    "BlockAffinity": CALICO + "blockaffinities",
    "IPAMHandle": CALICO + "ipamhandles",
    "ValidatingWebhookConfiguration": ADMISSION + "validatingwebhookconfigurations",
    "MutatingWebhookConfiguration": ADMISSION + "mutatingwebhookconfigurations",
    "ValidatingAdmissionPolicy": ADMISSION + "validatingadmissionpolicies",
    "ValidatingAdmissionPolicyBinding": ADMISSION + "validatingadmissionpolicybindings",
}


def collect(io, preflight, profile, host, ingress, request):
    def raw(path):
        response = profile.decode(io.call(io.KUBECTL + ["get", "--raw=" + path]))
        meta = response["metadata"]
        remaining = meta.get("remainingItemCount", 0)
        io.require(type(remaining) is int and remaining == 0 and meta.get("continue", "") == "", "incomplete-list")
        return response

    role = request["role"]
    io.require(role in ("server", "agent"), "invalid-role")
    result = {}
    try:
        result["host"] = host.collect(io, request["address"], request["peers"], request["images"])
    except Exception:
        # A failed prerequisite must not suppress the independent API observations.
        stage = getattr(io, "host_stage", None)
        if stage in host.STAGES:
            result["host_error"] = stage
            if stage.startswith("peer-"):
                result["route_peer"] = io.route_peer
    kind = None
    try:
        if role == "server":
            profile.local_api(io)
            io.KUBECTL.extend(["--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt",
                               "--insecure-skip-tls-verify=false"])
            io.raw = raw
        io.files = lambda root: profile.tree(io, root)
        io.require(io.read(profile.HANDOFF, optional=True) is None, "unexpected-cilium-handoff")
        local = io.inspect(role)
        if role == "server":
            io.require(ingress.inspect_local(request["host"]) == {"fresh": False, "configs": [local["config"]]},
                       "ingress-predecessor")
        local["platform"] = preflight._platform(io)
        local["cni_files"], local["cni_config"] = preflight._cni(io)
        result["local"] = local
        if role == "server":
            api = {}
            total = len(json.dumps(local))
            for kind, path in PATHS.items():
                items = preflight._listing(io, path, kind)
                for item in items:
                    item["metadata"].pop("managedFields", None)
                total += len(json.dumps(items, separators=(",", ":")))
                io.require(total <= io.MAX_OUTPUT, "observation-too-large")
                api[kind] = items
            result["api"] = api
    except Exception:
        # Expose only the fixed list kind, never a path, exception or response.
        if kind in PATHS:
            result["api_error"] = kind
    preflight._bounded(io, result)
    return result
