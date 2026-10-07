"""Pure validation for the fixed RKE2 Traefik -> none migration.

This is deliberately separate from ordinary ingress convergence. Retained root
journals authenticate an interrupted migration; they are not approval artifacts.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import re
import shlex
import zlib

import yaml


VERSION = "v1.35.5+rke2r2"
MIGRATION = "2026-10-rke2-traefik-to-none"
CHARTS = {"rke2-traefik": "39.0.703", "rke2-traefik-crd": "39.0.702"}
# Decoded chartContent in the released v1.35.5-rke2r2 linux/amd64 runtime.
# These are the packaged archives, after RKE2's Chart.yaml transformation.
CHART_CONTENT_SHA256 = {
    "rke2-traefik": "cebb885f8beaeabc9a1184952ec09869deaa87f29cf7bcdf1db4253f8ba18848",
    "rke2-traefik-crd": "c71665ad8d4d3cf667136b316aac8db742ab5d1fdc88e053183062a7e83c6a99",
}
STAGES = ("prepared", "staged", "restarting", "restarted", "complete")
BASE = "/var/lib/rancher/rke2/server/manifests/"
SOURCE = "rke2-traefik-config.yaml"
GROUPS = {"traefik.io", "hub.traefik.io"}
GATEWAY = "gateway.networking.k8s.io"
TRAEFIK_CRDS = {
    name + ".traefik.io" for name in (
        "ingressroutes", "ingressroutetcps", "ingressrouteudps", "middlewares", "middlewaretcps",
        "serverstransports", "serverstransporttcps", "tlsoptions", "tlsstores", "traefikservices",
    )
} | {
    name + ".hub.traefik.io" for name in (
        "accesscontrolpolicies", "aiservices", "apiauths", "apibundles", "apicatalogitems", "apiplans",
        "apiportalauths", "apiportals", "apiratelimits", "apis", "apiversions",
        "managedapplications", "managedsubscriptions",
    )
}
NATIVE_KINDS = {"ServiceAccount", "Service", "DaemonSet", "IngressClass", "ClusterRole", "ClusterRoleBinding"}
CONTROLLER = re.compile(r"traefik|ingress[-_/]nginx|nginx[-_/]ingress|\bkong\b|ingress-controller|haproxy.*ingress|projectcontour|envoyproxy/gateway", re.I)


class Invalid(ValueError):
    """Only constant, non-sensitive reason codes may cross the action boundary."""


def need(condition, reason):
    if not condition:
        raise Invalid(reason)


def sha(value):
    if not isinstance(value, (str, bytes)):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        need(all(isinstance(key, str) for key in keys) and len(keys) == len(set(keys)), "ambiguous-yaml")
        return super().construct_mapping(node, deep=deep)


def documents(text):
    need(isinstance(text, str) and len(text) <= 16 * 1024 * 1024, "oversized-yaml")
    try:
        need(not any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)), "yaml-alias")
        return [doc for doc in yaml.load_all(text, Loader=StrictLoader) if doc is not None]
    except (yaml.YAMLError, RecursionError) as error:
        raise Invalid("invalid-yaml") from error


def inventory(groups, hostvars, selected):
    servers, agents, hosts = (groups.get(name, []) for name in ("rke2_servers", "rke2_agents", "rke2_cluster"))
    need(len(servers) >= 3 and len(servers) % 2 == 1 and len(servers) <= 9, "unsupported-server-cohort")
    need(not set(servers) & set(agents) and set(hosts) == set(servers + agents)
         and set(selected) == set(hosts) and len(selected) == len(hosts), "incomplete-cluster-selection")
    cohort = []
    for host in sorted(hosts):
        var = hostvars[host]
        role = "server" if host in servers else "agent"
        need(var.get("platform_ingress_controller") == "none" and var.get("rke2_version") == VERSION,
             "unsupported-inventory")
        need(var.get("rke2_node_role", role) == role and var.get("rke2_service_enabled", True) is True
             and var.get("rke2_service_state", "started") == "started", "inactive-inventory")
        fixed = {"rke2_cluster_group": "rke2_cluster", "rke2_server_group": "rke2_servers",
                 "rke2_agent_group": "rke2_agents", "rke2_bootstrap_host": servers[0],
                 "rke2_binary_path": "/usr/bin/rke2", "rke2_config_dir": "/etc/rancher/rke2",
                 "rke2_config_path": "/etc/rancher/rke2/config.yaml",
                 "rke2_server_manifest_dir": BASE[:-1], "rke2_traefik_helmchartconfig_path": BASE + SOURCE,
                 "rke2_kubectl": "/var/lib/rancher/rke2/bin/kubectl", "rke2_kubeconfig": "/etc/rancher/rke2/rke2.yaml",
                 "rke2_service_name": "rke2-" + role + ".service"}
        need(all(var.get(key, value) == value for key, value in fixed.items()), "unsupported-path-or-service")
        extra = var.get("rke2_extra_config", {})
        need(isinstance(extra, dict) and all(isinstance(key, str) for key in extra) and not any(key.rstrip("+") in {
            "ingress-controller", "disable", "config", "data-dir", "disable-etcd", "disable-apiserver",
            "disable-controller-manager", "disable-scheduler", "datastore-endpoint", "cluster-reset",
        } for key in extra), "competing-extra-config")
        disabled = var.get("rke2_disable", [])
        need(isinstance(disabled, list) and all(isinstance(item, str) for item in disabled)
             and not any(CONTROLLER.search(item) for item in disabled), "competing-disable")
        node = var.get("rke2_node_name", host)
        address = var.get("rke2_node_ip", var.get("ansible_host", host))
        need(isinstance(node, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", node), "invalid-node-name")
        try:
            need(str(ipaddress.IPv4Address(address)) == address, "invalid-node-address")
        except ipaddress.AddressValueError as error:
            raise Invalid("invalid-node-address") from error
        need("kong_ingress_enabled" not in var, "retired-ingress-input")
        ports = [var.get("rke2_traefik_http_node_port", 30080), var.get("rke2_traefik_https_node_port", 30443)]
        need(all(isinstance(port, int) and not isinstance(port, bool) and 30000 <= port <= 32767 for port in ports)
             and ports[0] != ports[1], "invalid-nodeports")
        need(ports == [hostvars[servers[0]].get("rke2_traefik_http_node_port", 30080),
                       hostvars[servers[0]].get("rke2_traefik_https_node_port", 30443)], "nodeport-cohort-drift")
        cohort.append({"host": host, "node": node, "address": address, "role": role})
    need(len({item["node"] for item in cohort}) == len(cohort)
         and len({item["address"] for item in cohort}) == len(cohort), "duplicate-node-identity")
    return cohort


def configuration(successor, server):
    parsed = documents(successor)
    need(len(parsed) == 1 and isinstance(parsed[0], dict), "invalid-config-template")
    if not server:
        need("ingress-controller" not in parsed[0], "agent-ingress-setting")
        return successor
    line = 'ingress-controller: "none"\n'
    need(parsed[0].get("ingress-controller") == "none" and successor.count(line) == 1, "invalid-successor-template")
    predecessor = successor.replace(line, 'ingress-controller: "traefik"\n')
    before = documents(predecessor)[0]
    before["ingress-controller"] = "none"
    need(before == parsed[0], "non-ingress-config-delta")
    return predecessor


def key(obj):
    meta = obj["metadata"]
    return "/".join((obj["kind"], meta.get("namespace", ""), meta["name"]))


def index(snapshot):
    objects = snapshot["objects"]
    need(isinstance(objects, list) and len(objects) < 10000, "invalid-object-list")
    result = {key(obj): obj for obj in objects}
    need(len(objects) == len(result), "duplicate-object")
    return result


def normalize(obj):
    obj = copy.deepcopy(obj)
    obj.pop("status", None)
    meta = obj.pop("metadata", {})
    obj["metadata"] = {name: meta[name] for name in ("name", "namespace") if name in meta}
    for field in ("labels", "annotations", "ownerReferences"):
        if meta.get(field):
            obj["metadata"][field] = meta[field]
    annotations = obj["metadata"].get("annotations", {})
    for name in ("objectset.rio.cattle.io/applied", "kubectl.kubernetes.io/last-applied-configuration"):
        annotations.pop(name, None)
    if not annotations:
        obj["metadata"].pop("annotations", None)
    if obj.get("kind") == "HelmChart":
        values = obj.get("spec", {}).get("set", {})
        # RKE2 injects this into unrelated charts on every server startup.
        # No other chart field is excluded from comparison.
        if "global.systemDefaultIngressClass" in values:
            need(values.pop("global.systemDefaultIngressClass") in ("", "none", "traefik"), "foreign-global-ingress-class")
        if not values:
            obj.get("spec", {}).pop("set", None)
    return obj


def signature(obj):
    uid = obj.get("metadata", {}).get("uid")
    need(isinstance(uid, str) and 0 < len(uid) <= 128, "missing-object-uid")
    return {"uid": uid, "sha256": sha(normalize(obj))}


def controller_related(obj):
    value = normalize(obj)
    meta, kind = value["metadata"], value.get("kind")
    if (kind in ("Job", "Pod") and meta.get("namespace") == "kube-system"
            and meta.get("name", "").startswith("helm-install-")):
        pod = value.get("spec", {})
        if kind == "Job":
            pod = pod.get("template", {}).get("spec", {})
        for container in pod.get("containers", []):
            args = container.get("args")
            if container.get("name") != "helm" or not isinstance(args, list):
                continue
            for index in range(1, len(args)):
                if args[index - 1] == "--set-string" and args[index] == "global.systemDefaultIngressClass=traefik":
                    # RKE2 injects this into unrelated Helm installers too.
                    # Exclude only this data reference from identity detection;
                    # signatures and actual controller ownership stay unchanged.
                    args[index] = "global.systemDefaultIngressClass="
    return CONTROLLER.search(json.dumps(value)) is not None


def subset(expected, actual):
    """Allow API defaults, but require every stored Helm manifest field."""
    # Chart YAML contains unset creationTimestamp/annotations and nullable Pod
    # fields. Helm and the apiserver fill those; null is not a live-value pin.
    if expected is None:
        return True
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            subset(value, actual[key]) if key in actual else value is None or value == {}
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(subset(a, b) for a, b in zip(expected, actual))
    return type(expected) is type(actual) and expected == actual


def installed_manifest_matches(expected, actual):
    # Helm's generated CRD manifests contain status placeholders. Status is
    # server-owned, while desired metadata/spec still require exact subsets.
    expected = dict(expected)
    expected.pop("status", None)
    if expected.get("kind") == "DaemonSet":
        actual = copy.deepcopy(actual)
        spec = actual.get("spec")
        if isinstance(spec, dict):
            # These two native zero defaults have omitempty API encodings.
            # Do not generalize this to other zero values or missing fields.
            spec.setdefault("minReadySeconds", 0)
            template = spec.get("template")
            pod = template.get("spec") if isinstance(template, dict) else None
            if isinstance(pod, dict):
                pod.setdefault("hostNetwork", False)
    return subset(expected, actual)


def helm_owned(obj, release):
    meta = obj.get("metadata", {})
    annotation = meta.get("annotations", {})
    need(annotation.get("meta.helm.sh/release-name") == release
         and annotation.get("meta.helm.sh/release-namespace") == "kube-system"
         and meta.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm", "foreign-release-object")


def addon_owned(obj, addon):
    meta = obj.get("metadata", {})
    annotation = meta.get("annotations", {})
    refs = meta.get("ownerReferences", [])
    by_reference = any(ref.get("kind") == "Addon" and ref.get("name") == addon["metadata"]["name"]
                       and ref.get("uid") == addon["metadata"]["uid"] for ref in refs)
    by_objectset = (annotation.get("objectset.rio.cattle.io/owner-gvk") == "k3s.cattle.io/v1, Kind=Addon"
                    and annotation.get("objectset.rio.cattle.io/owner-name") == addon["metadata"]["name"]
                    and annotation.get("objectset.rio.cattle.io/owner-namespace") == "kube-system")
    need(by_reference or by_objectset, "foreign-addon-object")


def chart(obj, release):
    spec = obj["spec"]
    content = spec.get("chartContent")
    if content in (None, ""):
        source_matches = spec.get("chart") == "https://%{KUBERNETES_API}%/static/charts/" + release + "-" + CHARTS[release] + ".tgz"
    else:
        need(isinstance(content, str) and len(content) <= 4 * 1024 * 1024, "unsupported-helmchart")
        try:
            archive = base64.b64decode(content, validate=True)
        except ValueError as error:
            raise Invalid("unsupported-helmchart") from error
        source_matches = (spec.get("chart") in (None, "")
                          and base64.b64encode(archive).decode("ascii") == content
                          and sha(archive) == CHART_CONTENT_SHA256[release])
    need(obj["metadata"].get("namespace") == "kube-system"
         and source_matches
         and spec.get("targetNamespace", "kube-system") == "kube-system"
         and spec.get("driver", "secret") == "secret"
         and spec.get("helmVersion", "v3") in ("", "v3")
         and not any(spec.get(field) for field in ("repo", "valuesSecrets", "values", "takeOwnership")),
         "unsupported-helmchart")
    need("helmcharts.helm.cattle.io/unmanaged" not in obj["metadata"].get("annotations", {}), "unmanaged-helmchart")


def manifests(observation, bootstrap, expected_hcc, prior=None):
    files = observation["manifests"]
    native = {name + ".yaml" for name in CHARTS}
    need(files.get(SOURCE) in (expected_hcc, None), "hcc-source-drift")
    need(bootstrap or SOURCE not in files, "competing-hcc-source")
    if prior is None:
        need((SOURCE in files) == bootstrap and native <= files.keys(), "missing-predecessor-source")
    result = {}
    for name, text in files.items():
        if name == SOURCE:
            continue
        if name.lower().endswith((".yaml", ".yml", ".json")):
            docs = documents(text)
            for obj in docs:
                need(isinstance(obj, dict), "invalid-manifest")
                related = CONTROLLER.search(json.dumps(normalize(obj))) is not None
                if name in native:
                    need(len(docs) == 1 and obj.get("kind") == "HelmChart"
                         and obj.get("metadata", {}).get("name") == name[:-5], "foreign-native-manifest")
                    chart(obj, name[:-5])
                else:
                    need(not related, "competing-ingress-manifest")
            result[name] = sha([normalize(obj) for obj in docs])
        else:
            need(not CONTROLLER.search(name), "competing-ingress-file")
            result[name] = sha(text)
    if prior is not None:
        need(set(result) - native == set(prior) - native, "manifest-set-drift")
        need(all(prior.get(name) == value for name, value in result.items()), "manifest-drift")
    return result


def local(observation, member, successor, helpers, cohort, expected_hcc, bootstrap):
    need("error" not in observation, "target-observation-failed")
    server = member["role"] == "server"
    predecessor = configuration(successor, server)
    need(re.match(r"^rke2 version " + re.escape(VERSION) + r"(?: |\n)", observation["version"]), "binary-version-drift")
    info = observation["service"]
    need(info.get("LoadState") == "loaded" and info.get("UnitFileState") == "enabled"
         and info.get("FragmentPath") == "/usr/lib/systemd/system/rke2-" + member["role"] + ".service"
         and info.get("DropInPaths") == "" and info.get("User") in ("", "root"), "service-ownership-drift")
    starts = re.findall(r"path=([^ ;]+) ; argv\[\]=([^;]+) ;", info.get("ExecStart", ""))
    need(starts == [("/usr/bin/rke2", "/usr/bin/rke2 " + member["role"])]
         or starts == [("/usr/bin/rke2", "/usr/bin/rke2 " + member["role"] + " ")], "execstart-override")
    env = shlex.split(info.get("Environment", ""))
    # The EL RPM ships this exact SELinux environment default. It must agree
    # with the already-rendered configuration, never override migration inputs.
    rpm_defaults = {"HOME=/root"}
    if documents(successor)[0].get("selinux") is True:
        rpm_defaults.add("RKE2_SELINUX=true")
    need(all(value in rpm_defaults for value in env if value.startswith(("RKE2_", "K3S_")))
         and all(value in rpm_defaults for value in observation.get("rke2_environment", [])), "environment-override")
    paths = re.findall(r"([^ ]+) \(ignore_errors=(?:yes|no)\)", info.get("EnvironmentFiles", ""))
    need(all(path in observation["env_files"] for path in paths), "foreign-environment-file")
    need(not info.get("EnvironmentFiles") or paths, "unknown-environment-files")
    for path, text in observation["env_files"].items():
        if text is None:
            continue
        need(all(not line.strip() or line.lstrip().startswith("#")
                 or path == "/etc/sysconfig/rke2-" + member["role"] and line in rpm_defaults or re.match(
            r"^(?:HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy)=", line)
                 for line in text.splitlines()), "environment-file-override")
    if info.get("ActiveState") == "active":
        # Pinned K3s rewrites argv into one title string via SetProcTitle.
        # ExecStart above authenticates launch arguments; the mutable title is
        # role evidence only and must not substitute for the running executable.
        role = member["role"]
        need(observation.get("cmdline") in (["/usr/bin/rke2", role], ["rke2", role],
                                            ["/usr/bin/rke2 " + role], ["rke2 " + role]), "process-override")
        need(observation.get("executable") == "/usr/bin/rke2"
             and observation.get("executable_matches_installed") is True, "process-executable-drift")
    record = observation.get("record")
    binding = {"schema": 1, "migration": MIGRATION, "helpers": helpers, "cohort": cohort,
               "host": member["host"], "predecessor": sha(predecessor), "successor": sha(successor),
               "source": sha(expected_hcc) if bootstrap else None}
    if not server:
        need(record is None and observation["config"] == successor, "agent-config-or-journal-drift")
        return None
    if record is not None:
        need(isinstance(record, dict) and set(record) == set(binding) | {"stage", "invocation", "baseline", "manifests"}, "invalid-record-schema")
        need(type(record["schema"]) is int, "invalid-record-schema")
        need(all(record.get(name) == value for name, value in binding.items()), "record-binding-drift")
        need(record["stage"] in STAGES and isinstance(record["invocation"], str), "invalid-record-stage")
        need(record["stage"] not in ("restarted", "complete") or bool(record["invocation"]), "missing-restart-evidence")
        allowed = (predecessor, successor) if record["stage"] == "prepared" else (successor,)
        need(observation["config"] in allowed, "record-config-drift")
    else:
        need(observation["config"] == predecessor, "predecessor-config-drift")
    manifest_hashes = manifests(observation, bootstrap, expected_hcc, record["manifests"] if record else None)
    return record or dict(binding, stage="prepared", invocation="", baseline=None, manifests=manifest_hashes)


def dependencies(snapshot, objects, removed=()):
    def parent_matches(obj, parents):
        meta = obj["metadata"]
        for ref in meta.get("ownerReferences", []):
            identity = "/".join((ref.get("kind", ""), meta.get("namespace", ""), ref.get("name", "")))
            if identity in parents and ref.get("uid") == parents[identity]["uid"]:
                return True
        return False

    jobs = {}
    for identity, job in objects.items():
        if job["kind"] != "Job":
            continue
        name = job["metadata"]["name"]
        if (job["metadata"].get("namespace") == "kube-system"
                and name in {"helm-" + action + "-" + release for action in ("install", "delete") for release in CHARTS}
                and parent_matches(job, removed)):
            jobs[identity] = signature(job)
    for obj in objects.values():
        kind, meta = obj["kind"], obj["metadata"]
        if kind == "Ingress":
            annotations = meta.get("annotations", {})
            need(obj.get("spec", {}).get("ingressClassName") not in (None, "", "traefik", "rke2-traefik")
                 and annotations.get("kubernetes.io/ingress.class", "") not in ("traefik", "rke2-traefik")
                 and not any("traefik" in name.lower() for name in annotations), "ingress-dependency")
        if kind == "IngressClass":
            need(key(obj) == "IngressClass//traefik", "foreign-ingress-controller")
        if kind in ("Deployment", "DaemonSet", "StatefulSet", "Pod", "Job", "Service", "HelmChart"):
            if controller_related(obj):
                own = (key(obj) in removed or key(obj) in jobs
                       or kind == "Pod" and meta.get("namespace") == "kube-system"
                       and (parent_matches(obj, removed) or parent_matches(obj, jobs)))
                need(own, "foreign-ingress-controller")
        if kind in ("HelmChartConfig", "Addon") and CONTROLLER.search(json.dumps(normalize(obj))):
            need(key(obj) in removed or key(obj) in ("HelmChartConfig/kube-system/rke2-traefik",
                                                    "Addon/kube-system/rke2-traefik-config"), "foreign-ingress-source")
        if kind in ("Role", "ClusterRole") and key(obj) not in removed:
            need(not any(GROUPS & set(rule.get("apiGroups", [])) for rule in obj.get("rules", [])), "shared-crd-consumer")
        if kind in ("RoleBinding", "ClusterRoleBinding") and key(obj) not in removed:
            native_job = meta["name"] in ("helm-kube-system-rke2-traefik", "helm-kube-system-rke2-traefik-crd")
            need(native_job or not (obj.get("roleRef", {}).get("name") == "rke2-traefik-kube-system"
                                    or any(subject.get("name") == "rke2-traefik" and subject.get("namespace") == "kube-system"
                                           for subject in obj.get("subjects", []))), "shared-rbac-consumer")
        if kind == "CustomResourceDefinition":
            group = obj["spec"]["group"]
            need(group != "traefik.containo.us", "legacy-traefik-definition")
            if group in GROUPS | {GATEWAY}:
                name = meta["name"]
                need(name in snapshot["custom_resources"] and snapshot["custom_resources"][name] == [], "custom-resource-dependency")


def release_documents(secret):
    need(secret.get("type") == "helm.sh/release.v1", "foreign-helm-storage")
    try:
        compressed = base64.b64decode(base64.b64decode(secret["data"]["release"], validate=True), validate=True)
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        decoded = decoder.decompress(compressed, 16 * 1024 * 1024 + 1)
        need(decoder.eof and not decoder.unused_data and len(decoded) <= 16 * 1024 * 1024, "oversized-helm-release")
        release = json.loads(decoded)
    except (ValueError, zlib.error) as error:
        raise Invalid("invalid-helm-release") from error
    name = release.get("name")
    need(name in CHARTS and release.get("namespace") == "kube-system"
         and release.get("chart", {}).get("metadata", {}).get("name") == name
         and release["chart"]["metadata"].get("version") == CHARTS[name]
         and not release.get("hooks"), "unsupported-installed-release")
    version = release.get("version")
    meta = secret["metadata"]
    need(type(version) is int and version > 0 and meta["name"] == "sh.helm.release.v1." + name + ".v" + str(version)
         and meta.get("labels", {}).get("name") == name and meta["labels"].get("owner") == "helm"
         and meta["labels"].get("version") == str(version)
         and meta["labels"].get("status") == release["info"]["status"], "helm-storage-binding-drift")
    return release


def release_identity(secret):
    release = release_documents(secret)
    need(release["info"]["status"] in ("deployed", "superseded", "uninstalling", "uninstalled"), "unexpected-release-transition")
    # Helm updates only its informational status/time/description while native
    # uninstall is pending. Chart, config, manifest and revision stay bound.
    release.pop("info")
    return {"uid": secret["metadata"]["uid"], "sha256": sha(release)}


def initial_baseline(snapshot, expected_hcc, ports):
    objects = index(snapshot)
    cleanup = {}
    expected = documents(expected_hcc)[0]
    hcc = objects.get("HelmChartConfig/kube-system/rke2-traefik")
    addon = objects.get("Addon/kube-system/rke2-traefik-config")
    need(hcc is not None and addon is not None and isinstance(hcc.get("spec"), dict), "live-hcc-drift")
    hcc_spec = dict(hcc["spec"])
    # helm-controller v0.17.1 defaults this field in the HCC CRD. Keep the
    # original live object in the recorded baseline and compare every other field.
    need(hcc_spec.pop("failurePolicy", "reinstall") == "reinstall"
         and hcc_spec == expected["spec"], "live-hcc-drift")
    need(addon["spec"] == {"source": BASE + SOURCE, "checksum": sha(expected_hcc)}, "hcc-addon-drift")
    addon_owned(hcc, addon)
    for label, obj in (("hcc", hcc), ("addon", addon)):
        need(not obj["metadata"].get("finalizers") and not obj["metadata"].get("deletionTimestamp"), "unsafe-cleanup-object")
        cleanup[label] = signature(obj)
    removed, kept, release_ids = {}, {}, {}
    releases = {}
    for secret in snapshot["releases"]:
        release = release_documents(secret)
        releases.setdefault(release["name"], []).append(release)
        release_ids[secret["metadata"]["name"]] = release_identity(secret)
    need(snapshot["helm_storage"] == sorted(release_ids), "foreign-or-hidden-helm-storage")
    need(set(releases) == set(CHARTS), "missing-installed-release")
    for name, revisions in releases.items():
        revisions.sort(key=lambda value: value["version"])
        need(len({value["version"] for value in revisions}) == len(revisions)
             and all(value["info"]["status"] == "superseded" for value in revisions[:-1])
             and revisions[-1]["info"]["status"] == "deployed", "pending-helm-release")
        native = objects.get("HelmChart/kube-system/" + name)
        owner = objects.get("Addon/kube-system/" + name)
        need(native is not None and owner is not None, "missing-native-owner")
        chart(native, name)
        addon_owned(native, owner)
        need(owner["spec"].get("source") == BASE + name + ".yaml", "foreign-native-addon")
        removed[key(native)], removed[key(owner)] = signature(native), signature(owner)
        docs = documents(revisions[-1]["manifest"])
        manifest_keys = set()
        for obj in docs:
            # Helm fills release namespace for namespaced objects on install.
            if obj["kind"] in ("Service", "ServiceAccount", "DaemonSet"):
                obj["metadata"].setdefault("namespace", "kube-system")
            identity = key(obj)
            need(identity not in manifest_keys, "duplicate-release-resource")
            manifest_keys.add(identity)
            actual = objects.get(identity)
            need(actual is not None and not actual["metadata"].get("deletionTimestamp"), "missing-release-resource")
            helm_owned(actual, name)
            need(installed_manifest_matches(obj, actual), "installed-manifest-drift")
            policy = (obj["metadata"].get("annotations") or {}).get("helm.sh/resource-policy")
            if name.endswith("-crd"):
                need(obj["kind"] == "CustomResourceDefinition", "unexpected-crd-chart-resource")
                group = obj["spec"]["group"]
                need(group in GROUPS | {GATEWAY}, "foreign-crd-group")
                if group == GATEWAY:
                    need(policy == "keep", "gateway-not-kept-in-stored-manifest")
                    kept[identity] = signature(actual)
                else:
                    need(obj["metadata"]["name"] in TRAEFIK_CRDS and policy is None, "unexpected-traefik-crd")
                    removed[identity] = signature(actual)
            else:
                need(obj["kind"] in NATIVE_KINDS and policy is None
                     and obj["metadata"]["name"] in ("rke2-traefik", "rke2-traefik-kube-system", "traefik"),
                     "unexpected-traefik-chart-resource")
                removed[identity] = signature(actual)
        if not name.endswith("-crd"):
            need(len(docs) == len(NATIVE_KINDS) and {obj["kind"] for obj in docs} == NATIVE_KINDS, "unexpected-traefik-resource-set")
    need({identity.split("/")[-1] for identity in removed if identity.startswith("CustomResourceDefinition/")} == TRAEFIK_CRDS
         and kept, "incomplete-crd-manifest")
    service = objects["Service/kube-system/rke2-traefik"]["spec"]
    need(service.get("type") == "NodePort" and {item["name"]: item.get("nodePort") for item in service["ports"]}
         == dict(zip(("web", "websecure"), ports)), "traefik-service-drift")
    ingressclass = objects["IngressClass//traefik"]
    need(ingressclass["spec"] == {"controller": "traefik.io/ingress-controller"}
         and ingressclass["metadata"].get("annotations", {}).get("ingressclass.kubernetes.io/is-default-class") == "true",
         "traefik-class-drift")
    dependencies(snapshot, objects, removed)
    for identity, obj in objects.items():
        if identity not in removed and identity not in kept and obj["kind"] in (
            "HelmChart", "HelmChartConfig", "Ingress", "Service", "Deployment", "DaemonSet", "StatefulSet",
        ) and identity != key(hcc):
            kept[identity] = signature(obj)
        if obj["kind"] == "CustomResourceDefinition" and obj["spec"]["group"] in GROUPS | {GATEWAY}:
            need(identity in kept or identity in removed, "foreign-shared-definition")
    return {"cluster": objects["Namespace//kube-system"]["metadata"]["uid"], "removed": removed, "kept": kept,
            "cleanup": cleanup, "releases": release_ids,
            "nodes": {obj["metadata"]["name"]: obj["metadata"]["uid"] for obj in objects.values() if obj["kind"] == "Node"},
            "members": sorted(snapshot["members"]["members"], key=lambda value: value["ID"]),
            "etcd_cluster": snapshot["etcd"][0]["Status"]["header"]["cluster_id"]}


def authenticate_cluster(snapshot, baseline, final=False, cleanup_absent=False, deleting=False):
    objects = index(snapshot)
    need(objects["Namespace//kube-system"]["metadata"]["uid"] == baseline["cluster"], "cluster-identity-drift")
    need({obj["metadata"]["name"]: obj["metadata"]["uid"] for obj in objects.values() if obj["kind"] == "Node"}
         == baseline["nodes"], "node-identity-drift")
    need(sorted(snapshot["members"]["members"], key=lambda value: value["ID"]) == baseline["members"]
         and snapshot["etcd"][0]["Status"]["header"]["cluster_id"] == baseline["etcd_cluster"], "etcd-membership-drift")
    dependencies(snapshot, objects, baseline["removed"])
    for identity, expected in baseline["kept"].items():
        need(identity in objects and signature(objects[identity]) == expected, "preserved-resource-drift")
    for identity, expected in baseline["removed"].items():
        if identity in objects:
            need(not final, "native-uninstall-incomplete")
            need(signature(objects[identity]) == expected, "retained-resource-drift")
    for secret in snapshot["releases"]:
        need(not final, "helm-release-remains")
        name = secret["metadata"]["name"]
        need(baseline["releases"].get(name) == release_identity(secret), "retained-release-drift")
    need(not final or not snapshot["helm_storage"], "helm-release-remains")
    need(snapshot["helm_storage"] == sorted(secret["metadata"]["name"] for secret in snapshot["releases"]), "foreign-or-hidden-helm-storage")
    remaining = {}
    for label, identity in (("hcc", "HelmChartConfig/kube-system/rke2-traefik"), ("addon", "Addon/kube-system/rke2-traefik-config")):
        if identity in objects:
            obj = objects[identity]
            finalizers = obj["metadata"].get("finalizers", [])
            need(not cleanup_absent and signature(obj) == baseline["cleanup"][label]
                 and (not finalizers or deleting and obj["metadata"].get("deletionTimestamp")
                      and finalizers == ["orphan"]), "cleanup-object-drift-or-remains")
            remaining[label] = baseline["cleanup"][label]
    hcc = objects.get("HelmChartConfig/kube-system/rke2-traefik")
    addon = objects.get("Addon/kube-system/rke2-traefik-config")
    if hcc is not None and addon is not None:
        addon_owned(hcc, addon)
    for identity, obj in objects.items():
        meta = obj["metadata"]
        if obj["kind"] == "CustomResourceDefinition" and obj["spec"]["group"] in GROUPS | {GATEWAY}:
            need(identity in baseline["removed"] or identity in baseline["kept"], "foreign-shared-definition")
        if final and obj["kind"] in ("Pod", "Job", "ServiceAccount", "ClusterRoleBinding"):
            need(not (meta.get("labels", {}).get("helmcharts.helm.cattle.io/chart") in CHARTS
                      or any(ref.get("name") in CHARTS for ref in meta.get("ownerReferences", []))
                      or meta["name"].startswith(("helm-install-rke2-traefik", "helm-delete-rke2-traefik", "helm-rke2-traefik", "helm-kube-system-rke2-traefik"))
                       or (obj["kind"] == "Pod" and controller_related(obj))), "native-owned-resource-remains")
    return remaining


def cleanup_deleting(snapshot):
    return any(key(obj) in ("HelmChartConfig/kube-system/rke2-traefik", "Addon/kube-system/rke2-traefik-config")
               and obj["metadata"].get("deletionTimestamp") for obj in snapshot["objects"])


def health(observations, cohort, allow_down=None):
    servers = [item for item in cohort if item["role"] == "server"]
    healthy, leaders, clusters, member_sets = [], set(), set(), []
    expected_peers = {"https://" + item["address"] + ":2380" for item in servers}
    for member in cohort:
        obs = observations[member["host"]]
        active = obs["service"].get("ActiveState") == "active"
        if member["role"] != "server":
            need(active, "agent-service-unhealthy")
            continue
        ready = active and obs.get("api_ready") is True and "cluster" in obs
        if not ready:
            need(member["host"] == allow_down, "server-unhealthy")
            continue
        healthy.append(member["host"])
        snap = obs["cluster"]
        members = snap["members"]["members"]
        need(len(members) == len(servers) and all(item.get("isLearner", False) is False for item in members)
             and {url for item in members for url in item["peerURLs"]} == expected_peers, "unexpected-etcd-membership")
        member_sets.append({item["ID"] for item in members})
        endpoint = snap["etcd"]
        need(isinstance(endpoint, list) and len(endpoint) == 1, "invalid-etcd-status")
        status = endpoint[0]["Status"]
        need(not status.get("errors") and status.get("isLearner", False) is False
             and status["header"]["member_id"] in member_sets[-1] and status["leader"] in member_sets[-1], "etcd-unhealthy")
        local_member = next(item for item in members if item["ID"] == status["header"]["member_id"])
        need(local_member["peerURLs"] == ["https://" + member["address"] + ":2380"], "etcd-local-identity-drift")
        leaders.add(status["leader"])
        clusters.add(status["header"]["cluster_id"])
        nodes = {obj["metadata"]["name"]: obj for obj in snap["objects"] if obj["kind"] == "Node"}
        need(set(nodes) == {item["node"] for item in cohort}, "unexpected-node-cohort")
        for peer in cohort:
            node = nodes[peer["node"]]
            need(node["status"]["nodeInfo"]["kubeletVersion"] == VERSION, "node-version-drift")
            if peer["host"] != allow_down:
                need([condition["status"] for condition in node["status"]["conditions"] if condition["type"] == "Ready"] == ["True"], "node-not-ready")
    need(len(healthy) >= len(servers) // 2 + 1 and len(leaders) == len(clusters) == 1
         and all(value == member_sets[0] for value in member_sets), "quorum-unverified")
    return healthy


def preflight(observations, rendered, cohort, helpers, bootstrap, mode, final=False, cleanup_absent=False):
    records = {}
    for member in cohort:
        host = member["host"]
        records[host] = local(observations[host], member, rendered[host]["config"], helpers, cohort,
                              rendered[host]["hcc"], host == bootstrap)
    servers = [item["host"] for item in cohort if item["role"] == "server"]
    retained = [host for host in servers if observations[host].get("record") is not None]
    need(not retained or len(retained) == len(servers), "partial-journal-establishment-manual-review")
    complete = bool(retained) and all(records[host]["stage"] == "complete" for host in servers)
    need(mode != "recover" or retained, "no-migration-to-recover")
    need(mode != "apply" or not retained or complete, "use-explicit-recover")
    down = [host for host in servers if observations[host]["service"].get("ActiveState") != "active"
            or not observations[host].get("api_ready") or "cluster" not in observations[host]]
    if mode == "recover" and not final and down:
        need(len(down) == 1 and records[down[0]]["stage"] in ("staged", "restarting"), "unsupported-recovery-health")
    else:
        need(not down, "server-unhealthy")
    healthy = health(observations, cohort, down[0] if down else None)
    hcc = rendered[bootstrap]["hcc"]
    values = documents(documents(hcc)[0]["spec"]["valuesContent"])[0]
    ports = [values["ports"][name]["nodePort"] for name in ("web", "websecure")]
    baseline = records[servers[0]]["baseline"] if retained else initial_baseline(observations[healthy[0]]["cluster"], hcc, ports)
    deleting = mode == "recover" and all(records[host]["stage"] in ("restarted", "complete")
                                        and SOURCE not in observations[host]["manifests"] for host in servers)
    for host in servers:
        if retained:
            need(records[host]["baseline"] == baseline, "journal-cohort-drift")
        else:
            need(initial_baseline(observations[host]["cluster"], hcc, ports) == baseline, "unstable-cluster-preflight")
            records[host]["baseline"] = baseline
        if host in healthy:
            authenticate_cluster(observations[host]["cluster"], baseline, final or complete, cleanup_absent or complete,
                                 deleting=deleting)
        if final or complete:
            need(records[host]["stage"] in ("restarted", "complete"), "restart-not-completed")
            need(not any(name + ".yaml" in observations[host]["manifests"] for name in CHARTS), "native-source-remains")
            if cleanup_absent or complete:
                need(SOURCE not in observations[host]["manifests"], "hcc-source-remains")
        need(len(json.dumps(records[host]).encode()) < 1024 * 1024, "record-too-large")
    return {"records": records, "complete": complete, "baseline": baseline, "healthy": healthy,
            "status": "complete" if complete else "pending" if retained else "ready"}
