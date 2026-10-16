"""Pure, fresh-only preparation of three repository-owned HelmChart sources.

Only ``summary`` and ``ready`` are report fields. The rest of the returned plan
is private, invocation-local writer/postvalidation evidence, not an approval or
recovery record. The caller owns collection, writer exclusion and the separate
strict-TLS API VIP probe. No service, Kubernetes or filesystem I/O belongs here.

Declared managed charts with injection opt-outs are unsupported by preparation,
even when already startup-qualified. This writer admits injection-enabled sources
only; it never edits injection policy. The unchanged startup guard still owns
admission of unrelated opted-out charts.
"""

from __future__ import annotations

import base64
import copy
import json
import re
from urllib.parse import urlsplit

import yaml

try:
    from ansible.module_utils import platform_rke2_ingress_none as v
except ImportError:
    import platform_rke2_ingress_none as v


INGRESS = "global.systemDefaultIngressClass"
INJECTION = "rke2.cattle.io/inject-cluster-config"
CONFIG_HASH = "helmcharts.helm.cattle.io/configHash"
JOB_IMAGE = "rancher/klipper-helm:v0.10.0-build20260513"
RELEASES = ("kube-vip", "rke2-gitlab-apps", "rke2-gitlab-platform")
SPEC_FIELDS = {
    "chart", "repo", "repoCA", "version", "targetNamespace", "valuesContent",
    "set", "driver", "failurePolicy", "createNamespace", "takeOwnership", "helmVersion",
}


def _equal(left, right, startup):
    return startup.contains(left, right) and startup.contains(right, left)


def _get(objects, identity, version):
    value = objects[identity]
    meta = value["metadata"]
    v.need(value["apiVersion"] == version and not meta.get("deletionTimestamp")
           and isinstance(meta.get("uid"), str)
           and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", meta["uid"]),
           "preparation-object-identity")
    return value


def _declarations(variables, bootstrap):
    """Resolve only the role inputs needed to identify the fixed sources."""
    enabled = variables.get("rke2_kube_vip_enabled", False)
    v.need(type(enabled) is bool, "preparation-inventory")
    result = []
    if enabled:
        fixed = {
            "rke2_kube_vip_server_group": "rke2_servers",
            "rke2_kube_vip_bootstrap_host": bootstrap,
            "rke2_kube_vip_manifest_dir": v.BASE[:-1],
            "rke2_kube_vip_manifest_path": v.BASE + "kube-vip.yaml",
            "rke2_kube_vip_release_name": "kube-vip",
            "rke2_kube_vip_namespace": "kube-system",
        }
        v.need(all(variables.get(key, value) == value for key, value in fixed.items()),
               "preparation-custom-kube-vip")
        result.append({"release": "kube-vip", "namespace": "kube-system", "profile": "",
                       "prefix": "rke2_kube_vip_", "chart": "kube-vip",
                       "repo": "https://kube-vip.github.io/helm-charts", "version": "0.9.9"})
    runners = variables.get("rke2_gitlab_deployment_runners", [])
    v.need(isinstance(runners, list) and len(runners) <= 2, "preparation-runner-inventory")
    profiles, namespaces = set(), set()
    for runner in runners:
        profile, namespace = runner["profile"], runner["manager_namespace"]
        v.need(profile in ("apps", "platform") and profile not in profiles
               and isinstance(namespace, str)
               and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", namespace)
               and namespace not in namespaces | {"default", "gitlab-runner"}
               and not namespace.startswith("kube-"), "preparation-runner-inventory")
        profiles.add(profile)
        namespaces.add(namespace)
        result.append({"release": "rke2-gitlab-" + profile, "namespace": namespace, "profile": profile,
                       "prefix": "rke2_gitlab_deployment_runner_", "chart": "gitlab-runner",
                       "repo": "https://charts.gitlab.io", "version": "0.88.3"})
    for item in result:
        prefix = item.pop("prefix")
        item["chart"] = variables.get(prefix + "chart_name", item["chart"]) if not item["profile"] else item["chart"]
        item["repo"] = variables.get(prefix + "chart_repo", item["repo"])
        item["version"] = variables.get(prefix + "chart_version", item["version"])
        v.need(all(isinstance(item[key], str) for key in ("chart", "repo", "version"))
               and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", item["chart"])
               and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}", item["version"])
               and (not item["profile"] or item["version"] == "0.88.3"), "preparation-chart-inventory")
        repo = urlsplit(item["repo"])
        v.need(re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:/[A-Za-z0-9._~-]+)*/?", item["repo"])
               and repo.hostname and (repo.port is None or repo.port <= 65535), "preparation-chart-repository")
        ca_source = variables.get(prefix + "chart_repo_ca_src", "")
        ca_sha = variables.get(prefix + "chart_repo_ca_sha256", "")
        v.need(isinstance(ca_source, str) and isinstance(ca_sha, str)
               and ((ca_source == ca_sha == "") or (
                   re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", ca_source)
                   and not {".", ".."} & set(ca_source.split("/"))
                   and re.fullmatch(r"[0-9a-fA-F]{64}", ca_sha))), "preparation-repository-ca")
        item["ca_sha256"] = ca_sha.lower()
    # Strip controller string tags only after validating the selected inputs.
    return json.loads(json.dumps(sorted(result, key=lambda item: item["release"])))


def _local(observations, cohort):
    v.need(set(observations) == {member["host"] for member in cohort}, "preparation-cohort")
    result = {}
    for member in cohort:
        host = member["host"]
        v.need(isinstance(host, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host), "preparation-cohort")
        obs = observations[host]
        v.need("error" not in obs and obs["record"] is None, "preparation-journal-or-observation")
        service = obs["service"]
        invocation = service["InvocationID"]
        v.need(service.get("LoadState") == "loaded" and service.get("ActiveState") == "active"
               and service.get("SubState") == "running" and service.get("UnitFileState") == "enabled"
               and isinstance(invocation, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", invocation),
               "preparation-service")
        # The frozen collector lists source files only on servers. An agent's
        # empty map is not an assertion about an uninspected server directory.
        manifests = obs["manifests"] if member["role"] == "server" else obs.get("manifests", {})
        result[host] = {"configuration_sha256": v.sha(obs["config"]), "invocation": invocation,
                        "manifests": {name: v.sha(text) for name, text in manifests.items()}}
    return result


def _sources(observations, cohort, bootstrap, managed):
    expected = {item["release"] for item in managed}
    found = {}
    for member in cohort:
        host = member["host"]
        for name, text in observations[host].get("manifests", {}).items():
            v.need(not name.startswith(".ingress-none-prepare-"), "preparation-retained-temporary")
            if not name.lower().endswith((".yaml", ".yml", ".json")):
                continue
            docs = v.documents(text)
            fixed = name in {release + ".yaml" for release in RELEASES}
            for source in docs:
                v.need(isinstance(source, dict), "preparation-source-shape")
                release = source.get("metadata", {}).get("name")
                if not fixed and not (source.get("kind") == "HelmChart" and release in RELEASES):
                    continue
                v.need(host == bootstrap and release in expected and name == release + ".yaml"
                       and release not in found and len(docs) == 1
                       and source.get("apiVersion") == "helm.cattle.io/v1"
                       and source.get("kind") == "HelmChart"
                       and source["metadata"].get("namespace") == "kube-system"
                       and set(source) <= {"apiVersion", "kind", "metadata", "spec"}
                       and set(source["metadata"]) <= {"name", "namespace", "labels", "annotations"},
                       "preparation-source-identity")
                found[release] = source
            v.need(not fixed or len(docs) == 1, "preparation-source-shape")
    v.need(set(found) == expected, "preparation-source-missing")
    return found


def _profile(chart, item, startup):
    meta, spec = chart["metadata"], chart["spec"]
    v.need(set(spec) <= SPEC_FIELDS and all(spec.get(key) == item[key] for key in ("chart", "repo", "version"))
           and spec.get("targetNamespace") == item["namespace"]
           and isinstance(spec.get("valuesContent"), str) and 0 < len(spec["valuesContent"]) <= 1024 * 1024
           and spec.get("driver", "secret") == "secret" and spec.get("failurePolicy", "reinstall") == "reinstall"
           and spec.get("helmVersion", "") in ("", "v3")
           and spec.get("createNamespace", False) is False and spec.get("takeOwnership", False) is False,
           "preparation-chart-profile")
    annotations = meta.get("annotations", {})
    v.need("helmcharts.helm.cattle.io/unmanaged" not in annotations
           and annotations.get(INJECTION, "true") == "true", "preparation-chart-policy")
    if item["profile"]:
        labels = {"app.kubernetes.io/managed-by": "platform-config",
                  "app.kubernetes.io/part-of": "rke2-gitlab-deployment-runners",
                  "app.kubernetes.io/component": item["profile"]}
        v.need(startup.contains(labels, meta.get("labels", {})), "preparation-runner-labels")
    ca = spec.get("repoCA")
    v.need((isinstance(ca, str) and 0 < len(ca) <= 1024 * 1024 and v.sha(ca) == item["ca_sha256"])
           if item["ca_sha256"] else "repoCA" not in spec, "preparation-repository-ca")
    values = spec.get("set", {})
    v.need(isinstance(values, dict) and set(values) <= startup.GLOBALS.keys() | {INGRESS}, "preparation-set-profile")
    for key, value in values.items():
        expected = startup.GLOBALS.get(key)
        v.need(type(value) is str and (value == expected if key != INGRESS else value in ("", "none", "traefik")),
               "preparation-global-conflict")


def _agreement(source, live, item, startup):
    """Only cluster globals, API defaults and Runner's false omission differ."""
    left, right = v.normalize(source), v.normalize(live)
    for value in (left, right):
        values = value["spec"].get("set", {})
        for key in startup.GLOBALS:
            values.pop(key, None)
        if not values:
            value["spec"].pop("set", None)
        value["spec"].setdefault("driver", "secret")
        value["spec"].setdefault("failurePolicy", "reinstall")
    # The frozen migration intentionally ignores ingress class. Preparation does
    # not: replay must not introduce an ingress transition of its own.
    v.need(_equal({key: value for key, value in source["spec"].get("set", {}).items() if key == INGRESS},
                  {key: value for key, value in live["spec"].get("set", {}).items() if key == INGRESS}, startup),
           "preparation-ingress-drift")
    if item["profile"]:
        v.need(source["spec"].get("createNamespace") is False, "preparation-runner-source")
        right["spec"].setdefault("createNamespace", False)
    v.need(_equal(left["spec"], right["spec"], startup) and startup.contains(left, right),
           "preparation-source-live-drift")


def _addon(objects, live, release, checksum, startup):
    addon = _get(objects, "Addon/kube-system/" + release, "k3s.cattle.io/v1")
    v.need(_equal(addon["spec"], {"source": v.BASE + release + ".yaml", "checksum": checksum}, startup),
           "preparation-addon-source")
    v.addon_owned(live, addon)
    # Native objectset ownership is supported by the frozen validator. If an
    # explicit reference is present, an annotation cannot excuse a stale UID.
    refs = live["metadata"].get("ownerReferences", [])
    if refs:
        v.need(len(refs) == 1 and refs[0].get("apiVersion") == "k3s.cattle.io/v1"
               and refs[0].get("kind") == "Addon" and refs[0].get("name") == release
               and refs[0].get("uid") == addon["metadata"]["uid"], "preparation-addon-owner")
    v.need([v.key(obj) for obj in objects.values() if obj["kind"] == "Addon"
            and obj.get("spec", {}).get("source") == v.BASE + release + ".yaml"] == [v.key(addon)],
           "preparation-addon-owner")
    return addon


def _workload(objects, item, server_count):
    kind = "Deployment" if item["profile"] else "DaemonSet"
    workload = _get(objects, "/".join((kind, item["namespace"], item["release"])), "apps/v1")
    meta, status = workload["metadata"], workload["status"]
    v.need(meta.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm"
           and meta.get("annotations", {}).get("meta.helm.sh/release-name") == item["release"]
           and meta.get("annotations", {}).get("meta.helm.sh/release-namespace") == item["namespace"],
           "preparation-workload-owner")
    generation = meta.get("generation")
    v.need(type(generation) is int and generation > 0 and type(status.get("observedGeneration")) is int
           and status["observedGeneration"] == generation, "preparation-workload-generation")
    if kind == "DaemonSet":
        count = server_count
        counters = ("desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable")
        empty = ("numberUnavailable", "numberMisscheduled")
    else:
        count = workload["spec"].get("replicas")
        counters = ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")
        empty = ("unavailableReplicas",)
    v.need(type(count) is int and count > 0
           and all(type(status.get(key)) is int and status[key] == count for key in counters)
           and all(type(status.get(key, 0)) is int and status.get(key, 0) == 0 for key in empty),
           "preparation-workload-health")


def _completion(objects, chart, startup):
    """Pinned helm-controller 0.17.1 args/hash and Klipper's real apply proof.

    See k3s-io/helm-controller v0.17.1 pkg/controllers/chart/chart.go (args,
    hashObjects, valuesSecret) and klipper-helm v0.10.0-build20260513/entry.
    No HelmChartConfig, external values, auth, bootstrap or custom Job profile
    is admitted; the values Secret is never read.
    """
    release, spec = chart["metadata"]["name"], chart["spec"]
    name = "helm-install-" + release
    v.need("HelmChartConfig/kube-system/" + release not in objects
           and "Job/kube-system/helm-delete-" + release not in objects
           and chart.get("status", {}).get("jobName") == name, "preparation-job-binding")
    v.need(not any(item.get("type") == "Failed" and item.get("status") == "True"
                   for item in chart.get("status", {}).get("conditions", [])), "preparation-chart-failed")
    job = _get(objects, "Job/kube-system/" + name, "batch/v1")
    owner = [{"apiVersion": "helm.cattle.io/v1", "kind": "HelmChart", "name": release,
              "uid": chart["metadata"]["uid"], "controller": False, "blockOwnerDeletion": False}]
    v.need(_equal(job["metadata"].get("ownerReferences"), owner, startup), "preparation-job-owner")
    job_spec = job["spec"]
    v.need(all(type(job_spec.get(key, 1)) is int and job_spec.get(key, 1) == 1
               for key in ("completions", "parallelism"))
           and job_spec.get("suspend", False) is False and job_spec.get("manualSelector", False) is False,
           "preparation-job-profile")
    status = job["status"]
    conditions = status.get("conditions", [])
    v.need([item.get("status") for item in conditions if item.get("type") == "Complete"] == ["True"]
           and not any(item.get("type") == "Failed" and item.get("status") == "True" for item in conditions)
           and type(status.get("succeeded")) is int and status["succeeded"] == 1
           and type(status.get("active", 0)) is int and status.get("active", 0) == 0,
           "preparation-job-incomplete")
    args = ["install", "--namespace", spec["targetNamespace"], "--version", spec["version"]]
    for key, value in sorted(spec.get("set", {}).items()):
        args.extend(["--set" if value.lower() in ("false", "true", "null") else "--set-string", key + "=" + value])
    data = {"HelmChartValuesContent": spec["valuesContent"]}
    if "repoCA" in spec:
        data["RepoCA"] = spec["repoCA"]
    digest = "SHA256=" + v.sha("".join(key + base64.b64encode(value.encode("utf-8")).decode("ascii")
                                      for key, value in sorted(data.items()))).upper()
    items = [{"key": "HelmChartValuesContent", "path": "values-0-000-HelmChart-ValuesContent.yaml"}]
    if "repoCA" in spec:
        items.append({"key": "RepoCA", "path": "ca-file.pem"})
    values_volume = {"name": "values", "projected": {"defaultMode": 420, "sources": [
        {"secret": {"name": "chart-values-" + release, "items": items}},
    ]}}
    # Pinned K3s PrepareServer/setNoProxyEnv creates this even without inherited
    # proxies. Bind it to the startup guard's defaults, not observed env values.
    expected_env = {
        "NAME": release, "CHART_NAMESPACE": "kube-system", "TARGET_NAMESPACE": spec["targetNamespace"],
        "CHART": release + "/" + spec["chart"], "REPO": spec["repo"], "VERSION": spec["version"],
        "HELM_DRIVER": "secret", "FAILURE_POLICY": "reinstall", "HELM_VERSION": spec.get("helmVersion", ""),
        "AUTH_PASS_CREDENTIALS": "false", "INSECURE_SKIP_TLS_VERIFY": "false", "PLAIN_HTTP": "false",
        "NO_PROXY": ",".join((".svc", "." + startup.GLOBALS["global.clusterDomain"],
                              startup.GLOBALS["global.clusterCIDR"], startup.GLOBALS["global.serviceCIDR"])),
    }

    def container(template):
        pod = template["spec"]
        v.need(template.get("metadata", {}).get("annotations", {}).get(CONFIG_HASH) == digest
               and len(pod["containers"]) == 1 and not pod.get("initContainers")
               and not pod.get("ephemeralContainers"), "preparation-job-template")
        helm = pod["containers"][0]
        v.need(helm.get("name") == "helm" and helm.get("image") == JOB_IMAGE
               and _equal(helm.get("args"), args, startup) and "command" not in helm and "envFrom" not in helm
               and helm.get("terminationMessagePath", "/dev/termination-log") == "/dev/termination-log"
               and helm.get("terminationMessagePolicy", "File") == "File", "preparation-job-command")
        volumes, mounts = pod.get("volumes"), helm.get("volumeMounts")
        v.need(isinstance(volumes, list) and isinstance(mounts, list)
               and _equal([volume for volume in volumes if volume.get("name") == "values"], [values_volume], startup),
               "preparation-job-values-projection")
        # Reject alias/parent paths before finding overlays of /config. Other
        # native mounts (including the Pod's injected API token) are independent.
        config_mounts = []
        for mount in mounts:
            path = mount.get("mountPath")
            v.need(isinstance(path, str) and path.startswith("/")
                   and not {"", ".", ".."} & set(path.split("/")[1:]), "preparation-job-values-mount")
            if mount.get("name") == "values" or path == "/config" or path.startswith("/config/"):
                config_mounts.append(mount)
        v.need(_equal(config_mounts, [{"name": "values", "mountPath": "/config"}], startup),
               "preparation-job-values-mount")
        env = {}
        for entry in helm["env"]:
            key, value = entry["name"], entry.get("value", "")
            v.need(set(entry) <= {"name", "value"} and isinstance(key, str) and isinstance(value, str)
                   and key not in env, "preparation-job-environment")
            env[key] = value
        revision = env.get("EXPECTED_RELEASE_REVISION")
        v.need(revision is None or (re.fullmatch(r"[1-9][0-9]{0,18}", revision)
                                   and int(revision) <= 9223372036854775807), "preparation-job-environment")
        # v0.17.1 setProxyEnv forwards the generated NO_PROXY. The exact map
        # still rejects inherited prefixes, other proxies and unknown entries.
        v.need({key: value for key, value in env.items() if key != "EXPECTED_RELEASE_REVISION"} == expected_env,
               "preparation-job-environment")
        return env

    env = container(job["spec"]["template"])
    pods = [value for value in objects.values() if value["kind"] == "Pod"
            and value["metadata"].get("namespace") == "kube-system"
            and (value["metadata"]["name"].startswith(name + "-") or any(
                ref.get("kind") == "Job" and (ref.get("name") == name or ref.get("uid") == job["metadata"]["uid"])
                for ref in value["metadata"].get("ownerReferences", [])))]
    v.need(len(pods) == 1, "preparation-job-pod")
    pod = _get(objects, v.key(pods[0]), "v1")
    owner = [{"apiVersion": "batch/v1", "kind": "Job", "name": name,
              "uid": job["metadata"]["uid"], "controller": True, "blockOwnerDeletion": True}]
    v.need(_equal(pod["metadata"].get("ownerReferences"), owner, startup)
           and container(pod) == env and pod["status"].get("phase") == "Succeeded", "preparation-job-pod")
    statuses = pod["status"].get("containerStatuses", [])
    v.need(len(statuses) == 1 and statuses[0].get("name") == "helm", "preparation-job-pod")
    state = statuses[0]["state"]
    terminated = state.get("terminated", {})
    v.need(set(state) == {"terminated"} and type(terminated.get("exitCode")) is int and terminated["exitCode"] == 0
           and terminated.get("message") in ("Installing helm chart\n", "Upgrading helm chart\n"),
           "preparation-job-no-apply-proof")


def _authenticate(snapshot, baseline):
    objects = v.index(snapshot)
    # Unlike migration progress, preparation cannot lose native objects/releases.
    v.need(set(baseline["removed"]) <= objects.keys()
           and {"HelmChartConfig/kube-system/rke2-traefik", "Addon/kube-system/rke2-traefik-config"} <= objects.keys()
           and snapshot["helm_storage"] == sorted(baseline["releases"]), "preparation-native-drift")
    v.need(all(not objects[identity]["metadata"].get("deletionTimestamp")
               for identity in baseline["kept"].keys() | baseline["removed"].keys()), "preparation-resource-deleting")
    v.authenticate_cluster(snapshot, baseline)
    return objects


def _plan(observations, cohort, bootstrap, hostvars, decision, startup):
    servers = [member["host"] for member in cohort if member["role"] == "server"]
    v.need(bootstrap in servers and decision.get("status") == "ready" and decision.get("complete") is False,
           "preparation-fresh-decision-required")
    original = _local(observations, cohort)
    v.health(observations, cohort)
    managed = _declarations(hostvars[bootstrap], bootstrap)
    v.need(all(_declarations(hostvars[host], bootstrap) == managed for host in servers), "preparation-inventory-cohort")
    sources = _sources(observations, cohort, bootstrap, managed)
    baseline = copy.deepcopy(decision["baseline"])
    hcc = observations[bootstrap]["manifests"][v.SOURCE]
    objects = {}
    for host in servers:
        record = decision["records"][host]
        v.need(record["stage"] == "prepared" and record["invocation"] == "" and record["cohort"] == cohort
               and record["host"] == host and record["baseline"] == baseline
               and record["predecessor"] == original[host]["configuration_sha256"]
               and record["source"] == (v.sha(hcc) if host == bootstrap else None)
               and record["manifests"] == v.manifests(observations[host], host == bootstrap, hcc),
               "preparation-stale-decision")
        objects[host] = _authenticate(observations[host]["cluster"], baseline)
        v.need({v.key(obj) for obj in objects[host].values() if obj["kind"] == "HelmChart"
                and obj["metadata"]["name"] in RELEASES}
               == {"HelmChart/kube-system/" + item["release"] for item in managed}, "preparation-undeclared-chart")
    projected = copy.deepcopy(observations)
    projected_objects = {host: v.index(projected[host]["cluster"]) for host in servers}
    changes = {member["host"]: [] for member in cohort}
    summary, addons = [], {}
    for item in managed:
        release = item["release"]
        name, identity = release + ".yaml", "HelmChart/kube-system/" + release
        source = sources[release]
        _profile(source, item, startup)
        before = original[bootstrap]["manifests"][name]
        content = observations[bootstrap]["manifests"][name]
        candidate = copy.deepcopy(source)
        missing = sorted(key for key, value in startup.GLOBALS.items() if value and key not in source["spec"].get("set", {}))
        if missing:
            candidate["spec"].setdefault("set", {}).update({key: startup.GLOBALS[key] for key in missing})
            content = yaml.safe_dump(candidate, sort_keys=False)
            v.need(_equal(v.documents(content), [candidate], startup), "preparation-yaml-roundtrip")
            projected[bootstrap]["manifests"][name] = content
        checksum = v.sha(projected[bootstrap]["manifests"][name])
        old_addon = objects[bootstrap]["Addon/kube-system/" + release]
        replay_false = False
        for host in servers:
            live = _get(objects[host], identity, "helm.cattle.io/v1")
            _profile(live, item, startup)
            _agreement(source, live, item, startup)
            addon = _addon(objects[host], live, release, before, startup)
            v.need(v.signature(addon) == v.signature(old_addon), "preparation-addon-cohort")
            _workload(objects[host], item, len(servers))
            _completion(objects[host], live, startup)
            expected = projected_objects[host][identity]
            if candidate["spec"].get("set"):
                expected["spec"].setdefault("set", {}).update(candidate["spec"]["set"])
            if item["profile"] and "createNamespace" not in live["spec"]:
                expected["spec"]["createNamespace"] = False
                replay_false = True
            v.need(missing or _equal(expected, live, startup), "preparation-live-repair-required")
            v.need(identity in baseline["kept"], "preparation-unbound-chart")
            baseline["kept"][identity] = v.signature(expected)
        expected_addon = copy.deepcopy(old_addon)
        expected_addon["spec"]["checksum"] = checksum
        addons[v.key(old_addon)] = v.signature(expected_addon)
        if missing:
            old_live = objects[bootstrap][identity]
            changes[bootstrap].append({"name": name, "before": before, "content": content,
                                       "chart": {"name": release, "uid": old_live["metadata"]["uid"],
                                                 "spec_sha256": v.sha(old_live["spec"])},
                                       "addon": {"name": release, "uid": old_addon["metadata"]["uid"], "checksum": before}})
            summary.append({"host": bootstrap, "chart": identity, "add_globals": missing,
                            "replay_create_namespace": replay_false})
    startup.check(projected, cohort)
    return {"changes": changes, "summary": summary, "ready": not any(changes.values()),
            "cohort": copy.deepcopy(cohort), "bootstrap": bootstrap, "managed": managed,
            "original": original, "baseline": baseline, "addons": addons,
            "sources": {host: {name: v.sha(text) for name, text in obs.get("manifests", {}).items()}
                        for host, obs in projected.items()},
            # The frozen signature normalizer excludes ingress class. Exact spec
            # pins close that exception for every chart, including native charts.
            "chart_specs": {host: {identity: v.sha(obj["spec"]) for identity, obj in items.items()
                                   if obj["kind"] == "HelmChart"} for host, items in projected_objects.items()}}


def plan(observations, cohort, bootstrap, hostvars, decision, startup):
    """Plan injection-enabled declared sources; only missing nonempty globals write."""
    try:
        result = _plan(observations, cohort, bootstrap, hostvars, decision, startup)
        json.dumps(result, allow_nan=False)
        return result
    except startup.Rejected:
        raise v.Invalid("preparation-startup-rejected") from None
    except v.Invalid as error:
        raise v.Invalid(str(error)) from None
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError, yaml.YAMLError):
        raise v.Invalid("malformed-preparation-evidence") from None


def verify(observations, cohort, preparation, startup):
    """Require exact projected sources/live state, fresh completion and health."""
    try:
        v.need(_equal(cohort, preparation["cohort"], startup), "preparation-cohort-drift")
        local = _local(observations, cohort)
        for host, current in local.items():
            original = preparation["original"][host]
            v.need(current["configuration_sha256"] == original["configuration_sha256"]
                   and current["invocation"] == original["invocation"], "preparation-local-drift")
            v.need(current["manifests"] == preparation["sources"][host], "preparation-source-drift")
        sources = _sources(observations, cohort, preparation["bootstrap"], preparation["managed"])
        servers = [member["host"] for member in cohort if member["role"] == "server"]
        v.health(observations, cohort)
        for host in servers:
            objects = _authenticate(observations[host]["cluster"], preparation["baseline"])
            v.need({identity: v.sha(obj["spec"]) for identity, obj in objects.items() if obj["kind"] == "HelmChart"}
                   == preparation["chart_specs"][host], "preparation-chart-drift")
            for item in preparation["managed"]:
                release = item["release"]
                live = _get(objects, "HelmChart/kube-system/" + release, "helm.cattle.io/v1")
                source = sources[release]
                _profile(source, item, startup)
                _profile(live, item, startup)
                _agreement(source, live, item, startup)
                addon = _addon(objects, live, release, preparation["sources"][preparation["bootstrap"]][release + ".yaml"], startup)
                v.need(v.signature(addon) == preparation["addons"][v.key(addon)], "preparation-addon-drift")
                _workload(objects, item, len(servers))
                _completion(objects, live, startup)
        startup.check(observations, cohort)
        return None
    except startup.Rejected:
        raise v.Invalid("preparation-startup-rejected") from None
    except v.Invalid as error:
        raise v.Invalid(str(error)) from None
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError, yaml.YAMLError):
        raise v.Invalid("malformed-preparation-evidence") from None
