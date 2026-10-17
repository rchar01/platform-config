"""Synthetic API/process/SELinux observations for the shipped target Guard.

No guard, policy decision, API parser, native transaction or Store is replaced.
The CNI input collector is doubled here; its individual native readers have
separate tests. All coordinates below are synthetic and generated offline.
"""

import copy
import ctypes as C
import hashlib
import os
import stat
from uuid import UUID


NODE = "canary-server.example.invalid"
COHORT_SIZE = 4
SENTINEL = "synthetic-sensitive-evidence"
ACTORS = {
    "container_id": "containerd://" + "a" * 64,
    "pod_uid": str(UUID(int=11)), "pod_name": "tigera-operator-synthetic",
    "writer": {"container_id": "containerd://" + "c" * 64,
               "pod_uid": str(UUID(int=12)), "pod_name": "calico-node-synthetic",
               "image": "docker.io/rancher/mirrored-calico-node:v3.32.0",
               "image_id": "sha256:" + "b" * 64},
}
CONFIG = "node-name: " + NODE + "\ncni: calico\ntoken: " + SENTINEL + "\n"
PINS = {"containerd_sha256": "3c299156019c2474a2f0b71c20c35192e68faa89d294d2abc0e99dbae7ecb87a",
        "containerd_size": 72201376,
        "calico_sha256": "6b2fcfb801f70ac4af435600d457076bb3578988c67b06625dc024f80ee52bd1",
        "calico_size": 95159438}
INSTALLATION = "/apis/operator.tigera.io/v1/installations/default"
TIGERA = "/apis/operator.tigera.io/v1/tigerastatuses/calico"
DEPLOYMENT = "/apis/apps/v1/namespaces/tigera-operator/deployments/tigera-operator"
REPLICASETS = "/apis/apps/v1/namespaces/tigera-operator/replicasets?labelSelector=name%3Dtigera-operator&limit=500"
OPERATOR_PODS = "/api/v1/namespaces/tigera-operator/pods?labelSelector=name%3Dtigera-operator&limit=500"
DAEMONSET = "/apis/apps/v1/namespaces/calico-system/daemonsets/calico-node"
OPERATOR_CONTEXT = "system_u:system_r:container_t:s0:c12,c34"
WRITER_CONTEXT = "system_u:system_r:spc_t:s0"
CNI_CONTEXT = "system_u:system_r:container_runtime_t:s0"
HELPER_CONTEXT = "system_u:system_r:synthetic_helper_t:s0"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def forbidden(*_, **__):
    raise AssertionError("unexpected-real-native-io")


def assert_private(output):
    assert SENTINEL not in output
    for actor in (ACTORS, ACTORS["writer"]):
        for key in ("container_id", "pod_uid", "pod_name"):
            assert actor[key] not in output


def owner(kind, name, uid):
    return [{"apiVersion": "operator.tigera.io/v1" if kind == "Installation" else "apps/v1",
             "kind": kind, "name": name, "uid": uid, "controller": True, "blockOwnerDeletion": True}]


def documents(healthy=False, node=NODE, count=COHORT_SIZE):
    install_uid, deployment_uid, rs_uid, ds_uid = [str(UUID(int=n)) for n in range(1, 5)]
    helm = {"labels": {"app.kubernetes.io/managed-by": "Helm"}, "annotations": {
        "meta.helm.sh/release-name": "rke2-calico", "meta.helm.sh/release-namespace": "kube-system"}}
    op_spec = {"nodeName": node, "hostUsers": True, "containers": [{"name": "tigera-operator",
        "image": "docker.io/rancher/mirrored-calico-operator:v1.42.0",
        "env": [{"name": "SYNTHETIC", "value": SENTINEL}],
        "volumeMounts": [{"name": "var-lib-calico", "mountPath": "/var/lib/calico", "readOnly": True}]}],
        "volumes": [{"name": "var-lib-calico", "hostPath": {"path": "/var/lib/calico"}}]}
    writer_spec = {"nodeName": node, "hostUsers": True, "hostNetwork": True, "containers": [{
        "name": "calico-node", "image": ACTORS["writer"]["image"],
        "env": [{"name": "SYNTHETIC", "value": SENTINEL}],
        "securityContext": {"runAsUser": 0, "runAsGroup": 0, "privileged": True},
        "volumeMounts": [{"name": "var-lib-calico", "mountPath": "/var/lib/calico"}]}],
        "volumes": [{"name": "var-lib-calico", "hostPath": {"path": "/var/lib/calico", "type": "DirectoryOrCreate"}}]}
    pods = []
    for request, spec, namespace, kind, parent, uid in (
        (ACTORS, op_spec, "tigera-operator", "ReplicaSet", "tigera-operator-rs", rs_uid),
        (ACTORS["writer"], writer_spec, "calico-system", "DaemonSet", "calico-node", ds_uid),
    ):
        container = spec["containers"][0]
        status = {"name": container["name"], "image": container["image"], "containerID": request["container_id"],
                  "ready": True, "restartCount": 0, "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}}}
        if namespace == "tigera-operator":
            status["user"] = {"linux": {"uid": 10001, "gid": 0, "supplementalGroups": [0]}}
        else:
            status["imageID"] = request["image_id"]
        pods.append({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "name": request["pod_name"], "namespace": namespace, "uid": request["pod_uid"],
            "ownerReferences": owner(kind, parent, uid),
            "labels": {"k8s-app": "calico-node"} if namespace == "calico-system" else {}},
            "spec": spec, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                                      "containerStatuses": [status]}})
    docs = {}
    for endpoint, kind, name, availability in (
        (INSTALLATION, "Installation", "default", "Ready"), (TIGERA, "TigeraStatus", "calico", "Available"),
    ):
        rows = [{"type": key, "status": "True" if value else "False", "observedGeneration": 3}
                for key, value in ((availability, healthy), ("Progressing", False), ("Degraded", not healthy))]
        rows[-1].update(reason="AsExpected" if healthy else "ResourceReadError", message="" if healthy else
                        "error reading network MTU: open /var/lib/calico/mtu: permission denied\n" + SENTINEL)
        docs[endpoint] = {"apiVersion": "operator.tigera.io/v1", "kind": kind,
                          "metadata": dict(copy.deepcopy(helm), name=name, uid=install_uid, generation=3),
                          "spec": {}, "status": {"conditions": rows}}
    docs[DEPLOYMENT] = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": dict(
        copy.deepcopy(helm), name="tigera-operator", namespace="tigera-operator", uid=deployment_uid, generation=1),
        "spec": {"replicas": 1, "selector": {"matchLabels": {"name": "tigera-operator"}}, "template": {"spec": op_spec}},
        "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}}
    docs[REPLICASETS] = {"apiVersion": "apps/v1", "kind": "ReplicaSetList", "metadata": {}, "items": [{
        "metadata": {"name": "tigera-operator-rs", "namespace": "tigera-operator", "uid": rs_uid,
                     "ownerReferences": owner("Deployment", "tigera-operator", deployment_uid)}}]}
    docs[OPERATOR_PODS] = {"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": [pods[0]]}
    docs[DAEMONSET] = {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {
        "name": "calico-node", "namespace": "calico-system", "uid": ds_uid, "generation": 7,
        "ownerReferences": owner("Installation", "default", install_uid)}, "spec": {
        "selector": {"matchLabels": {"k8s-app": "calico-node"}},
        "template": {"metadata": {"labels": {"k8s-app": "calico-node"}}, "spec": writer_spec}},
        "status": dict(observedGeneration=7, numberMisscheduled=0, **dict.fromkeys((
            "desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable"), count))}
    docs["/api/v1/pods?fieldSelector=spec.nodeName%3D" + node + "&limit=500"] = {
        "apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": pods}
    return docs


class Function:
    def __init__(self, callback):
        self.callback = callback

    def __call__(self, *args):
        return self.callback(*args)


class PolicyLibrary:
    """Only the C ABI is doubled; RepairPolicy and CniPolicy run unchanged."""

    def __init__(self, target):
        self.target, self.buffers = target, {}
        self.bits = {key: 1 << index for index, key in enumerate((
            "open", "read", "getattr", "write", "setattr", "search", "execute", "map",
            "execute_no_trans", "transition", "entrypoint", "create", "add_name"))}
        self.getfilecon_raw = Function(forbidden)
        self.security_check_context_raw = Function(lambda value: 0)
        self.string_to_security_class = Function(lambda value: {b"file": 7, b"dir": 9, b"process": 11}[value])
        self.string_to_av_perm = Function(lambda klass, value: self.bits[value.decode()])
        self.security_compute_av_flags_raw = Function(self.access)
        self.security_compute_create_raw = Function(self.create)
        self.freecon = Function(self.free)

    def create(self, source, executable, klass, pointer):
        assert klass == 11 and source.decode() == CNI_CONTEXT
        buffer = C.create_string_buffer(source)
        address = C.addressof(buffer)
        self.buffers[address] = buffer
        C.cast(pointer, C.POINTER(C.c_void_p))[0] = address
        return 0

    def free(self, pointer):
        del self.buffers[pointer.value]

    def access(self, source, target, klass, requested, pointer):
        self.target.event("av")
        source, target = source.decode(), target.decode()
        decision = C.cast(pointer, C.POINTER(self.target.m.Decision)).contents
        allowed = requested
        if klass == 7 and target == self.target.m.canary_native.NEW:
            enabled = {CNI_CONTEXT: self.target.cni_allowed, OPERATOR_CONTEXT: self.target.operator_allowed,
                       WRITER_CONTEXT: self.target.writer_allowed}.get(source, True)
            if not enabled:
                allowed &= ~self.bits["read" if source != WRITER_CONTEXT else "write"]
        decision.allowed, decision.decided = allowed, requested
        decision.seqno, decision.flags = self.target.sequence, self.target.flags
        return 0


class Target:
    def __init__(self, module, fixture):
        self.m, self.f = module, fixture
        self.root, self.mtu = fixture.root, fixture.mtu
        self.docs = documents(node=module.NODE, count=module.COHORT_SIZE)
        self.configuration = CONFIG if module.NODE == NODE else CONFIG.replace(NODE, module.NODE)
        self.request = copy.deepcopy(ACTORS)
        self.sequence, self.ctime_delta, self.label, self.flags = 20, 0, module.canary_native.OLD, 0
        self.cni_allowed = self.operator_allowed = self.writer_allowed = True
        self.events, self.hook = [], None
        self.actor = {"state": "observed", "host_user_namespace": True, "pid": 201, "start_ticks": 1000,
                      "started_ns": 1700000000000000000, "context": OPERATOR_CONTEXT, "uid": 10001, "gid": 0, "groups": [0]}
        self.writer = {"writer": {"pid": 103, "start_ticks": 2000, "context": WRITER_CONTEXT,
                       "uid": 0, "gid": 0, "groups": [0], "executable_identity": [12, 601], "namespaces": {"mnt": [12, 400]}}}
        self.threads = {103: {"context": WRITER_CONTEXT, "fscreate": {"state": "unset", "context": None}}}
        self.mount_version, self.cni_version = 1, 1
        self.lib = PolicyLibrary(self)

    def close(self):
        assert not self.lib.buffers

    def event(self, kind):
        self.events.append(kind)
        if self.hook:
            self.hook(kind, self.events.count(kind))

    def read(self, name, mode=None):
        if name == self.m.native_io.CONFIG:
            assert mode == 0o600
            self.event("config")
            return self.configuration.encode()
        assert name == "/var/lib/rancher/rke2/server/tls/server-ca.crt" and mode is None
        self.event("ca")
        return b"synthetic reviewed CA"

    def raw(self, endpoint):
        self.event("api:" + endpoint)
        assert "--insecure-skip-tls-verify=false" in self.m.native_io.KUBECTL
        return copy.deepcopy(self.docs[endpoint])

    def enforcement(self):
        self.event("enforcement")
        return {"state": "observed", "mode": "enforcing"}

    def runtime_actor(self):
        self.event("actor")
        return copy.deepcopy(self.actor)

    def runtime_writer(self):
        self.event("writer")
        return copy.deepcopy(self.writer)

    def thread_snapshot(self, pid):
        assert pid == 103
        self.event("threads")
        return copy.deepcopy(self.threads)

    def mounted_objects(self, pid, readonly, targets):
        assert (pid, readonly) in ((201, True), (103, False))
        self.event("mount:" + str(pid))
        return {"same_host_directory_and_file": True, "readonly": readonly, "filesystem": "xfs",
                "label_options": [], "seclabel": True, "binding": sha(str(self.mount_version).encode())}

    def identity(self, path):
        value = list(self.m.identity(path.stat()))
        value[3:5] = [0, 0]  # Guard root metadata; Store uses its explicit owner seam.
        if path == self.mtu:
            value[8] += self.ctime_delta
        return tuple(value)

    def target_snapshot(self, api=None):
        self.event("target")
        paths, targets = {}, {}
        for name, path, context in (("calico", self.mtu.parent, self.m.canary_native.OLD), ("mtu", self.mtu, self.label)):
            value = path.stat()
            paths["/var/lib/calico" + ("/mtu" if name == "mtu" else "")] = {
                "state": "observed", "type": "regular" if name == "mtu" else "directory",
                "mode": "%04o" % stat.S_IMODE(value.st_mode), "uid": 0, "gid": 0,
                "size": value.st_size, "links": value.st_nlink, "selinux": {"state": "present", "label": context}}
            targets[name] = self.identity(path)
        return ({"parent_state": "verified_no_symlink_traversal", "paths": paths},
                {"targets": targets, "ancestors": {"/": self.identity(self.root)[:5]}})

    def bounded_file(self, name, cap, root_owned=True):
        assert name == "/proc/%d/attr/current" % os.getpid() and cap == 256 and root_owned is False
        self.event("caller-context")
        return HELPER_CONTEXT.encode()

    def cni_inputs(self, policy, pins):
        assert pins == PINS
        self.event("cni-inputs")
        directory = {"identity": self.identity(self.mtu.parent), "context": self.m.canary_native.OLD}
        leaf = {"identity": self.identity(self.mtu), "context": self.label}
        return {"caller_context": HELPER_CONTEXT, "config": {"sha256": sha(("config" + str(self.cni_version)).encode())},
                "conflist": {"sha256": sha(b"synthetic conflist")},
                "files": {"calico": {"context": "system_u:object_r:container_runtime_exec_t:s0"}},
                "tree": {"runtime": {"pid": 301, "start_ticks": 3000, "context": CNI_CONTEXT,
                                     "synthetic_environment": SENTINEL}, "threads": {"containerd": {301: {"start_ticks": 3000}}}},
                "paths": {"/": directory, "/var": directory, "/var/lib": directory,
                          "/var/lib/calico": directory, self.m.CNI_MTU: leaf},
                "executable_dirs": {"/": directory, "/opt": directory, "/opt/cni": directory, "/opt/cni/bin": directory}}
