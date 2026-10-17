"""Fresh native/API guard in the metadata/CNI namespace; no JSON permissions."""


class CanaryGuard:
    def __init__(self, configuration_sha256, actors):
        need(type(configuration_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", configuration_sha256))
        self.configuration_sha256 = configuration_sha256
        self.actors = actors
        self.last_report = None
        native_io.read("/var/lib/rancher/rke2/server/tls/server-ca.crt")
        for flag in ("--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt", "--insecure-skip-tls-verify=false"):
            if flag not in native_io.KUBECTL:
                native_io.KUBECTL.append(flag)

    def config(self):
        need(hashlib.sha256(native_io.read(native_io.CONFIG, 0o600)).hexdigest() == self.configuration_sha256)

    def __call__(self):
        global REQUEST
        self.config()
        observed = canary_api.observe(native_io)
        need(observed["diagnostic_complete"] is True and observed["migration_authorized"] is False
             and observed["report"]["node"] == NODE
             and observed["actor_request"] == self.actors
             and observed["report"]["writer"]["mounted_consumers"]["repair_blocked"] is False)
        REQUEST = self.actors
        mode = enforcement()
        need(mode == {"state": "observed", "mode": "enforcing"})
        actor, writer = runtime_actor(), runtime_writer()
        need(actor.get("state") == "observed" and actor["host_user_namespace"] is True)
        metadata, targets = target_snapshot()
        need(metadata["parent_state"] == "verified_no_symlink_traversal")
        leaf = metadata["paths"]["/var/lib/calico/mtu"]
        parent = metadata["paths"]["/var/lib/calico"]
        need(leaf["state"] == parent["state"] == "observed" and leaf["type"] == "regular" and parent["type"] == "directory"
             and leaf["uid"] == leaf["gid"] == parent["uid"] == parent["gid"] == 0
             and leaf["mode"] == "0644" and parent["mode"] == "0755" and leaf["links"] == 1
             and leaf["selinux"]["label"] in (canary_native.OLD, canary_native.NEW)
             and parent["selinux"]["label"] == canary_native.OLD)
        mounts = {"operator": mounted_objects(actor["pid"], True, targets),
                  "writer": mounted_objects(writer["writer"]["pid"], False, targets)}
        need(all(not mount["label_options"] for mount in mounts.values()))
        threads = thread_snapshot(writer["writer"]["pid"])
        need(all(row["context"] == writer["writer"]["context"] for row in threads.values()))
        policy = RepairPolicy()
        try:
            candidate = policy.valid(canary_native.NEW)
            directory = policy.valid(parent["selinux"]["label"])
            reader = policy.access(actor["context"], candidate, "file", ("open", "read", "getattr"))
            producer = policy.access(writer["writer"]["context"], candidate, "file", ("open", "write", "getattr", "setattr"))
            traversal = [policy.access(context, directory, "dir", ("search",))
                         for context in (actor["context"], writer["writer"]["context"])]
            all_rows = [reader, producer, *traversal]
            need(all(row["state"] == "observed" and row["source_domain_permissive"] is False for row in all_rows)
                 and len({row["policy_sequence"] for row in all_rows}) == 1)
            cni, cni_binding = observe_cni()
            if cni.get("observed") is not True:
                raise CniUnsupported(cni["reason"])
            need(cni_binding["policy_sequence"] == reader["policy_sequence"])
            final = policy.access(actor["context"], candidate, "file", ("read",))
            need(final["policy_sequence"] == reader["policy_sequence"])
        finally:
            policy.close()
        after, after_targets = target_snapshot()
        need(metadata == after and targets == after_targets and actor == runtime_actor() and writer == runtime_writer()
             and threads == thread_snapshot(writer["writer"]["pid"]) and mode == enforcement()
             and mounts == {"operator": mounted_objects(actor["pid"], True, targets),
                            "writer": mounted_objects(writer["writer"]["pid"], False, targets)})
        later = canary_api.observe(native_io)
        need(later["binding"] == observed["binding"] and later["actor_request"] == self.actors)
        self.config()
        # Deliberate MTU context/ctime changes have independent native guards.
        stable_targets = {"ancestors": targets["ancestors"], "targets": {
            key: value[:-1] if key == "mtu" else value for key, value in targets["targets"].items()}}
        identity_inputs = {"config": self.configuration_sha256, "api": observed["binding"], "operator": actor,
                           "writer": writer, "threads": threads, "mounts": mounts, "targets": stable_targets,
                           "cni": cni_binding["identity_sha256"]}
        binding = hashlib.sha256(json.dumps(identity_inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.last_report = {"cni": cni, "calico_ready": later["report"]["readiness_healthy"],
                            "candidate_operator_read": reader["all_requested_allowed"] and traversal[0]["all_requested_allowed"],
                            "candidate_writer_write": producer["all_requested_allowed"] and traversal[1]["all_requested_allowed"],
                            "native_configuration_rechecked": True, "runtime_acceptance": False,
                            "identity_sha256": binding, "api_binding": observed["binding"],
                            "native_config_sha256": self.configuration_sha256}
        return {"node": NODE, "identity_sha256": binding, "enforcing": True,
                "candidate_operator_read": self.last_report["candidate_operator_read"],
                "candidate_writer_write": self.last_report["candidate_writer_write"],
                "candidate_cni_read": cni["candidate_prospective_read_allowed"]}
