"""Fixed-source preparation, appended to the inert frozen ingress target source.

The controller owns candidate YAML validation, approval and all-host preflight.
Exclude concurrent lifecycle/out-of-band edits: descriptor rechecks are not a
filesystem compare-and-swap or an all-files transaction. A later failure retains
earlier publications; no journal, rollback, service action or API write occurs.
Only definitions belong here; the caller explicitly invokes preparation_main().
"""


def _preparation_input(request):
    def sha(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)

    def token(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", value)

    require(isinstance(request, dict) and set(request) == {
        "action", "configuration_sha256", "invocation", "manifests", "changes",
    }, "invalid-preparation-input")
    require(request["action"] in ("check-sources", "prepare-sources") and sha(request["configuration_sha256"])
            and token(request["invocation"]), "invalid-preparation-input")
    manifests, changes = request["manifests"], request["changes"]
    require(isinstance(manifests, dict) and len(manifests) <= 256
            and isinstance(changes, list) and len(changes) <= 3, "invalid-preparation-input")
    for name, checksum in manifests.items():
        require(isinstance(name, str) and 0 < len(name) <= 4095 and all(
            part not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", part)
            for part in name.split("/")) and sha(checksum), "invalid-preparation-input")
    contents = {}
    for change in changes:
        require(isinstance(change, dict) and set(change) == {
            "name", "before", "content", "chart", "addon",
        }, "invalid-preparation-input")
        name = change["name"]
        require(isinstance(name, str) and name in (
            "kube-vip.yaml", "rke2-gitlab-apps.yaml", "rke2-gitlab-platform.yaml",
        ) and name not in contents, "invalid-preparation-input")
        require(sha(change["before"]) and manifests.get(name) == change["before"],
                "invalid-preparation-input")
        chart, addon = change["chart"], change["addon"]
        require(isinstance(chart, dict) and set(chart) == {"name", "uid", "spec_sha256"}
                and chart["name"] == name[:-5] and token(chart["uid"]) and sha(chart["spec_sha256"]),
                "invalid-preparation-input")
        require(isinstance(addon, dict) and set(addon) == {"name", "uid", "checksum"}
                and addon["name"] == name[:-5] and token(addon["uid"])
                and addon["checksum"] == change["before"], "invalid-preparation-input")
        text = change["content"]
        require(isinstance(text, str) and 0 < len(text) <= MAX_FILE and text.strip()
                and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", text), "invalid-preparation-input")
        try:
            content = text.encode("utf-8")
        except UnicodeError:
            raise Rejected("invalid-preparation-input") from None
        require(len(content) <= MAX_FILE, "invalid-preparation-input")
        contents[name] = content
    return contents


def _preparation_guard(request):
    now = service("server")
    require(isinstance(now, dict) and now.get("LoadState") == "loaded"
            and now.get("ActiveState") == "active" and now.get("SubState") == "running"
            and now.get("UnitFileState") == "enabled"
            and now.get("InvocationID") == request["invocation"], "preparation-service-drift")
    require(read(RECORD, 0o600, optional=True) is None, "preparation-journal-present")
    require(digest(read(CONFIG, 0o600)) == request["configuration_sha256"], "preparation-config-drift")


def _preparation_snapshot(expected):
    require(parents(MANIFESTS + "/entry"), "unsafe-preparation-directory")
    actual = {name: text.encode("utf-8") for name, text in files(MANIFESTS).items()}
    require(set(actual) == set(expected) and sum(map(len, actual.values())) <= MAX_OUTPUT,
            "preparation-manifests-drift")
    for name, data in actual.items():
        require(digest(data) == expected[name] and read(MANIFESTS + "/" + name) == data,
                "preparation-manifests-drift")
    return actual


def _preparation_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _preparation_attributes(fd):
    return {name: os.getxattr(fd, name) for name in os.listxattr(fd)}


def _preparation_directory(directory):
    require(parents(MANIFESTS + "/entry")
            and _preparation_identity(os.lstat(MANIFESTS)) == _preparation_identity(os.fstat(directory)),
            "unsafe-preparation-directory")


def _preparation_source(name, source, directory):
    fd, identity, data, attributes = source
    require(read(MANIFESTS + "/" + name, 0o644) == data
            and _preparation_attributes(fd) == attributes
            and _preparation_identity(os.fstat(fd)) == identity
            and _preparation_identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == identity,
            "preparation-source-drift")


def _preparation_live(change):
    for field, group, plural, kind in (
        ("chart", "helm.cattle.io/v1", "helmcharts", "HelmChart"),
        ("addon", "k3s.cattle.io/v1", "addons", "Addon"),
    ):
        expected = change[field]
        value = raw("/apis/" + group + "/namespaces/kube-system/" + plural + "/" + expected["name"])
        require(isinstance(value, dict) and value.get("apiVersion") == group and value.get("kind") == kind
                and isinstance(value.get("metadata"), dict) and isinstance(value.get("spec"), dict),
                "preparation-api-drift")
        meta, spec = value["metadata"], value["spec"]
        require(meta.get("name") == expected["name"] and meta.get("namespace") == "kube-system"
                and meta.get("uid") == expected["uid"] and meta.get("deletionTimestamp") is None,
                "preparation-api-drift")
        if field == "chart":
            # Match the frozen controller's canonical JSON hash, including API
            # defaults: this binds the LIVE spec, not the candidate source spec.
            encoded = json.dumps(spec, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            require(digest(encoded) == expected["spec_sha256"], "preparation-api-drift")
        else:
            require(spec.get("source") == MANIFESTS + "/" + change["name"]
                    and spec.get("checksum") == expected["checksum"], "preparation-api-drift")


def _preparation_publish(name, content, source, directory, request):
    # Create through the pinned directory descriptor. Never open the original
    # for writing, or remove/relabel it during failure cleanup.
    _preparation_directory(directory)
    temporary = ".ingress-none-prepare-" + os.urandom(16).hex() + ".tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(content)
            stream.flush()
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        attributes = source[3]
        for attribute in os.listxattr(fd):
            if attribute not in attributes:
                os.removexattr(fd, attribute)
        for attribute, value in attributes.items():
            os.setxattr(fd, attribute, value)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
                and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and info.st_size == len(content) and _preparation_attributes(fd) == attributes,
                "unsafe-preparation-temporary")
        os.fsync(fd)
        _preparation_guard(request)
        _preparation_source(name, source, directory)
        _preparation_directory(directory)
        require(_preparation_identity(os.fstat(fd)) == _preparation_identity(info)
                and _preparation_identity(os.stat(temporary, dir_fd=directory, follow_symlinks=False))
                == _preparation_identity(info), "unsafe-preparation-temporary")
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        temporary = None
        os.fsync(directory)
    finally:
        try:
            if temporary is not None:
                try:
                    retained = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    owned = os.fstat(fd)
                    if (retained.st_dev, retained.st_ino) == (owned.st_dev, owned.st_ino):
                        os.unlink(temporary, dir_fd=directory)
        finally:
            os.close(fd)


def prepare_sources(request):
    """Publish only the three fixed sources; files counts actual replacements."""
    contents = _preparation_input(request)
    require(os.geteuid() == 0, "preparation-root-required")
    _preparation_guard(request)
    original = _preparation_snapshot(request["manifests"])
    if not request["changes"]:
        return {"changed": False, "files": 0}
    directory = os.open(MANIFESTS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptors, sources = [], {}
    try:
        _preparation_directory(directory)
        for change in request["changes"]:
            name = change["name"]
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            descriptors.append(fd)
            identity = _preparation_identity(os.fstat(fd))
            sources[name] = (fd, identity, original[name], _preparation_attributes(fd))
            _preparation_source(name, sources[name], directory)
        for change in request["changes"]:
            _preparation_live(change)
        # All candidates and API bindings precede even temporary-file creation.
        # Reauthenticate after native calls, then again just before each replace.
        _preparation_guard(request)
        _preparation_snapshot(request["manifests"])
        _preparation_directory(directory)
        for name, source in sources.items():
            _preparation_source(name, source, directory)
        if request["action"] == "check-sources":
            return {"changed": False, "files": 0}
        count = 0
        for name, source in sources.items():
            if contents[name] != original[name]:
                _preparation_publish(name, contents[name], source, directory, request)
                count += 1
        return {"changed": bool(count), "files": count}
    finally:
        for fd in descriptors:
            os.close(fd)
        os.close(directory)


def preparation_vip(request):
    import ipaddress

    require(set(request) == {"action", "address"} and request["action"] == "verify-vip"
            and isinstance(request["address"], str)
            and str(ipaddress.IPv4Address(request["address"])) == request["address"], "invalid-preparation-input")
    argv = [value for value in KUBECTL if not value.startswith("--server=")]
    argv += ["--server=https://" + request["address"] + ":6443", "get", "--raw=/readyz"]
    return {"ready": call(argv) == "ok"}


def preparation_main():
    def expired(_signum, _frame):
        raise Rejected("target-deadline")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "invalid-preparation-input")
            result[key] = value
        return result

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(240)
    try:
        data = sys.stdin.buffer.read(MAX_OUTPUT + 1)
        require(len(data) <= MAX_OUTPUT, "invalid-preparation-input")
        request = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        result = preparation_vip(request) if isinstance(request, dict) and request.get("action") == "verify-vip" else prepare_sources(request)
        print(json.dumps(result, separators=(",", ":")))
    except Exception as error:
        # Allowlist constants from this helper and the frozen protected readers;
        # never print raw exceptions, source contents, API output or input values.
        allowed = {
            "invalid-preparation-input", "preparation-root-required", "preparation-service-drift",
            "preparation-journal-present", "preparation-config-drift", "preparation-manifests-drift",
            "preparation-source-drift", "preparation-api-drift", "unsafe-preparation-directory",
            "unsafe-preparation-temporary", "target-deadline", "unsafe-parent", "missing-parent",
            "missing-file", "unsafe-file", "unsafe-file-mode", "file-read-race", "unsafe-tree",
            "tree-too-large", "native-timeout", "native-output-too-large", "native-command-failed",
        }
        reason = str(error) if isinstance(error, Rejected) and str(error) in allowed else "preparation-failed"
        print(json.dumps({"error": reason}, separators=(",", ":")))
        raise SystemExit(1) from None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
