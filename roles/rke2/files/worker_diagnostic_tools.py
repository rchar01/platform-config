"""Target-only Rocky DNF 4 transaction. No installed helper or service changes."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from types import ModuleType


TOOLS = {"tcpdump", "traceroute"}
STATE = Path("/var/lib/platform-config/rke2-worker-diagnostic-tools")
POLICY_SHA256 = "c32d24dc5f1de52199987ffc85c83afed78a01687d1da65d47ba2a76f5ceb5c1"
STAGE = "input"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate(desired, baseline):
    require(isinstance(desired, dict) and desired and not desired.keys() - TOOLS
            and all(value in ("present", "absent") for value in desired.values()), "invalid tool selection")
    require(isinstance(baseline, list) and all(
        isinstance(spec, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+:-]*", spec)
        and not any(spec == name or spec.startswith((name + "-", name + ".")) for name in desired)
        for spec in baseline), "unsafe or overlapping baseline")


def installed(names):
    import rpm

    transaction = rpm.TransactionSet("/")
    found = {}
    try:
        for name in names | {"rke2-agent", "rke2-server"}:
            matches = transaction.dbMatch("name", name)
            for h in matches:
                require(name not in found, "ambiguous installed RPM")
                spec = f"{name}-{h['epoch'] or 0}:{h['version']}-{h['release']}.{h['arch']}"
                found[name] = [spec, h["installtid"], h["installtime"], matches.instance()]
                require(all(type(v) is int and v > 0 for v in found[name][1:]), "missing installation identity")
        require("rke2-agent" in found and "rke2-server" not in found, "not an RKE2 worker")
        del found["rke2-agent"]
        return found
    finally:
        transaction.closeDB()


def encode(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode("ascii")


def ownership(current):
    # Never adopt installed RPMs. Even a same-version reinstall invalidates a receipt.
    for path in (*reversed(STATE.parents), STATE):
        try:
            meta = path.lstat()
        except FileNotFoundError:
            return set()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == meta.st_gid == 0
                and not meta.st_mode & 0o022, "unsafe receipt directory")
    require(stat.S_IMODE(meta.st_mode) == 0o700, "unsafe receipt directory mode")
    owned = set()
    for path in STATE.iterdir():
        name = path.name
        require(name in TOOLS and name in current, "interrupted or foreign diagnostic state")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            meta = os.fstat(stream.fileno())
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0
                    and stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_nlink == 1
                    and stream.read(4097) == encode(current[name]), "diagnostic receipt drift")
        owned.add(name)
    return owned


def write_new(name, value):
    fd = os.open(STATE / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encode(value))
        stream.flush()
        os.fsync(stream.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def begin_transaction(plan):
    for path in (STATE.parent, STATE):
        if not path.exists():
            path.mkdir(mode=0o700)
            sync_directory(path.parent)
    # Never erase this marker in an exception handler. An uncertain outcome
    # requires a review of native history, installed identities and receipts.
    write_new("pending", plan)
    sync_directory(STATE)


def decisions(desired, current, owned):
    add = sorted(name for name, state in desired.items() if state == "present" and name not in current)
    remove = sorted(name for name, state in desired.items() if state == "absent" and name in owned)
    return dict(desired=desired, install=add, remove=remove, preserved=sorted((desired.keys() & current.keys()) - owned),
                changed=bool(add or remove), packages={})


def resolve(base, plan, current):
    """Keep installed dependencies intact, including on an explicit removal."""
    for name in plan["install"]:
        base.install(name, strict=True)
    for name in plan["remove"]:
        base.remove(name)
    require(base.resolve(allow_erasing=False), "empty DNF transaction")
    added, erased = list(base.transaction.install_set), list(base.transaction.remove_set)
    additions = {p.name: nevra(p) for p in added}
    require(len(additions) == len(added) and additions.keys() & TOOLS == set(plan["install"])
            and (not additions or plan["install"])
            and not any(p.name in additions for p in base.sack.query().installed()),
            "unexpected install or replacement")
    require(sorted(nevra(p) for p in erased) == sorted(current[name][0] for name in plan["remove"]),
            "unapproved DNF erasure")
    require(len(additions) <= 64 and all(re.fullmatch(r"[A-Za-z0-9_.+:~^-]{1,255}", s)
                                        for s in additions.values()), "invalid package projection")
    plan["packages"] = additions
    return added


def nevra(package):
    return f"{package.name}-{package.epoch or 0}:{package.version}-{package.release}.{package.arch}"


def transact(base, added, plan, current, owned):
    global STAGE
    import dnf.db.group
    import libdnf.transaction

    if added:
        STAGE = "download"
        base.download_packages(added)
        STAGE = "signature"
        for package in added:
            require(package.repo.gpgcheck and package.verifyLocalPkg()
                    and base.package_signature_check(package)[0] == 0, "RPM verification failed")
    STAGE = "pre-transaction"
    require(installed(TOOLS) == current and ownership(current) == owned, "state changed before transaction")
    expected = sorted((item.action, item.nevra) for item in base.transaction)
    STAGE = "transaction"
    begin_transaction(plan)
    tid = base.do_transaction()
    STAGE = "verification"
    require(tid, "missing DNF history")
    record, = base.history.old([tid])
    items = list(dnf.db.group.RPMTransaction(base.history, record._trans))
    require(record.tid == tid and record.return_code == 0 and sorted((item.action, item.nevra) for item in items) == expected
            and all(item.state == libdnf.transaction.TransactionItemState_DONE for item in items),
            "incomplete DNF transaction")
    after = installed(TOOLS | plan["packages"].keys())
    require(all(after.get(name, [None])[0] == spec for name, spec in plan["packages"].items())
            and all(name not in after for name in plan["remove"])
            and all(after.get(name) == current.get(name)
                    for name in TOOLS - set(plan["install"] + plan["remove"])), "RPM postcondition failed")
    STAGE = "receipts"
    for name in plan["install"]:
        write_new(name, after[name])
    for name in plan["remove"]:
        (STATE / name).unlink()
    sync_directory(STATE)
    (STATE / "pending").unlink()
    sync_directory(STATE)
    require(ownership(after) == (owned | set(plan["install"])) - set(plan["remove"]), "receipt postcondition failed")


def reviewed_policy(request):
    # Run the role's pre-plugin check even when no transaction is needed.
    source = request["policy_source"]
    require(hashlib.sha256(source.encode()).hexdigest() == POLICY_SHA256, "repository validator drift")
    policy = ModuleType("_reviewed_repository_policy")
    exec(compile(source, "<reviewed-repository-policy>", "exec"), policy.__dict__)
    expected = policy.decode_policy(json.dumps(request["policy"]), allow_http=False)
    releasever, repositories = policy.collect_repositories()
    policy.validate_releasever(request["releasever"], releasever)
    policy.validate_repositories(expected, repositories)
    return policy, expected


def rocky_vault_policy(releasever, expected):
    # Never redirect an internal snapshot, a different release or a custom set of repositories.
    directories = {"baseos": "BaseOS", "appstream": "AppStream", "extras": "extras"}
    require(releasever == "10.2" and os.uname().machine == "x86_64" and expected.keys() == directories.keys(),
            "unsupported Vault profile")
    vault = {}
    for name, directory in directories.items():
        repo = expected[name]
        mirrorlist = f"https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo={directory}-10.2"
        require(repo["mirrorlist"] == mirrorlist and not repo["repo_gpgcheck"]
                and repo["gpgkey"] == ["file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10"],
                "expected standard Rocky 10.2 repositories")
        url = f"https://dl.rockylinux.org/vault/rocky/10.2/{directory}/x86_64/os/"
        vault[name] = repo | {"mirrorlist": None, "baseurl": [url]}
    return vault


def check_sources(base, policy, expected, request, private_paths):
    conf = base.conf
    require(conf.installroot == "/" and conf.plugins and conf.history_record
            and not conf.tsflags and not conf.skip_broken and not conf.disable_excludes
            and not conf.cacheonly and not conf.downloadonly and not conf.debug_solver
            and not conf.clean_requirements_on_remove and not conf.install_weak_deps
            and all(getattr(conf, key) == path for key, path in private_paths.items()),
            "unsupported DNF configuration")
    policy.validate_releasever(request["releasever"], str(conf.releasever))
    repos = list(base.repos.iter_enabled())
    policy.validate_repositories(expected, {r.id: policy.repository_record(r) for r in repos})
    require(all(r.sslverify and r.proxy_sslverify and r.gpgcheck and not r.skip_if_unavailable for r in repos),
            "unsafe repository")
    for repo in repos:
        if request.get("use_rocky_vault", False):
            require(not (repo.username or repo.password or repo.sslclientcert or repo.sslclientkey
                         or repo.get_http_headers()), "cannot forward repository credentials")
        # libdnf can override the main cachedir independently for each repository.
        cache = Path(repo._repo.getCachedir())
        require(cache.parent == Path(private_paths["cachedir"]) and cache.resolve() == cache,
                "repository cache outside private workspace")


def configure(dnf, mode, root):
    conf = dnf.conf.Conf()
    paths = {}
    # Never initialize persistent history or refresh the shared cache on plan.
    # Apply retains native DNF history and logs for transaction review.
    for key in ("cachedir", "system_cachedir", "persistdir", "logdir"):
        if mode == "apply" and key in ("persistdir", "logdir"):
            continue
        path = Path(root) / key
        path.mkdir(mode=0o700)
        paths[key] = str(path)
        setattr(conf, key, str(path))
    conf.read("/etc/dnf/dnf.conf")
    if conf.releasever is None:
        conf.releasever = dnf.rpm.detect_releasever("/")
    conf.substitutions.update_from_etc(conf.installroot, conf.varsdir)
    conf.clean_requirements_on_remove = False
    conf.install_weak_deps = False
    conf.exit_on_lock = True
    return conf, paths


def run(mode, request):
    global STAGE
    STAGE = "input"
    require(mode in ("plan", "apply"), "invalid mode")
    desired = request["desired"]
    validate(desired, request["baseline"])
    use_vault = request.get("use_rocky_vault", False)
    require(type(use_vault) is bool, "invalid Vault selection")
    STAGE = "policy"
    policy, expected = reviewed_policy(request)
    vault = rocky_vault_policy(request["releasever"], expected) if use_vault else None
    STAGE = "rpm-state"
    current = installed(TOOLS)
    STAGE = "receipts"
    owned = ownership(current)
    plan = decisions(desired, current, owned)
    if not plan["changed"]:
        STAGE = "projection"
        require(mode == "plan" or plan == request["expected"], "plan changed")
        return plan

    STAGE = "configuration"
    import dnf

    with tempfile.TemporaryDirectory(prefix="worker-tools-", dir="/var/tmp") as root:
        conf, paths = configure(dnf, mode, root)
        with dnf.Base(conf) as base:
            STAGE = "plugins"
            base.init_plugins()
            base.pre_configure_plugins()
            base.read_all_repos()
            base.configure_plugins()
            for repo in base.repos.iter_enabled():
                repo.skip_if_unavailable = False
            STAGE = "sources"
            check_sources(base, policy, expected, request, paths)
            if vault is not None:
                # Only this DNF Base changes, after validating the plugin-configured machine sources.
                for repo in base.repos.iter_enabled():
                    require(repo.metadata is None and not repo._repo.getMirrors(), "repository already loaded")
                    repo.mirrorlist = ""
                    repo.baseurl = list(vault[repo.id]["baseurl"])
                expected = vault
                check_sources(base, policy, expected, request, paths)
            # DNF 4 disables every enabled repo when load_available_repos=False.
            # Require the same reviewed sources through removal-only solves too.
            STAGE = "metadata"
            try:
                base.fill_sack(load_system_repo=True, load_available_repos=True)
            except dnf.exceptions.RepoError:
                STAGE = "repository-metadata"
                raise
            STAGE = "post-metadata-sources"
            check_sources(base, policy, expected, request, paths)
            STAGE = "resolve"
            added = resolve(base, plan, current)
            STAGE = "projection"
            require(all(p.repoid in expected for p in added), "unreviewed install source")
            if mode == "apply":
                require(plan == request["expected"], "plan changed")
                STAGE = "pre-transaction"
                check_sources(base, policy, expected, request, paths)
                transact(base, added, plan, current, owned)
            STAGE = "cleanup"
    return plan


if __name__ == "__main__":
    os.umask(0o077)
    # libdnf writes directly to the standard descriptors, including on RepoError.
    # Reserve the original stdout exclusively for a plan or a fixed failure stage.
    with os.fdopen(os.dup(1), "wb") as result, open(os.devnull, "wb") as quiet:
        os.dup2(quiet.fileno(), 1)
        os.dup2(quiet.fileno(), 2)
        try:
            require(os.geteuid() == 0, "root required")
            output = encode(run(sys.argv[1], json.load(sys.stdin)))
        except Exception:
            result.write((STAGE + "\n").encode("ascii"))
            sys.exit(1)
        result.write(output)
