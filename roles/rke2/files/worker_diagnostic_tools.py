"""Target-only Rocky DNF 4 transaction. No installed helper or service changes."""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import tempfile
import time
from types import ModuleType
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET


TOOLS = {"tcpdump", "traceroute"}
HTTP_DOWNLOAD_SECONDS = 600
HTTP_METADATA_BYTES = 2 * 1024**3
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


def verify_http_dependencies(added, plan, current):
    """Reproduce the projection using only installed packages and the verified local RPMs."""
    import dnf

    # Unsigned repository metadata can claim a dependency the signed tool never required.
    # This additional solve cannot add anything to the original plugin-filtered transaction.
    with tempfile.TemporaryDirectory(prefix="worker-tools-", dir="/var/tmp") as root:
        conf, paths = configure(dnf, "plan", root)
        require(conf.installroot == "/" and all(getattr(conf, key) == path for key, path in paths.items()),
                "unexpected local solve paths")
        with dnf.Base(conf) as local:
            local.fill_sack(load_system_repo=True, load_available_repos=False)
            local.add_remote_rpms([p.localPkg() for p in added], strict=True)
            verified = plan.copy()
            resolve(local, verified, current)
            require(verified == plan, "signed package dependencies differ from projection")


def transact(base, added, plan, current, owned, http_urls, deadline):
    global STAGE
    import dnf.db.group
    import libdnf.transaction

    if added:
        STAGE = "download"
        if http_urls:
            for package in added:
                cache = Path(package.repo._repo.getCachedir()) / "packages"
                cache.mkdir(mode=0o700, exist_ok=True)
                path = cache / Path(package.location).name
                require(path.resolve() == path and str(path) == package.localPkg(), "unexpected RPM cache")
                size = fetch_http(http_urls[package.repoid], package.location, path, package.downloadsize, deadline)
                require(size == package.downloadsize, "incomplete RPM")
        else:
            base.download_packages(added)
        STAGE = "signature"
        for package in added:
            require(package.repo.gpgcheck and package.verifyLocalPkg()
                    and base.package_signature_check(package)[0] == 0, "RPM verification failed")
            if http_urls:
                # DNF installs from the signed RPM header. HTTP metadata alone cannot identify it.
                header = package._header
                require((header["name"], header["epoch"] or 0, header["version"], header["release"], header["arch"])
                        == (package.name, package.epoch or 0, package.version, package.release, package.arch),
                        "downloaded RPM differs from projection")
        if http_urls:
            STAGE = "projection"
            verify_http_dependencies(added, plan, current)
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


def check_http_policy(releasever, expected, urls):
    """Require the independently approved direct paths on one private Rocky mirror."""
    require(re.fullmatch(r"10(?:\.[0-9]{1,3})?", releasever) and os.uname().machine == "x86_64"
            and urls and urls.keys() == expected.keys() and len(set(urls.values())) == len(urls),
            "unsupported HTTP profile")
    host = ipaddress.IPv4Address(urlsplit(next(iter(urls.values()))).hostname)
    require(any(host in ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
            "non-private HTTP mirror")
    prefix = f"http://{host}/"
    for name, url in urls.items():
        repo = expected[name]
        require(url.startswith(prefix) and re.fullmatch(r"(?:[A-Za-z0-9_][A-Za-z0-9_.+-]*/)+", url[len(prefix):])
                and repo["baseurl"] == [url]
                and repo["mirrorlist"] is None and repo["metalink"] is None and not repo["repo_gpgcheck"]
                and repo["gpgkey"] == ["file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10"], "unapproved HTTP source")


def fetch_http(baseurl, relative, destination, limit, deadline):
    """Direct GET only. libdnf follows redirects without changing its reported baseurl."""
    def expired(signum, frame):
        raise TimeoutError("HTTP download deadline exceeded")

    origin = urlsplit(baseurl)
    require(origin.scheme == "http", "unexpected HTTP origin")
    require(0 < limit <= 256 * 1024 * 1024, "unsupported download size")
    # A peer can keep a socket timeout alive with a trickle of bytes. All GETs
    # share one deadline, and the timer is disarmed before any RPM transaction.
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP download deadline exceeded")
    require(signal.getitimer(signal.ITIMER_REAL) == (0, 0), "unexpected active timer")
    conn = http.client.HTTPConnection(origin.netloc, timeout=30)
    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, remaining)
        conn.request("GET", origin.path + relative)
        response = conn.getresponse()
        require(response.status == 200, "unexpected HTTP response")
        size = 0
        with destination.open("xb") as output:
            while chunk := response.read(min(1024 * 1024, limit + 1 - size)):
                size += len(chunk)
                require(size <= limit, "oversized download")
                output.write(chunk)
        return size
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        conn.close()


def cache_http_metadata(repo, url, deadline, budget):
    """Fill only the fresh private DNF cache, never a shared system cache."""
    root = Path(repo._repo.getCachedir())
    (root / "repodata").mkdir(mode=0o700, parents=True)
    index = root / "repodata/repomd.xml"
    budget -= fetch_http(url, "repodata/repomd.xml", index, min(1024 * 1024, budget), deadline)
    xml = index.read_text(encoding="utf-8")
    require("<!DOCTYPE" not in xml and "\0" not in xml, "unsupported metadata document")
    ns = "{http://linux.duke.edu/metadata/repo}"
    document = ET.fromstring(xml)
    require(document.tag == ns + "repomd", "invalid metadata index")
    seen = set()
    remaining = 512 * 1024 * 1024
    for data in document.findall(ns + "data"):
        kind = data.attrib["type"]
        require(kind not in seen and len(seen) < 64, "ambiguous metadata")
        seen.add(kind)
        location, = data.findall(ns + "location")
        path = location.attrib["href"]
        require(set(location.attrib) == {"href"} and re.fullmatch(r"repodata/[A-Za-z0-9_][A-Za-z0-9_.+-]*", path),
                "unexpected metadata location")
        checksum, = data.findall(ns + "checksum")
        algorithm = checksum.attrib["type"]
        size = int(data.findtext(ns + "size"))
        require(algorithm in ("sha256", "sha512") and 0 < size <= min(remaining, budget), "unsupported metadata")
        remaining -= size
        budget -= size
        require(fetch_http(url, path, root / path, size, deadline) == size, "incomplete metadata")
        with (root / path).open("rb") as stream:
            require(hashlib.file_digest(stream, algorithm).hexdigest() == checksum.text, "metadata checksum mismatch")
    require("primary" in seen, "missing primary metadata")
    return budget


def reviewed_policy(request):
    # Run the role's pre-plugin check even when no transaction is needed.
    source = request["policy_source"]
    require(hashlib.sha256(source.encode()).hexdigest() == POLICY_SHA256, "repository validator drift")
    policy = ModuleType("_reviewed_repository_policy")
    exec(compile(source, "<reviewed-repository-policy>", "exec"), policy.__dict__)
    expected = policy.decode_policy(json.dumps(request["policy"]), allow_http=request.get("allow_http", False))
    if request.get("allow_http", False):
        check_http_policy(request["releasever"], expected, request["http_baseurls"])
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
    if request.get("allow_http", False):
        require(not conf.gpgkey_dns_verification, "unexpected DNS key lookup")
        require(not any(value for key, value in os.environ.items() if key.lower() in ("http_proxy", "all_proxy")),
                "HTTP proxy environment")
    for repo in repos:
        if request.get("use_rocky_vault", False) or request.get("allow_http", False):
            require(not (repo.username or repo.password or repo.sslclientcert or repo.sslclientkey
                         or repo.get_http_headers()), "cannot forward repository credentials")
        if request.get("allow_http", False):
            require(not (repo.proxy or repo.proxy_username or repo.proxy_password
                         or repo.proxy_sslclientcert or repo.proxy_sslclientkey or repo.deltarpm),
                    "unsupported HTTP transport")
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
    allow_http = request.get("allow_http", False)
    urls = request.get("http_baseurls", {})
    require(isinstance(urls, dict) and allow_http is bool(urls) and not (allow_http and use_vault),
            "invalid HTTP mirror selection")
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
            if allow_http:
                require(all(repo.metadata is None and not repo._repo.getMirrors()
                            for repo in base.repos.iter_enabled()), "repository already loaded")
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
            deadline = time.monotonic() + HTTP_DOWNLOAD_SECONDS if allow_http else None
            try:
                if allow_http:
                    STAGE = "repository-metadata"
                    budget = HTTP_METADATA_BYTES
                    for repo in base.repos.iter_enabled():
                        budget = cache_http_metadata(repo, urls[repo.id], deadline, budget)
                    base.fill_sack_from_repos_in_cache(load_system_repo=True)
                else:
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
            if allow_http:
                # DNF also accepts per-package base URLs from unauthenticated metadata.
                rpm_path = r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.+~^-]*\.rpm"
                require(all(not p.baseurl and re.fullmatch(rpm_path, p.location) for p in added),
                        "unexpected RPM location")
            if mode == "apply":
                require(plan == request["expected"], "plan changed")
                STAGE = "pre-transaction"
                check_sources(base, policy, expected, request, paths)
                transact(base, added, plan, current, owned, urls, deadline)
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
