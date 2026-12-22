"""Disposable RPM/DNF boundary used by the actual worker play in namespace root."""
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace as Record
from unittest.mock import Mock


os.chdir(os.environ["SYNTHETIC_WORKER"])
database = Path("rpms.json")
rpms = json.loads(database.read_text())
fault = Path("fault").read_text() if Path("fault").exists() else ""
# The synthetic target's architecture is independent of the test runner.
worker_uname = os.uname_result((*os.uname()[:4], "aarch64" if fault == "architecture" else "x86_64"))
os.uname = lambda: worker_uname

with Path("calls").open("a") as calls:
    print(sys.argv[1], file=calls)
if fault in ("bad-output", "malformed") or (fault == "malformed-apply" and sys.argv[1] == "apply"):
    # Drain the request before exiting so Ansible can deliver the whole pipe.
    sys.stdin.read()
    if fault == "bad-output":
        sys.exit("SENSITIVE_REPO_URL")
    print("SENSITIVE_REPO_URL")
    sys.exit(0)


class RepoError(Exception):
    pass


def matches(tag, name):
    assert tag == "name"
    persisted = json.loads(database.read_text())
    result = []
    if name in persisted:
        result.append(dict(epoch=None, version="1", release="2", arch="x86_64",
                           installtime=123, installtid=persisted[name]))
    return type("Matches", (list,), {"instance": lambda self: 42})(result)


class Transaction(list):
    def __init__(self):
        super().__init__()
        self.install_set = []
        self.remove_set = []


def configuration():
    return Mock(installroot="/", releasever="10.2", tsflags=[], skip_broken=False, disable_excludes=[],
                cacheonly=False, downloadonly=False, debug_solver=False, history_record=True, plugins=True)


class Base:
    def __init__(self, conf=None):
        self.conf = conf or configuration()
        repos = [Record(id=name, enabled=True, sslverify=True, proxy_sslverify=True, skip_if_unavailable=True,
                        username="", password="", sslclientcert="", sslclientkey="", get_http_headers=lambda: (),
                        metadata=None, **record, _repo=Record(getMirrors=lambda: (),
                            getCachedir=lambda n=name: str(Path(self.conf.cachedir) / (n + "-test"))))
                 for name, record in json.loads(Path("repos.json").read_text()).items()]
        self.repo = next(repo for repo in repos if repo.id == "baseos")
        self.repos = Mock()
        self.repos.values.return_value = repos
        if conf is None and fault == "static-source":
            self.repo.baseurl = ["https://unreviewed.example.test/"]
        if conf is None and fault == "static-releasever":
            self.conf.releasever = "10"
        self.repos.iter_enabled.return_value = repos
        self.sack = Mock()
        self.sack.query.return_value.installed.return_value = [Record(name=name) for name in rpms]
        self.transaction = Transaction()
        self.history = Mock()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def close(self):
        pass

    def init_plugins(self):
        Path("plugins").touch()
        self.plugins = True

    def pre_configure_plugins(self):
        assert self.plugins

    def read_all_repos(self):
        pass

    def configure_plugins(self):
        assert self.plugins
        if fault == "source":
            self.repo.baseurl = ["https://unreviewed.example.test/"]
        if fault == "releasever":
            self.conf.releasever = "10"
        if fault == "tls":
            self.repo.sslverify = False
        if fault == "headers":
            self.repo.get_http_headers = lambda: ("SENSITIVE_REPO_URL",)
        if fault == "preloaded":
            self.repo.metadata = object()
        if fault == "repo-cache":
            self.repo._repo.getCachedir = lambda: "/var/cache/dnf/baseos-test"

    def fill_sack(self, **kwargs):
        with Path("metadata").open("a") as log:
            print(json.dumps({r.id: [r.mirrorlist or None, r.baseurl] for r in self.repos.iter_enabled()}), file=log)
        if fault == "metadata" or (fault == "second-preview" and Path("previewed").exists()):
            os.write(1, b"SENSITIVE_REPO_URL\n")
            os.write(2, b"HTTP 404 SENSITIVE_REPO_URL\n")
            raise RepoError("SENSITIVE_REPO_URL")
        if fault == "second-preview":
            Path("previewed").touch()
        if fault == "repo-cache":
            Path("unexpected-metadata").touch()
        if fault == "repo-cache-drift":
            self.repo._repo.getCachedir = lambda: "/var/cache/dnf/baseos-test"
        if fault == "metadata-source-drift":
            self.repo.baseurl[0] = "https://unreviewed.example.test/"
        assert kwargs["load_system_repo"] and not self.conf.install_weak_deps
        assert not self.repo.skip_if_unavailable
        if sys.argv[1] == "plan":
            assert all(Path(getattr(self.conf, k)).is_dir() for k in ("cachedir", "persistdir", "logdir"))
        if not kwargs["load_available_repos"] or fault == "unavailable":
            self.repos.iter_enabled.return_value = []

    def mark(self, name, action):
        item = Record(name=name, epoch=0, version="1", release="2", arch="x86_64",
                      nevra=name + "-1-2.x86_64", action=action, state="DONE",
                      repo=self.repo, repoid="other" if fault == "wrong-repo" else self.repo.id,
                      verifyLocalPkg=lambda: fault != "checksum")
        self.transaction.append(item)
        getattr(self.transaction, action + "_set").append(item)

    def install(self, name, strict):
        assert strict
        self.mark(name, "install")
        if name == "tcpdump" and "libpcap" not in rpms:
            self.mark("libpcap", "install")

    def remove(self, name):
        assert not self.conf.clean_requirements_on_remove
        self.mark(name, "remove")

    def resolve(self, allow_erasing):
        assert not allow_erasing
        if fault == "cascade":
            self.mark("rke2-agent", "remove")
        if fault == "upgrade":
            self.mark("rke2-agent", "install")
        return True

    def download_packages(self, packages):
        assert packages and sys.argv[1] == "apply"

    def package_signature_check(self, package):
        return int(fault == "bad-signature"), "SENSITIVE_REPO_URL"

    def do_transaction(self):
        assert sys.argv[1] == "apply" and Path("state/pending").exists()
        for item in self.transaction:
            if item.action == "remove":
                del rpms[item.name]
            else:
                rpms[item.name] = 123
        if fault != "no-change":
            database.write_text(json.dumps(rpms))
        items = [Record(action=i.action, nevra=i.nevra, state="DONE") for i in self.transaction]
        if fault == "history":
            items[-1].state = "ERROR"
        if fault == "missing-item":
            items.pop()
        if fault == "extra-item":
            items.append(items[0])
        if fault == "wrong-action":
            items[-1].action = "upgrade"
        self.history.old.return_value = [Record(tid=41 if fault == "wrong-id" else 42, return_code=0, _trans=items)]
        return 42


group = Record(RPMTransaction=lambda history, items: items)
sys.modules.update({
    "rpm": Record(TransactionSet=lambda root: Record(dbMatch=matches, closeDB=lambda: None)),
    "dnf": Record(Base=Base, db=Record(group=group), conf=Record(Conf=configuration),
                  exceptions=Record(RepoError=RepoError)),
    "dnf.db": Record(group=group), "dnf.db.group": group,
    "libdnf": Record(transaction=Record(TransactionItemState_DONE="DONE")),
    "libdnf.transaction": Record(TransactionItemState_DONE="DONE"),
})
