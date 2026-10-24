"""Read-only Rocky 10.2 bastion package planning; comparisons belong to RPM."""

from __future__ import annotations

import datetime
import contextlib
import functools
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace


class BaselineError(ValueError):
    pass


def evr(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(0|[1-9][0-9]*):[A-Za-z0-9_.+~^]+-[A-Za-z0-9_.+~^]+", value
    ):
        raise BaselineError("require an exact epoch:version-release")
    epoch, remainder = value.split(":")
    version, release = remainder.rsplit("-", 1)
    return epoch, version, release


def compare(left, right):
    import rpm

    return rpm.labelCompare(evr(left), evr(right))


def validate(baseline, required_names, podman_nevra):
    if not isinstance(baseline, dict) or set(baseline) != {
        "id", "assessed_on", "releasever", "packages"
    }:
        raise BaselineError("invalid baseline fields")
    if not isinstance(baseline["id"], str) or not re.fullmatch(
        r"[a-z0-9][a-z0-9.-]{0,79}", baseline["id"]
    ):
        raise BaselineError("invalid baseline id")
    try:
        datetime.date.fromisoformat(baseline["assessed_on"])
    except (TypeError, ValueError):
        raise BaselineError("assessed_on must be an ISO date string") from None
    if baseline["releasever"] != "10.2":
        raise BaselineError("baseline requires Rocky 10.2")
    rows = baseline["packages"]
    if not isinstance(rows, list) or not rows:
        raise BaselineError("packages must be a nonempty list")
    names = set()
    required = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "name", "arch", "required", "floor", "target", "advisories"
        }:
            raise BaselineError("invalid package fields")
        name = row["name"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+.-]*", name):
            raise BaselineError("invalid package name")
        if name in names:
            raise BaselineError("duplicate package name: " + name)
        names.add(name)
        if row["arch"] not in ("x86_64", "noarch") or type(row["required"]) is not bool:
            raise BaselineError("invalid architecture or required flag: " + name)
        if row["required"]:
            required.add(name)
        if name.startswith("kernel-debug") and row["required"]:
            raise BaselineError("debug kernels must remain optional")
        if compare(row["target"], row["floor"]) < 0:
            raise BaselineError("target below security floor: " + name)
        advisories = row["advisories"]
        if (not isinstance(advisories, list)
                or any(not isinstance(a, str) or not re.fullmatch(r"RLSA-[0-9]{4}:[0-9]+", a)
                       for a in advisories)
                or len(set(advisories)) != len(advisories)):
            raise BaselineError("invalid advisory IDs: " + name)
    # The existing bastion role requests the Rocky virtual provide "vim".
    mandatory = {"vim-enhanced" if name == "vim" else name for name in required_names}
    mandatory |= {"podman", "kernel-core", "kernel-modules-core"}
    if not mandatory <= required:
        raise BaselineError("missing required host packages: " + ", ".join(sorted(mandatory - required)))
    podman = next(row for row in rows if row["name"] == "podman")
    if not re.fullmatch(r"podman-[0-9]+:[0-9][A-Za-z0-9_.+~-]*-[A-Za-z0-9_.+~-]+[.]x86_64", spec(podman)):
        raise BaselineError("Podman must match the existing exact x86_64 package contract")
    if spec(podman) != podman_nevra:
        raise BaselineError("persisted Podman inventory pin must match the baseline target")
    normal = [row for row in rows if row["name"] in ("kernel-core", "kernel-modules-core")]
    if any(row["arch"] != "x86_64" for row in normal) or len({row["target"] for row in normal}) != 1:
        raise BaselineError("normal kernel core and modules must share an x86_64 target")
    return rows


def spec(row):
    return f'{row["name"]}-{row["target"]}.{row["arch"]}'


def plan(rows, installed, available, running_kernel, selected_boot_kernel=""):
    """Installed/available map (name, arch) to EVRs; never collapse kernel flavors."""
    actions, satisfied, absent = [], [], []
    for row in rows:
        name, arch = row["name"], row["arch"]
        versions = installed.get((name, arch), [])
        if any(key[0] == name and key[1] != arch for key in installed):
            raise BaselineError("unexpected installed architecture: " + name)
        if not versions and not row["required"]:
            absent.append(name)
            continue
        if name == "podman":
            if len(versions) > 1:
                raise BaselineError("ambiguous installed Podman versions")
            if any(compare(version, row["target"]) > 0 for version in versions):
                raise BaselineError("newer Podman installed; review and promote policy, never downgrade")
            ready = versions == [row["target"]]
        else:
            # Retained install-only kernels do not cause perpetual remediation.
            ready = any(compare(version, row["floor"]) >= 0 for version in versions)
        if ready:
            satisfied.append(name)
            continue
        if row["target"] not in available.get((name, arch), []):
            raise BaselineError("selected target unavailable in prepared sources: " + spec(row))
        actions.append(spec(row))
    normal = [row for row in rows if row["name"] in ("kernel-core", "kernel-modules-core")]
    common = set(installed.get(("kernel-core", "x86_64"), [])) & set(
        installed.get(("kernel-modules-core", "x86_64"), []))
    fixed_pairs = [version for version in common
                   if all(compare(version, row["floor"]) >= 0 for row in normal)]
    if fixed_pairs:
        chosen = max(fixed_pairs, key=functools.cmp_to_key(compare))
    else:
        chosen = normal[0]["target"]
        for row in normal:
            versions = installed.get((row["name"], "x86_64"), [])
            if any(compare(version, chosen) > 0 for version in versions):
                raise BaselineError("unmatched newer normal kernel; review the core/modules target pair")
            if chosen not in versions and spec(row) not in actions:
                if chosen not in available.get((row["name"], "x86_64"), []):
                    raise BaselineError("selected normal kernel pair unavailable: " + spec(row))
                actions.append(spec(row))
    release = chosen.split(":", 1)[1] + ".x86_64"
    boot = "/boot/vmlinuz-" + release
    fixed_releases = [v.split(":", 1)[1] + ".x86_64" for v in fixed_pairs]
    podman_spec = spec(next(row for row in rows if row["name"] == "podman"))
    return {
        "packages": [value for value in actions if value != podman_spec],
        "podman_change": podman_spec in actions,
        "satisfied": satisfied,
        "optional_absent": absent,
        "running_kernel": running_kernel,
        "running_normal_kernel_meets_floor": running_kernel in fixed_releases,
        "desired_kernel_evr": chosen,
        "desired_boot_kernel": boot,
        "desired_normal_kernel_installed": chosen in fixed_pairs,
        "selected_boot_kernel": selected_boot_kernel,
        "selected_boot_kernel_meets_floor": selected_boot_kernel in ["/boot/vmlinuz-" + v for v in fixed_releases],
        "selected_boot_kernel_matches_desired": selected_boot_kernel == boot and chosen in fixed_pairs,
        "kernel_activation_pending": running_kernel != release,
    }


def kernel_policy(config):
    """Admit ordinary/missing policy for convergence, but never execute shell."""
    values = {}
    for line in (config or "").splitlines():
        words = shlex.split(line, comments=True)
        if not words:
            continue
        if len(words) != 1 or "=" not in words[0]:
            raise BaselineError("sysconfig/kernel must contain simple policy assignments")
        key, value = words[0].split("=", 1)
        if key in values:
            raise BaselineError("duplicate kernel policy assignment")
        values[key] = value
    if set(values) - {"UPDATEDEFAULT", "DEFAULTKERNEL"}:
        raise BaselineError("unrecognized sysconfig/kernel policy")
    allowed = {"UPDATEDEFAULT": {"yes", "no"},
               "DEFAULTKERNEL": {"kernel", "kernel-core", "kernel-debug", "kernel-debug-core"}}
    if any(value not in allowed[key] for key, value in values.items()):
        raise BaselineError("unrecognized sysconfig/kernel policy value")
    return values


def protected_text(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise BaselineError("unsafe package policy file: " + str(path))
        return stream.read()


def proposed_lock(content, podman_spec):
    # Same ownership predicate and newline treatment as podman_host/package.yml.
    return "\n".join([line for line in (content or "").splitlines()
                      if not re.match(r"^[ \t]*!?podman(?:-|$)", line)] + [podman_spec]) + "\n"


def package_evr(package):
    return f"{package.epoch}:{package.version}-{package.release}"


def package_spec(package):
    return f"{package.name}-{package_evr(package)}.{package.arch}"


def resolve_specs(base, specs):
    """Resolve only: never download or run a transaction, even on apply admission."""
    for value in specs:
        base.install(value, strict=True)
    base.resolve(allow_erasing=False)
    installed = list(base.transaction.install_set)
    removed = list(base.transaction.remove_set)
    for package in installed:
        previous = base.sack.query().installed().filter(name=package.name, arch=package.arch)
        if any(compare(package_evr(package), package_evr(old)) < 0 for old in previous):
            raise BaselineError("solver would downgrade: " + package.name)
    for old in removed:
        replacements = [p for p in installed if (p.name, p.arch) == (old.name, old.arch)]
        if (old.name.startswith(("kernel-core", "kernel-modules", "kernel-debug"))
                or not any(compare(package_evr(p), package_evr(old)) >= 0 for p in replacements)):
            raise BaselineError("solver would erase a package or fallback kernel: " + old.name)
    projected = {package_spec(p) for p in base.sack.query().installed()} - {package_spec(p) for p in removed}
    projected.update(package_spec(p) for p in installed)
    if not set(specs) <= projected:
        raise BaselineError("solver did not retain every exact requested package")
    return {"install": sorted(package_spec(p) for p in installed),
            "replace": sorted(package_spec(p) for p in removed)}


@contextlib.contextmanager
def solver_base(lock_content, *, provider_installed):
    import dnf

    # Append an invocation-only plugin config. Other plugin configs and every
    # unrelated versionlock remain effective. Nothing under /etc is replaced.
    with tempfile.TemporaryDirectory(prefix="bastion-security-preview.") as temporary:
        root = Path(temporary)
        lock = root / "versionlock.list"
        lock.write_text(lock_content)
        lock.chmod(0o600)
        (root / "versionlock.conf").write_text(f"[main]\nlocklist={lock}\n")
        with dnf.Base() as base:
            base.conf.read()
            base.conf.substitutions.update_from_etc(base.conf.installroot, base.conf.varsdir)
            original = dnf.Plugin.read_config.__func__(
                SimpleNamespace(name="versionlock", config_name=None), base.conf)
            if (not base.conf.plugins
                    or (original.has_option('main', 'enabled') and not original.getboolean('main', 'enabled'))
                    or (original.has_option('main', 'locklist')
                        and original.get('main', 'locklist') != '/etc/dnf/plugins/versionlock.list')):
                raise BaselineError("require enabled versionlock with the standard managed lock list")
            base.conf.cacheonly = True
            base.conf.install_weak_deps = False
            base.conf.installonly_limit = 0
            base.conf.persistdir = temporary
            base.conf.logdir = temporary
            base.conf.pluginconfpath = list(base.conf.pluginconfpath) + [temporary]
            base.init_plugins()
            plugins = [p for p in base._plugins.plugins if p.name == "versionlock"]
            if provider_installed and len(plugins) != 1:
                raise BaselineError("installed versionlock provider must be enabled and loadable")
            base.pre_configure_plugins()
            base.read_all_repos()
            base.configure_plugins()
            base.fill_sack(load_system_repo=True)
            yield base


def preview(rows, result, installed, lock_content):
    provider = next(row for row in rows if row["name"] == "python3-dnf-plugin-versionlock")
    provider_installed = bool(installed.get((provider["name"], provider["arch"])))
    podman_spec = spec(next(row for row in rows if row["name"] == "podman"))
    bootstrap = {"install": [], "replace": []}
    if not provider_installed:
        # A fresh host has no plugin to execute yet. Refuse retained lock policy;
        # the exact batch goal pins Podman, then repeat with the installed plugin
        # after the shared provider bootstrap, before lock or batch publication.
        if any(line.strip() and not line.lstrip().startswith('#') for line in (lock_content or '').splitlines()):
            raise BaselineError("versionlock policy exists without its installed provider")
        with solver_base(lock_content or "", provider_installed=False) as base:
            bootstrap = resolve_specs(base, [spec(provider)])
    with solver_base(proposed_lock(lock_content, podman_spec), provider_installed=provider_installed) as base:
        batch = resolve_specs(base, result["packages"] + [podman_spec])
    return {"provider": bootstrap, "batch": batch,
            "versionlock_plugin": "installed" if provider_installed else "after-provider-bootstrap",
            "provider_spec": provider["name"] if provider_installed else spec(provider)}


def observe(rows):
    import dnf

    with dnf.Base() as base:
        base.conf.read()
        base.conf.substitutions.update_from_etc(base.conf.installroot, base.conf.varsdir)
        if str(base.conf.releasever) != "10.2":
            raise BaselineError("effective DNF releasever must already be 10.2")
        base.read_all_repos()
        for repo in base.repos.iter_enabled():
            if not repo.sslverify or not repo.gpgcheck or repo.skip_if_unavailable:
                raise BaselineError("repositories require TLS, package signatures and fail-closed availability")
        # Use metadata prepared by the source owner. No plugin bypass is applied
        # to a transaction: only this availability query ignores versionlock.
        base.conf.cacheonly = True
        base.fill_sack(load_system_repo=True)
        installed, available = {}, {}
        names = {row["name"] for row in rows}
        for destination, query in ((installed, base.sack.query().installed()),
                                   (available, base.sack.query().available())):
            for package in query.filter(name=list(names)):
                destination.setdefault((package.name, package.arch), []).append(
                    f"{package.epoch}:{package.version}-{package.release}"
                )
        selected = subprocess.run(["/usr/sbin/grubby", "--default-kernel"], check=True,
                                  capture_output=True, text=True, timeout=15).stdout.strip()
        result = plan(rows, installed, available, os.uname().release, selected)
        policy = kernel_policy(protected_text("/etc/sysconfig/kernel"))
        if protected_text("/etc/dnf/dnf.conf") is None:
            raise BaselineError("prepared host is missing its native DNF configuration")
        result["kernel_policy_matches"] = (
            policy == {"UPDATEDEFAULT": "yes", "DEFAULTKERNEL": "kernel-core"}
            and base.conf.installonly_limit == 0)
    result["solver"] = preview(rows, result, installed, protected_text("/etc/dnf/plugins/versionlock.list"))
    return result


def main():
    try:
        request = json.load(sys.stdin)
        rows = validate(request["baseline"], request["required_names"], request["podman_nevra"])
        print(json.dumps(observe(rows), sort_keys=True))
    except (BaselineError, OSError, KeyError, TypeError, ValueError) as error:
        print(f"security baseline: {error}", file=sys.stderr)
        return 1
    except Exception as error:
        # DNF errors can contain repository locations; do not echo native output.
        print(f"security baseline: native inspection failed ({type(error).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
