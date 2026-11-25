"""Initial-only DNF4 qualification, never a package transaction.

DNF 4.20 Base/config/plugin APIs are deliberately used rather than the Ansible
DNF check path. Cache, history, logs, metadata locks and temporary lock policy
live in one disposable root-only workspace. The parent bounds even blocking
native code and reaps its child before removing that workspace. Exclude all
concurrent package, repository, PKI and lifecycle mutations.

The two missing-provider solves share the current RPM database, not a projected
post-install database. That branch is explicitly provisional: ordinary prepare
installs the provider and resolves again with its installed plugin. Neither
branch downloads RPM payloads, checks their signatures, executes scriptlets, or
proves the success of preparation's sequential transactions.
"""
import sys

sys.dont_write_bytecode = True

import configparser
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import tempfile
import time
from types import ModuleType, SimpleNamespace


POLICY_SHA256 = 'c32d24dc5f1de52199987ffc85c83afed78a01687d1da65d47ba2a76f5ceb5c1'
PROVIDER = 'python3-dnf-plugin-versionlock'
LOCK = '/etc/dnf/plugins/versionlock.list'
# Kept equal to host_prepare.yml's fixed tooling by an executable regression.
TOOLING = ['policycoreutils-python-utils', 'python3-libselinux', 'container-selinux',
           'python3-firewall', 'firewalld', 'python3-cryptography', 'util-linux',
           'iproute', 'xfsprogs', 'openssl', 'openssh-clients']
WALL_SECONDS = 300
STAGE = 'input'
STAGES = {'input', 'configuration', 'plugins', 'policy', 'metadata', 'provider',
          'batch', 'projection', 'timeout', 'interrupted', 'cleanup', 'worker', 'complete'}


def require(value):
    if not value:
        raise ValueError('qualification-rejected')


def protected(path, *, optional=False, directory=False):
    """Reject noncanonical paths, symlink parents, writable policy and hardlinks."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            require(optional)
            return None
        require(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
        if part != path or directory:
            require(stat.S_ISDIR(info.st_mode))
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return path


def text(path, *, optional=False):
    if protected(path, optional=optional) is None:
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
        content = stream.read(1024 * 1024 + 1)
    require(len(content) <= 1024 * 1024)
    return content


def configuration_directory(directory):
    path = Path(directory)
    if directory in ('/etc/yum/vars', '/etc/yum/protected.d'):
        if protected(path.parent, optional=True, directory=True) is None:
            return None
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(info.st_mode):
            # Rocky's legacy aliases. Inspect the canonical tree, but leave
            # DNF's configured varsdir order and protected-package globs intact.
            require(info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                    and os.readlink(path) == '../dnf/' + path.name)
            return protected(Path('/etc/dnf') / path.name, directory=True)
    return protected(path, optional=True, directory=True)


def configuration_files():
    """Admit native policy files before DNF parses them (no include discovery)."""
    main = text('/etc/dnf/dnf.conf')
    paths = []
    for directory in ('/etc/yum.repos.d', '/etc/yum/repos.d', '/etc/distro.repos.d',
                      '/etc/dnf/plugins', '/etc/dnf/vars', '/etc/yum/vars',
                      '/etc/dnf/protected.d', '/etc/yum/protected.d'):
        root = configuration_directory(directory)
        if root is None:
            continue
        entries = list(root.iterdir())
        require(len(entries) <= 128)
        for path in entries:
            if directory.endswith(('/vars', '/protected.d')):
                text(path)
            elif path.suffix in ('.conf', '.repo'):
                paths.append(path)
    ids = set()
    for content in [main] + [text(path) for path in paths]:
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string(content)
        require(not parser.defaults())
        for section in parser.sections():
            require(not parser.has_option(section, 'include'))
            for key, value in parser.items(section):
                if 'glob:' in value:
                    require(key == 'protected_packages')
                    for token in value.replace(',', ' ').split():
                        require(not token.startswith('glob:') or token in (
                            'glob:/etc/dnf/protected.d/*.conf', 'glob:/etc/yum/protected.d/*.conf'))
            if section != 'main':
                # DNF otherwise warns and skips duplicate repository IDs.
                require(section not in ids)
                ids.add(section)
    return text(LOCK, optional=True) or ''


def policy_module(source):
    require(type(source) is str and len(source) <= 1024 * 1024
            and hashlib.sha256(source.encode()).hexdigest() == POLICY_SHA256)
    module = ModuleType('_reviewed_repository_policy')
    exec(compile(source, '<reviewed-repository-policy>', 'exec'), module.__dict__)
    return module


def validate(values):
    require(type(values) is dict and set(values) == {
        'operation', 'policy_source', 'policy', 'releasever', 'podman_nevra', 'kernel_packages'})
    require(values['operation'] in ('admit', 'qualify'))
    require(type(values['releasever']) is str
            and re.fullmatch(r'10(?:\.[0-9]{1,3})?', values['releasever']))
    pin = values['podman_nevra']
    require(type(pin) is str and (pin == 'podman-7:6.1.4-1.el10_3.x86_64'
            or re.fullmatch(r'podman-[0-9]+:5\.8\.2-[A-Za-z0-9._+~]+\.x86_64', pin)))
    packages = values['kernel_packages']
    require(type(packages) is list and len(packages) <= 32
            and all(type(p) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_+.-]*', p) for p in packages)
            and len(set(packages)) == len(packages))
    policy = policy_module(values['policy_source'])
    expected = policy.decode_policy(json.dumps(values['policy']), allow_http=False)
    require(len(expected) <= 64)
    return policy, expected


def proposed_lock(content, pin):
    # The exact podman_host/package.yml replacement predicate and newline rule.
    return '\n'.join([line for line in content.splitlines()
                      if not re.match(r'^[ \t]*!?podman(?:-|$)', line)] + [pin]) + '\n'


def package_spec(package):
    return f'{package.name}-{package.epoch}:{package.version}-{package.release}.{package.arch}'


def compare(left, right):
    import rpm

    return rpm.labelCompare((str(left.epoch), left.version, left.release),
                            (str(right.epoch), right.version, right.release))


def resolve(base, names, pin=None):
    global STAGE
    # state=present must retain installed named goals rather than update them.
    installed = list(base.sack.query().installed())
    for name in names:
        if not any(p.name == name for p in installed):
            base.install(name, strict=True)
    if pin:
        require(any(package_spec(p) == pin for p in base.sack.query().available()))
        base.install(pin, strict=True)
    base.resolve(allow_erasing=False)
    STAGE = 'projection'
    added, removed = list(base.transaction.install_set), list(base.transaction.remove_set)
    require(len(added) <= 10000 and len(removed) <= 10000)
    for package in added:
        previous = [p for p in installed if (p.name, p.arch) == (package.name, package.arch)]
        require(not any(compare(package, old) < 0 for old in previous))
    for old in removed:
        replacements = [p for p in added if (p.name, p.arch) == (old.name, old.arch)]
        require(not old.name.startswith(('kernel', 'kmod-kernel'))
                and any(compare(p, old) >= 0 for p in replacements))
    removed_specs = {package_spec(p) for p in removed}
    projected = [p for p in installed if package_spec(p) not in removed_specs] + added
    require(set(names) <= {p.name for p in projected})
    if pin:
        require({package_spec(p) for p in projected if p.name == 'podman'} == {pin})
    return len(added), len(removed)


class NativeErrors(logging.Handler):
    def emit(self, record):
        # DNF catches some plugin/config exceptions and logs them instead.
        # Do not turn those silently incomplete observations into success.
        if record.levelno >= logging.WARNING:
            raise ValueError('native-diagnostic')


def inspect_policy(base, policy, expected, values, root):
    conf = base.conf
    require(conf.installroot == '/' and conf.arch == 'x86_64' and conf.plugins
            and conf.sslverify and conf.gpgcheck and not conf.skip_broken
            and not conf.disable_excludes and not conf.debug_solver
            and not conf.gpgkey_dns_verification and not conf.tsflags
            and conf.install_weak_deps and not conf.cacheonly)
    for key in ('cachedir', 'system_cachedir', 'persistdir', 'logdir'):
        require(Path(getattr(conf, key)).is_relative_to(root))
    policy.validate_releasever(values['releasever'], str(conf.releasever))
    repos = list(base.repos.iter_enabled())
    policy.validate_repositories(expected, {r.id: policy.repository_record(r) for r in repos})
    for repo in repos:
        require(repo.sslverify and repo.gpgcheck and not repo.skip_if_unavailable
                and repo.proxy_sslverify)
        require(Path(repo._repo.getCachedir()).is_relative_to(root))
        for key in repo.gpgkey:
            protected(key[len('file://'):])


def native_base(dnf, root, lock, provider_installed, policy, expected, values):
    """Preserve system filters/plugins/installonly settings, isolate write paths."""
    global STAGE
    STAGE = 'configuration'
    conf = dnf.conf.Conf()
    # Set paths before constructing Base: even Base.close can persist state.
    for key in ('cachedir', 'system_cachedir', 'persistdir', 'logdir'):
        path = root / key
        path.mkdir(mode=0o700)
        setattr(conf, key, str(path))
    conf.read('/etc/dnf/dnf.conf')
    require(conf.installroot == '/' and conf.plugins and not conf.cacheonly
            and not conf.debug_solver and not conf.destdir and not conf.downloadonly)
    require(set(conf.reposdir) <= {'/etc/yum.repos.d', '/etc/yum/repos.d', '/etc/distro.repos.d'}
            and conf.reposdir and list(conf.pluginconfpath) == ['/etc/dnf/plugins']
            and list(conf.pluginpath) == [dnf.const.PLUGINPATH]
            and set(conf.varsdir) <= {'/etc/dnf/vars', '/etc/yum/vars'})
    protected(dnf.const.PLUGINPATH, optional=not provider_installed, directory=True)
    for path in Path(dnf.const.PLUGINPATH).glob('*.py'):
        protected(path)
    if conf.releasever is None:
        conf.releasever = dnf.rpm.detect_releasever('/')
    conf.substitutions.update_from_etc('/', conf.varsdir)
    # Ordinary Podman provider/package tasks and builtin package use weak deps.
    conf.install_weak_deps = True
    original = dnf.Plugin.read_config.__func__(
        SimpleNamespace(name='versionlock', config_name=None), conf)
    require(not original.has_option('main', 'enabled') or original.getboolean('main', 'enabled'))
    require(not original.has_option('main', 'locklist') or original.get('main', 'locklist') == LOCK)
    require(not provider_installed or original.has_option('main', 'locklist'))
    overlay = root / 'plugin-config'
    overlay.mkdir(mode=0o700)
    lockpath = overlay / 'versionlock.list'
    lockpath.write_text(lock)
    lockpath.chmod(0o600)
    (overlay / 'versionlock.conf').write_text(f'[main]\nlocklist={lockpath}\n')
    (overlay / 'versionlock.conf').chmod(0o600)
    conf.pluginconfpath = list(conf.pluginconfpath) + [str(overlay)]
    base = dnf.Base(conf)
    try:
        STAGE = 'plugins'
        base.init_plugins()
        plugins = [p for p in base._plugins.plugins if p.name == 'versionlock']
        require(len(plugins) == (1 if provider_installed else 0))
        base.pre_configure_plugins()
        base.read_all_repos()
        base.configure_plugins()
        if plugins:
            require(plugins[0].locking_enabled())
            effective = plugins[0].read_config(conf)
            require(effective.get('main', 'locklist') == str(lockpath))
        STAGE = 'policy'
        inspect_policy(base, policy, expected, values, root)
        return base
    except BaseException:
        base.close()
        raise


def qualify(values, workspace):
    global STAGE
    policy, expected = validate(values)
    STAGE = 'configuration'
    lock = configuration_files()
    import dnf
    import rpm

    require(dnf.VERSION == '4.20.0')
    native_errors = NativeErrors()
    logging.getLogger().addHandler(native_errors)
    transaction = rpm.TransactionSet('/')
    try:
        providers = list(transaction.dbMatch('name', PROVIDER))
        require(len(providers) <= 1)
        provider_installed = bool(providers)
    finally:
        transaction.closeDB()
    if not provider_installed:
        require(not any(line.strip() and not line.lstrip().startswith('#') for line in lock.splitlines()))
    root = Path(workspace)
    provider_count = 0
    if not provider_installed and values['operation'] == 'qualify':
        provider_root = root / 'provider'
        provider_root.mkdir(mode=0o700)
        with native_base(dnf, provider_root, lock, False, policy, expected, values) as base:
            STAGE = 'metadata'
            base.fill_sack(load_system_repo=True)
            inspect_policy(base, policy, expected, values, provider_root)
            STAGE = 'provider'
            provider_count, _ = resolve(base, [PROVIDER])
    batch_root = root / 'batch'
    batch_root.mkdir(mode=0o700)
    with native_base(dnf, batch_root, proposed_lock(lock, values['podman_nevra']),
                     provider_installed, policy, expected, values) as base:
        if values['operation'] == 'admit':
            return dict(schema=1, qualification='admitted', stage='complete')
        STAGE = 'metadata'
        base.fill_sack(load_system_repo=True)
        inspect_policy(base, policy, expected, values, batch_root)
        STAGE = 'batch'
        added, removed = resolve(base, list(dict.fromkeys(
            [PROVIDER] + TOOLING + values['kernel_packages'])), values['podman_nevra'])
    return dict(schema=1, qualification='complete', stage='complete', fresh_metadata=True,
                versionlock_plugin='installed' if provider_installed else 'provisional_missing_provider',
                provider_install_count=provider_count, batch_install_count=added,
                batch_replace_count=removed, host_preparation_authorized=False)


def failure(stage):
    return dict(schema=1, qualification='failed', stage=stage if stage in STAGES else 'worker')


def bounded(values, workspace, seconds=WALL_SECONDS):
    """Fork avoids trusting Python signal delivery during libdnf's blocking I/O."""
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        os.setsid()
        with open(os.devnull, 'wb') as quiet:
            os.dup2(quiet.fileno(), 1)
            os.dup2(quiet.fileno(), 2)
        os.environ['TMPDIR'] = str(workspace)
        tempfile.tempdir = str(workspace)
        os.chdir(workspace)
        try:
            result = qualify(values, workspace)
        except BaseException:
            result = failure(STAGE)
        os.write(writer, json.dumps(result, separators=(',', ':')).encode())
        os.close(writer)
        os._exit(0)
    os.close(writer)
    deadline = time.monotonic() + seconds
    data = b''
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([reader], [], [], max(0, remaining))[0]:
                return failure('timeout')
            chunk = os.read(reader, 4097)
            data += chunk
            if len(data) > 4096:
                return failure('worker')
            if not chunk:
                break
        result = json.loads(data)
        require(type(result) is dict and result.get('schema') == 1
                and result.get('stage') in STAGES)
        return result
    except (KeyboardInterrupt, InterruptedError):
        return failure('interrupted')
    except Exception:
        return failure('worker')
    finally:
        # Also reap descendants on a handled failure. No process can keep using
        # the cache when its parent removes the owned workspace.
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.waitpid(pid, 0)
        os.close(reader)


def main():
    workspace = None
    result = failure('input')
    previous_umask = os.umask(0o077)
    def interrupted(_signum, _frame):
        raise InterruptedError
    signal.signal(signal.SIGTERM, interrupted)
    try:
        require(os.geteuid() == os.getegid() == 0)
        values = json.loads(sys.stdin.read(2 * 1024 * 1024 + 1))
        validate(values)
        # /var/tmp may be sticky world-writable; mkdtemp atomically owns only
        # this new 0700 directory. Never discover or clean previous workspaces.
        protected('/var', directory=True)
        info = Path('/var/tmp').lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX))
        workspace = tempfile.mkdtemp(prefix='monitoring-etcd-qualify.', dir='/var/tmp')
        result = bounded(values, workspace)
    except (KeyboardInterrupt, InterruptedError):
        result = failure('interrupted')
    except Exception:
        result = failure('input')
    finally:
        if workspace:
            try:
                shutil.rmtree(workspace)
            except Exception:
                result = failure('cleanup')
        os.umask(previous_umask)
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 1 if result['qualification'] == 'failed' else 0


if __name__ == '__main__':
    raise SystemExit(main())
