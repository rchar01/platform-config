"""DNF 4.20 config-only observation; no plugins, metadata or solver.

Native API/precedence checked against Rocky's installed DNF 4.20.0 sources:
conf/config.py, conf/substitutions.py, conf/read.py and Base.close. Runtime
priority paths are set before reading configuration and before constructing Base.
Only this invocation's private workspace is written. Exclude concurrent config,
package and lifecycle mutations. Later qualification must revalidate with plugins.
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
from types import ModuleType
from urllib.parse import urlsplit


POLICY_SHA256 = 'c32d24dc5f1de52199987ffc85c83afed78a01687d1da65d47ba2a76f5ceb5c1'
MAX_OUTPUT = 131072
WALL_SECONDS = 60
STAGE = 'input'
SCAN = None
STAGES = {'input', 'configuration', 'native', 'observation', 'timeout', 'worker',
          'interrupted', 'cleanup', 'complete', 'environment', 'dnf',
          'configuration-files', 'plugin-layout', 'plugin-config', 'plugin-options',
          'native-configuration'}
REPOSDIR = ('/etc/yum.repos.d', '/etc/yum/repos.d', '/etc/distro.repos.d')
VARSDIR = ('/etc/yum/vars', '/etc/dnf/vars')
RELEASE_VARS = ('releasever', 'releasever_major', 'releasever_minor')
LOCK = '/etc/dnf/plugins/versionlock.list'
WRITE_PATHS = ('cachedir', 'system_cachedir', 'persistdir', 'logdir')
BOOLS = ('gpgcheck', 'repo_gpgcheck', 'sslverify', 'proxy_sslverify', 'skip_if_unavailable')
FILTERS = ('excludepkgs', 'includepkgs')
ID = r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}'
DIGEST = r'[a-f0-9]{64}'
FILE_TYPES = {stat.S_IFREG: 'regular', stat.S_IFDIR: 'directory', stat.S_IFLNK: 'symlink',
              stat.S_IFIFO: 'fifo', stat.S_IFSOCK: 'socket', stat.S_IFCHR: 'character',
              stat.S_IFBLK: 'block'}
FILE_CHECKS = frozenset(('path-syntax path-missing path-metadata path-type path-stat '
    'file-open file-metadata file-read file-size directory-read directory-count '
    'alias-target ini-syntax ini-defaults ini-sections section-name section-duplicate '
    'option-name storage-path glob-reference variable-name variable-value '
    'plugin-name plugin-sections plugin-options plugin-locklist plugin-boolean '
    'plugin-code-name').split())
RELEASE = r'10(?:\.[0-9]{1,3})?'
# Unknown options fail closed before the native reader can follow paths. These
# ordinary options have no external input paths; filters are disclosed as hashes.
REPO_OPTIONS = set(('name enabled baseurl mirrorlist metalink gpgkey gpgcheck repo_gpgcheck '
    'sslverify proxy_sslverify skip_if_unavailable countme metadata_expire cost priority '
    'exclude excludepkgs includepkgs module_hotfixes enabled_metadata retries timeout '
    'minrate bandwidth throttle ip_resolve fastestmirror').split())
MAIN_OPTIONS = REPO_OPTIONS | set(('plugins reposdir varsdir pluginpath pluginconfpath '
    'installroot cachedir system_cachedir persistdir logdir installonly_limit installonlypkgs '
    'clean_requirements_on_remove best skip_broken install_weak_deps tsflags keepcache '
    'debuglevel errorlevel log_size log_rotate metadata_timer_sync obsoletes '
    'disable_excludes protected_packages protect_running_kernel').split())


class FileRejection(ValueError):
    def __init__(self, check, path, file_sha256=None, *, info=None):
        super().__init__('source-inspection-rejected')
        self.detail = dict(check=check, path_sha256=digest(str(path)), file_sha256=file_sha256)
        if info is not None:
            # Reuse the rejecting lstat snapshot; never follow or reopen the path.
            self.detail['metadata'] = dict(type=FILE_TYPES.get(stat.S_IFMT(info.st_mode), 'other'),
                uid=info.st_uid, gid=info.st_gid, mode=format(stat.S_IMODE(info.st_mode), '04o'))


def require(value, check=None, path=None, file_sha256=None):
    if not value:
        if check is not None:
            raise FileRejection(check, path, file_sha256)
        raise ValueError('source-inspection-rejected')


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def protected(path, *, optional=False, directory=False):
    """The qualifier's protected-path contract, without importing active code."""
    path = Path(path)
    require(path.is_absolute() and str(path) == os.path.normpath(str(path)), 'path-syntax', path)
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            require(optional, 'path-missing', part)
            return None
        except OSError:
            raise FileRejection('path-stat', part) from None
        if not (info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022):
            raise FileRejection('path-metadata', part, info=info)
        require(stat.S_ISDIR(info.st_mode) if part != path or directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'path-type', part)
    return path


def text(path, *, optional=False, hashes=None):
    if protected(path, optional=optional) is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise FileRejection('file-open', path) from None
    try:
        with os.fdopen(fd, newline='') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                    'file-metadata', path)
            # Each normalized character occupies at most two untranslated
            # characters (CRLF). Retain the original normalized-character cap.
            raw = stream.read(2 * (1024 * 1024 + 1))
            encoding = stream.encoding
    except (OSError, UnicodeError):
        raise FileRejection('file-read', path) from None
    content = raw.replace('\r\n', '\n').replace('\r', '\n')
    require(len(content) <= 1024 * 1024, 'file-size', path)
    if hashes is not None:
        hashes[str(path)] = hashlib.sha256(raw.encode(encoding)).hexdigest()
    # Preserve the original universal-newline parsing, but bind diagnostics to bytes.
    return content


def entries(directory):
    if protected(directory, optional=True, directory=True) is None:
        return []
    try:
        result = sorted(Path(directory).iterdir())
    except OSError:
        raise FileRejection('directory-read', directory) from None
    require(len(result) <= 128, 'directory-count', directory)
    return result


def standard_directory(directory):
    # Rocky ships precisely this root-owned alias. Bind it to the protected
    # canonical directory; never admit an arbitrary symlink or resolve discovery.
    path = Path(directory)
    if directory in ('/etc/yum/vars', '/etc/yum/protected.d') and path.is_symlink():
        protected('/etc/yum', directory=True)
        try:
            info = path.lstat()
            target = os.readlink(path)
        except OSError:
            raise FileRejection('path-stat', path) from None
        require(info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and target == '../dnf/' + path.name, 'alias-target', path)
        canonical = '/etc/dnf/' + path.name
        protected(canonical, directory=True)
        return canonical
    return directory


def environment():
    require(not any(key.startswith(('DNF', 'YUM', 'LD_', 'PYTHON')) or
        key.lower() in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')
        for key in os.environ))
    require(os.environ.get('HOME', '/root') == '/root'
            and not os.environ.get('XDG_CONFIG_HOME'))


def configuration_files(pluginpath):
    """Snapshot bounded protected inputs, before and after native config reads."""
    global STAGE
    STAGE = 'configuration-files'
    files, ids, plugins, variables = {}, set(), {}, {}

    def read(path, optional=False):
        return text(path, optional=optional, hashes=files)

    def check(value, reason, path):
        require(value, reason, path, files.get(str(path)))

    def parse(path, content):
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        try:
            parser.read_string(content)
        except configparser.Error:
            raise FileRejection('ini-syntax', path, files.get(str(path))) from None
        return parser

    configs = [('/etc/dnf/dnf.conf', read('/etc/dnf/dnf.conf'))]
    for directory in REPOSDIR:
        for path in entries(directory):
            if path.suffix == '.repo':
                configs.append((str(path), read(path)))
    for path, content in configs:
        parser = parse(path, content)
        check(not parser.defaults(), 'ini-defaults', path)
        check(parser.sections(), 'ini-sections', path)
        for section in parser.sections():
            check(matches(section, ID), 'section-name', path)
            if section != 'main':
                check(section not in ids, 'section-duplicate', path)
                ids.add(section)
            allowed = MAIN_OPTIONS if section == 'main' else REPO_OPTIONS
            for key, value in parser.items(section):
                check(key in allowed, 'option-name', path)
                if key in WRITE_PATHS:
                    # Isolation is an observer implementation detail, not license
                    # to accept an unknown original storage layout.
                    check(value == {'cachedir': '/var/cache/dnf', 'system_cachedir': '/var/cache/dnf',
                        'persistdir': '/var/lib/dnf', 'logdir': '/var/log'}[key], 'storage-path', path)
                if 'glob:' in value:
                    check(key == 'protected_packages', 'glob-reference', path)
                    check(all(not token.startswith('glob:') or token in (
                        'glob:/etc/dnf/protected.d/*.conf', 'glob:/etc/yum/protected.d/*.conf')
                        for token in value.replace(',', ' ').split()), 'glob-reference', path)
    require(len(ids) <= 64)
    for directory in VARSDIR:
        variables[directory] = {}
        for path in entries(standard_directory(directory)):
            check(matches(path.name, r'[A-Za-z0-9_]{1,64}'), 'variable-name', path)
            value = read(path)
            # Native update_from_etc reads only the first line and removes LF,
            # not arbitrary whitespace. Do not silently normalize that value.
            first = value.split('\n', 1)[0]
            check(len(value) <= 4096 and matches(first, r'[A-Za-z0-9_./-]{0,256}')
                    and '..' not in first.split('/'), 'variable-value', path)
            variables[directory][path.name] = first
    for directory in ('/etc/dnf/protected.d', '/etc/yum/protected.d'):
        for path in entries(standard_directory(directory)):
            read(path)
    STAGE = 'plugin-layout'
    copr_dir_present = False
    for path in entries('/etc/dnf/plugins'):
        STAGE = 'plugin-layout'
        if path.name == 'copr.d':
            # The pre-plugin reader never opens Copr's drop-in files.
            protected(path, directory=True)
            copr_dir_present = True
            continue
        if path.name == 'versionlock.list':
            continue
        check(path.suffix == '.conf' and matches(path.stem, r'[A-Za-z0-9_-]{1,64}'), 'plugin-name', path)
        STAGE = 'plugin-config'
        content = read(path)
        parser = parse(path, content)
        # Installed plugins are never loaded here. Hash their settings without
        # imposing a shared plugin schema; only report the generic enabled flag.
        # Keep the fixed versionlock reporting contract separately constrained.
        versionlock = path.stem == 'versionlock'
        check(not parser.defaults() and (not versionlock or parser.sections() == ['main']), 'plugin-sections', path)
        STAGE = 'plugin-options'
        if versionlock:
            check(set(parser['main']) <= {'enabled', 'locklist', 'follow_obsoletes'}, 'plugin-options', path)
            if parser.has_option('main', 'locklist'):
                check(parser.get('main', 'locklist') == LOCK, 'plugin-locklist', path)
        try:
            if versionlock and parser.has_option('main', 'follow_obsoletes'):
                parser.getboolean('main', 'follow_obsoletes')
            enabled = parser.getboolean('main', 'enabled', fallback=True)
        except ValueError:
            raise FileRejection('plugin-boolean', path, files.get(str(path))) from None
        plugins[path.stem] = dict(name=path.stem, config_sha256=digest(content), code_sha256='',
            configured_enabled=enabled)
    STAGE = 'configuration-files'
    lock = read(LOCK, optional=True)
    for path in entries(pluginpath):
        if path.name == '__pycache__':
            protected(path, directory=True)
            continue  # No bytecode is loaded or executed.
        check(path.suffix == '.py' and matches(path.stem, r'[A-Za-z0-9_-]{1,64}'), 'plugin-code-name', path)
        content = read(path)
        record = plugins.setdefault(path.stem, dict(name=path.stem, config_sha256='',
            code_sha256='', configured_enabled=True))
        record['code_sha256'] = digest(content)
    require(len(files) <= 512 and len(plugins) <= 64)
    return dict(files=files, ids=sorted(ids), variables=variables, copr_dir_present=copr_dir_present,
        plugins=sorted(plugins.values(), key=lambda item: item['name']),
        versionlock=dict(present=lock is not None, sha256=digest(lock) if lock is not None else '',
            nonempty=bool(lock and any(line.strip() and not line.lstrip().startswith('#')
                                     for line in lock.splitlines()))))


def policy_module(source):
    require(type(source) is str and len(source) <= 1024 * 1024 and digest(source) == POLICY_SHA256)
    module = ModuleType('_reviewed_repository_policy')
    exec(compile(source, '<reviewed-repository-policy>', 'exec'), module.__dict__)
    return module


def validate_input(values):
    require(type(values) is dict and set(values) == {'policy_source'})
    return policy_module(values['policy_source'])


def origin(value, field):
    # Intentionally narrow canonical URL grammar: no escapes, userinfo, fragments,
    # controls or arbitrary query values. Only audited Rocky mirror selectors.
    require(type(value) is str and len(value) <= 2048)
    parsed = urlsplit(value)
    require(parsed.scheme == 'https' and matches(parsed.netloc,
        r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?'))
    require(parsed.port is None or 1 <= parsed.port <= 65535)
    require(all(matches(label, r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
                for label in parsed.hostname.split('.')))
    require(matches(parsed.path, r'/[A-Za-z0-9_./+~-]*') and
            not {'.', '..'}.intersection(parsed.path.split('/')) and not parsed.fragment)
    require(value == 'https://' + parsed.netloc + parsed.path + ('?' + parsed.query if parsed.query else ''))
    if parsed.query:
        require(field in ('mirrorlist', 'metalink'))
        pairs = parsed.query.split('&')
        require(1 <= len(pairs) <= 2 and all(matches(pair,
            r'(?:arch|repo)=[A-Za-z0-9][A-Za-z0-9_.-]{0,127}') for pair in pairs))
        require(len({pair.split('=')[0] for pair in pairs}) == len(pairs))


def repository(record, policy):
    require(type(record) is dict and set(record) == policy.POLICY_FIELDS | set(BOOLS) |
            {'filters_present', 'filters_sha256'})
    for name in BOOLS + ('filters_present',):
        require(type(record[name]) is bool)
    require(matches(record['filters_sha256'], DIGEST))
    for field in ('baseurl', 'gpgkey'):
        values = record[field]
        require(type(values) is list and len(values) <= 8
                and all(type(value) is str for value in values)
                and values == sorted(set(values)))
    for value in record['baseurl']:
        origin(value, 'baseurl')
    for field in ('mirrorlist', 'metalink'):
        require(record[field] is None or type(record[field]) is str)
        if record[field] is not None:
            origin(record[field], field)
    for value in record['gpgkey']:
        require(matches(value, r'file:///etc/pki/rpm-gpg/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
                and value.rsplit('/', 1)[-1] not in ('.', '..'))
    # Reuse the pure origin/shape decoder, but do not misrepresent weak observed
    # gpgcheck as policy agreement. Its strict policy requirement is not an
    # observation requirement; validate a copy, never change the reported boolean.
    shape = {key: record[key] for key in policy.POLICY_FIELDS}
    policy.decode_policy(json.dumps({'observed': shape | {'gpgcheck': True}}))


def failure(stage):
    return dict(schema=1, inspection='failed', stage=stage if stage in STAGES - {'complete'} else 'worker')


def validate_output(result, policy):
    require(type(result) is dict and type(result.get('schema')) is int and result['schema'] == 1)
    require(result.get('inspection') in ('complete', 'failed'))
    if result['inspection'] == 'failed':
        require(set(result) in ({'schema', 'inspection', 'stage'},
                               {'schema', 'inspection', 'stage', 'diagnostic'})
                and result['stage'] in STAGES - {'complete'})
        if 'diagnostic' in result:
            require(result['stage'] in {'configuration-files', 'plugin-layout', 'plugin-config', 'plugin-options'})
            detail = result['diagnostic']
            fields = {'check', 'scan', 'path_sha256', 'file_sha256'}
            require(type(detail) is dict and set(detail) in (fields, fields | {'metadata'}))
            require(type(detail['check']) is str and detail['check'] in FILE_CHECKS
                    and detail['scan'] in ('initial', 'final')
                    and matches(detail['path_sha256'], DIGEST)
                    and (detail['file_sha256'] is None or matches(detail['file_sha256'], DIGEST)))
            if 'metadata' in detail:
                require(detail['check'] == 'path-metadata' and detail['file_sha256'] is None)
                metadata = detail['metadata']
                require(type(metadata) is dict and set(metadata) == {'type', 'uid', 'gid', 'mode'})
                require(type(metadata['type']) is str
                        and metadata['type'] in set(FILE_TYPES.values()) | {'other'})
                require(all(type(metadata[key]) is int and 0 <= metadata[key] <= 2**32 - 1
                            for key in ('uid', 'gid')))
                require(matches(metadata['mode'], r'[0-7]{4}'))
                require(metadata['uid'] != 0 or metadata['gid'] != 0 or int(metadata['mode'], 8) & 0o022)
        return result
    require(set(result) == {'schema', 'inspection', 'stage', 'dnf_version', 'scope', 'releasever',
        'rpm_releasever', 'releasever_variables', 'varsdir', 'repositories', 'settings', 'plugins',
        'versionlock', 'config_sha256', 'host_preparation_authorized', 'plugin_execution',
        'post_plugin_sources', 'fresh_metadata', 'package_solver', 'pinned_rpm_availability'})
    require(result['stage'] == 'complete' and result['dnf_version'] == '4.20.0'
            and result['scope'] == 'native_config_without_plugins'
            and result['host_preparation_authorized'] is False)
    for key in ('plugin_execution', 'post_plugin_sources', 'fresh_metadata', 'package_solver', 'pinned_rpm_availability'):
        require(result[key] == 'not_assessed')
    require(matches(result['releasever'], RELEASE) and matches(result['rpm_releasever'], RELEASE))
    dirs = result['varsdir']
    require(type(dirs) is list and 1 <= len(dirs) <= 2 and all(type(d) is str for d in dirs)
            and len(set(dirs)) == len(dirs) and set(dirs) <= set(VARSDIR))
    variables = result['releasever_variables']
    require(type(variables) is list and len(variables) == len(dirs) * len(RELEASE_VARS))
    expected_paths = [directory + '/' + name for directory in dirs for name in RELEASE_VARS]
    for item, path in zip(variables, expected_paths):
        require(type(item) is dict and set(item) == {'path', 'present', 'value'}
                and item['path'] == path and type(item['present']) is bool)
        pattern = RELEASE if path.endswith('/releasever') else r'[0-9]{0,3}'
        require(matches(item['value'], pattern) if item['present'] else item['value'] is None)
    repos = result['repositories']
    require(type(repos) is dict and 1 <= len(repos) <= 64)
    for name, record in repos.items():
        require(matches(name, ID))
        repository(record, policy)
    settings = result['settings']
    require(type(settings) is dict and set(settings) == set(BOOLS) |
            {'plugins_enabled', 'filters_present', 'filters_sha256'})
    require(all(type(settings[key]) is bool for key in set(settings) - {'filters_sha256'})
            and matches(settings['filters_sha256'], DIGEST))
    plugins = result['plugins']
    require(type(plugins) is list and len(plugins) <= 64)
    names = []
    for plugin in plugins:
        require(type(plugin) is dict and set(plugin) ==
                {'name', 'config_sha256', 'code_sha256', 'configured_enabled'})
        require(matches(plugin['name'], r'[A-Za-z0-9_-]{1,64}')
                and matches(plugin['config_sha256'], r'(?:' + DIGEST + r')?')
                and matches(plugin['code_sha256'], r'(?:' + DIGEST + r')?')
                and (plugin['config_sha256'] or plugin['code_sha256'])
                and type(plugin['configured_enabled']) is bool)
        names.append(plugin['name'])
    require(names == sorted(set(names)))
    lock = result['versionlock']
    require(type(lock) is dict and set(lock) == {'present', 'nonempty', 'sha256'}
            and type(lock['present']) is bool and type(lock['nonempty']) is bool)
    require(matches(lock['sha256'], DIGEST) if lock['present']
            else lock['sha256'] == '' and lock['nonempty'] is False)
    hashes = result['config_sha256']
    require(type(hashes) is list and 1 <= len(hashes) <= 512
            and all(matches(item, DIGEST) for item in hashes) and hashes == sorted(hashes))
    require(len(json.dumps(result)) <= MAX_OUTPUT)
    return result


class NativeErrors(logging.Handler):
    def emit(self, record):
        if record.levelno >= logging.WARNING:
            raise ValueError('native-diagnostic')


def filters(conf, main=False):
    values = {key: list(getattr(conf, key)) for key in FILTERS + (('disable_excludes',) if main else ())}
    for items in values.values():
        require(len(items) <= 256 and all(type(item) is str and len(item) <= 256 for item in items))
    return dict(filters_present=any(values.values()),
                filters_sha256=digest(json.dumps(values, sort_keys=True, separators=(',', ':'))))


def isolated(conf, root):
    for key in WRITE_PATHS:
        require(Path(getattr(conf, key)) == root / key)


def observe(values, workspace):
    global STAGE, SCAN
    SCAN = None
    policy = validate_input(values)
    STAGE = 'environment'
    environment()
    STAGE = 'dnf'
    import dnf

    require(dnf.VERSION == '4.20.0')
    SCAN = 'initial'
    original = configuration_files(dnf.const.PLUGINPATH)
    SCAN = None
    STAGE = 'native-configuration'
    errors = NativeErrors()
    logging.getLogger().addHandler(errors)
    base = None
    try:
        conf = dnf.conf.Conf()
        root = Path(workspace)
        for key in WRITE_PATHS:
            path = root / key
            path.mkdir(mode=0o700)
            setattr(conf, key, str(path))
        conf.read('/etc/dnf/dnf.conf')
        isolated(conf, root)
        require(conf.installroot == '/' and conf.arch == 'x86_64'
                and conf.config_file_path == '/etc/dnf/dnf.conf')
        require(list(conf.reposdir) and set(conf.reposdir) <= set(REPOSDIR)
                and len(set(conf.reposdir)) == len(conf.reposdir)
                and list(conf.pluginconfpath) == ['/etc/dnf/plugins']
                and list(conf.pluginpath) == [dnf.const.PLUGINPATH]
                and list(conf.varsdir) and set(conf.varsdir) <= set(VARSDIR)
                and len(set(conf.varsdir)) == len(conf.varsdir))
        require(conf.releasever is None and not conf.destdir and not conf.downloadonly
                and not conf.debug_solver and not conf.cacheonly)
        for key in ('proxy', 'proxy_username', 'proxy_password', 'username', 'password',
                    'sslclientcert', 'sslclientkey', 'sslcacert', 'proxy_sslcacert',
                    'proxy_sslclientcert', 'proxy_sslclientkey'):
            require(not getattr(conf, key))
        STAGE = 'native'
        detected = dnf.rpm.detect_releasever('/')
        require(matches(detected, RELEASE))
        conf.releasever = detected
        conf.substitutions.update_from_etc('/', conf.varsdir)
        require(matches(conf.releasever, RELEASE))
        isolated(conf, root)
        base = dnf.Base(conf)
        base.read_all_repos()
        isolated(conf, root)
        STAGE = 'observation'
        repos = {}
        all_repos = list(base.repos.values())
        require(len(all_repos) <= 64 and sorted(repo.id for repo in all_repos) == original['ids'])
        for repo in all_repos:
            require(Path(repo._repo.getCachedir()).is_relative_to(root / 'cachedir'))
            if not repo.enabled:
                continue
            record = policy.repository_record(repo) | {key: bool(getattr(repo, key)) for key in BOOLS} | filters(repo)
            repository(record, policy)
            for key in record['gpgkey']:
                text(key[len('file://'):])
            repos[repo.id] = record
        SCAN = 'final'
        current = configuration_files(dnf.const.PLUGINPATH)
        SCAN = None
        STAGE = 'observation'
        require(current == original)
        variables = [dict(path=directory + '/' + name, present=name in original['variables'][directory],
                          value=original['variables'][directory].get(name))
                     for directory in conf.varsdir for name in RELEASE_VARS]
        result = dict(schema=1, inspection='complete', stage='complete', dnf_version=dnf.VERSION,
            scope='native_config_without_plugins', releasever=str(conf.releasever), rpm_releasever=detected,
            releasever_variables=variables, varsdir=list(conf.varsdir), repositories=dict(sorted(repos.items())),
            settings={key: bool(getattr(conf, key)) for key in BOOLS} |
                dict(plugins_enabled=bool(conf.plugins)) | filters(conf, main=True),
            plugins=original['plugins'], versionlock=original['versionlock'],
            config_sha256=sorted(original['files'].values()), host_preparation_authorized=False,
            plugin_execution='not_assessed', post_plugin_sources='not_assessed',
            fresh_metadata='not_assessed', package_solver='not_assessed', pinned_rpm_availability='not_assessed')
        return validate_output(result, policy)
    finally:
        try:
            if base is not None:
                base.close()
        finally:
            logging.getLogger().removeHandler(errors)


def bounded(values, workspace, seconds=WALL_SECONDS):
    policy = validate_input(values)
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
            result = observe(values, workspace)
        except FileRejection as error:
            result = failure(STAGE)
            if SCAN in ('initial', 'final'):
                result['diagnostic'] = error.detail | {'scan': SCAN}
        except BaseException:
            result = failure(STAGE)
        with os.fdopen(writer, 'wb') as stream:
            stream.write(json.dumps(result, separators=(',', ':')).encode())
        os._exit(0)
    os.close(writer)
    deadline = time.monotonic() + seconds
    data = b''
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                return failure('timeout')
            chunk = os.read(reader, 4096)
            data += chunk
            require(len(data) <= MAX_OUTPUT)
            if not chunk:
                break
        return validate_output(json.loads(data), policy)
    except (KeyboardInterrupt, InterruptedError):
        return failure('interrupted')
    except Exception:
        return failure('worker')
    finally:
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
        raw = sys.stdin.read(2 * 1024 * 1024 + 1)
        require(len(raw) <= 2 * 1024 * 1024)
        values = json.loads(raw)
        if sys.argv[1:] == ['--validate-output']:
            # Controller-side disclosure boundary. Pure validation only: no DNF,
            # environment admission, target paths, temporary files or native APIs.
            require(type(values) is dict and set(values) == {'policy_source', 'result'})
            result = validate_output(values['result'], policy_module(values['policy_source']))
        else:
            require(not sys.argv[1:] and os.geteuid() == os.getegid() == 0)
            validate_input(values)
            protected('/var', directory=True)
            info = Path('/var/tmp').lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                    and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX))
            workspace = tempfile.mkdtemp(prefix='monitoring-etcd-source-inspect.', dir='/var/tmp')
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
    return 1 if result['inspection'] == 'failed' else 0


if __name__ == '__main__':
    raise SystemExit(main())
