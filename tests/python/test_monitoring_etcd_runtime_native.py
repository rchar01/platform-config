"""Temporary filesystem classification with read-only native/SELinux doubles.

Installed-PKI authentication remains covered by the stopped-stage native tests;
this fixture verifies both calls to that boundary, not real target policy/runtime.
"""

from copy import deepcopy
import io
import json
import os
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml


SOURCE = 'roles/monitoring_etcd/files/runtime-prepare-preflight.py'


@pytest.fixture
def runtime_case(tmp_path, repo_root, monkeypatch):
    native = ModuleType('_runtime_test')
    exec(compile((repo_root / SOURCE).read_text(), SOURCE, 'exec'), native.__dict__)
    scenario, events, loaded = {}, [], []
    real_exec = exec

    def load(code, namespace):
        real_exec(code, namespace)
        loaded.append(namespace)

    native.exec = load
    stage_source = '''calls = 0
def execute(values, action):
    global calls
    calls += 1
    assert action == 'check'
    if values.get('reject') or (values.get('reject_second') and calls == 2):
        raise ValueError('PRIVATE_NATIVE_DETAIL')
    return dict(schema=1, state='staged', changed=False, revision=values['revision'])
'''
    members = [dict(address='192.0.2.' + str(number)) for number in (61, 62, 63)]
    rules = sorted(f'rule family="ipv4" source address="{member["address"]}/32" '
                   f'port port="{port}" protocol="tcp" accept'
                   for member in members for port in (2379, 2380)
                   if port == 2379 or member != members[0])
    security = dict(zone='public', rules=rules, podman_nevra='podman-5:5.4.0-1.el10.x86_64',
                    manifest=yaml.safe_dump(dict(zone='public', rich_rules=rules), indent=4, sort_keys=True))
    values = dict(staging_source=stage_source, security=security,
                  staging=dict(revision='a' * 64, contract=json.dumps(dict(member=members[0], cluster=dict(members=members)))))

    def metadata(info, path):
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
        fields.update(st_uid=0, st_gid=0)
        if Path(path) in tmp_path.parents:
            fields['st_mode'] &= ~0o022
        if Path(path) == native.DATA and scenario.get('owner') == 'prepared':
            fields.update(st_uid=10001, st_gid=10001)
        if Path(path) == native.DATA and scenario.get('owner') == 'foreign':
            fields.update(st_uid=123, st_gid=123)
        return SimpleNamespace(**fields)

    class TargetPath(type(Path())):
        def lstat(self):
            return metadata(super().lstat(), self)

    for name in ('CONFIG', 'DATA', 'MANIFEST', 'LOCK', 'PLUGIN'):
        path = TargetPath(tmp_path / str(getattr(native, name)).lstrip('/'))
        setattr(native, name, path)
        path.parent.mkdir(parents=True, exist_ok=True)
    native.CONFIG.mkdir(mode=0o750)
    native.DATA.mkdir(mode=0o700)
    bundle = native.CONFIG / 'bundles' / ('a' * 64)
    (bundle / 'pki').mkdir(parents=True)
    (bundle / 'etcd.yml').write_text('synthetic configuration\n')
    (bundle / 'pki/tls.key').write_text('synthetic key\n')
    (native.CONFIG / 'current').symlink_to(bundle)
    native.LOCK.write_text(security['podman_nevra'] + '\n')
    native.PLUGIN.write_text('[main]\nenabled=1\nlocklist=' + str(native.LOCK) + '\n')
    native.LOCK.chmod(0o644)
    native.PLUGIN.chmod(0o644)

    def xattr(path, name, *, follow_symlinks):
        assert name == 'security.selinux' and follow_symlinks is False
        if scenario.get('xattr_error'):
            raise OSError('PRIVATE_NATIVE_DETAIL')
        context = 'container_file_t' if scenario.get('maps') else 'var_t'
        if scenario.get('label_drift') and path == native.CONFIG / 'current':
            context = 'container_file_t:s0:c1,c2'
            return ('system_u:object_r:' + context).encode()
        return ('system_u:object_r:' + context + ':s0\0').encode()

    native.os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith('__')})
    native.os.geteuid = native.os.getegid = lambda: 0
    native.os.fstat = lambda fd: metadata(os.fstat(fd), os.readlink('/proc/self/fd/' + str(fd)))
    native.os.stat = lambda path, **kwargs: metadata(os.stat(path, **kwargs), path)
    native.os.getxattr = xattr

    def run(argv, **kwargs):
        events.append(argv)
        assert kwargs['timeout'] == 30 and kwargs['check'] is False
        assert kwargs['env']['LC_ALL'] == 'C' and kwargs['stdin'] == native.subprocess.DEVNULL
        if argv[:4] == ['/usr/bin/rpm', '-q', '--qf', '%{NAME}\n']:
            output = '\n'.join(native.PACKAGES)
        elif argv[:3] == ['/usr/bin/rpm', '-q', '--qf']:
            output = security['podman_nevra']
        elif argv == ['/usr/sbin/getenforce']:
            output = scenario.get('enforcement', 'Enforcing')
        elif argv[:2] == ['/usr/bin/systemctl', 'is-active']:
            output = scenario.get('active', 'active')
        elif argv[:2] == ['/usr/bin/systemctl', 'is-enabled']:
            output = 'enabled'
        elif argv == ['/usr/bin/firewall-cmd', '--state']:
            output = 'running'
        elif argv == ['/usr/sbin/semanage', 'fcontext', '-l', '-n', '-C']:
            output = '\n'.join(str(path) + '(/.*)?  all files  system_u:object_r:container_file_t:s0'
                               for path in (native.CONFIG, native.DATA)) if scenario.get('maps') else ''
            output = scenario.get('map_output', output)
        elif argv[:2] == ['/usr/sbin/matchpathcon', '-n']:
            output = 'system_u:object_r:' + ('container_file_t' if scenario.get('maps') else 'var_t') + ':s0'
        elif argv[0] == '/usr/bin/firewall-cmd' and argv[-1] == '--list-rich-rules':
            selected = scenario.get('permanent' if '--permanent' in argv else 'runtime', [])
            output = '\n'.join([*selected, 'rule family="ipv4" port port="9999" protocol="tcp" accept'])
        else:
            raise AssertionError('Command outside read-only allowlist: ' + repr(argv))
        if scenario.get('failure') == Path(argv[0]).name:
            return SimpleNamespace(returncode=1, stdout=b'PRIVATE_NATIVE_DETAIL', stderr=b'PRIVATE_NATIVE_DETAIL')
        return SimpleNamespace(returncode=0, stdout=output.encode(),
                               stderr=b'PRIVATE_NATIVE_DETAIL' if scenario.get('stderr') else b'')

    native.subprocess = SimpleNamespace(run=run, DEVNULL=native.subprocess.DEVNULL,
                                        PIPE=native.subprocess.PIPE)

    def snapshot():
        result = {}
        for path in tmp_path.rglob('*'):
            info = path.lstat()
            result[str(path)] = (info.st_mode, info.st_uid, info.st_gid, info.st_ino, info.st_nlink,
                                 os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
        return result

    def check(inputs=None, success=True, action='check'):
        payload = json.dumps(values if inputs is None else inputs).encode()
        stdout, stderr = io.StringIO(), io.StringIO()
        native.sys = SimpleNamespace(argv=['runtime', action], stdin=SimpleNamespace(buffer=io.BytesIO(payload)), stderr=stderr)
        before = snapshot()
        with monkeypatch.context() as patch:
            patch.setattr('sys.stdout', stdout)
            rc = native.main()
        assert snapshot() == before
        assert 'PRIVATE_NATIVE_DETAIL' not in stdout.getvalue() + stderr.getvalue()
        if success:
            assert rc == 0 and not stderr.getvalue()
            assert loaded[-1]['calls'] == 2
            return json.loads(stdout.getvalue())
        assert rc == 1 and not stdout.getvalue()
        assert stderr.getvalue() == 'Stopped etcd runtime preparation rejected unsafe or incomplete state\n'

    def prepared():
        scenario.update(owner='prepared', maps=True, runtime=rules, permanent=rules)
        native.MANIFEST.write_text(security['manifest'])
        native.MANIFEST.chmod(0o644)

    return SimpleNamespace(native=native, values=values, scenario=scenario, events=events,
                           check=check, prepared=prepared, root=tmp_path)


def test_runtime_read_only_fresh_prepared_and_mixed_classification(runtime_case):
    case = runtime_case
    expected = dict(schema=1, state='fresh', changed=False, revision='a' * 64)
    assert case.check() == expected
    case.scenario['owner'] = 'prepared'
    case.check(success=False)
    case.prepared()
    for _ in range(2):
        assert case.check() == {**expected, 'state': 'prepared'}
    for key, value in [('owner', 'foreign'), ('maps', False), ('runtime', []), ('permanent', []),
                       ('label_drift', True), ('xattr_error', True)]:
        previous = case.scenario.copy()
        case.scenario[key] = value
        case.check(success=False)
        case.scenario.clear()
        case.scenario.update(previous)


def test_runtime_batched_invalid_native_and_filesystem_boundaries(runtime_case):
    case, invalid = runtime_case, []
    for key, value in [('extra', True), ('security', {}), ('staging_source', '')]:
        invalid.append({**deepcopy(case.values), key: value})
    for key, value in [('zone', '../public'), ('rules', []), ('rules', list(reversed(case.values['security']['rules']))),
                       ('podman_nevra', 'podman-latest'), ('manifest', 'rich_rules: []\nzone: public\n')]:
        values = deepcopy(case.values)
        values['security'][key] = value
        invalid.append(values)
    for source in ('192.0.2.1/24', '999.0.0.0/32', '0.0.0.0/0" service name="ssh'):
        values = deepcopy(case.values)
        values['security']['rules'][0] = values['security']['rules'][0].replace('192.0.2.61/32', source)
        invalid.append(values)
    for key in ('reject', 'reject_second'):
        values = deepcopy(case.values)
        values['staging'][key] = True
        invalid.append(values)
    for values in invalid:
        case.check(values, success=False)
    case.check(success=False, action='apply')
    for scenario in [{'failure': name} for name in ('rpm', 'getenforce', 'systemctl', 'firewall-cmd', 'semanage', 'matchpathcon')] + [
            {'stderr': True}, {'enforcement': 'Permissive'}, {'active': 'inactive'},
            {'map_output': str(case.native.CONFIG.parent) + '(/.*)? all files system_u:object_r:container_file_t:s0'},
            {'map_output': str(case.native.CONFIG.parent) + ' = /other'}, {'map_output': 'unparseable'},
            {'runtime': case.values['security']['rules'][:1]}]:
        case.scenario.update(scenario)
        case.check(success=False)
        case.scenario.clear()
    for path in (case.native.LOCK, case.native.PLUGIN):
        original = path.read_text()
        for content in ('', original + original, original.replace('enabled=1', 'enabled=0') if path == case.native.PLUGIN else '!'+original):
            path.write_text(content)
            case.check(success=False)
        path.write_text(original)
        path.chmod(0o666)
        case.check(success=False)
        path.chmod(0o644)
    case.prepared()
    manifest = case.native.MANIFEST
    manifest.write_text(case.values['security']['manifest'] + '# drift\n')
    case.check(success=False)
    manifest.write_text(case.values['security']['manifest'])
    saved = case.root / 'retained-manifest'
    manifest.rename(saved)
    manifest.symlink_to(saved)
    case.check(success=False)
    manifest.unlink()
    saved.rename(manifest)
    os.link(manifest, saved)
    case.check(success=False)
    saved.unlink()
    foreign = case.native.CONFIG / 'foreign-link'
    foreign.symlink_to(case.root)
    case.check(success=False)
    foreign.unlink()
    original_scan = case.native.os.scandir
    case.native.os.scandir = lambda _: (_ for _ in ()).throw(PermissionError('PRIVATE_NATIVE_DETAIL'))
    case.check(success=False)
    case.native.os.scandir = original_scan
    assert case.check()['state'] == 'prepared'
