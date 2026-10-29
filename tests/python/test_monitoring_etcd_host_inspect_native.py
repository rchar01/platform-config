"""Shipped inline collector and both unchanged observers in a disposable root tree."""
import json
import io
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from test_monitoring_etcd_host_prepare import NEVRA
from test_monitoring_etcd_pki_boundary import ABSENT_UNIT, populate_boundary_target
from test_pki_host_local_trust_helper import tree_snapshot


HELPER = 'roles/monitoring_etcd/files/host-inspect.py'
PACKAGES = ('policycoreutils-python-utils', 'python3-libselinux', 'container-selinux',
            'python3-firewall', 'firewalld', 'podman', 'python3-cryptography', 'util-linux',
            'iproute', 'xfsprogs', 'python3-dnf-plugin-versionlock', 'openssl', 'openssh-clients')
TOOLS = {'rpm': '/usr/bin/rpm', 'systemctl': '/usr/bin/systemctl', 'ip': '/usr/sbin/ip',
         'findmnt': '/usr/bin/findmnt', 'xfs_info': '/usr/sbin/xfs_info',
         'openssl': '/usr/bin/openssl', 'ssh-keygen': '/usr/bin/ssh-keygen'}


def inputs(repo):
    return dict(host_source=(repo / 'roles/monitoring_etcd/files/host-prepare-preflight.py').read_text(),
        pki_source=(repo / 'roles/monitoring_etcd/files/pki-preflight.py').read_text(),
        policy_source=(repo / 'roles/rocky_repository_policy/files/platform-rocky-repository-policy').read_text(),
        address='192.0.2.11', mount_source='/dev/mapper/etcd-test', podman_nevra=NEVRA,
        pki_roots=['/var/lib/pki/state', '/var/lib/pki/tls-pending', '/var/lib/pki/tls-versions'],
        policy={}, policy_enabled=False, allow_http=False, releasever='10.2',
        pki_declared=dict(issuer=False, trust=False, transfer=False, requester=False))


def observe(source, values, target, scenarios):
    native = {'__name__': '_inspection_test'}
    exec(compile(source, '<shipped-inspector>', 'exec'), native)
    # The disposable filesystem contains target state, not a Python installation.
    # Preload standard-library dependencies before entering it; decisions and I/O
    # still execute the unmodified shipped modules inside the root tree below.
    for key in ('host_source', 'pki_source', 'policy_source'):
        native['module'](values[key])
    os.chroot(target)
    os.chdir('/')
    outcomes = []
    for scenario in scenarios:
        events = []

        def command(argv, **kwargs):
            events.append(argv)
            assert kwargs['timeout'] == 30 and kwargs['check'] is False
            assert kwargs['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}
            assert Path(argv[0]).exists(), 'missing tools must never be executed'
            rc, stderr = 0, b''
            if argv[:2] == ['/usr/bin/rpm', '-q']:
                name = argv[-1]
                missing = scenario.get('missing_packages', ['podman'])
                if name in missing:
                    value, rc = f'package {name} is not installed\n', 1
                elif argv[3] == '%{NAME}':
                    value = name
                else:
                    value = scenario.get('nevra', NEVRA)
            elif argv[:2] == ['/usr/sbin/ip', '-j']:
                value = [{'addr_info': [{'family': 'inet', 'scope': 'global', 'local': scenario.get('address', '192.0.2.11')}]}]
            elif argv[0] == '/usr/bin/findmnt':
                storage = '--evaluate' in argv
                value = {'filesystems': [dict(target='/var/lib/containers' if storage else '/srv/monitoring/etcd',
                    source='/dev/mapper/containers' if storage else scenario.get('mount_source', '/dev/mapper/etcd-test'),
                    fstype='xfs', options='rw,nosuid,nodev', fsroot='/')]}
                value['filesystems'][0].update(scenario.get('containers_mount' if storage else 'data_mount', {}))
                if '--target' in argv:
                    value = {'filesystems': [dict(target=scenario.get('graphroot_mount', '/var/lib/containers'))]}
            elif argv[0] == '/usr/sbin/xfs_info':
                value = scenario.get('geometry', 'ftype=1')
            elif argv[:2] == ['/usr/bin/systemctl', 'show']:
                state = dict(ABSENT_UNIT) if argv[2] in ('etcd.service', 'monitoring-etcd.service') else dict(
                    LoadState='loaded', ActiveState='inactive', SubState='dead', UnitFileState='disabled')
                if argv[2] == 'firewalld.service' and 'firewalld' in scenario.get('missing_packages', []):
                    state.update(LoadState='not-found', UnitFileState='')
                state.update(scenario.get('units', {}).get(argv[2], {}))
                value = '\n'.join(f'{key}={value}' for key, value in state.items())
            else:
                raise AssertionError('Unexpected native call, including Podman/DNF or mutation: ' + repr(argv))
            if scenario.get('failure') == Path(argv[0]).name:
                rc, stderr = 2, b'private native output https://secret.invalid/?token=HIDDEN'
            text = value if isinstance(value, str) else json.dumps(value)
            if scenario.get('malformed') == Path(argv[0]).name:
                text = '{broken'
            return SimpleNamespace(returncode=rc, stdout=text.encode(), stderr=stderr)

        original_scandir = os.scandir

        def scandir(path):
            if scenario.get('process_scan_failure') and str(path) == '/proc':
                raise PermissionError('synthetic process scan failure')
            return original_scandir(path)

        with patch('subprocess.run', command), patch('os.scandir', scandir):
            try:
                result = native['inspect']({**values, **scenario.get('inputs', {})})
            except Exception as error:
                outcomes.append(dict(ok=False, reason=str(error), events=events))
            else:
                outcomes.append(dict(ok=True, report=result, events=events))
    return outcomes


@pytest.fixture
def inspection_native(repo_root, isolated_test_dir, namespace_root_runner):
    target = isolated_test_dir / 'target'
    populate_boundary_target(target)
    for relative in ('var/lib/containers', 'usr/bin', 'usr/sbin', 'usr/local/libexec', 'var/lib/pki',
                     'etc/yum.repos.d', 'etc/dnf/vars'):
        (target / relative).mkdir(parents=True, exist_ok=True, mode=0o755)
    for value in TOOLS.values():
        path = target / value.lstrip('/')
        path.write_text('synthetic executable metadata only\n')
        path.chmod(0o755)
    (target / 'etc/yum.repos.d/base.repo').write_text(
        '[baseos]\nbaseurl=https://secret.invalid/private?token=HIDDEN\nusername=PRIVATE\n')
    (target / 'etc/dnf/dnf.conf').write_text('[main]\nlogfile=/private/log\n')
    (target / 'etc/dnf/vars/releasever').write_text('10.2\n')
    script = '''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_monitoring_etcd_host_inspect_native import observe, inputs
repo = Path(sys.argv[2])
print(json.dumps(observe((repo / 'roles/monitoring_etcd/files/host-inspect.py').read_text(),
    inputs(repo), sys.argv[3], json.loads(sys.argv[4]))))
'''

    def run(scenarios=None):
        before = tree_snapshot(target)
        result = namespace_root_runner.run(['python3', '-c', script, repo_root / 'tests/python',
            repo_root, target, json.dumps(scenarios or [{}])], environment={'HOME': '/root', 'XDG_CONFIG_HOME': ''}).assert_success()
        assert tree_snapshot(target) == before
        return json.loads(result.stdout)

    return target, run


def test_shipped_collector_static_sources_redacted_and_not_authorized(inspection_native):
    _, run = inspection_native
    result, = run()
    assert result['ok'], result
    report = result['report']
    assert report['inspection'] == 'complete' and report['custody'] == 'observed'
    assert report['host_preparation_authorized'] is False
    assert report['packages']['podman'] == 'missing'
    assert report['source_repository_ids'] == ['baseos']
    assert report['source_releasever_declared'] == report['source_releasever_file'] == '10.2'
    assert report['effective_dnf_settings'] == report['pinned_rpm_availability'] == report['package_solver'] == 'not_assessed'
    for secret in ('HIDDEN', 'PRIVATE', 'secret.invalid', '/private/log', 'baseurl'):
        assert secret not in json.dumps(report)
    assert 'pki_inputs_incomplete' in report['blockers']
    assert not any(Path(argv[0]).name in ('podman', 'dnf') for argv in result['events'])


def test_missing_tool_and_packages_are_explicit_unmet_prerequisites(inspection_native):
    target, run = inspection_native
    (target / 'usr/sbin/xfs_info').unlink()
    result, = run([{'missing_packages': ['podman', 'xfsprogs', 'firewalld']}])
    assert result['ok'], result
    assert result['report']['tools']['xfs_info'] == 'missing'
    assert result['report']['packages']['xfsprogs'] == 'missing'
    assert result['report']['custody'] == 'not_assessed'
    assert {'missing_tools', 'missing_packages', 'static_admission_incomplete'} <= set(result['report']['blockers'])
    assert not any(Path(argv[0]).name == 'xfs_info' for argv in result['events'])
    (target / 'usr/bin/rpm').unlink()
    result, = run()
    assert result['ok'], result
    assert set(result['report']['packages'].values()) == {'not_assessed'}
    assert result['report']['podman'] == 'not_assessed'


def test_native_faults_and_inventory_mismatch_fail_closed(inspection_native):
    _, run = inspection_native
    cases = [{'failure': name} for name in ('rpm', 'findmnt', 'systemctl', 'ip', 'xfs_info')]
    cases += [{'malformed': 'ip'}, {'mount_source': '/dev/mapper/wrong'}, {'address': '192.0.2.99'},
              {'units': {'monitoring-etcd.service': {'LoadState': 'loaded'}}},
              {'units': {'firewalld.service': {'ActiveState': 'active'}}},
              {'inputs': {'policy_enabled': True}}, {'inputs': {'releasever': 'private-token'}}]
    for case, result in zip(cases, run(cases)):
        assert not result['ok'], (case, result)


def test_retained_or_unsafe_files_fail_even_without_admission_tool(inspection_native):
    target, run = inspection_native
    (target / 'usr/sbin/xfs_info').unlink()
    for relative in ('srv/monitoring/etcd/member', 'var/lib/pki/state',
                     'run/systemd/generator/monitoring-etcd.service',
                     'usr/local/libexec/platform-monitoring-etcd-pki'):
        path = target / relative
        path.write_text('retained')
        result, = run()
        assert not result['ok'], (relative, result)
        path.unlink()
    repo = target / 'etc/yum.repos.d/base.repo'
    repo.chmod(0o666)
    assert not run()[0]['ok']
    repo.chmod(0o644)
    repo.unlink()
    repo.symlink_to('/etc/dnf/dnf.conf')
    assert not run()[0]['ok']


def test_exact_installed_podman_never_runs_and_drift_refuses(inspection_native):
    target, run = inspection_native
    path = target / 'usr/bin/podman'
    path.write_text('synthetic executable')
    path.chmod(0o755)
    good, bad = run([{'missing_packages': []}, {'missing_packages': [], 'nevra': NEVRA.replace('5.8.2', '5.9.0')}])
    assert good['ok'] and good['report']['podman'] == 'present'
    assert not bad['ok']
    assert not any(Path(argv[0]).name == 'podman' for argv in good['events'] + bad['events'])


def test_missing_systemctl_never_waives_process_owner_observation(inspection_native):
    target, run = inspection_native
    (target / 'usr/bin/systemctl').unlink()
    process = target / 'proc/123'
    process.mkdir()
    (process / 'comm').write_text('etcd\n')
    (process / 'cmdline').write_bytes(b'/usr/local/bin/etcd\0')
    result, = run()
    assert not result['ok'], result
    (process / 'comm').write_text('renamed\n')
    assert not run()[0]['ok']
    (process / 'cmdline').write_bytes(b'/usr/bin/unrelated\0')
    assert run()[0]['ok']
    assert not run([{'process_scan_failure': True}])[0]['ok']


def test_missing_xfs_tool_never_waives_engine_configuration(inspection_native):
    target, run = inspection_native
    (target / 'usr/sbin/xfs_info').unlink()
    (target / 'etc/containers/containers.conf').write_text('[engine]\nstatic_dir="/elsewhere"\n')
    result, = run()
    assert not result['ok'], result
    (target / 'etc/containers/containers.conf').unlink()
    (target / 'etc/containers/storage.conf').write_text('[storage]\ngraphroot="/elsewhere"\n')
    assert not run()[0]['ok']


def test_missing_xfs_tool_keeps_available_address_and_mount_checks(inspection_native):
    target, run = inspection_native
    (target / 'usr/sbin/xfs_info').unlink()
    cases = [{'address': '192.0.2.99'}, {'mount_source': '/dev/mapper/wrong'},
             {'failure': 'ip'}, {'failure': 'findmnt'}, {'containers_mount': {'fsroot': '/subtree'}},
             {'containers_mount': {'options': 'rw,noexec'}}, {'data_mount': {'options': 'rw'}}]
    for scenario, result in zip(cases, run(cases)):
        assert not result['ok'], (scenario, result)


@pytest.mark.parametrize('missing', ['systemctl', 'xfs_info', 'findmnt', 'ip', 'rpm'])
def test_each_missing_tool_preserves_every_available_probe(inspection_native, missing):
    target, run = inspection_native
    (target / TOOLS[missing].lstrip('/')).unlink()
    result, = run()
    assert result['ok'], result
    assert result['report']['tools'][missing] == 'missing'
    assert result['report']['custody'] == 'not_assessed'
    assert {Path(argv[0]).name for argv in result['events']} == {'systemctl', 'xfs_info', 'findmnt', 'ip', 'rpm'} - {missing}
    faults = [{'failure': name} for name in ('systemctl', 'xfs_info', 'findmnt', 'ip', 'rpm') if name != missing]
    for scenario, result in zip(faults, run(faults)):
        assert not result['ok'], (scenario, result)


def test_missing_findmnt_preserves_file_metadata_geometry_and_configuration(inspection_native):
    target, run = inspection_native
    (target / 'usr/bin/findmnt').unlink()
    assert not run([{'geometry': 'ftype=0'}])[0]['ok']
    data = target / 'srv/monitoring/etcd'
    data.chmod(0o700)
    assert not run()[0]['ok']
    data.chmod(0o755)
    parent = target / 'var/lib/pki'
    parent.chmod(0o700)
    assert not run()[0]['ok']
    parent.chmod(0o755)
    (target / 'etc/containers/storage.conf').write_text('[storage]\nrunroot="/elsewhere"\n')
    assert not run()[0]['ok']


def test_missing_firewalld_package_does_not_skip_available_native_checks(inspection_native):
    _, run = inspection_native
    scenarios = [{'missing_packages': ['podman', 'firewalld'], **fault} for fault in (
        {}, {'address': '192.0.2.99'}, {'mount_source': '/dev/mapper/wrong'}, {'geometry': 'ftype=0'})]
    good, *bad = run(scenarios)
    assert good['ok'] and good['report']['custody'] == 'not_assessed'
    assert all(not result['ok'] for result in bad)


def test_declared_policy_is_validated_without_dnf_and_never_disclosed(inspection_native):
    _, run = inspection_native
    policy = {'baseos': dict(baseurl=['https://private-source.invalid/baseos'], gpgcheck=True,
        gpgkey=['file:///etc/pki/rpm-gpg/PRIVATE-KEY'], metalink=None, mirrorlist=None, repo_gpgcheck=False)}
    good, bad = run([{'inputs': {'policy': policy, 'policy_enabled': True}},
        {'inputs': {'policy': {'baseos': {**policy['baseos'], 'baseurl': ['https://user:SECRET@private.invalid']}}}}])
    assert good['ok'] and good['report']['source_policy'] == 'declared'
    assert good['report']['source_declared_repository_ids'] == ['baseos']
    assert 'private-source' not in json.dumps(good['report']) and 'PRIVATE-KEY' not in json.dumps(good['report'])
    assert good['report']['host_preparation_authorized'] is False
    assert not bad['ok']


def test_native_main_suppresses_raw_error_and_unexpected_input(repo_root, capsys):
    native = {'__name__': '_inspection_main_test'}
    exec(compile((repo_root / HELPER).read_text(), HELPER, 'exec'), native)
    native['sys'] = SimpleNamespace(stdin=SimpleNamespace(buffer=io.BytesIO(b'{"PRIVATE_NATIVE": "secret"}')),
                                  stderr=io.StringIO())
    assert native['main']() == 1
    assert capsys.readouterr().out == ''
    assert native['sys'].stderr.getvalue() == 'Monitoring etcd prerequisite inspection rejected unsafe or unobservable state\n'
