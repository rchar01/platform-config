"""Render credential units and exercise public cache publication under their limits."""

from __future__ import annotations

import configparser
import json
import os
from pathlib import Path
import stat
import sys

from ansible.plugins.filter.core import FilterModule
import jinja2
import pytest
import yaml


@pytest.fixture
def service_unit(repo_root):
    role = repo_root / 'roles/k8s_bastion_access'
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    templates = jinja2.Environment(loader=jinja2.FileSystemLoader(role / 'templates'),
                                   undefined=jinja2.StrictUndefined, trim_blocks=True)
    templates.filters.update(FilterModule().filters())

    def render(name, *, native=False):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.optionxform = str
        unit.read_string(templates.get_template(name + '.service.j2').render(defaults | {
            'k8s_bastion_enable_automatic_user_bootstrap': native,
            'k8s_bastion_enable_issuer_convergence': native,
        }))
        return unit['Service']

    return render


@pytest.mark.parametrize('native', [False, True])
def test_credential_units_render_private_umask_and_zero_core_limit(service_unit, native):
    for name in ('bastion-bootstrapd', 'bastion-cert-renew', 'bastion-cluster-status'):
        service = service_unit(name, native=native)
        assert service['UMask'] == '0077'
        assert service['LimitCORE'] == '0'


# Only Kubernetes I/O and jq serialization/selection are doubled. The shipped
# probe, install, mktemp, chmod and atomic mv execute against disposable files.
CLI = r'''
import json, os, resource, stat, sys
from pathlib import Path
args = sys.argv[1:]
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
if Path(sys.argv[0]).name == 'kubectl':
    config = os.environ['FIXTURE_ADMIN']
    if args == ['config', 'view', '--raw', '--kubeconfig', config, '-o', 'json']:
        print(Path(config).read_text())
    elif args == ['--kubeconfig=' + config, 'get', '--raw=/readyz']:
        sys.exit(1 if os.environ['FIXTURE_HEALTH'] == 'DOWN' else 0)
    else:
        assert args == ['--kubeconfig=' + config, 'get', 'nodes', '--no-headers']
        print('node-a Ready')
        print('node-b NotReady' if os.environ['FIXTURE_HEALTH'] == 'DEGRADED' else 'node-b Ready')
else:
    assert Path(sys.argv[0]).name == 'jq'
    if args[0] == '-n':
        assert stat.S_IMODE(os.fstat(1).st_mode) == 0o600
        values = {}
        for index in range(1, len(args) - 1, 3):
            flag, name, value = args[index:index + 3]
            assert flag in ('--arg', '--argjson')
            values[name] = json.loads(value) if flag == '--argjson' else value
        print(json.dumps(values))
    else:
        value = json.load(sys.stdin)
        if args == ['-r', '.["current-context"] // ""']:
            print(value['current-context'])
        elif args[:3] == ['-r', '--arg', 'ctx']:
            print(next(c['context']['cluster'] for c in value['contexts'] if c['name'] == args[3]))
        else:
            assert args[:3] == ['-r', '--arg', 'cluster']
            print(next(c['cluster']['server'] for c in value['clusters'] if c['name'] == args[3]))
'''


@pytest.mark.parametrize('health', ['OK', 'DEGRADED', 'DOWN', 'missing-admin'])
def test_status_cache_stays_public_and_atomic_with_private_umask(
    tmp_path, repo_root, namespace_root_runner, service_unit, health,
):
    service = service_unit('bastion-cluster-status')
    probe = repo_root / 'vendor/platform-k8s-bastion/runtime/sbin/bastion-cluster-probe'
    assert Path(service['ExecStart']).name == probe.name
    admin = tmp_path / 'admin.kubeconfig'
    if health != 'missing-admin':
        admin.write_text(json.dumps({
            'current-context': 'fixture',
            'contexts': [{'name': 'fixture', 'context': {'cluster': 'fixture'}}],
            'clusters': [{'name': 'fixture', 'cluster': {'server': 'https://api.example.invalid'}}],
            'users': [{'name': 'fixture', 'user': {'token': 'fixture-private-token'}}],
        }))
        admin.chmod(0o600)
    for name in ('kubectl', 'jq'):
        path = tmp_path / name
        path.write_text(f'#!{sys.executable}\n' + CLI)
        path.chmod(0o755)
    cache = tmp_path / 'public' / 'status.json'

    def run():
        namespace_root_runner.run([
            'bash', '-euc', 'umask "$1"; ulimit -c "$2"; exec "$3" --kubeconfig "$4" --output "$5"',
            'fixture', service['UMask'], service['LimitCORE'], probe, admin, cache,
        ], environment={
            'PATH': f"{tmp_path}:{namespace_root_runner.command_runner.environment['PATH']}",
            'FIXTURE_ADMIN': str(admin), 'FIXTURE_HEALTH': health,
        }).assert_success()
        assert stat.S_IMODE(cache.parent.stat().st_mode) == 0o755
        assert stat.S_IMODE(cache.stat().st_mode) == 0o644
        assert list(cache.parent.iterdir()) == [cache]
        assert 'fixture-private-token' not in cache.read_text()
        status = json.loads(cache.read_text())
        assert status['health'] == ('DOWN' if health == 'missing-admin' else health)
        assert status['total_nodes'] == (2 if health in ('OK', 'DEGRADED') else 0)
        assert status['ready_nodes'] == {'OK': 2, 'DEGRADED': 1}.get(health, 0)

    run()  # Fresh output directory and cache.
    with cache.open('rb') as prior:
        before = prior.read()
        cache.chmod(0o600)
        run()  # Replacement must restore explicit public permissions too.
        assert os.fstat(prior.fileno()).st_ino != cache.stat().st_ino
        prior.seek(0)
        assert prior.read() == before
