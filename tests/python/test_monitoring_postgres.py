from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil

import pytest
import yaml


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def guard(repo_root):
    return load(repo_root / 'roles/monitoring_postgres/files/preflight.py', 'pg_guard')


@pytest.fixture
def target_io(repo_root):
    return load(repo_root / 'tests/fixtures/monitoring-postgres/target_io.py', 'pg_io')


@pytest.fixture
def cohort():
    members = [dict(name=f'monitoring-{i}', address=f'192.0.2.{i}', dns=f'monitoring-{i}.example.invalid')
               for i in range(1, 4)]
    return [dict(enabled=True, members=members, node=node, scope='monitoring', port=15432,
                 service_dns='postgres.monitoring.example.invalid',
                 rest_port=8008, client_cidrs=['198.51.100.0/24'], pki={
                     purpose: dict(ca_file=f'/etc/monitoring/pki/{node["name"]}/{purpose}/ca.crt',
                                   ca_sha256=hashlib.sha256(('fixture-ca-' + purpose).encode()).hexdigest(),
                                   cert_file=f'/etc/monitoring/pki/{node["name"]}/{purpose}/tls.crt',
                                   key_file=f'/etc/monitoring/pki/{node["name"]}/{purpose}/tls.key',
                                   **({} if purpose == 'server' else {
                                       'subject_dn': f'CN={node["name"]}.{purpose},OU=Telemetry,O=Example,C=US'}))
                     for purpose in ('server', 'peer', 'etcd')}) for node in members]


def payload_for(cohort):
    return dict(local=cohort[0], cohort=cohort, config='candidate config\n', quadlet='candidate Quadlet\n')


def test_input_matrix_through_real_validator(guard, cohort):
    guard.validate_contract(cohort[0], cohort)
    for port in (1024, 5433, 15432, 65535):
        candidate = deepcopy(cohort)
        for item in candidate:
            item['port'] = port
        guard.validate_contract(candidate[0], candidate)
    for field, values in {
        'port': (None, True, '15432', -1, 0, 443, 1023, 2379, 2380, 5432, 8008, 65536),
        'rest_port': (None, True, '8008', 0, 1023, 2379, 2380, 5432, 15432, 65536),
        'service_dns': (None, True, 123, [], {}, '', 'postgres', 'POSTGRES.example.invalid',
                        '*.example.invalid', 'postgres.example.invalid.', 'postgres..invalid',
                        'postgres.example.invalid\n', 'a' * 64 + '.invalid',
                        '.'.join(['a' * 63] * 4), cohort[0]['node']['dns']),
    }.items():
        for value in values:
            candidate = deepcopy(cohort)
            for item in candidate:
                item[field] = value
            with pytest.raises((ValueError, TypeError)):
                guard.validate_contract(candidate[0], candidate)
    mutations = [
        lambda c: c[2].update(enabled=False),
        lambda c: c[2].update(enabled='true'),
        lambda c: c[2].update(scope='other'),
        lambda c: c[2].update(port=True),
        lambda c: c[2].update(port=5433),
        lambda c: c[2].update(service_dns='other.example.invalid'),
        lambda c: c[2].update(rest_port=0),
        lambda c: c[2].update(rest_port=5432),
        lambda c: c[2].update(rest_port='8008'),
        lambda c: c[2].update(client_cidrs=[]),
        lambda c: c[2].update(client_cidrs=['0.0.0.0/0']),
        lambda c: c[2].update(client_cidrs=['192.0.2.1/24']),
        lambda c: c[2].update(client_cidrs=['192.0.2.0/24\nlocal all all trust']),
        lambda c: c[2].update(node=c[1]['node']),
        lambda c: c[2].update(members=c[2]['members'][:2]),
        lambda c: c[2]['members'][2].update(address='0.0.0.0'),
        lambda c: c[2]['members'][2].update(address='192.0.2.999'),
        lambda c: c[2]['members'][2].update(address=3221225987),
        lambda c: c[2]['members'][2].update(dns='UPPER.invalid'),
        lambda c: c[2]['pki']['server'].update(ca_sha256='0' * 64),
        lambda c: c[2]['pki']['server'].update(key_file='/etc/current/key.pem'),
        lambda c: c[2]['pki']['server'].update(key_file='/etc/key.pem\nExec=bad'),
        lambda c: c[2]['pki']['server'].update(key_file='/etc/../key.pem'),
        lambda c: c[2]['pki']['server'].update(key_file='/etc/monitoring/postgres/key.pem'),
        lambda c: c[2]['pki']['server'].update(extra='unreviewed'),
        lambda c: c[2]['pki']['server'].update(subject_dn=c[2]['pki']['peer']['subject_dn']),
        lambda c: c[2]['pki']['peer'].pop('subject_dn'),
        lambda c: c[2]['pki']['peer'].update(subject_dn=c[0]['pki']['peer']['subject_dn']),
        lambda c: c[2]['pki']['etcd'].update(subject_dn=c[0]['pki']['peer']['subject_dn']),
    ]
    for mutate in mutations:
        candidate = deepcopy(cohort)
        mutate(candidate)
        with pytest.raises((ValueError, TypeError)):
            guard.validate_contract(candidate[0], candidate)
    for purpose in ('peer', 'etcd'):
        for value in (None, True, 17, [], {}, '', 'CN=only',
                      'CN=a,OU=b,O=c,C=us', 'CN=a,OU=b,O=c,C=USA',
                      'CN=a,OU=b,O=c,C=US\n', 'CN=a,OU=b,O=c,C=US,OU=extra',
                      'CN=a+OU=b,O=c,C=US', 'CN=a\\,b,OU=c,O=d,C=US',
                      'CN=a b,OU=c,O=d,C=US', 'CN=' + 'a' * 65 + ',OU=b,O=c,C=US'):
            candidate = deepcopy(cohort)
            candidate[2]['pki'][purpose]['subject_dn'] = value
            with pytest.raises(guard.Rejected, match='client-subject'):
                guard.validate_contract(candidate[0], candidate)
    # Reviewed reuse across purposes on one host remains possible, but the
    # same identity cannot represent different hosts, even across purposes.
    for item in cohort:
        item['pki']['etcd']['subject_dn'] = item['pki']['peer']['subject_dn']
    guard.validate_contract(cohort[0], cohort)


def test_target_preflight_matrix(guard, target_io, cohort, tmp_path):
    payload = payload_for(cohort)
    scenarios = ['', 'data', 'wal', 'same-device', 'unmounted', 'foreign-config', 'foreign-unit',
                 'dropin', 'credential-extra', 'credential-blank', 'credential-mode', 'key-mode',
                 'hardlink', 'symlink', 'ancestor', 'active', 'enabled', 'unknown', 'generated', 'image',
                 'container', 'container-foreign', 'process', 'eku', 'san', 'service-san', 'subject', 'key-match', 'chain',
                 'nonlocal-address', 'invalid-address-observation', 'address-command-failed']
    for index, scenario in enumerate(scenarios):
        root = tmp_path / str(index)
        target = target_io.TargetIO(root, guard, payload, scenario=scenario)
        with target:
            if scenario:
                with pytest.raises(guard.Rejected, match='nonlocal-address' if scenario == 'nonlocal-address' else None):
                    guard.preflight(payload)
            else:
                guard.preflight(payload)
        assert not any('run' in argv or 'start' in argv or 'stop' in argv or 'pull' in argv
                       for argv in target.calls)
        assert not (root / 'etc/monitoring/postgres/patroni.yml').exists()


def test_exact_replay_and_drift(guard, target_io, cohort, tmp_path):
    payload = payload_for(cohort)
    files = {str(guard.CONFIG): payload['config'], str(guard.QUADLET): payload['quadlet']}
    target = target_io.TargetIO(tmp_path / 'good', guard, payload, files=files)
    with target:
        guard.preflight(payload)
    for path in files:
        bad = dict(files)
        bad[path] += '# foreign\n'
        target = target_io.TargetIO(tmp_path / Path(path).name, guard, payload, files=bad)
        with target, pytest.raises(guard.Rejected, match='foreign-artifact'):
            guard.preflight(payload)


def test_candidate_size_rejects_before_publication(guard, target_io, cohort, tmp_path):
    payload = payload_for(cohort)
    target = target_io.TargetIO(tmp_path, guard, payload)
    with target:
        for field in ('config', 'quadlet'):
            for value in ('', 'x' * 131073, '\u00e9' * 65537, None):
                candidate = {**payload, field: value}
                with pytest.raises(guard.Rejected, match='candidate-size'):
                    guard.preflight(candidate)
        guard.artifacts('x' * 131072, payload['quadlet'])
    assert not (tmp_path / 'etc/monitoring/postgres/patroni.yml').exists()
    assert not (tmp_path / 'etc/containers/systemd/monitoring-postgres.container').exists()


@pytest.fixture
def staged_play(repo_root, tmp_path, cohort, command_runner):
    """Copy shipped source, replacing only command/copy I/O with action spies."""
    root = tmp_path / 'roles'
    role = root / 'monitoring_postgres'
    shutil.copytree(repo_root / 'roles/monitoring_postgres', role)
    stage = role / 'tasks/stage.yml'
    tasks = yaml.safe_load(stage.read_text())
    for task in tasks:
        for builtin, spy in (('command', 'pgstage_probe'), ('copy', 'pgstage_copy')):
            key = 'ansible.builtin.' + builtin
            if key in task:
                task[spy] = task.pop(key)
    stage.write_text(yaml.safe_dump(tasks, sort_keys=False))
    # Ansible resolves roles beside the playbook before configured search paths.
    play = tmp_path / 'monitoring-postgres.yml'
    shutil.copyfile(repo_root / 'playbooks/monitoring-postgres.yml', play)
    state = tmp_path / 'state'
    state.mkdir()
    fixture = repo_root / 'tests/fixtures/monitoring-postgres'
    env = dict(ANSIBLE_ROLES_PATH=str(root), ANSIBLE_ACTION_PLUGINS=str(fixture / 'action_plugins'),
               PGSTAGE_STATE=str(state), PGSTAGE_IO=str(fixture / 'target_io.py'))

    def run(*, check=False, limit='monitoring', failure='', invalid=False):
        hosts = {}
        for item in cohort:
            node = item['node']
            variables: dict = dict(ansible_connection='local', monitoring_postgres_enabled=True,
                              monitoring_postgres_scope=item['scope'], monitoring_postgres_port=item['port'],
                              monitoring_postgres_dns=item['service_dns'],
                             monitoring_postgres_rest_port=item['rest_port'],
                             monitoring_postgres_client_cidrs=item['client_cidrs'],
                             monitoring_postgres_pki=item['pki'], monitoring_etcd_cluster_members=item['members'],
                             monitoring_etcd_node_name=node['name'], monitoring_etcd_node_address=node['address'],
                             monitoring_etcd_node_dns=node['dns'])
            if node['name'] == 'monitoring-3':
                variables['pgstage_failure'] = failure
                if invalid:
                    variables['monitoring_postgres_rest_port'] = 0
            hosts[node['name']] = variables
        inventory = tmp_path / 'inventory.yml'
        inventory.write_text(yaml.safe_dump({'all': {
            'hosts': {'unrelated': {'ansible_connection': 'local'}},
            'children': {'monitoring': {'hosts': hosts}},
        }}))
        return command_runner.run(['ansible-playbook', '-i', str(inventory), str(play),
                                   *(('--check', '--diff') if check else ()),
                                   *(('--limit', limit) if limit else ())], environment=env, timeout=45)

    return run, state, play, env


def test_real_ansible_stage_check_replay_and_renderer(staged_play, repo_root, target_io):
    run, state, _, _ = staged_play
    run(check=True).assert_success()
    assert not list(state.glob('*.json'))
    result = run().assert_success()
    assert len(list(state.glob('*.json'))) == 3
    lock = json.loads((repo_root / 'tests/fixtures/monitoring-artifacts/postgres-patroni.json').read_text())
    for path in state.glob('*.json'):
        files = json.loads(path.read_text())
        text = files['/etc/monitoring/postgres/patroni.yml']
        config = yaml.safe_load(text)
        unit = files['/etc/containers/systemd/monitoring-postgres.container']
        assert lock['image']['immutable_reference'] in unit
        for required in ('Network=host', 'ReadOnly=true', 'User=26:26', 'NoNewPrivileges=true',
                         'DropCapability=all', 'ShmSize=128m', 'Pull=never'):
            assert required in unit
        assert '[Install]' not in unit and 'Exec=' not in unit and ':Z' not in unit
        assert unit.count('Tmpfs=') == 4
        assert 'EnvironmentFile=/etc/monitoring/postgres/credentials.env' in unit
        assert not any(value in text + unit + result.stdout + result.stderr for value in target_io.PASSWORDS)
        assert 'password:' not in text and '_FILE' not in unit
        dcs = config['bootstrap']['dcs']
        assert {k: dcs[k] for k in ('loop_wait', 'retry_timeout', 'ttl', 'synchronous_node_count')} == {
            'loop_wait': 5, 'retry_timeout': 5, 'ttl': 20, 'synchronous_node_count': 1}
        assert dcs['synchronous_mode'] == 'quorum'
        assert all(dcs[k] is True for k in ('synchronous_mode_strict', 'check_timeline', 'failsafe_mode'))
        assert dcs['postgresql'] == dict(use_pg_rewind=True, use_slots=True, parameters={
            k: 'on' for k in ('synchronous_commit', 'fsync', 'full_page_writes', 'wal_log_hints')})
        assert config['bootstrap']['initdb'] == [{'encoding': 'UTF8'}, {'locale-provider': 'builtin'},
                                               {'builtin-locale': 'C.UTF-8'}, 'data-checksums',
                                               {'waldir': '/var/lib/pgsql/18/wal'}]
        assert config['postgresql']['data_dir'] == '/var/lib/pgsql/18/data'
        assert config['postgresql']['bin_dir'] == '/usr/pgsql-18/bin'
        assert config['postgresql']['pgpass'] == '/run/postgresql/pgpass'
        node = path.stem
        assert config['postgresql']['listen'] == f'192.0.2.{node[-1]}:15432'
        assert config['postgresql']['connect_address'] == f'{node}.example.invalid:15432'
        assert config['restapi']['verify_client'] == 'required'
        assert config['ctl']['insecure'] is False
        assert config['etcd3']['protocol'] == 'https'
        assert config['etcd3']['hosts'] == [f'monitoring-{i}.example.invalid:2379' for i in (1, 2, 3)]
        for kind in ('replication', 'rewind'):
            assert config['postgresql']['authentication'][kind]['sslmode'] == 'verify-full'
        hba = config['postgresql']['pg_hba']
        assert sum('hostssl replication replicator ' in line for line in hba) == 3
        assert all('0.0.0.0/0' not in line or line.endswith(' reject') for line in hba)
        assert 'hostssl all all 198.51.100.0/24 scram-sha-256 clientcert=verify-ca' in hba
    for check in (False, True):
        replay = run(check=check).assert_success()
        assert len(re.findall(r'monitoring-[123]\s+: ok=\d+\s+changed=0', replay.stdout)) == 3
    for path in state.glob('*.probe'):
        assert not any('run' in argv or 'start' in argv or 'stop' in argv or 'pull' in argv
                       for argv in json.loads(path.read_text()))


@pytest.mark.parametrize('failure', ['data', 'active', 'chain', 'service-san', 'subject', 'credential-extra', 'foreign-unit', 'nonlocal-address'])
@pytest.mark.parametrize('check', [False, True])
def test_later_node_failure_prevents_every_write(staged_play, failure, check, target_io):
    run, state, _, _ = staged_play
    result = run(failure=failure, check=check).assert_failure()
    assert 'PostgreSQL stopped-stage preflight failed' in result.stdout
    assert not list(state.glob('*.json'))
    assert len(list(state.glob('*.probe'))) == 3
    if failure == 'nonlocal-address':
        assert (state / 'monitoring-3.reason').read_text() == 'nonlocal-address'
    assert not any(value in result.stdout + result.stderr for value in target_io.PASSWORDS)


@pytest.mark.parametrize('limit', ['monitoring,unrelated', 'monitoring,unrelated,localhost', None, 'unrelated'])
@pytest.mark.parametrize('check', [False, True])
def test_extra_inventory_selection_rejected_before_preflight(staged_play, limit, check):
    run, state, _, _ = staged_play
    result = run(limit=limit, check=check).assert_failure()
    assert 'PostgreSQL staging requires all three monitoring hosts' in result.stdout
    assert not list(state.glob('*.probe'))
    assert not list(state.glob('*.json'))


def test_malformed_later_host_and_partial_limit(staged_play):
    run, state, _, _ = staged_play
    run(invalid=True).assert_failure()
    assert not list(state.glob('*.json'))
    run(limit='monitoring-1').assert_failure()
    assert not list(state.glob('*.json'))


def test_disabled_role_is_inert(repo_root, tmp_path, command_runner):
    defaults = yaml.safe_load((repo_root / 'roles/monitoring_postgres/defaults/main.yml').read_text())
    assert defaults['monitoring_postgres_enabled'] is False
    assert defaults['monitoring_postgres_port'] == 0
    assert defaults['monitoring_postgres_dns'] == ''
    assert defaults['monitoring_postgres_rest_port'] == 0
    assert defaults['monitoring_postgres_client_cidrs'] == []
    assert defaults['monitoring_postgres_pki'] == {}
    play = tmp_path / 'disabled.yml'
    play.write_text(yaml.safe_dump([dict(hosts='localhost', gather_facts=False, roles=['monitoring_postgres'])]))
    for check in (False, True):
        result = command_runner.run(['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(play),
                                     *(('--check',) if check else ())], timeout=20).assert_success()
        assert 'changed=0' in result.stdout
    role = repo_root / 'roles/monitoring_postgres'
    assert not (role / 'handlers').exists()
    assert yaml.safe_load((role / 'meta/main.yml').read_text())['dependencies'] == []


def test_real_openssl_chain_purpose_san_key_and_pin(guard, target_io, cohort, tmp_path, command_runner):
    payload = payload_for(cohort)
    target = target_io.TargetIO(tmp_path / 'target', guard, payload, real_tls=True)
    node = cohort[0]['node']['dns']
    for purpose, binding in cohort[0]['pki'].items():
        ca = target.disk(binding['ca_file'])
        cert = target.disk(binding['cert_file'])
        key = target.disk(binding['key_file'])
        cakey = tmp_path / (purpose + '-ca.key')
        csr = tmp_path / (purpose + '.csr')
        ext = tmp_path / (purpose + '.ext')
        ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                       + f'extendedKeyUsage={"serverAuth" if purpose == "server" else "clientAuth"}\n'
                       + (f'subjectAltName=DNS:{node},DNS:{cohort[0]["service_dns"]}\n' if purpose == 'server' else '')
                       + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        subject = f'/CN={node}' if purpose == 'server' else '/' + '/'.join(reversed(binding['subject_dn'].split(',')))
        command_runner.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384',
                            '-nodes', '-days', '3', '-subj', f'/CN={purpose}-CA',
                            '-addext', 'basicConstraints=critical,CA:TRUE',
                            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                            '-keyout', str(cakey), '-out', str(ca)]).assert_success()
        command_runner.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384',
                            '-sha384', '-nodes', '-subj', subject, '-keyout', str(key), '-out', str(csr)]).assert_success()
        command_runner.run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca), '-CAkey', str(cakey),
                            '-sha384', '-set_serial', '100', '-days', '3', '-extfile', str(ext), '-out', str(cert)]).assert_success()
        key.chmod(0o640)
        binding['ca_sha256'] = hashlib.sha256(ca.read_bytes()).hexdigest()
        if purpose != 'server':
            observed = command_runner.run(['openssl', 'x509', '-in', str(cert), '-noout', '-text']).assert_success()
            assert 'Subject Alternative Name' not in observed.stdout
    with target:
        guard.tls(cohort[0])
    server_checks = [argv[argv.index('-verify_hostname') + 1] for argv in target.calls
                     if '-verify_hostname' in argv]
    assert server_checks == [node, cohort[0]['service_dns']]
    for argv in target.calls:
        if argv[0] == '/usr/bin/openssl' and any('/peer/' in arg or '/etcd/' in arg for arg in argv):
            assert '-verify_hostname' not in argv and 'subjectAltName' not in argv
    original = deepcopy(cohort[0])
    for kind in ('pin', 'san', 'service-san', 'purpose', 'key', 'chain'):
        candidate = deepcopy(original)
        if kind == 'pin':
            candidate['pki']['server']['ca_sha256'] = '0' * 64
        elif kind == 'san':
            candidate['node']['dns'] = 'wrong.example.invalid'
        elif kind == 'service-san':
            candidate['service_dns'] = 'wrong.example.invalid'
        elif kind == 'purpose':
            candidate['pki']['server'] = candidate['pki']['peer']
        elif kind == 'key':
            candidate['pki']['server']['key_file'] = candidate['pki']['peer']['key_file']
        else:
            candidate['pki']['server']['ca_file'] = candidate['pki']['peer']['ca_file']
            candidate['pki']['server']['ca_sha256'] = candidate['pki']['peer']['ca_sha256']
        with target, pytest.raises(guard.Rejected):
            guard.tls(candidate)
    for purpose in ('peer', 'etcd'):
        candidate = deepcopy(original)
        candidate['pki'][purpose]['subject_dn'] = candidate['pki'][purpose]['subject_dn'].replace('OU=Telemetry', 'OU=Other')
        with target, pytest.raises(guard.Rejected, match='client-subject'):
            guard.tls(candidate)
    # OpenSSL will decrypt an empty-password PKCS#8 key with the old passin
    # argument. The guard must reject the encrypted PEM before that happens.
    binding = original['pki']['peer']
    key = target.disk(binding['key_file'])
    cleartext = key.read_bytes()
    for kind in ('pkcs8-empty', 'pkcs8', 'traditional'):
        encrypted = tmp_path / (kind + '.pem')
        passphrase = 'pass:' if kind == 'pkcs8-empty' else 'pass:synthetic-test-only'
        argv = ['openssl', 'ec', '-aes256'] if kind == 'traditional' else ['openssl', 'pkcs8', '-topk8', '-v2', 'aes-256-cbc']
        command_runner.run([*argv, '-in', str(key), '-out', str(encrypted), '-passout', passphrase]).assert_success()
        assert b'ENCRYPTED' in encrypted.read_bytes()
        command_runner.run(['openssl', 'pkey', '-in', str(encrypted), '-passin', passphrase, '-noout']).assert_success()
        key.write_bytes(encrypted.read_bytes())
        try:
            with target, pytest.raises(guard.Rejected, match='unencrypted-key'):
                guard.tls(original)
        finally:
            key.write_bytes(cleartext)
