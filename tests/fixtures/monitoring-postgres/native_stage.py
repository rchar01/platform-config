"""One disposable native stage check; no role convergence or daemon construction."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import threading


def execute(argv, **kwargs):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=40, **kwargs)
    if result.returncode:
        print(result.stdout + result.stderr, file=sys.stderr)
    result.check_returncode()
    return result


def render():
    import yaml

    src, work = Path('/src'), Path('/work')
    (work / 'ansible.cfg').write_text('[defaults]\nretry_files_enabled = False\n')
    role = src / 'roles/monitoring_postgres'
    lock = json.loads((src / 'tests/fixtures/monitoring-artifacts/postgres-patroni.json').read_text())
    image = json.loads((work / 'image.json').read_text())[0]
    assert image['Digest'] == lock['image']['digest']
    assert lock['image']['immutable_reference'] in image['RepoDigests']
    assert image['Os'] + '/' + image['Architecture'] == lock['image']['platform']
    for actual, expected in [('User', 'configured_user'), ('Entrypoint', 'entrypoint'), ('Cmd', 'command')]:
        assert image['Config'][actual] == lock['image'][expected]
    variables = yaml.safe_load((role / 'defaults/main.yml').read_text())
    members = [dict(name=f'monitoring-{i}', address=f'192.0.2.{i}',
                    dns=f'monitoring-{i}.example.invalid') for i in (1, 2, 3)]
    variables.update(monitoring_postgres_enabled=True, monitoring_postgres_scope='monitoring',
                     monitoring_postgres_port=15432, monitoring_postgres_dns='postgres.monitoring.example.invalid',
                     monitoring_postgres_rest_port=8008, monitoring_postgres_client_cidrs=['198.51.100.0/24'],
                     monitoring_etcd_cluster_members=members,
                     **{'monitoring_etcd_node_' + k: v for k, v in members[0].items()})
    root = work / 'input'
    root.mkdir(mode=0o755)
    for relative in ('units', 'etc/monitoring/postgres', 'srv/monitoring/postgresql/data',
                     'srv/monitoring/postgresql/wal'):
        (root / relative).mkdir(parents=True, mode=0o755)
    # Synthetic material only. The parser/request check is not PKI qualification.
    for purpose in ('server', 'peer', 'etcd'):
        base = f'/etc/monitoring/pki/monitoring-1/{purpose}'
        directory = root / base.lstrip('/')
        directory.mkdir(parents=True)
        execute(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
                 '-nodes', '-days', '2', '-subj', f'/C=US/O=Example/OU=Telemetry/CN=monitoring-1.{purpose}',
                 '-keyout', str(directory / 'tls.key'), '-out', str(directory / 'tls.crt')])
        (directory / 'ca.crt').write_bytes((directory / 'tls.crt').read_bytes())
        variables['monitoring_postgres_pki'][purpose] = dict(
            ca_file=base + '/ca.crt', cert_file=base + '/tls.crt', key_file=base + '/tls.key',
            ca_sha256=hashlib.sha256((directory / 'ca.crt').read_bytes()).hexdigest(),
            **({} if purpose == 'server' else {
                'subject_dn': f'CN=monitoring-1.{purpose},OU=Telemetry,O=Example,C=US'}))
    (root / 'variables.json').write_text(json.dumps(variables, indent=2) + '\n')
    (root / 'lock.json').write_text(json.dumps(lock))
    credentials = root / 'etc/monitoring/postgres/credentials.env'
    credentials.write_text(''.join(f'PATRONI_{kind}_PASSWORD={os.urandom(24).hex()}\n'
                                  for kind in ('SUPERUSER', 'REPLICATION', 'REWIND')))
    tasks = [dict(name='Render shipped ' + template, **{'ansible.builtin.template': dict(
        src=str(role / 'templates' / template), dest=str(root / dest), mode='0644')})
        for template, dest in [('patroni.yml.j2', 'etc/monitoring/postgres/patroni.yml'),
                               ('monitoring-postgres.container.j2', 'units/monitoring-postgres.container')]]
    play = work / 'render.yml'
    play.write_text(yaml.safe_dump([dict(hosts='localhost', gather_facts=False,
                                       vars_files=[str(root / 'variables.json')], tasks=tasks)]))
    result = execute(['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(play)])
    (work / 'render.log').write_text(result.stdout + result.stderr)
    # Readable to the native UID only inside the host's owner-only WORK parent.
    for path in root.rglob('*'):
        path.chmod(0o755 if path.is_dir() else 0o644)
    credentials.chmod(0o600)


def scratch():
    # These are container-private tmpfs mounts, never database or host files.
    assert os.getuid() == os.getgid() == 26
    for directory in ('/run/postgresql', '/tmp', '/var/tmp', '/var/spool/pgbackrest'):
        path = Path(directory) / 'stage-native-write-probe'
        with path.open('x') as stream:
            stream.write('temporary runtime probe\n')
        path.unlink()
    print('Exact runtime tmpfs mounts are writable by UID:GID 26:26')


def native():
    import inspect
    import yaml
    from patroni.config import Config
    from patroni.request import PatroniRequest
    from patroni.validator import Schema, schema
    from patroni.__main__ import Patroni
    from patroni.version import __version__

    assert os.getuid() == os.getgid() == 26
    lock = json.loads(Path('/fixture/lock.json').read_text())
    assert __version__ == lock['components']['patroni']
    print(f'Runtime UID:GID=26:26; Patroni {__version__}', flush=True)
    for argv, version in [(['/usr/pgsql-18/bin/postgres', '--version'], lock['components']['postgresql']),
                          (['pgbackrest', 'version'], lock['components']['pgbackrest'])]:
        output = execute(argv).stdout.strip()
        assert version in output.split(), output
        print(output, flush=True)
    for path in ('/', '/var/lib/pgsql/18/data', '/var/lib/pgsql/18/wal', '/etc/patroni/patroni.yml'):
        assert os.statvfs(path).f_flag & os.ST_RDONLY, path
    candidate = '/etc/patroni/patroni.yml'
    raw = yaml.safe_load(Path(candidate).read_text())
    config = Config(candidate)  # Default parser, no daemon/Postgresql construction.
    assert config.local_configuration['bootstrap'] == raw['bootstrap']
    assert raw['bootstrap']['dcs']['synchronous_mode'] == 'quorum'
    assert raw['bootstrap']['dcs']['synchronous_mode_strict'] is True
    for section in ('restapi', 'ctl', 'etcd3'):
        assert config[section] == raw[section]
    assert config['restapi']['verify_client'] == 'required'
    assert config['ctl']['insecure'] is False
    assert config['etcd3']['protocol'] == 'https'
    for kind in ('replication', 'rewind'):
        for key, value in raw['postgresql']['authentication'][kind].items():
            assert config['postgresql']['authentication'][kind][key] == value
        assert config['postgresql']['authentication'][kind]['sslmode'] == 'verify-full'
    print('Config parser: quorum, strict mode, mTLS and verify-full preserved', flush=True)

    # Extract the actual shipped schema node rather than duplicating its boolean rule.
    bootstrap = next(v for k, v in schema.validator.items() if getattr(k, 'name', k) == 'bootstrap')
    quorum = next(v for k, v in bootstrap['dcs'].items() if getattr(k, 'name', k) == 'synchronous_mode')
    errors = Schema(quorum)(raw['bootstrap']['dcs']['synchronous_mode'])
    assert quorum is bool and len(errors) == 1 and 'is not a boolean' in errors[0], errors
    assert Schema(quorum)(True) == []  # In-memory diagnostic control only.
    print('Published quorum schema BLOCKER: ' + errors[0], flush=True)
    assert 'self.request = PatroniRequest(self.config, True)' in inspect.getsource(Patroni.__init__)
    peer = PatroniRequest(config, True)._pool.connection_pool_kw
    ctl = PatroniRequest(config)._pool.connection_pool_kw
    assert peer['cert_reqs'] == ctl['cert_reqs'] == 'CERT_REQUIRED'
    assert peer['assert_hostname'] is False and ctl.get('assert_hostname') is not False
    assert peer['cert_file'] == raw['ctl']['certfile'] and peer['ca_certs'] == raw['ctl']['cacert']
    print('Peer REST TLS BLOCKER: ctl.insecure=false, daemon assert_hostname=False, CERT_REQUIRED; no HTTP call',
          flush=True)

    # A TCP acceptor, not etcd: isolated loopback only, no TLS/HTTP or DCS claims.
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 2379))
        listener.listen()
        def accept():
            while True:
                try:
                    connection, _ = listener.accept()
                    connection.close()
                except OSError:
                    return
        threading.Thread(target=accept, daemon=True).start()
        result = subprocess.run(['/usr/bin/validate-config', candidate], text=True,
                                capture_output=True, timeout=30)
    output = (result.stdout + result.stderr).strip()
    print(f'Full /usr/bin/validate-config rc={result.returncode}:\n{output}', flush=True)
    assert result.returncode == 1, output
    assert output == 'bootstrap.dcs.synchronous_mode quorum is not a boolean', output
    # The full helper above was unmodified; only its extracted boolean rule had a control.
    assert raw['bootstrap']['dcs']['synchronous_mode'] == 'quorum'


def quadlet():
    work = Path('/work')
    source = (work / 'input/units/monitoring-postgres.container').read_text()
    generated = (work / 'quadlet.log').read_text()
    assert '[Install]' not in source and '[Install]' not in generated
    assert 'WantedBy=' not in generated and 'RequiredBy=' not in generated
    assert '.wants/' not in generated and '.requires/' not in generated
    starts = [line for line in generated.splitlines() if line.startswith('ExecStart=')]
    assert len(starts) == 1, generated
    argv = shlex.split(starts[0].removeprefix('ExecStart='))
    assert argv[:2] == ['/usr/bin/podman', 'run'], argv
    for token in ('--read-only', '--security-opt=no-new-privileges'):
        assert token in argv, (token, starts[0])
    for option, value in [('--user', '26:26'), ('--network', 'host'), ('--pull', 'never'),
                          ('--cap-drop', 'all'), ('--shm-size', '128m')]:
        assert any(a == option and b == value for a, b in zip(argv, argv[1:])), (option, starts[0])
    lock = json.loads((work / 'input/lock.json').read_text())
    assert argv[-1] == lock['image']['immutable_reference']
    assert '--entrypoint' not in starts[0] and '\nExec=' not in source
    for line in source.splitlines():
        if line.startswith(('Volume=', 'Tmpfs=')):
            key, value = line.split('=', 1)
            option = '-v' if key == 'Volume' else '--tmpfs'
            assert any(a == option and b == value for a, b in zip(argv, argv[1:])), line
    assert '--env-file /etc/monitoring/postgres/credentials.env' in starts[0]
    assert 'RequiresMountsFor=/srv/monitoring/postgresql/data /srv/monitoring/postgresql/wal' in generated
    print('Actual Rocky Quadlet dry-run: UID, read-only root, all mounts/tmpfs, env-file, image-default Exec; no install/autostart')


def snapshot(phase):
    root = Path('/work/input')
    records = {}
    for path in [root, *sorted(root.rglob('*'))]:
        st = path.lstat()
        records[str(path.relative_to(root))] = [st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None]
    # Reading may update atime; it is deliberately excluded, unlike mtime/ctime.
    output = Path('/work') / (phase + '.json')
    output.write_text(json.dumps(records, indent=2) + '\n')
    if phase == 'after':
        assert records == json.loads(Path('/work/before.json').read_text())
        print('All synthetic input/data/WAL bytes and metadata unchanged (atime excluded)')


def report():
    image = json.loads(Path('/work/image.json').read_text())[0]
    print('Runtime image ID: ' + image['Id'])
    print('Runtime digest: ' + image['Digest'])
    tmpfs = Path('/work/tmpfs-probe.log').read_text()
    assert 'Runtime tmpfs mount and UID-26 write probe rc=0' in tmpfs, tmpfs
    print(tmpfs, end='')
    print(Path('/work/native.log').read_text(), end='')
    for line in Path('/work/quadlet.log').read_text().splitlines():
        if line.startswith(('rocky-release-', 'podman-', 'quadlet version')):
            print(line)
        elif line and line[0].isdigit() and all(c in '0123456789.' for c in line):
            print('Quadlet generator version: ' + line)
    print('PASS: render compatibility and known-blocker detection only. Full native validation gate: FAILED.')
    print('No bootstrap, initdb, service start, real inventory, endpoint TLS, SELinux or host-stage qualification.')


if __name__ == '__main__':
    {'render': render, 'scratch': scratch, 'native': native, 'quadlet': quadlet, 'snapshot': snapshot,
     'report': report}[sys.argv[1]](*sys.argv[2:])
