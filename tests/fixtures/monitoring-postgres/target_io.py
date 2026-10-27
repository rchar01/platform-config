"""Target I/O double: real production guard, synthetic host, no managed hosts.

Filesystem bytes/modes use a temporary directory; ownership/device observations
and native command responses are supplied here. The guard itself is not mocked.
"""
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import patch


PASSWORDS = ("A1bcD2efG3hiJ4klM5no", "P6qrS7tuV8wxY9zaB0cd", "E1fgH2ijK3lmN4opQ5rs")


class TargetIO:
    def __init__(self, root, guard, payload, *, files=None, scenario="", real_tls=False):
        self.root = root
        self.guard = guard
        self.payload = payload
        self.scenario = scenario
        self.real_tls = real_tls
        self.calls = []
        self.original = {name: getattr(Path, name) for name in
                         ("lstat", "exists", "iterdir", "glob", "rglob", "read_text")}
        self.open = os.open
        self.lexists = os.path.lexists
        self.run = subprocess.run
        for path in (guard.ROOT, guard.QUADLET.parent, guard.DATA, guard.WAL,
                     Path('/proc'), Path('/etc/systemd/system')):
            self.disk(path).mkdir(parents=True, exist_ok=True)
        self.disk(guard.ROOT).chmod(0o750)
        self.disk(guard.DATA).chmod(0o700)
        self.disk(guard.WAL).chmod(0o700)
        self.write('/etc/os-release', 'ID="rocky"\nVERSION_ID="10.0"\n')
        self.write(guard.CREDENTIALS, ''.join(f'PATRONI_{kind}_PASSWORD={value}\n' for kind, value in
                                            zip(('SUPERUSER', 'REPLICATION', 'REWIND'), PASSWORDS)), 0o600)
        for purpose, binding in payload['local']['pki'].items():
            self.write(binding['ca_file'], 'fixture-ca-' + purpose)
            self.write(binding['cert_file'], 'fixture-leaf-' + purpose)
            self.write(binding['key_file'], '-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n', 0o640)
        for path, content in (files or {}).items():
            self.write(path, content, 0o640 if path == str(guard.CONFIG) else 0o644)
        if scenario in ('data', 'wal'):
            self.write((guard.DATA if scenario == 'data' else guard.WAL) / 'PG_VERSION', '18')
        if scenario == 'foreign-config':
            self.write(guard.ROOT / 'unknown.yml', 'retain this')
        if scenario == 'foreign-unit':
            self.write('/etc/systemd/system/monitoring-postgres.service', '[Service]\nExecStart=/foreign\n')
        if scenario == 'dropin':
            self.disk(guard.QUADLET.parent / 'container.d').mkdir()
        if scenario == 'credential-extra':
            with self.disk(guard.CREDENTIALS).open('a') as stream:
                stream.write('PATRONI_CONFIGURATION=forbidden\n')
        if scenario == 'credential-blank':
            self.write(guard.CREDENTIALS, 'PATRONI_SUPERUSER_PASSWORD=\n', 0o600)
        if scenario == 'credential-mode':
            self.disk(guard.CREDENTIALS).chmod(0o644)
        if scenario == 'key-mode':
            self.disk(payload['local']['pki']['server']['key_file']).chmod(0o644)
        if scenario == 'hardlink':
            os.link(self.disk(guard.CREDENTIALS), self.disk('/etc/credential-link'))
        if scenario == 'symlink':
            path = self.disk(guard.CREDENTIALS)
            path.rename(self.disk('/etc/credentials-original'))
            path.symlink_to(self.disk('/etc/credentials-original'))
        if scenario == 'ancestor':
            self.disk(guard.ROOT.parent).chmod(0o777)
        if scenario == 'process':
            self.write('/proc/123/comm', 'postgres\n')

    def disk(self, path):
        if Path(path).is_relative_to(self.root):
            return Path(path)
        return self.root / str(path).lstrip('/')

    def write(self, path, content, mode=0o644):
        path = self.disk(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(mode)

    def lstat(self, path):
        value = self.original['lstat'](self.disk(path))
        fields = {name: getattr(value, name) for name in dir(value) if name.startswith('st_')}
        fields['st_uid'] = 26 if path in (self.guard.DATA, self.guard.WAL) else 0
        group26 = path in (self.guard.DATA, self.guard.WAL, self.guard.ROOT, self.guard.CONFIG)
        group26 |= str(path) in [b['key_file'] for b in self.payload['local']['pki'].values()]
        fields['st_gid'] = 26 if group26 else 0
        if path in (self.guard.DATA, self.guard.WAL):
            fields['st_dev'] = 100 if path == self.guard.DATA or self.scenario == 'same-device' else 101
        return SimpleNamespace(**fields)

    def paths(self, name, path, *args, **kwargs):
        if name == 'rglob':
            name, args = 'glob', ('**/' + args[0],)
        return iter(Path('/') / p.relative_to(self.root)
                    for p in self.original[name](self.disk(path), *args, **kwargs))

    def subprocess(self, argv, **kwargs):
        self.calls.append(argv)
        g = self.guard
        scenario = self.scenario
        if argv[0] == 'ip':
            assert argv == ['ip', '-j', '-4', 'address', 'show']
            assert kwargs['timeout'] == 15
            address = self.payload['local']['node']['address']
            if scenario == 'nonlocal-address':
                address = next(m['address'] for m in self.payload['local']['members'] if m['address'] != address)
            value = [{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': address}]}]
            if scenario == 'invalid-address-observation':
                value[0]['addr_info'] = None
            return subprocess.CompletedProcess(argv, 1 if scenario == 'address-command-failed' else 0,
                                               json.dumps(value).encode(), b'')
        if argv[0] == '/usr/bin/openssl':
            if self.real_tls:
                mapped = [str(self.disk(a)) if str(a).startswith('/etc/monitoring/pki/') else a for a in argv]
                return self.run(mapped, **kwargs)
            if '-text' in argv:
                value = 'CA:FALSE\nTLS Web Server Authentication\nTLS Web Client Authentication'
                if scenario == 'eku':
                    value = 'CA:FALSE'
            elif 'subjectAltName' in argv:
                node = self.payload['local']['node']['dns'] if scenario != 'san' else 'wrong.invalid'
                service = self.payload['local']['service_dns'] if scenario != 'service-san' else 'wrong.invalid'
                value = f'DNS:{node}, DNS:{service}'
            elif '-subject' in argv:
                binding = next(b for b in self.payload['local']['pki'].values() if b['cert_file'] in argv)
                value = 'subject=' + (binding['subject_dn'] if scenario != 'subject' else 'CN=wrong,OU=test,O=test,C=US') + '\n'
            elif '-pubkey' in argv or '-pubout' in argv:
                value = 'PUBLIC KEY' if scenario != 'key-match' or '-pubkey' in argv else 'WRONG KEY'
            else:
                value = 'OK'
            return subprocess.CompletedProcess(argv, 1 if scenario == 'chain' else 0, value.encode(), b'')
        if argv[0] == '/usr/bin/systemctl':
            assert argv[1] == 'show', argv
            state = dict(LoadState='not-found', ActiveState='inactive', SubState='dead',
                         UnitFileState='', FragmentPath='', SourcePath='', DropInPaths='')
            if scenario in ('active', 'enabled', 'unknown', 'generated'):
                state.update(LoadState='loaded', UnitFileState='generated',
                             FragmentPath='/run/systemd/generator/' + g.SERVICE, SourcePath=str(g.QUADLET))
            if scenario == 'active':
                state.update(ActiveState='active', SubState='running')
            if scenario == 'enabled':
                state['UnitFileState'] = 'enabled'
            if scenario == 'unknown':
                state['ActiveState'] = 'unknown'
            value = '\n'.join(f'{k}={v}' for k, v in state.items())
        elif argv[0] == '/usr/bin/findmnt':
            assert argv[1:3] == ['--json', '--mountpoint'], argv
            value = json.dumps({'filesystems': [{'target': argv[3] if scenario != 'unmounted' else '/srv',
                                                 'source': '/dev/fixture', 'options': 'rw,nosuid,nodev'}]})
        elif argv[1:3] == ['image', 'inspect']:
            assert argv[3] == g.IMAGE
            value = json.dumps([{'Id': 'fixture-id', 'RepoDigests': [g.IMAGE], 'Os': 'linux',
                                 'Architecture': 'amd64' if scenario != 'image' else 'arm64',
                                 'Config': {'User': '26:26', 'Entrypoint': ['/opt/patroni/bin/patroni'],
                                            'Cmd': ['/etc/patroni/patroni.yml']}}])
        elif argv[1:3] == ['ps', '--all']:
            value = json.dumps([{'Id': 'container-id'}] if scenario.startswith('container') else [])
        elif argv[1:3] == ['container', 'inspect']:
            value = json.dumps([{'Name': 'monitoring-postgres' if scenario == 'container' else 'foreign',
                                 'Image': 'other-id', 'Mounts': [{'Source': str(g.DATA)}]}])
        else:
            raise AssertionError(f'Unexpected target operation: {argv}')
        return subprocess.CompletedProcess(argv, 0, value.encode(), b'')

    def __enter__(self):
        self.patches = [
            patch.object(Path, 'lstat', lambda path: self.lstat(path)),
            patch.object(Path, 'exists', lambda path: self.original['exists'](self.disk(path))),
            patch.object(Path, 'read_text', lambda path, *a, **kw: self.original['read_text'](self.disk(path), *a, **kw)),
            patch.object(Path, 'iterdir', lambda path: self.paths('iterdir', path)),
            patch.object(Path, 'glob', lambda path, pattern, **kw: self.paths('glob', path, pattern, **kw)),
            patch.object(Path, 'rglob', lambda path, pattern, **kw: self.paths('rglob', path, pattern, **kw)),
            patch('os.open', lambda path, *a, **kw: self.open(self.disk(path), *a, **kw)),
            patch('os.path.lexists', lambda path: self.lexists(self.disk(path))),
            patch('os.geteuid', lambda: 0),
            patch('subprocess.run', self.subprocess),
        ]
        for item in self.patches:
            item.start()
        return self

    def __exit__(self, *args):
        for item in reversed(self.patches):
            item.stop()
