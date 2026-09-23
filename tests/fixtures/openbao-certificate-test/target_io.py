"""Synthetic target/runtime observations; execute shipped task chains and native file probes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('initial_io', Path(__file__).with_name('initial_io.py'))
assert spec is not None and spec.loader is not None
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
CID = 'c' * 64


class ActionModule(base.ActionModule):
    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        args = dict(self._task.args)
        target = Path(variables['fixture_target'])
        scenario = variables.get('fixture_scenario', {})
        module = variables.get('certificate_fixture_module')
        argv = args.get('argv', [])
        result = dict(changed=False, rc=0, stdout='', stderr='')
        log = Path(variables['fixture_calls'])

        def record():
            with log.open('a') as stream:
                stream.write(json.dumps({**args, '_fixture_module': module}) + '\n')

        if module in ('copy', 'file'):
            record()
            key = 'dest' if module == 'copy' else 'path'
            args[key] = str(target / args[key].lstrip('/'))
            if args.get('remote_src'):
                args['src'] = str(target / args['src'].lstrip('/'))
            if args.get('group') == '1000':
                args['group'] = '0'  # Single-GID unshare fixture, never production identity qualification.
            if module == 'copy' and args[key].endswith('openbao-pki-readiness.json'):
                assert not (target / 'runtime.json').exists(), 'receipt before owned cleanup'
                assert not (target / 'var/lib/platform-config/openbao-pki-test').exists()
            if module == 'file':
                return self._execute_module(module_name='ansible.builtin.file', module_args=args, task_vars=variables)
            self._task.args = args
            action = self._shared_loader_obj.action_loader.get(
                'ansible.builtin.' + module, task=self._task, connection=self._connection,
                play_context=self._play_context, loader=self._loader,
                templar=self._templar, shared_loader_obj=self._shared_loader_obj)
            return action.run(tmp=tmp, task_vars=variables)
        if argv and argv[0].endswith('/platform-openbao-certificate'):
            result = super().run(tmp, task_vars)
            value = json.loads(result['stdout'])
            version = target / 'etc/openbao/tls-versions' / ('a' * 32)
            value.update(status='installed', ingress='absent', version_path='/etc/openbao/tls-versions/' + 'a' * 32,
                         artifact_sha256=hashlib.sha256((version / 'artifact').read_bytes()).hexdigest(),
                         certificate_sha256=hashlib.sha256((version / 'tls.crt').read_bytes()).hexdigest(),
                         certificate_spki_sha256='b' * 64,
                         chain_sha256=hashlib.sha256((version / 'ca-chain.crt').read_bytes()).hexdigest(),
                         fullchain_sha256=hashlib.sha256((version / 'fullchain.crt').read_bytes()).hexdigest())
            result['stdout'] = json.dumps(value)
            return result
        if argv[:2] == ['python3', '-c'] and len(argv) == 5:
            record()
            namespace: dict[str, Any] = {'__name__': 'fixture_probe'}
            exec(argv[2], namespace)
            values = json.loads(argv[4])
            original_open, original_fstat, original_stat = os.open, os.fstat, os.stat

            def metadata(info, path):
                data = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                if path.endswith('/var/lib/openbao'):
                    data.update(st_uid=100, st_gid=1000)
                elif path.endswith('/listener.hcl') or path.endswith('/tls.key') or '/openbao-pki-test/config/' in path:
                    data['st_gid'] = 1000
                return SimpleNamespace(**data)

            def rooted_open(path, *positional, **kwargs):
                return original_open(str(target) if path == '/' else path, *positional, **kwargs)

            def file_stat(fd):
                return metadata(original_fstat(fd), os.readlink(f'/proc/self/fd/{fd}'))

            def path_stat(path, *positional, **kwargs):
                parent = os.readlink(f'/proc/self/fd/{kwargs["dir_fd"]}') if 'dir_fd' in kwargs else ''
                return metadata(original_stat(path, *positional, **kwargs), parent + '/' + str(path))

            try:
                with patch('os.open', rooted_open), patch('os.fstat', file_stat), patch('os.stat', path_stat):
                    result['stdout'] = json.dumps(namespace[argv[3]](values))
            except (ValueError, OSError) as error:
                result.update(rc=1, failed=True, stderr=str(error))
            return result
        if argv and argv[0] == '/usr/bin/timeout':
            record()
            command = argv[3:]
            if command[0] == 'python3':
                assert command[3] == 'tls'
                if scenario.get('tls_fail'):
                    return dict(result, rc=1, failed=True, stderr='synthetic TLS rejection')
                if scenario.get('timeout_after_tls'):
                    runtime = target / 'runtime.json'
                    container = json.loads(runtime.read_text())
                    container['State'].update(Running=False, Status='exited', ExitCode=-1)
                    runtime.write_text(json.dumps(container))
                return dict(result, stdout=json.dumps({'tls': True, 'version': '2.6.1'}))
            assert command[0] == '/usr/bin/podman', command
            runtime = target / 'runtime.json'
            container = json.loads(runtime.read_text()) if runtime.exists() else None
            operation = command[1]
            if operation == 'image':
                result['stdout'] = json.dumps([dict(Digest=variables['openbao_image_digest'], Architecture='amd64', Os='linux')])
            elif operation == 'container':
                result['rc'] = 0 if container and command[-1] in ('platform-openbao-pki-test', CID) else 1
            elif operation == 'create':
                assert container is None
                for flag in ('--pull=never', '--image-volume=ignore', '--systemd=false', '--restart=no',
                             '--timeout=180', '--read-only', '--read-only-tmpfs=false', '--user=100:1000'):
                    assert flag in command
                assert command[-1] == 'umask 077; mkdir -m 700 /tmp/raft; exec /usr/bin/bao server -config=/proof/proof.hcl'
                container = dict(Id=CID, Name='platform-openbao-pki-test',
                                 State=dict(Running=False, Status='created', ExitCode=0, OOMKilled=False),
                                 Config=dict(Timeout=180, User='100:1000'),
                                 HostConfig=dict(ReadonlyRootfs=True, RestartPolicy={'Name': 'no'},
                                                 Tmpfs={'/tmp': 'rw,nosuid,nodev,noexec,size=64m,mode=1777'}),
                                 Mounts=[dict(Type='bind', Source='/var/lib/platform-config/openbao-pki-test/config',
                                              Destination='/proof', RW=False)],
                                 NetworkSettings=dict(Ports={'8200/tcp': None,
                                                             '18200/tcp': [dict(HostIp='127.0.0.1', HostPort='34567')]}))
                runtime.write_text(json.dumps(container))
                result['stdout'] = CID
            elif operation == 'start':
                assert container is not None
                assert command[-1] == CID
                container['State'].update(Running=True, Status='running')
                runtime.write_text(json.dumps(container))
            elif operation == 'inspect':
                assert command[-1] == CID
                if container is None:
                    return dict(result, rc=125, failed=True)
                result['stdout'] = json.dumps([container])
            elif operation == 'stop':
                assert container is not None
                assert command[-1] == CID
                if scenario.get('stop_fail'):
                    return dict(result, rc=125, failed=True)
                container['State'].update(Running=False, Status='exited', ExitCode=scenario.get('exit_code', 0))
                runtime.write_text(json.dumps(container))
            elif operation == 'rm':
                assert container is not None
                assert command[-1] == CID and not container['State']['Running']
                if scenario.get('rm_fail'):
                    return dict(result, rc=125, failed=True)
                runtime.unlink()
                if scenario.get('drift_after_cleanup'):
                    (target / 'etc/openbao/tls/ca.crt').write_text('drift\n')
            else:
                raise AssertionError(command)
            return result
        if argv[:1] == ['/usr/bin/pgrep']:
            record()
            return dict(result, rc=1)
        if argv[:1] == ['/usr/bin/date']:
            record()
            return self._execute_module(module_name='ansible.builtin.command', module_args=args, task_vars=variables)
        if argv[:2] == ['openssl', 'verify']:
            record()
            assert '-CAfile' in argv and '-verify_hostname' in argv
            return result
        if argv[:2] == ['getent', 'ahostsv4']:
            record()
            member = next(member for member in variables['openbao_cluster_members'] if member['dns'] == argv[-1])
            output = member['address'] + ' STREAM ' + member['dns']
            return dict(result, stdout=output, stdout_lines=[output])
        if argv[:3] == ['/usr/bin/podman', 'container', 'exists']:
            record()
            return dict(result, rc=1)
        if module == 'stat' and '/tls-versions' in args.get('path', ''):
            result = super().run(tmp, task_vars)
            info = result.get('stat', {})
            if info.get('isdir') or args['path'].endswith('/tls.key'):
                info['gid'] = 1000
            return result
        return super().run(tmp, task_vars)
