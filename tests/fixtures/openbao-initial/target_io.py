"""Sandbox target I/O only; the shipped Ansible includes and assertions execute."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        args = dict(self._task.args)
        variables = task_vars or {}
        target = Path(variables['fixture_target'])
        scenario = variables.get('fixture_scenario', {})
        log = Path(variables['fixture_calls'])
        with log.open('a') as stream:
            stream.write(json.dumps({**args, '_fixture_check_mode': bool(self._task.check_mode)}) + '\n')
        if not args:
            return dict(changed=False, ansible_facts={'services': {'openbao.service': {'state': 'stopped'}}})
        module = variables.get('fixture_native_module')
        if module:
            # Only the preparation fixture selects these real install actions.
            key = 'ingress_root' if module == 'platform_pki_trust_ingress' else 'dest'
            args[key] = str(target / args[key].lstrip('/'))
            self._task.args = args
            action = self._shared_loader_obj.action_loader.get(
                module, task=self._task, connection=self._connection,
                play_context=self._play_context, loader=self._loader,
                templar=self._templar, shared_loader_obj=self._shared_loader_obj)
            return action.run(tmp=tmp, task_vars=variables)
        if 'path' in args:
            original = args['path']
            args['path'] = str(target / original.lstrip('/'))
            result = self._execute_module(module_name='ansible.builtin.stat', module_args=args, task_vars=variables)
            metadata = result.get('stat', {})
            assert isinstance(metadata, dict)
            if metadata.get('exists'):
                metadata.update(uid=0, gid=1000 if original == '/etc/openbao/listener.hcl' else 0,
                                pw_name='root', gr_name='root')
            return result
        if 'name' in args:
            assert args == {'name': 'openbao.service'}, args
            return dict(changed=False, status=dict(ActiveState=scenario.get('active', 'inactive'),
                                                  UnitFileState=scenario.get('unit', 'masked')))
        argv = args['argv']
        if argv[:2] == ['python3', '-c']:
            # Execute the shipped guard; map target paths and synthetic ownership
            # only. No host accounts, service state or credentials are changed.
            def mapped(value: Any) -> Any:
                if isinstance(value, dict):
                    return {key: mapped(item) for key, item in value.items()}
                if isinstance(value, list):
                    return [mapped(item) for item in value]
                if isinstance(value, str) and value.startswith('/'):
                    return str(target / value.lstrip('/'))
                return value
            inputs = mapped(json.loads(argv[3]))
            namespace: dict[str, Any] = {'__name__': 'fixture_guard'}
            exec(argv[2], namespace)
            original = Path.lstat

            def guard_metadata(path, *args, **kwargs):
                info = original(path, *args, **kwargs)
                data = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                data.update(st_uid=0, st_gid=0)
                if str(path) == inputs.get('raft'):
                    data.update(st_uid=100, st_gid=1000)
                if str(path) == inputs.get('listener') or str(path) == str(target / 'etc/openbao/tls'):
                    data['st_gid'] = 1000
                if not path.is_relative_to(target):
                    data['st_mode'] &= ~0o022
                return SimpleNamespace(**data)

            account = SimpleNamespace(pw_name='fixture', pw_gid=1234, pw_uid=1234)
            try:
                with patch.object(Path, 'lstat', guard_metadata), \
                     patch('pwd.getpwuid', side_effect=KeyError() if scenario.get('missing_uid') else None,
                           return_value=account), \
                     patch('os.initgroups'), patch('os.setgid'), patch('os.setuid'):
                    if scenario.get('no_traversal'):
                        with patch('os.access', return_value=False):
                            observed = namespace['inspect'](inputs)
                    else:
                        observed = namespace['inspect'](inputs)
                return dict(changed=False, rc=0, stdout=observed, stderr='')
            except (OSError, KeyError, ValueError) as error:
                return dict(failed=True, changed=False, msg=str(error))
        if argv[:3] == ['/usr/bin/env', 'python3', '-c']:
            assert argv[3] == 'import cryptography'
            return self._execute_module(module_name='ansible.builtin.command', module_args=args, task_vars=variables)
        if argv[0] == 'find':
            argv[1] = str(target / argv[1].lstrip('/'))
            return self._execute_module(module_name='ansible.builtin.command', module_args={'argv': argv}, task_vars=variables)
        if argv[0].endswith('/platform-openbao-certificate'):
            assert argv[1] in ('install', 'status')
            installed = target / 'certificate-fixture-installed'
            ingress = target / 'certificate-fixture-ingress'
            if argv[1] == 'install' and not installed.exists():
                installed.touch()
            if argv[1] == 'install' and ingress.exists():
                ingress.unlink()
            status = 'response-ready' if (target / 'response-fixture-imported').exists() else scenario.get('certificate_status', 'response-ready')
            result = dict(schema=1, status='installed' if installed.exists() else status,
                          service=argv[argv.index('--service') + 1], target=argv[argv.index('--target') + 1],
                          inventory_sha256=argv[argv.index('--inventory-sha256') + 1],
                          validation_ca_sha256=argv[argv.index('--validation-ca-sha256') + 1],
                          trust_id=argv[argv.index('--trust-id') + 1],
                          trust_sha256=variables['pki_host_local_certificate_trust_sha256'],
                          request_expired=scenario.get('request_expired', False), request_id='a' * 32,
                          ingress='complete' if ingress.exists() else 'absent' if installed.exists() or status == 'request-pending' else 'complete')
            return dict(changed=False, rc=0, stdout=json.dumps(result), stderr='')
        if argv[1] in ('prepare', 'install'):
            assert argv[0].endswith('/platform-pki-host-local-trust')
            argv = [str(target / value.lstrip('/')) if value.startswith('/') else value for value in argv]
            result = self._execute_module(module_name='ansible.builtin.command', module_args={'argv': argv}, task_vars=variables)
            result['stdout'] = str(result.get('stdout', '')).replace(str(target), '')
            return result
        if argv[0] == '/usr/bin/realpath':
            return dict(changed=False, rc=0, stdout=argv[-1], stderr='')
        command = argv[1]
        if scenario.get('authentication_failed'):
            return dict(failed=True, msg='fixture authentication rejection')
        if command == 'openbao-custody':
            assert '--service-adapter' in argv and '--bootstrap-marker-path' in argv
            result = dict(schema='2', kind='platform-config-openbao-tls-custody',
                          custody='dormant', request_id='none',
                          host_cert_path='/etc/openbao/tls/tls.crt', host_key_path='/etc/openbao/tls/tls.key',
                          container_cert_path='/openbao/config/tls/tls.crt', container_key_path='/openbao/config/tls/tls.key',
                          artifact_sha256='none', certificate_sha256='none', spki_sha256='none', chain_sha256='none',
                           fullchain_sha256='none', listener_sha256=hashlib.sha256((target / 'etc/openbao/listener.hcl').read_bytes()).hexdigest())
        elif command == 'target-response-prepare':
            result = dict(status='prepared', request_id='a' * 32, ingress_device=1, ingress_inode=2,
                          ingress_dir=variables['pki_host_local_certificate_versions_root'] + '/.ingress-' + 'a' * 32)
        elif command == 'target-response-import':
            (target / 'response-fixture-imported').touch()
            result = dict(status='imported', request_id='a' * 32)
        elif command == 'target-status':
            assert '--trust-id' in argv and '--minimum-remaining-lifetime-seconds' in argv
            status, action = scenario.get('status', ['request-pending', 'await-response'])
            result = dict(schema='2', kind='platform-config-target-local-certificate-status',
                          service=argv[argv.index('--service') + 1], target=argv[argv.index('--target') + 1],
                          request_id='a' * 32, status=status, required_action=action)
        else:
            raise AssertionError(f'Unexpected mutating or unknown command: {argv}')
        return dict(changed=False, rc=0, stdout=json.dumps(result), stderr='')
