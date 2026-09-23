"""Controller-only native source validation for fixed OpenBao preparation."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
from typing import AbstractSet, Any

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils.platform_pki_secure_source import (
        PinnedSource, identity, pin_controller_source,
        require_safe_ancestor, trusted_ancestor_owners,
    )
except ImportError:  # Standalone actions do not package local module_utils.
    module_utils_path = os.path.realpath(os.path.join(os.path.dirname(__file__), '..', 'module_utils'))
    if module_utils_path not in sys.path:
        sys.path.insert(0, module_utils_path)
    from platform_pki_secure_source import (
        PinnedSource, identity, pin_controller_source,
        require_safe_ancestor, trusted_ancestor_owners,
    )


HELPERS = ('lifecycle', 'request', 'trust')
TRUST_NAMES = ('approvers.allowed_signers', 'policy', 'requesters.allowed_signers', 'responses.allowed_signers')
MAX_HELPER_SIZE = 1024 * 1024


def pin_helper_metadata(path, repository, modes: AbstractSet[int] = frozenset({0o700, 0o755})):
    """Pin shipped executable metadata before reading or executing any bytes."""
    components = path.split('/')[1:]
    descriptors = [os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)]
    descriptor = -1
    label = 'shipped OpenBao preparation helper'
    owners = trusted_ancestor_owners()
    try:
        require_safe_ancestor(os.fstat(descriptors[0]), path, owners, label)
        for component in components[:-1]:
            parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=descriptors[-1])
            descriptors.append(parent)
            require_safe_ancestor(os.fstat(parent), path, owners, label)
        descriptor = os.open(components[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME,
                             dir_fd=descriptors[-1])
        metadata = os.fstat(descriptor)
        # Git materializes tracked executables as 0700 under CI's umask 077.
        # Source custody admits private-umask checkouts. Each target keeps its
        # exact executable or normal-module mode.
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_uid != repository.st_uid or metadata.st_gid != repository.st_gid
                or stat.S_IMODE(metadata.st_mode) not in modes
                or not 0 < metadata.st_size <= MAX_HELPER_SIZE):
            raise AnsibleActionFail('Shipped OpenBao preparation helper metadata is unsafe')
        pinned = PinnedSource(path, descriptors, components, descriptor, identity(metadata), b'', label)
        pinned.recheck()
        return pinned
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        for parent in reversed(descriptors):
            os.close(parent)
        raise


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        del tmp
        task_vars = task_vars or {}
        result = super().run(tmp=None, task_vars=task_vars)
        args = self._task.args
        package_only = set(args) == {'package_only'} and args['package_only'] is True
        if not package_only and set(args) != {'sources', 'sha256', 'requester_principal', 'response_principal'}:
            raise AnsibleActionFail('OpenBao preparation source validation accepts only fixed trust bindings')
        sources, digests = args.get('sources'), args.get('sha256')
        config = os.environ.get('PLATFORM_INFRASTRUCTURE_CONFIG_DIR', '')
        expected = {name: config + '/pki-source/pki/csr-trust/' + name for name in TRUST_NAMES}
        if not package_only and (not config.startswith('/') or sources != expected
                                or not isinstance(digests, dict) or set(digests) != set(TRUST_NAMES)):
            raise AnsibleActionFail('OpenBao preparation requires the four fixed public trust sources and digests')
        # Fixed initial plays and maintenance consumers of certificate_status
        # share these sources. Neither accepts a selected helper path/executable.
        playbook_dir = task_vars['playbook_dir']
        if playbook_dir.endswith('/playbooks/maintenance'):
            playbook_dir = os.path.dirname(playbook_dir)
        if not playbook_dir.endswith('/playbooks'):
            raise AnsibleActionFail('OpenBao source validation requires a fixed repository playbook directory')
        repository_path = os.path.normpath(os.path.join(playbook_dir, '..'))
        pinned = []
        try:
            repository = os.lstat(repository_path)
            if not stat.S_ISDIR(repository.st_mode) or repository.st_uid != os.geteuid():
                raise AnsibleActionFail('OpenBao preparation requires a controller-owned repository')
            helpers = {}
            for name in HELPERS:
                path = repository_path + '/roles/pki_host_local_certificate/files/platform-pki-host-local-' + name
                helpers[name] = pin_helper_metadata(path, repository)
                pinned.append(helpers[name])
            for name, filename, modes in (
                ('certificate', 'platform-openbao-certificate', {0o700, 0o755}),
                ('certificate_module', 'platform_pki_certificate.py', {0o600, 0o644}),
            ):
                path = repository_path + '/roles/pki_host_local_certificate/files/' + filename
                helpers[name] = pin_helper_metadata(path, repository, modes)
                pinned.append(helpers[name])
            # All metadata contracts must pass before any helper checksum
            # or module execution. Read retained descriptors, never reopen paths.
            for helper in helpers.values():
                data = bytearray()
                while len(data) <= MAX_HELPER_SIZE:
                    chunk = os.read(helper.file_descriptor, min(65536, MAX_HELPER_SIZE + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                helper.recheck()
                if len(data) != helper.file_identity[6]:
                    raise AnsibleActionFail('Shipped OpenBao preparation helper changed while being read')
                helper.data = bytes(data)
            result.update(changed=False, helper_sha256={name: hashlib.sha256(source.data).hexdigest()
                                                       for name, source in helpers.items()},
                          certificate_content={name: base64.b64encode(helpers[name].data).decode('ascii')
                                               for name in ('certificate', 'certificate_module')})
            if package_only:
                for source in pinned:
                    source.recheck()
                return result
            contents = {}
            for name in TRUST_NAMES:
                source = pin_controller_source(sources[name], digests[name])
                pinned.append(source)
                contents[name] = source.data
            for source in pinned:
                source.recheck()
            native: dict[str, Any] = {'__name__': '_openbao_preparation_trust_source'}
            # Loading the pinned module defines its pure validators; it does not
            # invoke main, prepare, install, recovery, or any target filesystem IO.
            exec(compile(helpers['trust'].data, helpers['trust'].path, 'exec'), native)
            try:
                requester, response = args['requester_principal'], args['response_principal']
                if not all(isinstance(value, str) and native['IDENTITY_RE'].fullmatch(value)
                           for value in (requester, response)):
                    raise AnsibleActionFail('OpenBao preparation trust principals are invalid')
                approver = native['validate_policy'](contents['policy'], response)
                requesters = native['parse_allowed_signers'](contents['requesters.allowed_signers'], 'requester trust')
                approvers = native['parse_allowed_signers'](contents['approvers.allowed_signers'], 'approver trust')
                responses = native['parse_allowed_signers'](contents['responses.allowed_signers'], 'response trust')
                if requester not in requesters or set(approvers) != {approver} or set(responses) != {response}:
                    raise AnsibleActionFail('OpenBao preparation trust source principals do not match the native contract')
            except native['TrustError'] as error:
                raise AnsibleActionFail(f'OpenBao preparation trust sources are invalid: {error}') from error
            for source in pinned:
                source.recheck()
            result.update(changed=False, helper_sha256={name: hashlib.sha256(source.data).hexdigest()
                                                       for name, source in helpers.items()})
            return result
        except OSError as error:
            raise AnsibleActionFail('OpenBao preparation controller sources are unavailable or unsafe') from error
        finally:
            for source in reversed(pinned):
                source.close()
