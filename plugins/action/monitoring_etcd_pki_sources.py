"""Pin the fixed etcd package and reviewed public inputs before target writes."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
from typing import Any

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils.platform_pki_secure_source import (
        PinnedSource, identity, pin_controller_source,
        require_safe_ancestor, trusted_ancestor_owners,
    )
except ImportError:
    module_utils = os.path.realpath(os.path.join(os.path.dirname(__file__), '..', 'module_utils'))
    if module_utils not in sys.path:
        sys.path.insert(0, module_utils)
    from platform_pki_secure_source import (
        PinnedSource, identity, pin_controller_source,
        require_safe_ancestor, trusted_ancestor_owners,
    )


TRUST_NAMES = {'policy', 'requesters.allowed_signers', 'approvers.allowed_signers', 'responses.allowed_signers'}
SHIPPED = {
    'etcd': ('platform-monitoring-etcd-pki', {0o700, 0o755}),
    'certificate': ('platform_pki_certificate.py', {0o600, 0o644}),
    'trust': ('platform-pki-host-local-trust', {0o700, 0o755}),
    'preflight': ('etcd-prepare-preflight.py', {0o600, 0o644}),
}
MAXIMUM = 1024 * 1024


def pin_public(path, digest, *, maximum=65536, label='reviewed trust source'):
    source = pin_controller_source(path, digest, maximum=maximum, label=label)
    try:
        for descriptor in source.descriptors:
            try:
                os.stat('.git', dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise AnsibleActionFail('Reviewed etcd PKI public sources must be outside Git worktrees')
        return source
    except Exception:
        source.close()
        raise


def pin_shipped(path, repository, modes):
    """Gate every shipped file's metadata before any bytes are read or loaded."""
    components = path.split('/')[1:]
    descriptors = [os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)]
    descriptor = -1
    label = 'shipped etcd PKI source'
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
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or (metadata.st_uid, metadata.st_gid) != (repository.st_uid, repository.st_gid)
                or stat.S_IMODE(metadata.st_mode) not in modes or not 0 < metadata.st_size <= MAXIMUM):
            raise AnsibleActionFail('Shipped etcd PKI source metadata is unsafe')
        source = PinnedSource(path, descriptors, components, descriptor, identity(metadata), b'', label)
        source.recheck()
        return source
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
        if set(args) != {'sources', 'sha256', 'ca_source', 'ca_sha256', 'requester_principal',
                         'response_principal', 'validity_days'}:
            raise AnsibleActionFail('Etcd PKI source validation accepts only fixed public source bindings')
        if (not isinstance(args['sources'], dict) or set(args['sources']) != TRUST_NAMES
                or not isinstance(args['sha256'], dict) or set(args['sha256']) != TRUST_NAMES):
            raise AnsibleActionFail('Etcd PKI requires the exact four public trust sources')
        if not isinstance(args['validity_days'], int) or isinstance(args['validity_days'], bool):
            raise AnsibleActionFail('Etcd PKI validity days must be a typed integer')
        repository_path = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', '..'))
        pinned = []
        try:
            repository = os.lstat(repository_path)
            if not stat.S_ISDIR(repository.st_mode) or repository.st_uid != os.geteuid():
                raise AnsibleActionFail('Etcd PKI requires a controller-owned repository')
            helpers = {}
            for name, (filename, modes) in SHIPPED.items():
                helpers[name] = pin_shipped(repository_path + '/roles/pki_host_local_certificate/files/' + filename,
                                           repository, modes)
                pinned.append(helpers[name])
            for helper in helpers.values():
                data = bytearray()
                while len(data) <= MAXIMUM:
                    chunk = os.read(helper.file_descriptor, min(65536, MAXIMUM + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                helper.recheck()
                if len(data) != helper.file_identity[6]:
                    raise AnsibleActionFail('Shipped etcd PKI source changed while being read')
                helper.data = bytes(data)
            trust = {}
            for name in sorted(TRUST_NAMES):
                if not isinstance(args['sources'][name], str) or os.path.basename(args['sources'][name]) != name:
                    raise AnsibleActionFail('Etcd PKI trust source basenames must match their bindings')
                source = pin_public(args['sources'][name], args['sha256'][name])
                pinned.append(source)
                trust[name] = base64.b64encode(source.data).decode('ascii')
            ca = pin_public(args['ca_source'], args['ca_sha256'], maximum=MAXIMUM, label='etcd validation CA')
            pinned.append(ca)
            public = {
                'helper_content': {name: base64.b64encode(source.data).decode('ascii')
                                   for name, source in helpers.items() if name != 'preflight'},
                'helper_sha256': {name: hashlib.sha256(source.data).hexdigest()
                                  for name, source in helpers.items() if name != 'preflight'},
                'trust_content': trust,
                'trust_sha256': args['sha256'],
                'ca_content': base64.b64encode(ca.data).decode('ascii'),
                'ca_sha256': args['ca_sha256'],
                'requester_principal': args['requester_principal'],
                'response_principal': args['response_principal'],
                'validity_days': int(args['validity_days']),
            }
            for source in pinned:
                source.recheck()
            native: dict[str, Any] = {'__name__': '_etcd_public_source_validation'}
            exec(compile(helpers['preflight'].data, helpers['preflight'].path, 'exec'), native)
            native['validate_public'](public)
            for source in pinned:
                source.recheck()
            result.update(changed=False, public=public, preflight_content=helpers['preflight'].data.decode('utf-8'))
            return result
        except AnsibleActionFail:
            raise
        except Exception as error:
            raise AnsibleActionFail('Etcd PKI public sources are unavailable, unsafe or invalid') from error
        finally:
            for source in reversed(pinned):
                source.close()
