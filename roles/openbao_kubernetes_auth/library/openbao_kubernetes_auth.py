#!/usr/bin/python
"""Reconcile one declared Kubernetes-auth client; never access KV payloads."""

import http.client
import json
import re
import ssl
from urllib.parse import urlsplit

from ansible.module_utils.basic import AnsibleModule


class ConfigurationError(Exception):
    pass


def validate(desired):
    expected = {'api_url', 'api_ca', 'auth_mount', 'kv_mount', 'role', 'policy',
                'secret_path', 'service_account', 'namespace', 'audience'}
    if set(desired) != expected or not all(isinstance(v, str) and v for v in desired.values()):
        raise ConfigurationError('invalid declaration')
    name = r'[a-z0-9][a-z0-9-]{0,62}'
    for key in expected - {'api_url', 'api_ca', 'secret_path', 'audience'}:
        if not re.fullmatch(name, desired[key]):
            raise ConfigurationError('invalid name')
    if not re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*', desired['secret_path']):
        raise ConfigurationError('invalid secret path')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,252}', desired['audience']):
        raise ConfigurationError('invalid audience')
    origin(desired['api_url'])
    ssl.create_default_context(cadata=desired['api_ca'])


def origin(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment or not 1 <= (parsed.port or 443) <= 65535):
        raise ConfigurationError('invalid HTTPS origin')
    return parsed


class API:
    def __init__(self, url, ca_path, token, namespace, cluster_id):
        self.url = origin(url)
        self.context = ssl.create_default_context(cafile=ca_path)
        self.token = token
        self.namespace = namespace
        self.cluster_id = cluster_id

    def request(self, method, path, body=None):
        connection = http.client.HTTPSConnection(self.url.hostname, self.url.port or 443,
                                                context=self.context, timeout=15)
        headers = {'Content-Type': 'application/json'}
        if path != 'sys/health':
            headers['X-Vault-Token'] = self.token
            if self.namespace:
                headers['X-Vault-Namespace'] = self.namespace
        try:
            connection.request(method, '/v1/' + path, json.dumps(body) if body is not None else None, headers)
            response = connection.getresponse()
            raw = response.read(1048577)
            if len(raw) > 1048576:
                raise ConfigurationError('oversized API response')
            value = json.loads(raw) if raw else {}
            if not isinstance(value, dict):
                raise ConfigurationError('invalid API response')
            return response.status, value
        finally:
            connection.close()

    def active(self):
        status, value = self.request('GET', 'sys/health')
        if (status != 200 or value.get('initialized') is not True or value.get('sealed') is not False
                or value.get('standby') is not False or value.get('version') != '2.6.1'
                or value.get('cluster_id') != self.cluster_id):
            raise ConfigurationError('active cluster identity changed')

    def read(self, path, mount_kind=None, mount_name=None):
        status, value = self.request('GET', path)
        if mount_kind:
            # Named sys mount reads use 400 for absence in OpenBao 2.6.1.
            prefix = 'No auth engine at ' if mount_kind == 'auth' else 'No secret engine mount at '
            errors = value.get('errors')
            if status == 400 and errors in ([prefix + mount_name], [prefix + mount_name + '/']):
                return None
        elif status == 404 and value.get('errors', []) == []:
            return None
        if status != 200 or not isinstance(value.get('data'), dict):
            raise ConfigurationError('API read failed')
        return value['data']

    def write(self, path, body):
        self.active()
        status, _ = self.request('POST', path, body)
        if status not in (200, 204):
            raise ConfigurationError('API write failed')


def reconcile(api, desired, check=False):
    validate(desired)
    api.active()
    identity = api.read('auth/token/lookup-self')
    if (identity is None or not isinstance(identity.get('policies'), list)
            or not identity['policies'] or 'root' in identity['policies']):
        raise ConfigurationError('configuration requires a non-root policy token')
    auth, kv = desired['auth_mount'], desired['kv_mount']
    role_path = f'auth/{auth}/role/{desired["role"]}'
    config_path = f'auth/{auth}/config'
    policy_path = f'sys/policies/acl/{desired["policy"]}'
    auth_state = api.read('sys/auth/' + auth, 'auth', auth)
    kv_state = api.read('sys/mounts/' + kv, 'kv', kv)
    if kv_state is not None and (kv_state.get('type') != 'kv'
                                 or kv_state.get('options', {}).get('version') != '2'):
        raise ConfigurationError('existing secrets mount is not KV-v2')
    if auth_state is not None and (auth_state.get('type') != 'kubernetes'
                                  or auth_state.get('running_plugin_version') != 'v2.6.1+builtin.bao'):
        raise ConfigurationError('existing auth mount has an unsupported type or plugin')
    config = api.read(config_path) if auth_state is not None else None
    role = api.read(role_path) if auth_state is not None else None
    policy = api.read(policy_path)
    if config is not None and type(config.get('token_reviewer_jwt_set')) is not bool:
        raise ConfigurationError('reviewer token presence is not observable')
    if role is not None and (role.get('bound_service_account_namespace_selector', '')
                             or role.get('token_bound_cidrs', [])
                             or role.get('token_period', 0)
                             or role.get('token_explicit_max_ttl', 0)):
        raise ConfigurationError('existing role has additional constraints; review before replacement')

    config_body = {'kubernetes_host': desired['api_url'], 'kubernetes_ca_cert': desired['api_ca'],
                   'disable_local_ca_jwt': True, 'token_reviewer_jwt': ''}
    # Configuration writes are replacement-style. Preserve existing issuer/key
    # validation settings rather than silently resetting them during a CA update.
    if config:
        for key in ('issuer', 'disable_iss_validation', 'pem_keys'):
            if key in config:
                config_body[key] = config[key]
    role_body = {'bound_service_account_names': [desired['service_account']],
                 'bound_service_account_namespaces': [desired['namespace']],
                 'audience': desired['audience'], 'token_policies': [desired['policy']],
                 'token_ttl': 900, 'token_max_ttl': 3600, 'token_type': 'default',
                 'token_no_default_policy': False, 'alias_name_source': 'serviceaccount_uid'}
    policy_body = {'policy': f'path "{kv}/data/{desired["secret_path"]}" {{\n  capabilities = ["read"]\n}}\n'}
    config_equal = (config is not None and config['token_reviewer_jwt_set'] is False
                    and all(config.get(k) == v for k, v in config_body.items() if k != 'token_reviewer_jwt'))
    role_equal = role is not None and all(role.get(k) == v for k, v in role_body.items())
    policy_equal = policy is not None and policy.get('policy', '').strip() == policy_body['policy'].strip()
    changes = []
    if kv_state is None:
        changes.append(('sys/mounts/' + kv, {'type': 'kv', 'options': {'version': '2'}}))
    if auth_state is None:
        changes.append(('sys/auth/' + auth, {'type': 'kubernetes'}))
    if not config_equal:
        changes.append((config_path, config_body))
    if not policy_equal:
        changes.append((policy_path, policy_body))
    if not role_equal:
        changes.append((role_path, role_body))
    if not check:
        for path, body in changes:
            api.write(path, body)
        if changes and reconcile(api, desired, check=True):
            raise ConfigurationError('configuration readback differs')
    return [path for path, _ in changes]


def main():
    module = AnsibleModule(argument_spec={
        'endpoint': {'required': True}, 'ca_path': {'required': True, 'type': 'path'},
        'token': {'required': True, 'no_log': True}, 'openbao_namespace': {'default': ''},
        'cluster_id': {'required': True}, 'declaration': {'required': True, 'type': 'dict'},
    }, supports_check_mode=True)
    try:
        p = module.params
        if not re.fullmatch(r'[!-~]{1,4096}', p['token']):
            raise ConfigurationError('invalid configure token')
        if p['openbao_namespace'] and not re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*', p['openbao_namespace']):
            raise ConfigurationError('invalid OpenBao namespace')
        api = API(p['endpoint'], p['ca_path'], p['token'], p['openbao_namespace'], p['cluster_id'])
        changed = reconcile(api, p['declaration'], module.check_mode)
    except ConfigurationError as error:
        module.fail_json(msg='OpenBao Kubernetes configuration: ' + str(error))
    except (OSError, ValueError, http.client.HTTPException):
        module.fail_json(msg='OpenBao Kubernetes configuration transport or response validation failed')
    module.exit_json(changed=bool(changed), changed_paths=changed)


if __name__ == '__main__':
    main()
