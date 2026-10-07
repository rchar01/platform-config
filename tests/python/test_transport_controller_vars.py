from __future__ import annotations

import json

import pytest

from test_storage_apply import CI_CONTROLLER_VARS
from test_storage_check import summary  # noqa: F401


TARGET_MAP = 'platform_ci_ssh_private_key_files_by_target'
KEY_MAP = 'platform_ci_ssh_private_key_files'
EXPRESSION = 'ansible_ssh_private_key_file'


def delegated_controller_vars():
    return {
        **CI_CONTROLLER_VARS,
        KEY_MAP: {'bao-a': '/synthetic/a', 'bao-b': '/synthetic/b'},
        TARGET_MAP: {'192.0.2.1': {'22': '/synthetic/a', '2222': '/synthetic/b'}},
        EXPRESSION: (
            '{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]'
            '[ansible_port | default(22, true) | string] }}'
        ),
    }


def validate(summary, root, values):
    path = root / 'controller.json'
    path.write_text(values if isinstance(values, str) else json.dumps(values))
    path.chmod(0o600)
    return summary.transport_controller_vars(path)


@pytest.mark.parametrize('target', ['192.0.2.1', '2001:db8::1', 'Bao-A.example.test'])
def test_delegated_transport_schema(summary, isolated_test_dir, target):
    values = delegated_controller_vars()
    values[TARGET_MAP] = {target: values[TARGET_MAP]['192.0.2.1']}
    assert validate(summary, isolated_test_dir, values) == values


@pytest.mark.parametrize('values', [{}, CI_CONTROLLER_VARS, {KEY_MAP: {'bao-a': '/synthetic/a'}}])
def test_legacy_transport_schema(summary, isolated_test_dir, values):
    assert validate(summary, isolated_test_dir, values) == values


@pytest.mark.parametrize('target_map', [
    None, [], {}, {'192.0.2.1': None}, {'192.0.2.1': []}, {'192.0.2.1': {}},
    {'': {'22': '/synthetic/a'}}, {'host/command': {'22': '/synthetic/a'}},
    {'{{ target }}': {'22': '/synthetic/a'}}, {'-option': {'22': '/synthetic/a'}},
    {'a' * 254: {'22': '/synthetic/a'}},
    *({'192.0.2.1': {port: '/synthetic/a'}} for port in ['0', '65536', '022', '-1', 'true', '{{ port }}']),
    *({'192.0.2.1': {'22': path}} for path in [None, [], 'relative', '/{{ key }}', '/key\n', '/unknown']),
    {'192.0.2.1': {'22': '/synthetic/a'}},  # missing second identity
    {'192.0.2.1': {'22': '/synthetic/a', '2222': '/synthetic/a'}},
    {'BAO.test': {'22': '/synthetic/a'}, 'bao.test': {'22': '/synthetic/b'}},
    {'2001:db8::1': {'22': '/synthetic/a'}, '2001:db8:0::1': {'22': '/synthetic/b'}},
])
def test_reject_invalid_target_maps(summary, isolated_test_dir, target_map):
    values = delegated_controller_vars()
    values[TARGET_MAP] = target_map
    with pytest.raises(summary.SummaryError):
        validate(summary, isolated_test_dir, values)


@pytest.mark.parametrize('case', ['missing-host-map', 'missing-target-map', 'missing-expression',
                                 'old-expression', 'arbitrary-expression', 'nontransport', 'duplicate-port'])
def test_reject_partial_or_mixed_transport(summary, isolated_test_dir, case):
    values = delegated_controller_vars()
    if case == 'missing-host-map': del values[KEY_MAP]
    if case == 'missing-target-map': del values[TARGET_MAP]
    if case == 'missing-expression': del values[EXPRESSION]
    if case == 'old-expression': values[EXPRESSION] = CI_CONTROLLER_VARS[EXPRESSION]
    if case == 'arbitrary-expression': values[EXPRESSION] = '{{ other_map[ansible_host] }}'
    if case == 'nontransport': values['ansible_host'] = '192.0.2.99'
    if case == 'duplicate-port':
        values = json.dumps(values).replace('"2222": "/synthetic/b"', '"22": "/synthetic/b"')
    with pytest.raises(summary.SummaryError):
        validate(summary, isolated_test_dir, values)
