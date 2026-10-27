"""Focused false-success checks for the opt-in image qualification fixture."""

from datetime import datetime, timedelta, timezone
from types import ModuleType

import pytest


def test_runtime_cap_evidence_rejects_early_crash_oom_and_runtime_error(repo_root):
    module = ModuleType('etcd_image_proof_test')
    path = repo_root / 'tests/fixtures/monitoring-etcd-validation/native.py'
    exec(compile(path.read_text(), str(path), 'exec'), module.__dict__)
    started = datetime(2026, 10, 27, tzinfo=timezone.utc)
    state = dict(Running=False, ExitCode=137, OOMKilled=False, Error='',
                 StartedAt=started.isoformat(), FinishedAt=(started + timedelta(seconds=120)).isoformat())
    assert module.require_cap_exit(state, 119) == 120
    # No portable numeric exit-code assumption: elapsed native runtime is bound.
    assert module.require_cap_exit({**state, 'ExitCode': 1}, 120) == 120
    for replacement, elapsed in [({'FinishedAt': (started + timedelta(seconds=2)).isoformat()}, 2),
                                 ({}, 2), ({'OOMKilled': True}, 120), ({'Error': 'runtime failed'}, 120),
                                 ({'ExitCode': 0}, 120), ({'ExitCode': True}, 120), ({'Running': True}, 120)]:
        with pytest.raises(AssertionError):
            module.require_cap_exit({**state, **replacement}, elapsed)
