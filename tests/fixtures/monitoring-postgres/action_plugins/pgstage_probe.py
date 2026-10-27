import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import ModuleType

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        assert task_vars is not None
        args = self._task.args
        assert args['argv'][:2] == ['/usr/bin/python3', '-c']
        guard = ModuleType('guard')
        exec(compile(args['argv'][2], '<shipped-preflight>', 'exec'), guard.__dict__)
        spec = importlib.util.spec_from_file_location('target_io', os.environ['PGSTAGE_IO'])
        assert spec is not None and spec.loader is not None
        io = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(io)
        payload = json.loads(args['stdin'])
        root = Path(os.environ['PGSTAGE_STATE'])
        host = task_vars['inventory_hostname']
        state = root / (host + '.json')
        files = json.loads(state.read_text()) if state.exists() else {}
        scenario = task_vars.get('pgstage_failure', '')
        with tempfile.TemporaryDirectory() as temporary:
            target = io.TargetIO(Path(temporary), guard, payload, files=files, scenario=scenario)
            try:
                with target:
                    guard.preflight(payload)
                rc, output = 0, 'ready'
            except Exception as error:
                rc, output = 1, 'rejected'
                # Fixed guard reasons only, never a native command exception.
                if isinstance(error, guard.Rejected):
                    (root / (host + '.reason')).write_text(str(error))
        (root / (host + '.probe')).write_text(json.dumps(target.calls))
        return dict(changed=False, rc=rc, stdout=output, stderr='')
