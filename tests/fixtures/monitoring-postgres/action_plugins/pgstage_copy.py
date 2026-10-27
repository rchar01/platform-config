import json
import os
from pathlib import Path

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        assert task_vars is not None
        args = self._task.args
        path = Path(os.environ['PGSTAGE_STATE']) / (task_vars['inventory_hostname'] + '.json')
        files = json.loads(path.read_text()) if path.exists() else {}
        assert args['dest'] in ('/etc/monitoring/postgres/patroni.yml',
                                '/etc/containers/systemd/monitoring-postgres.container')
        assert str(args['owner']) == '0'
        changed = files.get(args['dest']) != args['content']
        if not self._task.check_mode:
            files[args['dest']] = args['content']
            path.write_text(json.dumps(files))
        return dict(changed=changed)
