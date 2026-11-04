"""Execute the shipped DNF tasks with native modules on a disposable file tree."""
import os
from pathlib import Path
import stat

import pytest
import yaml


ACTION = '''
import os
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        v = task_vars or {}
        args = dict(self._task.args)
        original = args['path']
        assert original in ('/etc', '/etc/dnf', '/etc/dnf/vars', '/etc/dnf/vars/infra')
        args['path'] = str(Path(v['fixture_root']) / original.lstrip('/'))
        kind = self._task.action.rsplit('_', 1)[-1]
        if kind == 'stat':
            assert all(args[key] is False for key in ('follow', 'get_checksum', 'get_mime', 'get_attributes'))
        else:
            assert args == dict(path=args['path'], state='file', owner='root', group='root', mode='0644', follow=False)
            args['owner'], args['group'] = str(os.getuid()), str(os.getgid())
        result = self._execute_module(module_name='ansible.builtin.' + kind, module_args=args, task_vars=v, tmp=tmp)
        if kind == 'stat' and result.get('stat', {}).get('exists'):
            result['stat']['uid'] = 1000 if v.get('fixture_foreign') and original.endswith('/infra') else 0
            result['stat']['gid'] = 0
        return result
'''


@pytest.fixture
def baseline(repo_root, isolated_test_dir, command_runner):
    project = isolated_test_dir / 'project'
    (project / 'tasks').mkdir(parents=True)
    (project / 'plugins/action').mkdir(parents=True)
    root = isolated_test_dir / 'root'
    target = root / 'etc/dnf/vars/infra'
    target.parent.mkdir(parents=True)
    target.write_bytes(b'unchanged-variable\n')
    target.chmod(0o664)
    tasks = yaml.safe_load((repo_root / 'roles/common/tasks/dnf_variables.yml').read_text())
    for task in tasks:
        for kind in ('stat', 'file'):
            module = 'ansible.builtin.' + kind
            if module in task:
                task['fixture_' + kind] = task.pop(module)
    (project / 'tasks/dnf_variables.yml').write_text(yaml.safe_dump(tasks, sort_keys=False))
    for kind in ('stat', 'file'):
        (project / f'plugins/action/fixture_{kind}.py').write_text(ACTION)
    # Keep the shipped inclusion and distro condition; unrelated common tasks
    # are outside this focused fixture. Base OS ordering is asserted below.
    entry = yaml.safe_load((repo_root / 'roles/common/tasks/main.yml').read_text())[0]
    assert entry['ansible.builtin.import_tasks'] == 'dnf_variables.yml'
    (project / 'tasks/main.yml').write_text(yaml.safe_dump([entry]))
    (project / 'ansible.cfg').write_text('[defaults]\naction_plugins=plugins/action\n')

    def run(check=False, distribution='Rocky', foreign=False):
        play = [dict(name='baseline', hosts='localhost', gather_facts=False,
            vars=dict(ansible_connection='local', ansible_python_interpreter=os.sys.executable,
                fixture_root=str(root), fixture_foreign=foreign,
                ansible_facts=dict(distribution=distribution)),
            tasks=[{'ansible.builtin.import_tasks': 'tasks/main.yml'}])]
        (project / 'play.yml').write_text(yaml.safe_dump(play, sort_keys=False))
        command = ['ansible-playbook', '-i', 'localhost,', 'play.yml']
        if check:
            command.append('--check')
        return command_runner.run(command, cwd=project,
            environment={'ANSIBLE_CONFIG': str(project / 'ansible.cfg')}, timeout=45)
    return run, target


def test_normal_baseline_check_apply_and_replay(baseline, repo_root):
    run, target = baseline
    before = target.stat()
    content = target.read_bytes()
    assert 'changed=1' in run(check=True).assert_success().stdout
    assert stat.S_IMODE(target.stat().st_mode) == 0o664
    assert 'changed=1' in run().assert_success().stdout
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert 'changed=0' in run().assert_success().stdout
    assert target.read_bytes() == content
    assert (target.stat().st_ino, target.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    roles = yaml.safe_load((repo_root / 'playbooks/base-os.yml').read_text())[0]['roles']
    assert roles.index('common') < roles.index('packages')


def test_absent_file_is_not_created_and_other_distros_are_untouched(baseline):
    run, target = baseline
    assert 'changed=0' in run(distribution='Debian').assert_success().stdout
    assert stat.S_IMODE(target.stat().st_mode) == 0o664
    target.unlink()
    assert 'changed=0' in run(check=True).assert_success().stdout
    assert 'changed=0' in run().assert_success().stdout
    assert not target.exists()


@pytest.mark.parametrize('unsafe', ['symlink', 'hardlink', 'parent-write', 'foreign'])
def test_unsafe_paths_fail_without_permission_change(baseline, unsafe):
    run, target = baseline
    retained = target
    if unsafe == 'symlink':
        retained = target.with_name('retained')
        target.rename(retained)
        target.symlink_to('retained')
    elif unsafe == 'hardlink':
        os.link(target, target.with_name('alias'))
    elif unsafe == 'parent-write':
        target.parent.chmod(0o775)
    run(foreign=unsafe == 'foreign').assert_failure()
    assert stat.S_IMODE(retained.stat().st_mode) == 0o664
