"""Fixed-query subprocess boundary, including a five-second bounded failure reap."""

import functools
import os
import re
import selectors
import signal
import subprocess
import time


class ReadOnlyCommandError(RuntimeError):
    pass


def readonly_call(native, argv, data=None, timeout=30, optional=False):
    if (type(argv) is not list or not all(type(item) is str for item in argv)
            or data is not None or type(timeout) not in (int, float) or not 0 < timeout <= 30
            or type(optional) is not bool):
        raise ReadOnlyCommandError("readonly-command-scope")
    kube = argv[:len(native.KUBECTL)] == native.KUBECTL and len(argv) == len(native.KUBECTL) + 2
    kube = kube and argv[-2] == "get" and argv[-1].startswith("--raw=/")
    cri = (len(argv) == 9 and argv[:8] == ["/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint",
           "unix:///run/k3s/containerd/containerd.sock", "--image-endpoint", "unix:///run/k3s/containerd/containerd.sock",
           "inspect", "--output", "json"] and re.fullmatch(r"[0-9a-f]{64}", argv[8]))
    service = argv == ["systemctl", "show", "rke2-server.service", "--property=" +
                      "LoadState,ActiveState,SubState,UnitFileState,MainPID,InvocationID,ExecStart,Environment,EnvironmentFiles,DropInPaths,FragmentPath,User"]
    if not (kube or cri or service):
        raise ReadOnlyCommandError("readonly-command-scope")
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "HOME": "/root"})
    completed = False
    try:
        output = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as poll:
            poll.register(proc.stdout, selectors.EVENT_READ)
            while poll.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ReadOnlyCommandError("readonly-command-timeout")
                for key, _ in poll.select(min(1, remaining)):
                    chunk = os.read(key.fileobj.fileno(), min(65536, native.MAX_OUTPUT + 1 - len(output)))
                    if chunk:
                        output.extend(chunk)
                        if len(output) > native.MAX_OUTPUT:
                            raise ReadOnlyCommandError("readonly-command-output")
                    else:
                        poll.unregister(key.fileobj)
        rc = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
        if rc:
            if optional:
                return None
            raise ReadOnlyCommandError("readonly-command-failed")
        decoded = output.decode("utf-8").strip()
        completed = True
        return decoded
    finally:
        try:
            if not completed or proc.poll() is None:
                uncertain = False
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    uncertain = True
                try:
                    proc.wait(timeout=5)
                except (subprocess.TimeoutExpired, OSError):
                    uncertain = True
                if uncertain:
                    raise ReadOnlyCommandError("readonly-command-reap-unverified") from None
        finally:
            proc.stdout.close()


def install_readonly_call(native):
    native.call = functools.partial(readonly_call, native)
