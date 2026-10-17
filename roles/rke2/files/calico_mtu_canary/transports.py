"""Protected API and secret-bearing identity transport entrypoints."""

import json
import signal
import sys


def _transport_timeout(*_):
    raise TimeoutError()


def api_main():
    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _transport_timeout)
    signal.alarm(180)
    try:
        native_io.require(sys.argv in (["-c"], ["-c", NODE]), "api-scope")
        native_io.read("/var/lib/rancher/rke2/server/tls/server-ca.crt")
        native_io.KUBECTL.extend([
            "--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt",
            "--insecure-skip-tls-verify=false"])
        value = canary_api.observe(native_io)
        encoded = json.dumps(value, allow_nan=False)
        native_io.require(len(encoded.encode("utf-8")) <= 32768, "api-output-bound")
        print(encoded)
        return 0
    except Exception:
        print(json.dumps({"diagnostic_complete": False, "migration_authorized": False,
                          "reason": "mtu-api-observation-unavailable"}))
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def identity_main():
    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _transport_timeout)
    signal.alarm(20)
    try:
        native_io.require(sys.argv == ["-c", NODE], "identity-scope")
        fragments = native_io.CONFIG + ".d"
        if native_io.os.path.lexists(fragments):
            native_io.require(native_io.parents(fragments + "/entry"), "unsafe-identity-fragments")
            with native_io.os.scandir(fragments) as entries:
                native_io.require(next(entries, None) is None, "identity-config-fragments")
        # The controller must parse this with the frozen strict YAML reader and
        # bind node-name/node-ip to inventory, then compare exact before/after.
        print(json.dumps({"config": native_io.read(native_io.CONFIG, 0o600).decode("utf-8")}))
        return 0
    except Exception:
        print(json.dumps({"error": "native-identity-unavailable"}))
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
