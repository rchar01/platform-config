"""Run the complete native authorization matrix in one target-side invocation.

No concurrency or persistent files: batching removes repeated Ansible transport
without increasing API pressure or replacing effective authorization with RBAC
interpretation. Native command output is never included in diagnostics.
"""

import json
import os
import re
import subprocess
import sys


LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
IDENTIFIER = r"[a-z](?:[a-z0-9-]*[a-z0-9])?"
GROUP = LABEL + r"(?:\." + LABEL + r")*"
NAME = r"[A-Za-z0-9*][A-Za-z0-9._:/*-]*"
FIELDS = {"identity_namespace", "account", "verb", "resource", "namespace", "allowed"}


def probe_argv(kubectl, probe):
    return kubectl + [
        "auth", "can-i", probe["verb"], probe["resource"],
        "--as=system:serviceaccount:" + probe["identity_namespace"] + ":" + probe["account"],
        "--as-group=system:serviceaccounts",
        "--as-group=system:serviceaccounts:" + probe["identity_namespace"],
        "--as-group=system:authenticated",
    ] + (["-n", probe["namespace"]] if probe["namespace"] else []) + (
        ["--subresource=" + probe["subresource"]] if "subresource" in probe else [])


def validate(payload):
    if not isinstance(payload, dict) or set(payload) != {"kubectl", "probes"}:
        raise ValueError("invalid-input")
    kubectl, probes = payload["kubectl"], payload["probes"]
    if (not isinstance(kubectl, list) or len(kubectl) != 4
            or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in kubectl)
            or not os.path.isabs(kubectl[0]) or not os.path.isabs(kubectl[2])
            or kubectl[1] != "--kubeconfig" or kubectl[3] != "--request-timeout=30s"
            or not isinstance(probes, list) or not probes):
        raise ValueError("invalid-input")
    for probe in probes:
        if (not isinstance(probe, dict) or not FIELDS.issubset(probe)
                or set(probe) - (FIELDS | {"subresource"}) or type(probe["allowed"]) is not bool):
            raise ValueError("invalid-probe")
        patterns = {
            "identity_namespace": LABEL, "account": GROUP, "verb": IDENTIFIER,
            "resource": IDENTIFIER + r"(?:\." + GROUP + r")?(?:/" + NAME + r")?",
            "namespace": r"(?:" + LABEL + r")?", "subresource": IDENTIFIER,
        }
        if any(not isinstance(probe[key], str) or re.fullmatch(patterns[key], probe[key]) is None
               for key in probe if key != "allowed"):
            raise ValueError("invalid-probe")
    return kubectl, probes


def inspect(payload, run=subprocess.run):
    # Validate the entire matrix before the first API request.
    kubectl, probes = validate(payload)
    for index, probe in enumerate(probes):
        failure = None
        try:
            result = run(probe_argv(kubectl, probe), stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=35, check=False)
            if result.returncode not in (0, 1):
                failure = "command-error"
            elif result.stdout.strip() != (b"yes" if probe["allowed"] else b"no"):
                failure = "unexpected-authorization"
        except subprocess.TimeoutExpired:
            failure = "command-timeout"
        except OSError:
            failure = "command-unavailable"
        if failure:
            return {"complete": False, "checked": index, "failed_index": index,
                    "reason": failure, "probe": probe}
    return {"complete": True, "checked": len(probes)}


def main():
    try:
        result = inspect(json.load(sys.stdin))
    except (ValueError, TypeError, UnicodeError):
        result = {"complete": False, "checked": 0, "reason": "invalid-input"}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
