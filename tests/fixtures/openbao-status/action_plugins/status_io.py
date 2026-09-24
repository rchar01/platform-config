"""Only HTTP, observation waits and fixed target-CA stat are doubled."""

import base64
import json
from pathlib import Path

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        task_vars = task_vars or {}
        super().run(tmp, task_vars)
        args = self._task.args
        kind = args["kind"]
        url = args.get("url", "")
        headers = args.get("headers", {})
        token_file = task_vars.get("openbao_status_token_file", {})
        content = token_file.get("content", "")
        # Log only routing and presence/equality flags, never headers or module args.
        event = {
            "kind": kind, "role_host": task_vars["inventory_hostname"],
            "host": self._task.delegate_to, "uri": url,
            "ca": args.get("ca_path", args.get("path", "")),
            "controller_ca": task_vars["openbao_tls_ca_src"],
            "become": self._play_context.become,
            "become_user": self._play_context.become_user,
            "connection": self._connection.transport,
            "pipelining": self._templar.template(task_vars.get("ansible_pipelining", False)),
            "ssh_pipelining": self._templar.template(task_vars.get("ansible_ssh_pipelining", False)),
            "check_mode": self._task.check_mode,
            "method": args.get("method"), "strict_tls": args.get("validate_certs"),
            "proxy": args.get("use_proxy"), "redirects": args.get("follow_redirects"),
            "token_read": bool(content),
            "token_stat": bool(task_vars.get("openbao_status_token_stat")),
            "has_status_header": "X-Vault-Token" in headers,
            "header_matches_controller_token": bool(content) and headers.get("X-Vault-Token")
            == base64.b64decode(content).decode().strip(),
        }
        with Path(task_vars["fixture_log"]).open("a") as stream:
            stream.write(json.dumps(event) + "\n")
        fault = task_vars["fixture_fault"]
        if kind == "wait_for":
            return {"changed": False}
        if kind == "stat":
            assert args["path"] == "/etc/openbao/tls/ca.crt"
            assert args["follow"] is False and args["checksum_algorithm"] == "sha256"
            return {"changed": False, "stat": {
                "exists": True, "isreg": True, "islnk": False,
                "nlink": 1, "uid": 0, "mode": "0644",
                "checksum": "0" * 64 if fault == "ca-drift" and self._task.delegate_to == "bao-2"
                else task_vars["openbao_tls_ca_sha256"],
            }}
        assert kind == "uri" and args["method"] == "GET"
        if url.endswith("/health"):
            active = "//bao-2." in url
            return {"changed": False, "status": 200 if active else 429, "json": {
                "initialized": True, "sealed": False, "standby": not active,
                "version": "2.6.1",
                "cluster_id": "other-cluster" if fault == "bad-health" and "//bao-3." in url
                else "test-cluster",
            }}
        if url.endswith("/sys/storage/raft/configuration"):
            return {"changed": False, "status": 200, "json": {"data": {"config": {
                "index": 24, "servers": [
                    {"node_id": f"raft-{i}", "address": f"bao-{i}.test.invalid:8201",
                     "voter": True, "leader": i == 2}
                    for i in range(1, 4)
                ],
            }}}}
        assert url.endswith("/sys/audit")
        if fault == "audit-failure":
            return {"changed": False, "failed": True, "status": 403,
                    "msg": "Synthetic audit read denied"}
        return {"changed": False, "status": 200, "json": {"data": {
            f"file-audit-{i}/": {"type": "file", "options": {
                "file_path": f"/openbao/audit-{i}/audit.log",
            }} for i in (1, 2)
        }}}
