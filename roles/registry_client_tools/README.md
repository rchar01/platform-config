# registry_client_tools

Installs pinned client tools used by registry smoke tests on `registry_clients` hosts.

Current tooling:

- Helm `v4.2.2` from `get.helm.sh`, installed at `/usr/local/bin/helm` with a pinned SHA-256 checksum.

This role intentionally does not install Podman. Registry client hosts that need runnable image smoke tests should also be `container_hosts`, where `podman_host` installs Podman.

`registry_client_tools_helm_validate_certs` defaults to `true`. An approved
temporary per-host `false` override disables server-certificate verification for
the Helm download, retaining `get_url` redirect behavior and checksum checks.
Restore verification after CA trust repair and a successful strict-TLS download;
an installed Helm replay skips that download. Other TLS settings are unaffected.
