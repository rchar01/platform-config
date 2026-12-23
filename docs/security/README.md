# Security and Trust

Choose the client and the owner of the key first. A trust anchor, an SSH host
key and a service certificate solve different problems. A successful check in
one environment cannot establish another client's trust.

| Task | Procedure |
| --- | --- |
| Prepare SSH and verify host identity | [Host bootstrap](../ansible-host-bootstrap.md) |
| Decide where input files belong | [Private configuration](../private-config.md) · [Secrets](../secrets.md) |
| Install reviewed CA anchors on a Rocky node | [Offline CA preparation](../rocky-ca-trust.md) · [RKE2 preflight](../rke2-operations.md#bootstrap-source-preflight) |
| Change host firewall policy or enable enforcement | [Firewalld](../firewalld.md) |
| Operate an explicitly controller-managed leaf | [Controller PKI](controller-pki.md) |
| Keep leaf keys on the target | [PKI exchange setup](../pki-exchange-setup.md) · [Local layout](../pki-local-layout.md) · [GitLab packages](../pki-gitlab-package.md) |
| Review service-specific requirements | [Registry](../registry-host-local-pki-workflow.md) · [OpenBao](../openbao-initial-deployment.md) · [Monitoring](../pki-exchange-setup.md#monitoring-pki-direction) |

## Target-Local Exchange

Use `platform-tools` v4.0.0 or newer and the reviewed target-installed
`platform-pki` SHA-256 pin. GitLab package commands belong to
`platform-pki gitlab-package`. Filesystem exchange uses pre-provisioned
access to fixed target directories. Only the signed request and response
payloads cross that boundary. Ansible orchestrates the selected workflow;
it never transfers the leaf key or accepts arbitrary package coordinates.

Review the service's supported issuance and activation phases before making
a request. Initial issuance does not imply support for renewal or migration.
Treat signing, transfer, trust installation and endpoint testing as separate
authorization and verification steps.
