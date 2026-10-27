"""Opt-in image proof inside a disposable rootless-nested tooling container.

Exercise the shipped temporary-copy/runtime/probe/cleanup implementation. Full
Ansible, installed-PKI authentication and production XFS/SELinux are separate.
"""

import sys

sys.dont_write_bytecode = True

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import ssl
import time
from types import ModuleType

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import jinja2
import yaml


ROOT = Path('/workspace')
ROLE = ROOT / 'roles/monitoring_etcd'
FIXTURE = Path('/tmp/isolated-etcd-image-proof')


def load(name, path):
    module = ModuleType(name)
    exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
    return module


native = load('isolated_runtime_image_proof', ROLE / 'files/isolated-validate.py')
stage = load('stopped_stage_image_proof', ROLE / 'files/stopped-stage.py')


def snapshot(path):
    result = {}
    for entry in (path, *sorted(path.rglob('*'))):
        info = entry.lstat()
        result[str(entry.relative_to(path))] = [info.st_dev, info.st_ino, info.st_uid,
                                               info.st_gid, info.st_mode, info.st_nlink,
                                               hashlib.sha256(entry.read_bytes()).hexdigest() if entry.is_file() else None]
    return result


def inputs(label, ip_san):
    source = FIXTURE / label
    source.mkdir(mode=0o700)
    (source / 'pki').mkdir(mode=0o700)
    members = [dict(name=f'etcd-{index}', dns=f'etcd-{index}.qualification.invalid', address=f'192.0.2.{60 + index}')
               for index in (1, 2, 3)]
    local = {**members[0], 'members': members}
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic isolated etcd CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=8000))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA384()))
    key = ec.generate_private_key(ec.SECP384R1())
    sans = [x509.DNSName(local['dns'])]
    if ip_san:
        sans.append(x509.IPAddress(ipaddress.ip_address(local['address'])))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, local['dns'])]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2192))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName(sans), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA384()))
    pki = {
        'pki/ca.crt': (ca.public_bytes(serialization.Encoding.PEM), 0o644, 0),
        'pki/tls.crt': (leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM), 0o644, 0),
        'pki/tls.key': (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()), 0o640, 10001),
    }
    variables = yaml.safe_load((ROLE / 'defaults/main.yml').read_text())
    variables.update(yaml.safe_load((ROLE / 'vars/main.yml').read_text()))
    variables.update(monitoring_etcd_cluster_members=members, monitoring_etcd_node_name=local['name'],
                     monitoring_etcd_node_dns=local['dns'], monitoring_etcd_node_address=local['address'],
                     monitoring_etcd_initial_cluster_token='synthetic-isolated-image-proof')
    environment = jinja2.Environment(loader=jinja2.FileSystemLoader(ROLE / 'templates'), trim_blocks=True,
                                     keep_trailing_newline=True, undefined=jinja2.StrictUndefined)
    environment.filters.update(to_json=json.dumps, bool=bool)
    for _ in range(5):
        for name, value in variables.items():
            if isinstance(value, str) and '{{' in value:
                variables[name] = environment.from_string(value).render(variables)
    contract = dict(image=dict(reference=stage.IMAGE, manifest_digest=stage.MANIFEST, architecture='amd64',
                               runtime_uid='10001', runtime_gid='10001'), member=members[0],
                    cluster=dict(members=members, token=variables['monitoring_etcd_initial_cluster_token'], state='new'),
                    ports=dict(client=2379, peer=2380), logging=dict(logger='zap', level=variables['monitoring_etcd_log_level']),
                    pki_checksums=[stage.digest(value[0]) for value in pki.values()],
                    template_checksums=[stage.digest((ROLE / 'templates' / name).read_bytes()) for name in
                                        ('etcd.yml.j2', 'monitoring-etcd.container.j2', 'validate-config.sh.j2')])
    contract_text = json.dumps(contract)
    values = dict(contract=contract_text, revision=stage.digest(contract_text.encode()),
                  config=environment.get_template('etcd.yml.j2').render(variables),
                  quadlet=environment.get_template('monitoring-etcd.container.j2').render(variables))
    stage.content(values, local)
    files = {**pki, 'etcd.yml': (values['config'].encode(), 0o640, 10001),
             'bundle-contract.json': (contract_text.encode(), 0o640, 10001)}
    for name, (data, _, _) in files.items():
        native.write(source / name, data)
    before = snapshot(source)

    def recheck():
        assert snapshot(source) == before, 'synthetic source changed'

    return values, local, files, recheck


def empty_runtime():
    assert not list(native.RUN.glob(native.PREFIX + '*')), 'retained validation workspace'
    assert json.loads(native.command([native.PODMAN, 'ps', '--all', '--format=json']).stdout) == [], 'retained container'


def report_failure(error):
    # Only synthetic fixture commands run here. Inspect captured failure details
    # without changing the helper's command execution or production diagnostics.
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        print(f'Fixture failure: {type(error).__name__}: {error}', file=sys.stderr)
        frame = error.__traceback__
        while frame is not None:
            if frame.tb_frame.f_code.co_name == 'command':
                result = frame.tb_frame.f_locals.get('result')
                if result is not None:
                    print(f'Native rc={result.returncode}; stderr={result.stderr[:4096]!r}', file=sys.stderr)
            frame = frame.tb_next
        error = error.__context__


def require_cap_exit(state, elapsed):
    assert state['Running'] is False and type(state['ExitCode']) is int and state['ExitCode'] != 0, state
    assert state['OOMKilled'] is False and state['Error'] == '', state
    started = datetime.fromisoformat(state['StartedAt'])
    finished = datetime.fromisoformat(state['FinishedAt'])
    duration = (finished - started).total_seconds()
    assert 115 <= duration <= 145 and 110 <= elapsed <= 145, (duration, elapsed)
    return duration


def main():
    os.umask(0o077)
    assert len(sys.argv) == 1 and os.geteuid() == os.getegid() == 0
    FIXTURE.mkdir(mode=0o700)
    native.prerequisites()
    empty_runtime()
    image, = json.loads(native.command([native.PODMAN, 'image', 'inspect', stage.IMAGE]).stdout)
    assert image['Digest'] == stage.IMAGE_DIGEST and stage.IMAGE in image['RepoDigests']
    assert image['Os'] == 'linux' and image['Architecture'] == 'amd64' and image['Config']['User'] == '0'
    print(json.dumps(dict(python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
                          podman=native.command([native.PODMAN, '--version']).stdout.decode().strip(),
                          image_id=image['Id'], image_digest=image['Digest'],
                          helper_sha256=stage.digest((ROLE / 'files/isolated-validate.py').read_bytes())), sort_keys=True), flush=True)
    for label, include_ip in (('dns-only', False), ('dns-and-ip', True)):
        values, local, files, recheck = inputs(label, include_ip)
        native.disposable(stage, values, local, files, recheck)
        empty_runtime()
        print(f'PASS {label}: both TLS listeners, all negative probes, clean exit/removal, unchanged source', flush=True)

    values, local, files, recheck = inputs('malformed-config', True)
    values['config'] += 'invalid-yaml: [\n'
    try:
        native.disposable(stage, values, local, files, recheck)
    except (ValueError, OSError) as error:
        print(f'Observed malformed native configuration rejection: {type(error).__name__}', flush=True)
    else:
        raise AssertionError('Malformed etcd configuration unexpectedly passed')
    recheck()
    empty_runtime()
    print('PASS malformed native configuration: rejected, owned cleanup complete, unchanged source', flush=True)

    values, local, files, recheck = inputs('runtime-cap', True)
    original_runtime = native.Runtime
    capped = []

    class CappedRuntime(original_runtime):
        def start(self):
            super().start()
            self.started_observation = time.monotonic()

        def prove(self):
            # The actual shipped create/start/namespace path and fixed 120-second
            # cap run unchanged. Only the proof callback waits instead of probing,
            # simulating a controller that misses the deadline, not actual SSH loss.
            super().prove()
            capped.append(self)
            deadline = time.monotonic() + 145
            while time.monotonic() < deadline:
                state = self.inspect()['State']
                if state['Running'] is False:
                    duration = require_cap_exit(state, time.monotonic() - self.started_observation)
                    print(f'Observed independent runtime cap: exit={state["ExitCode"]}, duration={duration:.3f}s', flush=True)
                    return
                time.sleep(1)
            raise AssertionError('Native container runtime cap did not fire')

    native.Runtime = CappedRuntime
    try:
        try:
            native.disposable(stage, values, local, files, recheck)
        except ValueError as error:
            assert str(error) == 'premature-exit', error
        else:
            raise AssertionError('Runtime-cap expiry was reported as successful validation')
        runtime, = capped
        assert runtime.work.is_dir() and (runtime.work / 'cid').is_file(), 'uncertain evidence not retained'
        assert runtime.inspect()['State']['Running'] is False
        # Explicit recovery of this synthetic, inspected CID; production never
        # discovers or cleans retained work automatically.
        runtime.cleanup(False)
        shutil.rmtree(runtime.work)
    finally:
        native.Runtime = original_runtime
    recheck()
    empty_runtime()
    print('PASS runtime cap: no success, evidence retained, explicit owned fixture recovery complete', flush=True)
    print('IMAGE PROOF PASSED; full target orchestration, SELinux, real networking and SSH loss remain separate', flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        report_failure(error)
        raise
