# Writing Tests

Use the [repository commands](../testing.md) for setup and execution. This
guide covers fixture and assertion design. See the [subprocess harness](../../tests/python/conftest.py)
and [a short command test](../../tests/python/test_inventory_helpers.py) for
working examples.

## Testing Model

Use the smallest test layer that can establish the behavior being claimed.
Fast, deterministic tests should form the default suite. Tests that download
artifacts, start services, modify network namespaces, or require a container
engine should normally be separate, opt-in integration lanes.

A practical split is:

| Layer | Typical driver | Purpose | Default suite |
|---|---|---|---|
| Source contract | pytest | Check defaults, task ordering, schemas, and safety invariants | Yes |
| Render or command behavior | pytest plus subprocesses | Render configuration, invoke helpers, and check success and failure paths | Yes |
| Disposable system integration | Bash plus a container engine | Exercise packages, systemd, networking, native validators, and idempotency | Usually no |
| Environment acceptance | An operator workflow or dedicated harness | Prove behavior on a realistic disposable or staging environment | No |

The layers are not interchangeable. A source assertion does not prove runtime
behavior, and a successful syntax check does not prove convergence or
idempotency. Documentation should state what each test proves and what remains
outside its scope.

## Choosing Python Or Bash

Choose Python and pytest when tests benefit from:

- Fixtures and automatic temporary-directory cleanup.
- Parametrized boundary and invalid-input cases.
- Structured parsing of JSON, YAML, or generated files.
- Precise assertions and readable failure diagnostics.
- Mocking or controlled replacement of external commands.
- Parallel execution with worker-local isolation.
- Testing a command-line program through a subprocess while retaining Python
  for setup and assertions.

Choose Bash when the scenario is fundamentally a shell-level integration:

- Starting and stopping disposable containers or services.
- Exercising systemd, package managers, networking, signals, or process state.
- Composing several native command-line tools where Python would only add a
  second orchestration layer.
- Verifying an image, package, or service in an environment close to its target
  operating system.

Do not use Bash merely because the program under test is a shell script. A
shell program can often be tested more safely from pytest, with isolated input,
captured output, explicit timeouts, and parametrized failure cases. Conversely,
do not rewrite a clear container lifecycle test in Python only to make every
test use the same language.

## Python Test Implementation

### Configure Pytest Centrally

Use the existing [pytest configuration](../../pyproject.toml) for discovery,
strict markers, required plugins and warning policy. Register a marker before
using it. Keep plugin pins aligned with [test requirements](../../requirements-test.txt).

### Isolate Every Test

Shared fixtures should establish a known environment rather than inheriting a
developer's workstation state. Common fixtures include:

- `repo_root`: resolves and validates the repository root.
- `tmp_path`: provides invocation-local temporary state.
- A worker name: distinguishes pytest-xdist workers.
- A worker-local test directory: prevents parallel tests from sharing files.
- A sanitized environment: sets temporary `HOME`, cache, configuration, and
  tool-specific temporary directories.
- A command runner: invokes subprocesses from a known directory with the
  sanitized environment.

Only inherit environment variables that tests genuinely require, such as
`PATH` or certificate trust paths. Do not inherit credentials, SSH agent
sockets, production configuration, or unrelated tool settings by default.

Set temporary locations explicitly for tools that otherwise write into the
source tree or the user's home directory. For Python and pytest, disabling
bytecode and cache writes is useful when tests run against a read-only source
mount.

### Use A Safe Subprocess Harness

Command tests should invoke argument arrays, not shell command strings. A
reusable subprocess harness should:

- Record the argument vector, exit status, standard output, standard error, and
  duration.
- Set `stdin` to a non-interactive source so a test cannot wait for input.
- Apply an explicit timeout.
- Start the child in its own process session.
- On timeout, terminate the owned process group and escalate if necessary.
- Preserve partial output in timeout diagnostics.
- Provide explicit success and failure assertions.
- Redact tokens, temporary credentials, or other sensitive values from failure
  messages.

Starting a separate process session is important when a tested helper creates
children. Killing only the direct process can leave descendants running and
make later tests flaky. Cleanup must target only the process group owned by the
test so unrelated processes are not affected.

### Test Observable Contracts

Useful Python test patterns include:

- **Source contracts:** verify safety defaults, required task ordering, or the
  absence of prohibited configuration.
- **Rendered output:** run the real renderer against a fixture, then assert the
  generated configuration, unit, or script content.
- **Command behavior:** invoke the real helper and assert exit status, output,
  file changes, and permissions.
- **Negative behavior:** prove invalid, unsafe, incomplete, or conflicting
  inputs fail before mutation.
- **Boundary behavior:** parametrize minimum, maximum, empty, malformed, and
  type-coercion cases.
- **Idempotency:** run convergence twice and require the second run to report no
  changes.
- **Candidate preservation:** prove failed validation does not replace the last
  valid configuration.
- **Mutation sensitivity:** deliberately alter a fixture or source sample and
  prove that a safety scanner or assertion detects the change.

Prefer semantic parsing over raw text matching when a stable parser exists.
Text assertions remain appropriate for shell fragments, ordering contracts, or
security-sensitive strings where exact output is itself the interface.

### Test External Configuration Tools

When testing tools such as Ansible, wrap the real executable in a small Python
helper that builds an argument list and delegates to the subprocess harness.
The helper can consistently support:

- An inventory path.
- Extra variables encoded as structured data.
- Limits or selectors.
- Syntax-check mode.
- Environment additions.
- A scenario-appropriate timeout.

Use small public fixtures with synthetic addresses and values. A render fixture
can redirect generated files into a temporary directory, allowing the role or
template to run without changing the test container or contacting managed
hosts.

### Separate Parallel And Serial Tests

Parallel execution is safe only when every test owns its files, ports,
processes, and resource names. Tests that coordinate child-process timing,
global locks, fixed ports, or shared external state should carry a registered
`serial` marker.

`make test-parallel` runs the two selections separately. Verify a suspected
timing problem with the serial target before changing markers.

The two parallel-target selections must be disjoint and together collect the
same tests as the authoritative suite. Parallel execution is a feedback
optimization, not evidence of additional coverage.

## Bash Integration Test Implementation

Use strict Bash mode and register cleanup before allocating resources.
Track container IDs and private workspace ownership explicitly; retain
unknown state. Report cleanup failures even if the assertions passed.

A robust scenario normally follows this sequence:

1. Check required commands and fixture inputs.
2. Allocate unique container, network, volume, and temporary-file names.
3. Install an `EXIT` trap before creating resources.
4. Start a disposable target environment.
5. Wait for readiness with a bounded retry loop.
6. Apply or invoke the real implementation.
7. Assert the exact expected state.
8. Exercise relevant rejection and failure paths.
9. Run convergence again and assert idempotency when applicable.
10. Let the trap remove all resources on success, failure, or interruption.

Avoid assertions that only check whether a command returned zero. Inspect the
resulting service state, generated configuration, file mode, image identity,
network behavior, or native validator output. For a negative case, fail the
test if the unsafe command unexpectedly succeeds.

Use immutable image digests for artifacts whose exact identity matters. If a
mutable operating-system tag is intentionally used, document that the test
tracks the current image published under that tag rather than a byte-for-byte
reproducible root filesystem.

Container-backed Bash tests may need the host's container engine even when the
normal test container deliberately hides its socket. One safe pattern is to
run the lifecycle harness on the host while invoking render or configuration
commands through the development-container wrapper. Keep this lane opt-in and
make the trust boundary explicit.
