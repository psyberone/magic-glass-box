# Containerized remote runner appliance

**Status: Milestone 19B complete. The compatibility matrix is accepted in
explicit `host_authority` mode, and `forge-20261120-rootless-c` accepts the
preferred-rootless deployment against exact source commit `30b1552`.**

The M15 SSH carrier proved the controlled-execution protocol against an
operator-owned host. Its first deployment installs the MGB runner and its
dependencies directly into a private host environment. The appliance design
makes Docker the only substantial remote runtime prerequisite: MGB reaches one
pinned, already-running controller container through a forced SSH command, and
all actual work still runs in fresh pinned job containers.

This changes deployment mechanics, not authority. It does not add a shell
capability, an agent-selected host, or arbitrary Docker access.

## Shape

```text
MGB execution carrier
        |
        | framed request on stdin; framed response on stdout
        v
dedicated forced-command SSH key
        |
        | fixed docker exec against one exact controller container
        v
containerized MGB runner controller
        |
        | exact candidate + operator-authored recipe
        v
fresh pinned job container
```

The controller and job roles remain separate:

- The **runner controller** is a long-lived protocol endpoint. It validates
  requests, owns durable remote job state, and drives job-container lifecycle.
- A **job container** is disposable and recipe-specific. Candidate validation,
  tests, tools, and optional artifact production happen there, never in the
  long-lived controller filesystem.

Running jobs directly through `docker exec` inside the controller would allow
one job to contaminate later work, share mutable process state, and evade
per-job image and resource identity. `docker exec` is therefore only the SSH
transport into the controller protocol. It is not the workload primitive.

## Remote prerequisite

An appliance-backed SSH controller requires:

1. OpenSSH and Docker on the remote machine.
2. An operator-loaded runner image pinned by immutable image ID. MGB never
   pulls or selects it during an invocation.
3. One already-running controller container with a read-only root, fixed
   non-root user, no external network, bounded resources, one operator-private
   state directory bind mounted at the same absolute host/container path, and
   access to one explicitly selected Docker engine.
4. A dedicated SSH key whose `authorized_keys` entry uses `restrict` and a
   fixed command with an explicit Docker context:

   ```text
   /usr/bin/docker --context <default|rootless> exec -i --user 65532:65532 <exact-container-id> /usr/local/bin/magic-glass-box-remote-runner invoke --config /etc/magic-glass-box/remote-runner.json
   ```

5. An inspected deployment identity registered with the MGB execution
   provider before any project capability is bound.

The forced command pins an exact controller ID, not a caller-provided name.
It also pins `default` for compatibility mode or `rootless` for the preferred
mode instead of inheriting the account's currently selected Docker context. It
ignores `SSH_ORIGINAL_COMMAND`, forwards no SSH environment, allocates no TTY,
and accepts only the bounded protocol document on stdin. A small fixed host
bridge may replace the literal command when deployment health checks are
needed, but it may only inspect and enter that one configured controller. It
must never evaluate caller text or expose a general host-command path.

## Docker authority

A container with the ordinary rootful Docker socket can generally obtain
host-root-equivalent authority. Putting the runner in a container standardizes
its environment; it does not make that socket harmless.

The preferred deployment therefore uses a dedicated rootless Docker daemon
owned by a credential-free remote runner account with one primary group and no
sudo, administrative, rootful-Docker, or unrelated project authority. The
controller may manage only that daemon's images, volumes, and job containers.
Compromise then reaches the deliberately narrow runner account rather than
host root or the human operator's home and credentials.

The controller and every disposable job run on that same rootless daemon. The
numeric `65532:65532` identity therefore maps consistently for the private
state bind. A disposable networkless, read-only, cap-dropped probe reads the
exact socket's group from inside the rootless engine namespace; the controller
receives that one numeric supplementary group and no other. On Forge this is
namespace GID `988`, mapped to host subordinate GID `297595`, not the host's
rootful-Docker GID `988`. Inspection requires one numeric group, the exact
`/run/user/<runner-uid>/docker.sock` source, and Docker's rootless security
marker. Compatibility mode instead requires the exact rootful socket and the
explicit `default` context. Neither mode silently follows the current CLI
context.

Rootful Docker may remain an explicitly accepted compatibility mode, labelled
as host-authority mode in inspection and registration. There is no silent
fallback from rootless to rootful. A generic HTTP “Docker socket proxy” is not
treated as a security boundary: any API broad enough to create arbitrary
containers and mounts is still broad authority.

## Protocol and authority

The appliance reuses the M15 submit, reconcile, inspect, cancel, and collect
contract. A deployment inspection should additionally bind:

- runner protocol and schema versions;
- controller image ID and deployment/configuration digest;
- persistent-state identity;
- rootless or explicitly accepted host-authority engine mode;
- supported repository object formats and bounded archive limits;
- recipe IDs, immutable recipe digests, and job image IDs; and
- controller and job resource ceilings.

The agent never supplies an SSH destination, controller identity, executable,
Docker argument, job image, or recipe argv. There is no generic
`exec(command)` operation. A requested “raw command” must first become an
operator-authored, digest-bound recipe and then run in a disposable job
container under an explicitly bound capability. Operator diagnostics remain
administrative actions and do not become agent authority.

Candidate archives continue to arrive over stdin through the existing raw Git
snapshot boundary. No source checkout, credential directory, or project path is
mounted from the SSH host into the controller. Results leave only through the
existing bounded status and evidence documents.

## Lifecycle

- **Install:** load the pinned image, create the private state directory and
  configuration volume, start the controller with fixed limits, inspect it,
  then install the forced key.
- **Restart:** restart the same container ID with its durable state bind; an
  interrupted invocation is reconciled through the ordinary operation ledger.
- **Upgrade:** create and inspect a new controller beside the old one, drain
  active jobs, atomically switch the forced-command entry and registered
  deployment identity, then retire the old controller. Tags such as `latest`
  never authorize an upgrade.
- **Removal:** revoke the project binding and SSH key before removing the
  controller or state. Historical operations retain the old deployment
  identity even when reconciliation is no longer possible.

## Acceptance proof

M19B is complete only when a repeatable live proof demonstrates all of the
following; full M19 completion additionally requires the separate M19A storage
admission proof:

- the remote host has no MGB Python package or Git dependency outside the
  image, while the protocol still operates through Docker and OpenSSH;
- a requested SSH shell command is ignored and reaches only the fixed runner
  entrypoint;
- a stopped, missing, or substituted controller fails closed;
- the inspection identity distinguishes rootless from explicitly accepted
  host-authority mode;
- controller restart preserves durable job identity and supports reconciliation
  without creating a duplicate;
- exact-candidate success, lost-response recovery, cancellation, timeout, and
  bounded evidence collection still pass;
- two jobs cannot contaminate one another through controller filesystem or
  process state;
- no generic command, Docker, SSH, credential, or host-mount authority reaches
  a worker; and
- credentials and private host/container paths remain absent from core state,
  worker-visible material, and normalized evidence.

Checkpoint 4 established that proof for explicit `host_authority` mode. The
accepted `forge-20261120-rootless-c` run now establishes the preferred
rootless-engine boundary with the same five-job matrix, so M19B is complete.

## Implemented checkpoint 1

The first checkpoint keeps the M15 request and job protocol unchanged while
establishing the object that later deployment checks will bind:

- remote-runner configuration schema 2 records the immutable controller image,
  protocol, private-state identity, engine mode, and controller ceilings;
- inspection returns canonical configuration and deployment digests without
  returning private paths or recipe commands;
- `host_authority` mode is invalid unless its explicit acceptance bit is true,
  while `rootless` mode rejects that acceptance bit rather than silently
  carrying a stale exception;
- the pinned controller image contains MGB plus Docker and Git clients, runs as
  numeric user `65532:65532`, and holds as a long-lived controller process;
  `docker exec` will enter separate `inspect` or `invoke` processes, never run
  jobs inside PID 1; and
- `make live-remote-appliance` creates fresh private configuration/state
  volumes and proves a read-only, networkless, resource-bounded controller can
  start and report the exact immutable image and deployment identity.

The smoke proof deliberately labels the local ordinary Docker engine as
explicitly accepted host-authority mode. It is not the M19B SSH proof and does
not establish rootless isolation, forced-command behavior, remote restart,
job-to-job isolation, or the full M15 recovery matrix. Those remain required
before this document's acceptance proof or M19 can be marked complete.

The checkpoint's serial gate passes 1,833 tests at 86% aggregate branch-aware
coverage. The isolated deployment-authority module is at 100% coverage; a
focused mutation pass killed 134 of 149 mutants (89.93%), with the 15 survivors
limited to diagnostic exception text or behaviorally equivalent encoding and
canonicalization changes.

## Implemented checkpoint 2

The second checkpoint turns the deployment identity into an operator-side
admission check. `magic-glass-box-remote-appliance inspect` accepts one exact
64-character controller ID and performs only two fixed, bounded Docker reads:

```text
/usr/bin/docker container inspect <exact-container-id>
/usr/bin/docker info --format {{json .}}
```

It rejects a missing, stopped, substituted, or image-drifted controller. The
inspection independently verifies the numeric image user and entrypoint,
read-only root, disabled network, dropped capabilities, no-new-privileges,
resource limits, restart and logging policy, exact three-mount policy, engine
mode, and the controller-reported signed deployment identity. Protocol and
schema versions must be integers rather than merely values that compare equal
to integers. The result is a canonical non-secret document binding the
controller image and ID, configuration/deployment/state identities, engine
identity and mode, protocol version, and the literal forced command. Its own
digest makes later substitution detectable.

The retained local proof now runs that inspector inside the exact controller
image and proves the configured numeric forced user can reach the explicitly
accepted host-authority engine. The serial gate passes 1,844 tests at 86%
aggregate branch-aware coverage; the deployment-authority module is at 100%
and its CLI is at 97%. A survivor-driven focused mutation campaign killed 931
of 1,027 mutants (90.65%); the remaining mutations are diagnostic text changes
or behaviorally equivalent validation/UTF-8 forms.

At checkpoint 2, the implementation did not yet install or exercise an OpenSSH
forced key. It does not prove that caller command text is ignored over SSH, remote
missing/stopped/substituted behavior, rootless-engine deployment, restart and
reconciliation on the remote host, the full M15 operation matrix, or
job-to-job isolation. Those remain explicit milestone work; the host-installed
M15 runner remains the accepted remote deployment meanwhile.

## Implemented checkpoint 3

The third checkpoint adds a repeatable, explicitly confirmed live proof in
`scripts/check_live_remote_appliance_ssh.py`. The operator-owned administrative
connection is used only to load the exact image, create proof-prefixed private
volumes/controller state, and install one temporary authorization. The actual
MGB path uses a fresh Ed25519 key, an authenticated host key read through that
trusted channel, `-F /dev/null`, strict host checking, disabled forwarding and
TTY, and an `authorized_keys` entry containing `restrict`, a one-hour expiry,
and the literal controller-ID command emitted by checkpoint 2.

The proof claims cleanup ownership before each remote create or key-install
effect, preflights every exact name and authorization marker, and retains a
recovery backup until key removal succeeds. A lost success response therefore
cannot silently strand authority. It refuses a root remote account, a
different image already occupying the configured tag, pre-existing proof
containers/volumes, and stale key or backup markers.

The accepted `forge-20261113-d` run proved all of the following against image
`sha256:facc793554142f025637c6c0fa21c7a08eec7cb5935132afb1bd092410487313`:

- caller text requesting a host `touch` was ignored while the bounded runner
  probe succeeded through the forced controller entrypoint;
- stopped and missing controller IDs failed closed;
- after removal, a running same-name replacement with a different ID also
  failed closed;
- restarting the original controller restored the same bounded protocol
  access;
- the host had no MGB runner installed, and the accepted rootful engine was
  reported as explicit `host_authority`; and
- the expiring key line, recovery backup, controller, volumes, and ephemeral
  private key were absent after completion. Only the exact runner image and a
  mode-`0600` local report were retained.

This live run also found and remediated a shared M15 carrier bug: an OpenSSH
`-o UserKnownHostsFile=...` value is reparsed as SSH-config text, so paths with
spaces must be explicitly quoted. MGB now quotes literal absolute paths and
rejects quote, backslash, token-expansion, environment-expansion, control, and
newline characters rather than letting OpenSSH reinterpret them.

The path-quoting regression's focused mutation campaign killed 21 of 26
mutants (80.77%). Every survivor changed diagnostic capitalization or text;
all mutations affecting validation or emitted OpenSSH configuration were
killed.

The checkpoint's serial gate passes 1,850 tests at 86% aggregate branch-aware
coverage.

Checkpoint 3 does not yet run a real submit/inspect/cancel/collect job through
the appliance. Durable restart reconciliation without duplication, the full
M15 exact-candidate/lost-response/cancellation/timeout/evidence matrix,
job-to-job contamination proof, worker-visible containment, and a preferred
rootless-engine deployment remain checkpoint 4 and milestone-exit work.

## Checkpoint 4 accepted host-authority proof

The first real-job preflight found an important namespace error before a job
was launched. A named state volume appears at `/var/lib/magic-glass-box` inside
the controller, but the Docker daemon reached through its socket interprets a
job's bind source in the host namespace. The same string could therefore name
different storage on the two sides of the controller boundary.

The controller now receives one operator-private state directory as a bind at
the same absolute source and destination. Deployment inspection requires that
identity; a named volume, a different source, a different destination, or an
untrusted relative path fails closed. This keeps job workspace and artifact
binds inside the exact durable state that the controller initialized.

The checkpoint-4 harness composes the existing M15 proof through the forced
controller rather than defining a second execution protocol. It declares five
digest-bound recipes and proves:

- an exact-candidate quality job whose first successful submit response is
  discarded, followed by a controller restart and reconciliation to the same
  execution ID;
- explicit cancellation and an unpolled watchdog timeout with terminal
  evidence;
- two distinct disposable isolation jobs, where the first seeds a random
  scratch token and the second attests that it cannot observe that token in
  either scratch space or the candidate workspace; and
- host-side inspection of every job's pinned image, non-root user, networkless
  and read-only runtime, credential-free environment, and two unique exact
  state-directory binds.

The accepted `forge-20261113-j` run used controller image
`sha256:4a201dd13e7d11f9a53e8e211259c8670d7f71bb330083862f5ce3aa0157e45d`
and proof image
`sha256:aeb483ff04c8db4977bb32822b7ba8f83c726266de9b50b3a517c1ddcf98373f`.
It inspected five distinct job containers and unique workspace/artifact mount
sources. The first quality submit produced the retained
`uncertain -> succeeded` attempt sequence, the controller restarted before
reconciliation, and the recovered execution ID was not duplicated. Explicit
cancellation ended `cancelled`; the unpolled watchdog ended `failed` with exit
code `124` after the configured 15-second observation window; both isolation
jobs succeeded and bound their evidence to one one-way token digest.

The live run exposed and closed three integration defects before acceptance:

- Docker bind sources are interpreted in the daemon's host namespace, so
  durable controller state is now a same-absolute-path private bind rather
  than a controller-only named volume.
- archive validation that rolls over its 1 MiB in-memory spool now uses the
  private job directory instead of the read-only controller `/tmp`;
- the container-wide 64 MiB file-size ceiling is distinct from the tighter
  1 MiB artifact-upload ceiling, and collected evidence is validated as a
  manifest-bound result blob rather than mistaken for the worker upload tar.

Both retained reports use mode `0600`. Independent post-run checks found no
proof controller, job container, state directory, configuration volume, SSH
authorization marker, backup, or local ephemeral private key. The two exact
remote images were intentionally retained. This accepts the complete job
matrix in explicit `host_authority` mode; it does not satisfy the preferred
rootless milestone exit.

The accepted checkpoint's final serial gate passes 1,860 tests at 86%
aggregate branch-aware coverage. Its exact changed-boundary mutation selection
killed 5 of 5 mutants (100%), including removal of the private spool directory
and every generated mutation in `DockerCLI.create`. The broader focused
deployment-authority campaign remains at 785 of 874 killed mutants (89.82%).

## Preferred-rootless live checkpoint

The full checkpoint-4 matrix now has a rootless deployment mode; it is not a
smaller smoke test. `--engine-mode rootless --runner-account mgb-runner` makes
the administrative `forge` login only a bounded provisioning carrier. The
harness resolves the exact dedicated account, requires its canonical home and
login shell, refuses supplemental groups or runner-side sudo, and validates
that its named `rootless` context points only to its own per-user Unix socket.
Every image, state, volume, controller, job, inspection, and cleanup operation
then executes as that account. The temporary forced key is installed in that
account's home and the proof client connects as that account directly.

The controller and job containers remain numeric non-root, cap-dropped,
networkless, read-only-root processes. The rootless controller receives only
the engine-namespace group observed on its exact socket. Deployment inspection
rejects zero or multiple groups, malformed group IDs, a rootful socket in
rootless mode, a per-user socket in host-authority mode, an implicit Docker
context, or an engine whose security options omit the rootless marker.

The correction gate passes 1,865 tests at 86% aggregate branch-aware coverage;
the deployment-authority module is at 100% statement and branch coverage. A
clean serial full-module mutation campaign killed 814 of 908 mutants (89.65%)
with no untested mutants, above the 80% floor.

Forge was provisioned on 2026-11-20 with `uidmap`, a locked-password
`mgb-runner` account, one primary group, a 0700 home, 65,536 subordinate UIDs
and GIDs, lingering, and an enabled rootless Docker user service. Because the
host intentionally makes `/usr/bin/docker` executable only by root and the
rootful `docker` group, an execute-only ACL grants the dedicated account CLI
execution without granting it that group or access to `/var/run/docker.sock`.

Live attempt `forge-20261120-rootless-a` then exposed the invalid namespace-GID
`0` assumption before any job was admitted. Its rootless socket is GID `988`
inside the engine namespace, so the harness now discovers that value with the
bounded probe described above. Attempt `forge-20261120-rootless-b` crossed the
corrected socket boundary and stopped at the existing clean-repository guard
because the correction was not yet committed. Both attempts removed their
controller, config volume, state directory, forced key, and job objects. The
milestone therefore remained open until a clean exact commit could pass the
complete five-job matrix and cleanup.

The clean exact-commit run `forge-20261120-rootless-c` passed against source
commit `30b1552b4cd81fb8446a38fe4861f40fbf50f2ac`. It pinned controller image
`sha256:b6cae518b378ebccf3358e611cf01037462935a812673749b998857af3d54ac6`
and workload image
`sha256:a135f33ba0b5d058eab84a2a32ed29239313e65d02c14fb27905f96300f4d851`.
Five distinct job containers passed uncertain-submit reconciliation after a
real controller restart, cancellation, watchdog timeout with exit 124,
two-job isolation, evidence validation, and credential/host-mount containment.
The retained report is mode `0600` and records `status=passed` and
`cleanup=passed`. Independent post-run inspection found no proof controller,
job container, config volume, state directory, forced key, backup, or local
ephemeral private key. Only the two exact remote images and the intentionally
persistent dedicated rootless service remain from the accepted run; the two
failed-attempt controller images are also retained as diagnostic artifacts.
