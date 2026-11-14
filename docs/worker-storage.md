# Worker storage authority

**Status: implemented and proven in M19A**

Worker-writable storage is an untrusted boundary. A worker may create many
paths, fill files, delete the seed tree, or leave malformed output. MGB must
bound that activity before launch; result-capture limits are a later validation
boundary, not a substitute for a filesystem quota.

An agent profile can pin portable demand without naming a deployment:

```json
{
  "image": "agent@sha256:<digest>",
  "command": ["agent"],
  "worker_storage": {
    "max_bytes": 536870912,
    "max_inodes": 32768
  }
}
```

The demand is part of the immutable profile digest. Legacy profiles omit it;
MGB does not silently invent a ceiling for them.

An operator separately registers a deployment-local enforcement pool:

```console
magic-glass-box worker-storage pool-add local-tmpfs \
  --backend docker_tmpfs_v1 \
  --capacity-bytes 2147483648 \
  --capacity-inodes 131072 \
  --created-by operator

magic-glass-box worker-storage pool-show local-tmpfs
magic-glass-box worker-storage pool-list
```

Name that deployment authority whenever a process may launch workers:

```console
magic-glass-box run execute run_<id> --worker-storage-pool local-tmpfs
magic-glass-box supervisor run --worker-storage-pool local-tmpfs
magic-glass-box control-room serve --worker-storage-pool local-tmpfs
```

Pool capacity is aggregate admission authority, not a measurement of free host
space. Reservations are tied one-to-one to run attempts. `BEGIN IMMEDIATE`
serializes the capacity check and insert, so concurrent controllers cannot both
claim the same bytes or inodes. A reservation moves through `reserved`,
`active`, and `released` with optimistic versions. Activation binds bounded
backend evidence; release records measured bytes/inodes and one fixed reason.
Both pool and reservation event streams are append-only. The control room shows
pool capacity and live reservation metadata.

An unused pool can be revoked explicitly:

```console
magic-glass-box worker-storage pool-revoke local-tmpfs \
  --expected-version 1 --revoked-by operator
```

Revocation fails while a reservation is live. Released capacity can be reused,
but one attempt cannot acquire a different reservation after release.

## Reference Docker transport

An admitted `docker_tmpfs_v1` authority is partitioned before container
creation. A gateway worker reserves 4 MiB and eight inodes for its request
mailbox; the remainder backs `/workspace`. A networkless worker assigns the
whole authority to `/workspace`. The trusted control directory and read-only
gateway response carrier have separate small root-owned tmpfs mounts and are
not charged to worker-writable authority.

The container starts a fixed image-owned supervisor as root with only the five
capabilities needed to seed ownership, drop identity, and stop descendants. It
accepts one deterministic bounded archive over Docker stdin, verifies from
`/proc/self/mountinfo` and `statvfs` that each admitted mount is an exact tmpfs
with the requested byte and inode ceilings, then launches the agent as the
host's non-root numeric identity. No host workspace or gateway path is mounted
into the enforced worker. Committed gateway requests cross a bounded framed
stdout relay; responses retain the existing root-owned stdin delivery.

When the agent exits, the supervisor kills and waits out every remaining
process with the worker UID before publishing an atomic status marker. A
copy-on-write tree is then scanned, archived, and validated within the admitted
logical limits before one whole-tree host replacement. Read-only trees are
seeded root-owned with directory/file modes `0555`/`0444` (preserving only
executable bits) and are never exported. Unsafe paths, symlink graphs, file
types, portable aliases, changed-during-read files, malformed archives, and
over-limit trees fail closed.

## Durable lifecycle and restart recovery

The coordinator reserves the profile's exact demand before container creation.
Its pre-start callback durably activates that reservation with the concrete
container, image, workspace partition, and optional gateway-request partition;
the container cannot start if that binding fails. A normal stopped-worker
export supplies an exact bounded measurement. MGB removes every labeled
container first, then releases the reservation with the normalized completion,
failure, or cancellation reason.

If cleanup cannot be proven, the attempt and reservation stay active. A
replacement coordinator ignores a live ownership lease. After expiry it claims
the attempt, removes every labeled container, and only then releases capacity.
When the original process died before returning stopped-worker evidence, the
release records the reservation maxima and marks the immutable event
`measurement_kind: upper_bound`; it does not present a guess as measured use.
Reserved capacity that never reached container activation releases as the exact
zero measurement. Release is idempotent under an optimistic concurrent winner.

Profiles that declare `worker_storage` never silently fall back. A missing,
revoked, exhausted, or unavailable pool fails the run before worker start even
when `--allow-unenforced-worker-storage` is present. That option exists only for
legacy profiles without declared demand in unsupported development settings.

Transport development checks on 2026-11-13 used the real local Docker daemon.
They verified complete deletion/change/addition export, rejection at exactly
16,777,216 allocated workspace bytes, inode exhaustion after the tmpfs root plus
127 entries consumed a 128-inode mount, cleanup of a process that escaped its
parent's process group, and a gateway split of 12 MiB/120 inodes plus
4 MiB/eight inodes with a relayed committed request.

The retained M19A.3 proof (`make live-worker-storage`) then exercised the whole
ledger/coordinator/transport path. A real quota-backed worker retained its
result; a byte-filling worker stopped at 16,773,125 measured bytes under a
16 MiB mount; an inode-filling worker stopped at 127 measured entries under a
128-inode mount; and two simultaneous exact-pool requests produced one success
and one capacity refusal. A separate coordinator was hard-killed with an active
container. Reconciliation left its live lease and reservation untouched, then
after expiry removed the container and released the full reservation as an
`upper_bound` measurement. No container or reserved capacity remained.

The serial quality gate passed 1,825 tests with 86% branch-aware coverage
overall, 100% for the lifecycle policy, and 94% for the storage ledger. The
focused lifecycle mutation campaign killed 260 of 280 mutants (92.86%). The 20
survivors were audited exception-message substitutions; authority comparisons,
partition selection, concurrent-winner checks, zero/max measurement bounds, and
release identity were all killed.
