# Worker storage authority

**Status: M19A.1 authority ledger implemented; Docker quota transport and live
enforcement proof remain M19A.2-M19A.3**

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

## Checkpoint boundary

M19A.1 deliberately stops at authority and accounting. Nothing in this
checkpoint mounts a quota-backed filesystem, activates a reservation during
execution, or permits removal of `--allow-unenforced-worker-storage`. The pool
backend name is a contract target for M19A.2, not evidence that the backend ran.
Until activation contains evidence from the reference transport and the live
byte/inode exhaustion proof passes, writable workers still fail closed unless
the operator supplies the existing visibly unenforced development escape.

M19A.2 must enforce the profile demand over both the copy-on-write workspace
and worker-writable gateway request files. Trusted seeding and export may cross
the worker boundary once under bounded checks; credentials, arbitrary host
paths, and Docker authority never enter the agent process. M19A.3 then proves
release and restart reconciliation cannot free another live worker's capacity.
