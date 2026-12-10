# Magic Glass Box

Magic Glass Box is a local-first control plane for running headless coding
agents in disposable containers. A single trusted orchestrator owns lifecycle,
policy, project context, credentials, and human interaction. Its sister project,
`imitation-krab`, remains the independent messaging and coordination authority.

This repository currently contains the first executable vertical slice:

- private SQLite control-plane state with immutable schema migrations;
- coherent live SQLite-plus-results backups with canonical integrity manifests,
  atomic publication, read-only verification, and fresh-directory restore;
- local users linked to stable Krab user IDs rather than bearer tokens;
- versioned project context and versioned agent profiles;
- a strict, provider-neutral work-item import contract with atomic create,
  update, unchanged, and stale-revision behavior plus explicit imports from
  project-bound work reads;
- run records that pin context, profile, and immutable work-item versions while
  enforcing a state machine;
- a durable, metadata-only interaction ledger for typed questions, approvals,
  and choices, with atomic run-state transitions and optimistic concurrency;
- a bounded, typed Krab client for identity and project inventory, metadata-only
  activity, coordinator session/inbox operations, and optimistic idempotent
  session-item workflows;
- verified human-interaction routing that correlates Krab item IDs while
  keeping private question and response content out of control-plane storage;
- a private-file credential resolver for non-inference authorities such as
  Krab that never copies token values into the database or a worker;
- a Docker execution adapter that resolves images to immutable digests,
  validates workspaces, rejects every credential-file payload, applies resource
  ceilings for memory, CPU, PIDs, temporary storage, and logs, applies privilege
  ceilings, and always attempts container cleanup;
- a runtime-adapter boundary with a compatibility command dialect plus Codex
  JSONL and Claude Code JSON launch/completion contracts, explicit
  runtime-to-grant routing, and a loopback-to-mailbox worker transport, audited
  per attempt;
- a run-scoped capability gateway that gives networkless workers typed access
  to pinned run context and asynchronous Krab interactions without mounting a
  reusable token;
- immutable, revocable, and expiring inference grants that pin one connector
  deployment, route, semantic protocol, model, request/response limits,
  timeout, scope fingerprint, and concurrency without storing or resolving an
  upstream provider credential;
- schema-v17 credential-isolated inference-connector registrations, exclusive
  connector dispatch, strict request/response envelopes, durable pre-dispatch
  intent and ambiguous outcomes, and a bounded Unix-socket carrier that
  isolates bad clients and removes its socket on controlled termination;
- schema-v19 provider-budget authority with normalized content-free usage,
  versioned USD-micro pricing and run/project/grant ceilings, atomic
  pre-dispatch allowance reservations, conservative ambiguity accounting, and
  reconciled control-room totals; schema v22 retains honest paid-usage overruns
  instead of discarding them as ambiguity;
- schema-v20 quota-aware recovery that atomically records explicit quota,
  rate-limit, and overload refusals, pauses the same durable run under bounded
  retry timing, interrupts its disposable worker safely, and lets the
  supervisor requeue eligible work without changing its pinned authority or
  budget;
- schema-v23 provider-neutral service-sidecar authority with exact semantic
  capabilities and mappings, bounded Unix transport, durable invoke/reconcile
  attempts, rate and concurrency limits, and conservative lost-response
  recovery without storing credentials or raw provider payloads;
- a credential-isolated Jira Cloud reference provider over service protocol
  v2, with project-scoped normalized work list/get, explicit import, and one
  idempotent core-owned `done` effect whose provider status and transition
  details never cross the sidecar boundary;
- a controlled remote-execution provider that derives authority from an exact
  candidate and project binding, carries a raw digest-bound snapshot through
  one fixed credential-isolated SSH route, runs only an operator-pinned image
  and recipe, and returns bounded status and hostile-output evidence without
  exposing a hostname, shell, Docker socket, or credential to a worker;
- raw Git-tree snapshots pinned to an immutable SHA-1 or SHA-256 commit, with
  committed blob bytes and executable modes preserved; attributes are inert,
  including CRLF/ident/export-subst conversion, filters, and export-ignore;
  LFS pointers stay pointers and Git-links become empty directories without
  submodule recursion;
- a run coordinator that records preparation, container identity, resolved
  source revision, exit status, and terminal state;
- owner-leased attempts with heartbeats, audited cancellation requests, real
  container stops, versioned and audited expired-owner takeover, stale-owner
  transition fencing, and reconciliation that touches only expired ownership;
- immutable host-captured workspace results that retain bounded file changes
  before disposable snapshots are removed, with explicit conflict-checked
  application and no Git hosting credentials;
- immutable trusted candidates that turn one strictly evidenced successful
  attempt result into a deterministic child commit of its pinned source
  revision inside one shared private Git store per project and object format,
  without touching the operator checkout or inheriting repository hooks and
  filters;
- immutable exact-input gate policies that bind repository/ref/base/head/tree
  identity, candidate-backed independent-review runs with an explicit profile
  and/or identity separation policy, networkless read-only local validation,
  a bounded executable scratch filesystem for repository-owned validation
  helpers but no credentials or gateway authority, an optional
  operator-recorded maintainer product disposition, append-only bounded
  evidence, and derived readiness without agent transcripts or command output;
- hard work-item landing dependencies, immutable deterministic refolds, one
  leased integration lane per ref, exact argv-only manual Git plans, and
  reissuable nonce-bound receipts that either confirm the unchanged base or
  truthfully advance an out-of-band observed ref and conservatively invalidate
  every remaining sibling without storing a Git-host credential;
- a durable attempt ledger, bounded structured handoff, and immutable recovery
  checkpoint that rebuild a replacement from its pinned commit plus verified
  recoverable edits without a transcript or inherited mutable sandbox;
- a work-item-scoped, append-only coordination log with optimistic checkpoints,
  profile-pinned leased assignments, and enough provenance for a replacement
  coordinator to recover parallel Claude/Codex-style work;
- operator-controlled work completion that seals audit history and an explicit
  reopen into a blank next-generation memory thread;
- schema-v40 bounded prescriptions: the original `implementation-v1` build,
  review, correction, and landing loop; read-only `discovery-v1` investigation
  and human scope rulings; and seven-run `advisory-review-v1` triangulation.
  Executions pin exact project, work-item, work-thread, profile, source,
  candidate, and policy revisions. Discovery-scoped implementation reviews
  must submit typed per-`MUST` evidence whose outcome MGB derives before an
  exact-head verdict can authorize the next transition;
- a self-describing, authority-scoped worker gateway catalog whose published
  request/result shapes drive runtime dispatch and whose response provenance
  distinguishes enforced authority from untrusted project, agent, human, and
  provider content;
- schema-v41 autonomous-fleet bounds: protocol-neutral per-run/provider
  invocation allowances, keyset-paged interaction history, fairly budgeted
  supervisor discovery with restart-durable cursors, and sanitized diagnostics
  for result-capture, lost-lease, and outcome-persistence failures;
- a transactionally consistent, redacted control-room projection with an
  optional live overlay of configured Krab identities' roles and claim queues,
  where upstream bodies and host-private failure details are reduced to fixed
  operational categories;
- a loopback-only, capability-addressed browser control room with explicit
  cancel, retry, reassign, revoke, and reconcile forms;
- a leader-safe long-lived supervisor with per-run opt-in, finite durable
  retries, renewable action ownership, graceful bounded shutdown, automatic
  answered-work replacement, lease-safe recovery, and nonblocking bodyless
  threshold reminders through Krab; and
- an administrative CLI that can execute, cancel, retry, or reassign runs,
  reconcile interrupted ones, inspect or apply retained results, materialize,
  reconstruct, list, or verify trusted candidates, and manage exact-input gate
  policy, review, validation, evidence, readiness, dependency, refold, queue,
  landing-plan, receipt, bounded-workflow state, and coherent state backup and
  restore.

The complete networkless path has been exercised against a live Git repository
and Docker engine. A run receives only the files tracked at its resolved commit;
the source checkout remains untouched, bounded edits are retained in a trusted
result bundle, and the container and snapshot are removed afterward. The
destructive replacement proof kills a real process after active additions,
modifications, and deletions, captures that stopped workspace through the same
bounded result boundary, and verifies a fresh replacement receives the exact
checkpoint before producing one aggregate final result. The
interaction transport has also been exercised over HTTP
against a real local `imitation-krab`: idempotent question delivery,
bodyless reminder replay, reverse-route response verification, and
metadata-only local persistence all pass. The same proof verifies the control
room's live role and claim-queue overlay without surfacing private interaction
content. The gateway carrier has been exercised through the real Docker
executor: the worker has `--network none`, direct egress fails, and typed
requests reach the orchestrator. Responses return through a bounded root-owned
container tmpfs, not a Docker Desktop bind rewrite; a credential-free
preflight proves two large round trips before any live-provider start. A second
live proof reaches one policy-pinned local
provider through a separately launched connector while undeclared grants,
destinations, models, direct networking, and credential exposure all fail
closed. Controlled remote execution has likewise completed its live
operator-owned-host proof: a forced-command carrier recovered a deliberately
lost submit response without duplication, collected bounded evidence, and
cancelled a second job while the worker remained networkless, non-root, and
without SSH or Docker credentials. The retired `krab_only` mode continues to
fail closed.

## Quick start

The control plane has no Python runtime dependencies beyond Python 3.11 or
newer. Executing agents also requires the Git and Docker CLIs plus a reachable
Docker engine. The local `init`, user, and status commands work without Krab;
project registration, identity verification, interactions, and live metadata
require a reachable `imitation-krab` instance and an appropriate user token.

```console
PYTHONPATH=src python3.11 -m magic_glass_box init
PYTHONPATH=src python3.11 -m magic_glass_box user add operator \
  --display-name "Local Operator"
PYTHONPATH=src python3.11 -m magic_glass_box status
```

These commands use the platform state directory. Passing `--db` is supported,
but the retained-result and candidate stores are created beside that database;
do not point it into a source checkout unless the whole state location is
ignored and treated as disposable local control-plane data.

Backups use SQLite's online snapshot semantics and retain every authoritative
result bundle referenced by that snapshot:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  backup create /absolute/private/backups/mgb-2026-11-03
PYTHONPATH=src python3.11 -m magic_glass_box \
  backup verify /absolute/private/backups/mgb-2026-11-03
```

Restore publishes only into a new state directory; it never replaces live
state or performs process cutover. See
[docs/state-backup.md](docs/state-backup.md) for the exact contents,
exclusions, restore procedure, and credential boundary.

An operator can bind a private Krab token by reference, then use the typed
coordinator surface for project/session discovery, bounded inbox reads,
idempotent sends and transitions, explicit inbox acknowledgement, and—under an
explicit Krab contract-9 selection—atomic claim submission and reviewer
verdicts. The token never enters MGB state or a worker. See
[docs/krab-coordinator.md](docs/krab-coordinator.md).

Start an inference connector with its credentials in its own private state,
then register only its credential-free authority and a connector-bound grant:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  inference-connector register openai-personal \
  --spec examples/inference-connector-v2.json --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  provider connector-add openai-main-sidecar \
  --policy examples/inference-grant-budgeted.json --created-by operator
```

MGB does not launch a provider CLI, read the connector's credential store, or
perform the upstream provider request. Normal provider execution is exclusive
to the local sidecar. Protocol v2 carries a pinned reservation and normalized
usage; protocol v1 remains readable and dispatchable for legacy unmetered
connectors but has no MGB-enforced spend ceiling. The transport-neutral client
seam preserves a later authenticated external-integration carrier. Historical
direct grants remain readable and revocable for migration, but cannot be
created through the operator surface or dispatched. The boundary and current
checkpoint are documented in
[docs/inference-connectors.md](docs/inference-connectors.md).

Registering a service sidecar similarly stores only credential-free authority.
The provider add-on itself is launched separately and owns its credential:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  service-sidecar register example-sidecar \
  --spec examples/service-sidecar.json --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  capability bind demo-project change.open --version 1 \
  --sidecar example-sidecar --mapping primary --bound-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  service-sidecar operation-create \
  --request examples/service-operation.json --binding cpb_<id> \
  --created-by operator
```

Project bindings are explicit and absent by default. A project-routed operation
atomically pins the exact binding; unbinding stops new operations without
invalidating already-created work. An authorized operator or supervisor invokes
the returned operation ID and, if an effect reply is lost, reconciles that same
durable ID instead of replaying the effect. Lost read replies are safely
retryable and never enter effect reconciliation. MGB's core contains no GitHub
credential or unrestricted provider client; M11's separately executed
reference provider implements exact ref publication, change creation, checks,
provider-verified landing, bounded work/change lists, and exact normalized reads
from an explicitly selected `GH_CONFIG_DIR`. See
[docs/service-sidecars.md](docs/service-sidecars.md) for the implemented
operation boundary, [docs/github-provider.md](docs/github-provider.md) for the
repository reference add-on,
[docs/jira-provider.md](docs/jira-provider.md) for the heterogeneous work
provider,
[docs/controlled-execution-provider.md](docs/controlled-execution-provider.md)
for the exact-candidate remote validation boundary, and
[docs/capability-providers.md](docs/capability-providers.md) for the broader
provider-routing model.

The optional OpenAI connector owns its own Sign in with ChatGPT profile. Keep
that profile outside both the checkout and MGB state:

```console
python3.11 -m pip install '.[openai-connector]'
PYTHONPATH=src python3.11 scripts/openai_chatgpt_connector.py \
  login --profile-dir /absolute/private/openai-chatgpt-profile
PYTHONPATH=src python3.11 scripts/openai_chatgpt_connector.py \
  models --profile-dir /absolute/private/openai-chatgpt-profile
```

The browser callback binds only to `127.0.0.1`. Use `login --no-browser` when
the URL must be opened deliberately on the same host. The connector stores its
registration and renewable OAuth session in the private profile; MGB receives
only the resulting non-secret scope fingerprint and exact model binding. The
`login --callback-timeout SECONDS` option bounds the complete callback wait;
idle clients are dropped independently and a callback with the wrong OAuth
state is ignored. The
explicit, quota-consuming end-to-end proof is documented separately and never
runs from the ordinary test or CI targets.

Once a project, gateway-only profile, and run have been registered, execute or
recover its lifecycle with:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  work-item import examples/work-item.json \
  --project box-project --imported-by operator
# Or, after an explicitly bound work.get operation succeeds:
PYTHONPATH=src python3.11 -m magic_glass_box \
  work-item import-operation sop_<id> \
  --project box-project --imported-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  run create --project box-project --profile Worker \
  --work-item wki_<id> --requested-by operator \
  --supervision-policy examples/supervision-policy.json
PYTHONPATH=src python3.11 -m magic_glass_box \
  worker-storage pool-add local-tmpfs --backend docker_tmpfs_v1 \
  --capacity-bytes 2147483648 --capacity-inodes 131072 \
  --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  supervisor run --worker-storage-pool local-tmpfs
PYTHONPATH=src python3.11 -m magic_glass_box \
  run execute run_<id> --runtime-adapter codex \
  --worker-storage-pool local-tmpfs
PYTHONPATH=src python3.11 -m magic_glass_box \
  run cancel run_<id> --expected-version <version> \
  --requested-by operator --reason "Stop requested"
PYTHONPATH=src python3.11 -m magic_glass_box run reconcile
PYTHONPATH=src python3.11 -m magic_glass_box \
  control-room show --refresh-krab
PYTHONPATH=src python3.11 -m magic_glass_box \
  control-room serve --worker-storage-pool local-tmpfs
```

Agent execution has a six-hour wall-clock ceiling by default. Pass
`--run-timeout SECONDS` to choose another positive bound for an individual
attempt. The supervisor additionally bounds the complete coordinator call;
`--action-timeout SECONDS` must exceed the run timeout and otherwise defaults
to the run timeout plus five minutes for setup, capture, and cleanup.
`--max-discoveries-per-tick N` bounds candidate inspection across action and
escalation discovery (default 240; range 12 through 1,024), with fixed shares
and durable cursors so a large category cannot starve the others across
restarts.

Worker launches fail closed by default unless the profile pins byte/inode
demand and the operator names an active enforcement pool. The coordinator
reserves aggregate capacity before container creation, activates the exact
Docker tmpfs plan before start, and releases measured capacity only after every
labeled container has been removed. Restart reconciliation waits for ownership
lease expiry, cleans the container, and records the full reservation as an
explicit upper bound when exact stopped-worker evidence was lost. The
`--allow-unenforced-worker-storage` option remains only as a conspicuous legacy
or unsupported-development escape; it never downgrades a profile that declares
`worker_storage` and cannot support an enforcement claim.

The supervision policy is optional. Omitting it keeps the run manual even when
the supervisor service is running. Opted-in queued work, answered replacement
work, expired ownership, and configured attention thresholds advance from
durable state without an external cron. See
[docs/supervision.md](docs/supervision.md) for policy, privacy, retry, and
leader-safety semantics.

The bounded implementation workflow saves an exact role/policy configuration
and starts its durable prescription ledger:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow config-create default --project box-project \
  --producer Producer --reviewer Reviewer \
  --spec examples/workflow-configuration.json --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow start default --project box-project --work-item wki_<id> \
  --source-revision <full-object-id> \
  --expected-configuration-version 1 \
  --expected-context-version ctx_<id> \
  --expected-work-item-version wiv_<id> \
  --expected-thread-generation 1 --expected-thread-version 1 \
  --idempotency-key <stable-key> --requested-by operator
```

With the supervisor running, `workflow start` drives the pinned producer,
candidate, independent reviewer, validation, bounded correction, landing, and
closeout stages. It waits honestly for maintainer disposition when configured.
At landing it uses only the mode pinned in the workflow configuration: manual
mode requires an explicitly issued plan and nonce-bound receipt; provider mode
requires the project's exact activated publication, change-open, and landing
bindings. Activated workflows derive the provider target from authoritative
read-back; the older explicit-target command remains only for visibly
pre-policy histories. It never falls back between modes or bindings.

A reviewed correction may be a contiguous commit stack rather than a sibling
candidate based directly on the original integration ref. MGB records and
rechecks that complete workflow-owned chain before landing the final reviewed
head. This exception applies only while the actual integration ref still equals
the workflow's pinned source; unrelated ref movement still requires an ordinary
refold and fresh gates.

```console
# Manual mode: inspect the workflow version, then issue its exact plan.
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow manual-plan wfx_<id> --expected-version <version> \
  --remote origin --issued-by operator

# Activated provider mode: record project-local proposal intent. The director
# durably publishes the candidate, opens the change, and derives its identity.
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow provider-intent wfx_<id> --expected-version <version> \
  --head-ref refs/heads/mgb/<candidate> --title '<pinned work-item title>' \
  --body-file /absolute/proposal.md --configured-by operator

# Pre-policy compatibility only: bind an already-open provider resource.
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow provider-target wfx_<id> --expected-version <version> \
  --resource-id <pull-number> --merge-method squash \
  --configured-by operator

# Activated completion: declare exact closeout and any bounded follow-ups.
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow closeout-declare wfx_<id> --expected-version <version> \
  --spec examples/workflow-closeout-declaration.json \
  --declared-by operator

# Follow-up obligations remain visible after delivery and close independently.
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow obligation-list --execution wfx_<id> --open-only
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow obligation-resolve wco_<id> --expected-version 1 \
  --resolution-file /absolute/resolution.md --resolved-by operator
```

Activated provider completion requires the activation owner to declare
closeout explicitly. The final provider observation must prove the original
proposal metadata, closed proposal state, exact squash landing, absence of
secondary effects, and the matching remote closure receipt. A declared
`deferred_validation` obligation names one policy validation, retains its
already-passing immutable baseline evidence, and adds a future deadline; it is
never a waiver for a missing or failed gate. Delivery may therefore become
truthfully `closed, N open`, while overdue follow-up remains owner attention
until it is resolved.

The control-room attention queue names a missing target, capability, manual
plan or receipt, required refold, and manual retry. A failed provider attempt
opens a ruling bound to that exact attempt instead of silently replaying an
effect. Other failed stages and an exhausted correction budget likewise open
a durable ruling instead of guessing:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow ruling-show wri_<id>
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow ruling-resolve wri_<id> --expected-version 1 \
  --decision continue --resolved-by operator
```

Continuing a validation-failed ruling normally reruns the exact immutable
validation. If that failure exposed a candidate defect, the same owner may
instead record an exact `changes_requested` maintainer review and name it while
resolving the ruling:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  workflow ruling-resolve wri_<id> --expected-version 1 \
  --decision continue --resolved-by operator \
  --validation-correction-review-id mrv_<id>
```

That explicit pairing starts one bounded correction round at the failed
candidate head, returns the structured feedback to the pinned producer role,
and requires fresh review and validation. The review must be the current exact-
policy `changes_requested` record authored by the ruling resolver. A failed
provider landing may likewise authorize one retry of its exact attempt; any
ruling may be explicitly cancelled. After a matching landed receipt, the
control plane atomically writes a bounded outcome, seals the work thread, and
completes the workflow. See
[docs/workflow-templates.md](docs/workflow-templates.md).

`control-room serve` prints a per-process private URL and binds only to
`127.0.0.1` by default. The browser can refresh live Krab role/claim metadata
and perform lifecycle actions, including binding an explicit Krab response
item to a pending interaction, but it never displays private interaction
bodies, work-log text, handoffs, result paths, or credential references.

The same answer boundary is available from the CLI:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  interaction answer int_<id> --response-item itm_<id> \
  --expected-version <version>
```

The operator still selects the response item deliberately. MGB accepts both
legacy Krab item metadata and the schema-v8 `in_reply_to_item_id` field; when
the field is present, a response is accepted only when it names the exact
request item. Automatic inbox consumption remains deferred until MGB has a
durable supervised cursor and acknowledgement loop. Same-session routing alone
is never treated as reply authority.

After an attempt exits, verify or explicitly apply its retained changes:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  result show att_<id>
PYTHONPATH=src python3.11 -m magic_glass_box \
  result apply att_<id> --repository /absolute/path/to/checkout
```

Application performs a complete conflict preflight, but the target must remain
quiescent while files are changed. Case and Unicode-normalization aliases are
rejected before mutation, while a verified one-for-one case-only rename is
supported. The filesystem update is not one atomic whole-tree transaction; a
failure after mutation begins can therefore require operator recovery. To
create an isolated Git candidate instead of modifying the checkout:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  candidate create att_<id> --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  candidate show cnd_<id>
PYTHONPATH=src python3.11 -m magic_glass_box \
  candidate list --project project-key --limit 25
```

Candidate materialization creates a local child commit but does not push, open a
pull request, contact a hosting service, or hold GitHub/GitLab credentials. See
[docs/results.md](docs/results.md) for retention and application and
[docs/candidates.md](docs/candidates.md) for the candidate boundary.

Pin and evaluate gates for an immutable candidate without contacting a forge:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate policy-create cnd_<id> --policy examples/gate-policy-request.json \
  --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate review-create gpl_<id> --profile Reviewer --requested-by operator \
  --expected-policy-revision <sha256>
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate validate gpl_<id> unit --recorded-by operator \
  --expected-policy-revision <sha256>
PYTHONPATH=src python3.11 -m magic_glass_box gate readiness gpl_<id>
```

A reviewer first appends a v2 candidate-pinned `review` work-log entry with a
typed `approved` or `changes_requested` outcome. Summary prose is not verdict
authority. The operator can then return that exact candidate and actionable
note to a developer run:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate review-record gpl_<id> --reviewer-attempt att_<id> --outcome failed \
  --recorded-by operator --expected-policy-revision <sha256>
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate changes-create gpl_<id> --review-evidence gev_<id> \
  --review-entry wle_<id> --profile Producer --requested-by operator \
  --expected-policy-revision <sha256>
```

The correction run starts from the changes-requested head. Its result creates a
new candidate that must receive a fresh policy and independent review; no old
gate evidence is carried forward.

When product approval is required in addition to agent review and validation,
set `"maintainer_approval": true` in the gate-policy request. Record the bounded
disposition separately from agent evidence:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate maintainer-record gpl_<id> --review maintainer-review.json \
  --recorded-by operator --expected-policy-revision <sha256>
PYTHONPATH=src python3.11 -m magic_glass_box \
  gate maintainer-list gpl_<id>
```

An `approved` disposition passes that exact candidate's maintainer gate. A
`changes_requested` disposition does not reject or discard the candidate; it
keeps landing authority closed and can be supplied directly to
`gate changes-create --maintainer-review mrv_<id>`. The resulting child starts
with fresh gates. A later disposition supersedes the earlier one for readiness
while the append-only history remains intact.

Project context should carry the durable product charter—identity, boundaries,
design preferences, and test discipline. The work item carries the particular
brief, and the gate records evidence and product disposition for one exact
candidate. Passing MGB's technical gates is therefore process evidence, not an
implicit claim that the change belongs in the product.

Review runs receive the exact private candidate tree, not a same-named revision
from the operator checkout. Local validation uses an immutable image, read-only
workspace, no network, gateway, or credential, and retains only bounded hashed
metadata. See [docs/integration-gates.md](docs/integration-gates.md).

Once the exact policy is ready, queue and manually land it without giving MGB
a remote credential:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  integration enqueue gpl_<id> --created-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  integration claim iqm_<id> --owner supervisor-1 \
  --expected-version <version> --lease-seconds 60
PYTHONPATH=src python3.11 -m magic_glass_box \
  integration plan iqm_<id> --owner supervisor-1 \
  --expected-version <claimed-version> --remote origin --issued-by operator
```

The returned commands are argv arrays and are never executed by MGB. After the
operator executes them, `integration receipt` imports the nonce-bound outcome.
Any sibling must be refolded and fully re-gated before another plan can issue.
If the raw nonce is lost first, `integration plan-reissue` rotates only that
one-time authority while keeping the landing lane reserved.

After all runs and assignments are terminal and the final work-log entry is an
`outcome`, seal or later reopen the local work cycle with:

```console
PYTHONPATH=src python3.11 -m magic_glass_box \
  work-item complete wki_<id> --expected-thread-version <version> \
  --completed-by operator
PYTHONPATH=src python3.11 -m magic_glass_box \
  work-item reopen wki_<id> --expected-thread-version <version> \
  --reopened-by operator
```

Work-item import is an idempotent upsert keyed by project, source, and external
ID. Provider reads never synchronize or mutate local work implicitly; an
explicit operation import retains its exact receipt provenance. See
[docs/work-items.md](docs/work-items.md) for the adapter contract and
[`schemas/work-item-v1.schema.json`](schemas/work-item-v1.schema.json) for the
published structural input schema. Runtime semantic validation remains the
acceptance authority; the boundary is documented in
[docs/schema-contracts.md](docs/schema-contracts.md).

The pinned project context must name an absolute path to a local Git repository.
If no source revision was supplied when the run was created, Magic Glass Box
resolves `HEAD`; either way, the full commit ID is persisted before the
container starts. A `gateway_only` worker receives no credential files: names
in its profile authorize specific host-side gateway operations. Profiles with
named authorities must use `gateway_only`; `none` means no named authority and
no reusable secret path. Agent output,
question and answer bodies, and transcripts are not durable control-plane
state; bounded workspace file changes are retained separately as inert result
artifacts. See [docs/agent-gateway.md](docs/agent-gateway.md) for the capability
and carrier contracts and
[docs/inference-connectors.md](docs/inference-connectors.md) for the implemented
connector authority and exclusive dispatch. Connector implementers can consult
[docs/provider-broker.md](docs/provider-broker.md) for the optional reference
protocol-adapter library. The replacement
contract and handoff schema are documented in
[docs/worker-handoffs.md](docs/worker-handoffs.md). Multi-agent coordination and
replacement-coordinator recovery are documented in
[docs/work-memory.md](docs/work-memory.md). Runtime launch and completion
contracts are documented in
[docs/runtime-adapters.md](docs/runtime-adapters.md). The redacted inventory
and live role/claim overlay are documented in
[docs/control-room.md](docs/control-room.md).

When running directly from a checkout, install the development environment;
the Makefile then uses `.venv/bin/python` by default while preserving explicit
`PYTHON=` overrides.

```console
uv sync --frozen --extra development
make test
make dependency-audit
```

`uv.lock` and the exported hashed `requirements-development.lock` pin the
reviewed development toolchain. Run `make dependency-lock` deliberately when
updating that toolchain, review both generated files, and rerun the audit and
quality gates.

An installed package exposes the `magic-glass-box` control-plane command and
the `magic-glass-box-worker` entry point used inside compatible vendor images.
New default state
is stored under `magic-glass-box/control-plane.db` in the platform state
directory. If that database does not exist but a database from the retired
working codename is present at `hexadecapus/hex.db`, it is reused in place.
The old `HEX_DB` and `HEX_STATE_DIR` overrides and Docker labels are recognized
only for migration and interrupted-run cleanup; new configuration uses the
`MAGIC_GLASS_BOX_` prefix and `io.magicglassbox` labels.

Development uses RED-first tests, an 85% aggregate coverage floor with branch
measurement enabled, and an 80% mutation kill-rate floor. The repeatable gates
are:

```console
make quality
make mutation-clean
make mutation-work-planning
make candidate-test
make gate-test
make integration-test
make live-supervisor
```

Pull requests and pushes to `main` run the repository's `quality` GitHub Actions
check from the locked development toolchain. Repository administrators should
configure that named check as required for `main`; the workflow supplies the
check, while branch-protection authority remains outside this repository.
`mutation-work-planning` is the reproducible, clean-cache focused mutation gate
for the M20 planning contracts and storage kernel. It runs serially to keep its
memory demand bounded and enforces the same 80% kill floor. Full clean mutation
campaigns are milestone/release evidence rather than per-PR GitHub jobs: their
multi-hour runtime and memory profile are deliberately kept outside the fast
`quality` check, but a milestone cannot close without the applicable mutation
gate clearing the floor.

With the sister repository checked out beside this one, the repeatable live
transport proof is:

```console
PYTHONPATH=src python3.11 scripts/check_live_krab_transport.py
```

Use `--krab-source /path/to/imitation-krab/src` for another checkout layout.

The network-isolation and gateway-carrier proof uses a local Python image and
the real Docker executor:

```console
PYTHONPATH=src python3.11 scripts/check_live_gateway.py \
  --allow-unenforced-worker-storage
PYTHONPATH=src python3.11 scripts/check_live_provider_gateway.py \
  --allow-unenforced-worker-storage
```

Use `--image` to select another local, volume-free image with Python installed.

The quota-backed storage proof builds the checked-in runtime image and drives
the complete durable lifecycle through the real local Docker daemon. It proves
result retention, exact byte and inode exhaustion, concurrent pool admission,
and a hard-killed coordinator whose live lease is preserved before restart
cleanup releases a labeled conservative upper bound:

```console
docker build --tag magic-glass-box/runtime-proof:m19a3-dev \
  --file docker/runtime-proof.Dockerfile .
make live-worker-storage
```

The proof needs no credential and makes no provider request. See
[docs/worker-storage.md](docs/worker-storage.md) for the authority and recovery
contract.

The M19B controller appliance has retained local packaging and identity proofs:

```console
docker build --file docker/remote-runner-appliance.Dockerfile \
  --tag magic-glass-box/remote-runner:m19b-dev .
make live-remote-appliance
```

This starts the exact image as a non-root, read-only, networkless controller,
uses the configured numeric user to inspect its Docker engine, and binds the
live controller policy and immutable deployment identity to a literal forced
command. See
[docs/containerized-runner-appliance.md](docs/containerized-runner-appliance.md).

The explicitly authorized forced-SSH checkpoint can be repeated against an
operator-owned administrative alias:

```console
make live-remote-appliance-ssh \
  M19B_SSH_PROOF_ARGS="--administrative-host forge \
    --proof-id forge-YYYYMMDD-a \
    --proof-root /absolute/private/new-proof-root \
    --confirmation I_UNDERSTAND_THIS_MODIFIES_FORGE_SSH"
```

It uses a temporary restricted and expiring key, cleans every ephemeral remote
object, and retains the exact image.

The complete remote job/recovery/isolation matrix can be repeated with locally
built unique image tags:

```console
make live-remote-appliance-execution \
  M19B_EXECUTION_PROOF_ARGS="--repository '$PWD' \
    --administrative-host forge \
    --controller-image magic-glass-box/remote-runner:<unique-tag> \
    --proof-image magic-glass-box/m15-proof:<unique-tag> \
    --engine-mode host_authority \
    --proof-id forge-YYYYMMDD-a \
    --proof-root /absolute/private/new-proof-root \
    --confirmation I_UNDERSTAND_THIS_RUNS_REMOTE_APPLIANCE_JOBS"
```

The accepted `forge-20261113-j` proof passed five exact job containers,
controller-restart reconciliation without duplication, cancellation, unpolled
timeout, isolation, evidence, containment, and exact cleanup in explicit
`host_authority` mode. The accepted `forge-20261120-rootless-c` proof passed
the same matrix and exact cleanup through the dedicated rootless engine,
completing M19B.

The preferred mode reuses that complete matrix after a dedicated
credential-free `mgb-runner` account and its rootless Docker user service have
been provisioned:

```console
make live-remote-appliance-execution \
  M19B_EXECUTION_PROOF_ARGS="--repository '$PWD' \
    --administrative-host forge \
    --controller-image magic-glass-box/remote-runner:<unique-tag> \
    --proof-image magic-glass-box/m15-proof:<unique-tag> \
    --engine-mode rootless \
    --runner-account mgb-runner \
    --proof-id forge-YYYYMMDD-rootless-a \
    --proof-root /absolute/private/new-proof-root \
    --confirmation I_UNDERSTAND_THIS_RUNS_REMOTE_APPLIANCE_JOBS"
```

The harness fails closed unless the account has one primary group, no sudo,
an exact per-user rootless context/socket, and a Docker engine reporting
rootless mode. A bounded disposable probe reads the socket group inside that
engine namespace so the controller receives exactly that group rather than a
host-group assumption. It never falls back to the rootful `default` context.

The GitHub reference provider has a separate destructive proof. It requires a
sacrificial repository, a clean clone pinned to its exact base, the expected
GitHub account, and an explicit acknowledgment; it leaves a merged pull request
and proof branch as audit artifacts:

```console
PYTHONPATH=src python3.11 scripts/check_live_github_provider.py \
  --gh-config-dir /absolute/private/gh-config \
  --repository owner/sacrificial-repository \
  --source-repository /absolute/clean/sacrificial-clone \
  --expected-base-revision <40-character-sha1> \
  --proof-id <unique-lowercase-id> \
  --expected-account <github-login> \
  --i-understand-this-publishes-a-branch-opens-and-merges-a-pr
```

See [docs/github-provider.md](docs/github-provider.md) for its bounded output,
lost-response reconciliation, and cleanup boundary.

The live runtime proof builds an intentionally narrow image with pinned Codex
and Claude Code CLIs, then runs three real networkless containers through the
Docker, provider-gateway, and separate inference-connector path against a
host-only deterministic protocol fixture. Codex opens a durable question,
submits a structured handoff, exits, and is replaced after an answer; the
replacement reads the durable context and finishes. The same proof verifies
that a generated ignored dependency tree is excluded while the worker's
retained file is captured, and Claude Code proves the second runtime seam:

```console
PYTHONPATH=src python3.11 scripts/check_live_runtime_adapters.py --build \
  --allow-unenforced-worker-storage
```

It makes no remote provider request and needs no provider credential. See
[docs/runtime-adapters.md](docs/runtime-adapters.md) for the exact proof
boundary.

The explicitly opted-in Imitation Krab beta runs real producer and read-only
reviewer seats through the credential-isolated ChatGPT connector. It enforces a
$5 provider budget, can return a changes-requested exact head and review note
to the developer seat, runs a fresh review and full-suite gate on the child,
and emits only suggested Git/PR commands:

```console
PYTHONPATH=src python3.11 scripts/check_live_imitation_krab_beta.py \
  --profile-dir /absolute/private/openai-profile \
  --repository /absolute/imitation-krab \
  --state-dir /absolute/private/short-beta-state \
  --source-revision <exact-commit> --model <account-visible-model> --build \
  --allow-unenforced-worker-storage \
  --i-understand-this-uses-live-quota
```

The connector turn limit is process-wide across all seats. If that sidecar
exits after candidate creation, rerun against the existing state with
`--resume-review-run run_<failed-review>`; the producer is not repeated.

The explicitly opted-in M13 proof drives Discovery, one
Discovery-scoped implementation and exact-head review, and the seven-run
advisory prescription against a clean Imitation Krab checkout. It starts a
real loopback Krab service, keeps both Krab and ChatGPT credentials on the
host, denies worker networking, caps provider accounting at $5, and never
publishes or lands the candidate. The proof intentionally takes two process
invocations. First, build and run until the Discovery coordinator leaves a
durable human question:

```console
PYTHONPATH=src python3.11 scripts/check_live_m13.py \
  --profile-dir /absolute/private/openai-profile \
  --repository /absolute/imitation-krab \
  --state-dir /absolute/private/short-m13-state \
  --source-revision <exact-commit> --model <account-visible-model> --build \
  --allow-unenforced-worker-storage \
  --i-understand-this-uses-live-quota
```

After the decision owner creates a private answer document, rerun against the
same state without `--build`:

```json
{
  "schema_version": 1,
  "decision": "copy_only",
  "rationale": "Keep the existing liveness-only behavior."
}
```

```console
PYTHONPATH=src python3.11 scripts/check_live_m13.py \
  --profile-dir /absolute/private/openai-profile \
  --repository /absolute/imitation-krab \
  --state-dir /absolute/private/short-m13-state \
  --source-revision <the-same-exact-commit> \
  --model <the-same-account-visible-model> \
  --scope-answer-file /absolute/private/scope-answer.json \
  --allow-unenforced-worker-storage \
  --i-understand-this-uses-live-quota
```

The resulting `m13-report.json` contains IDs, digests, transitions, usage, and
replacement evidence, not the private response body or agent transcripts.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the exact scoring rules and workflow.

See [docs/product-thesis.md](docs/product-thesis.md) for the product contract,
[docs/roadmap.md](docs/roadmap.md) for the proof-oriented milestones, and
[docs/architecture.md](docs/architecture.md) for the trust boundaries and
execution flow.
