# Krab coordinator hooks

Magic Glass Box can use an operator-owned Imitation Krab identity without
copying its bearer token into the repository, the control-plane database, a
worker workspace, or command output. The control plane retains only a
`file:/...` credential reference and the stable Krab user ID returned by
`whoami`. Every later command resolves the private file, authenticates again,
and rejects a token that now belongs to a different user ID.

Krab remains authoritative for project membership, coordinator/member/admin
roles, session participation, item transitions, optimistic versions, and inbox
cursors. These hooks do not recreate that authority in MGB and do not shell out
to Krab's raw CLI.

## One-time binding

The token's parent directory must be private to the operator (`0700`) and the
regular token file must be private (`0600`). It may not be a symlink or a
multiply linked file.

```console
magic-glass-box init
magic-glass-box krab instance-add local-krab \
  --url http://127.0.0.1:8765
magic-glass-box krab identity-add local-krab \
  --token-file ~/.config/imitation-krab/coordinator.token
```

`identity-add` verifies the credential immediately. It stores the stable user
ID, cached handle, token version, and credential reference—not the token.

Every instance registration has an explicit wire-schema contract. New and
migrated registrations default to schema 7. MGB does not inspect a server
version to change that selection. After the operator has separately deployed
and verified a compatible Krab server, the selection can be advanced with an
optimistic version check:

```console
magic-glass-box krab instance-contract local-krab \
  --schema-contract 8 --expected-version 1

# After separately verifying the Krab 0.8 atomic-review contract:
magic-glass-box krab instance-contract local-krab \
  --schema-contract 9 --expected-version 2
```

Each selection increments `contract_version` and appends an immutable audit
event. The current contract and version are visible in the control-room
snapshot. Selecting schema 8 or 9 is a promise by the operator, not a capability
probe: affected reads and writes fail visibly if the server does not honor the
selected contract, and MGB never retries them under an earlier contract.
Contract 9 names the atomic claim-review wire surface introduced with Krab
0.8. It is not inferred from the Krab version or database schema; stable Krab
0.8.3 currently serves database schema 10 while MGB deliberately selects only
the contract-9 operations it consumes.

## Read-only operations

```console
magic-glass-box krab projects local-krab --as-user coordinator
magic-glass-box krab sessions local-krab magic-glass-box \
  --as-user coordinator
magic-glass-box krab inbox local-krab magic-glass-box \
  --as-user coordinator --unread --limit 50
magic-glass-box krab item-show local-krab magic-glass-box \
  ses_<id> itm_<id> --as-user coordinator

magic-glass-box krab claims local-krab magic-glass-box \
  --as-user coordinator --kind issue --external-id owner/repository#42
```

Project activity remains metadata-only. The identity inbox and item view are
deliberately private-content operations and return bodies or notes only to the
authenticated participant. MGB does not persist those bodies or notes as part
of these commands.

`inbox --unread` starts after Krab's durable acknowledgement cursor. An
explicit `--after N` is an independent cursor read; the two modes are mutually
exclusive. Reading never acknowledges an event.

Unfiltered claim queues remain available under every selected contract. The
exact, case-sensitive `--external-id` query requires schema 8 or later. Under schema 7,
MGB rejects it locally rather than guessing that a newer server might accept
it.

Krab 0.8.1 and later may add bounded `capacity_warnings` to ordinary inbox
metadata. MGB validates and returns those trusted route-capacity facts without
persisting private inbox content or treating a warning as workflow authority.

## Explicit mutations

Every mutation requires a caller-chosen idempotency key. Repeating a request
after an ambiguous transport failure must reuse that exact key and payload.

```console
magic-glass-box krab session-create local-krab magic-glass-box \
  --as-user coordinator --label "M15 review" \
  --participant coordinator --participant reviewer \
  --idempotency-key mgb.session:<stable-key>

magic-glass-box krab send local-krab magic-glass-box ses_<id> \
  --as-user coordinator --to reviewer --title "Review candidate" \
  --body-file ./request.md --idempotency-key mgb.item:<stable-key>

magic-glass-box krab send local-krab magic-glass-box ses_<id> \
  --as-user coordinator --to producer --title "Changes requested" \
  --body-file ./changes.md --in-reply-to itm_<request-id> \
  --idempotency-key mgb.item:<stable-reply-key>

magic-glass-box krab item-status local-krab magic-glass-box \
  ses_<id> itm_<id> --as-user coordinator \
  --status open.needs_changes --expected-version 2 \
  --note-file ./changes-requested.md \
  --idempotency-key mgb.status:<stable-key>

magic-glass-box krab inbox-ack local-krab magic-glass-box \
  --as-user coordinator --through 42 \
  --idempotency-key mgb.inbox:<stable-key>

magic-glass-box krab claim-submit local-krab magic-glass-box clm_<id> \
  --as-user producer --kind issue --session ses_<id> --to reviewer \
  --expected-version 3 --body-file ./submission.md \
  --idempotency-key mgb.claim-submit:<stable-key>

magic-glass-box krab claim-review local-krab magic-glass-box clm_<id> \
  changes_requested --as-user reviewer --kind issue --session ses_<id> \
  --expected-version 4 --body-file ./review.md \
  --idempotency-key mgb.claim-review:<stable-key>
```

Message bodies and review notes are file inputs so private text does not need
to appear in the process argument list. They are read once with Krab's byte
limits and strict UTF-8 validation. Status changes require the observed item
version; changes-requested and rejected outcomes require a note. Inbox
acknowledgement is separate and monotonic, so an operator can process an event
before marking it handled.

Reply creation is enabled only under a selected schema-8-or-later contract.
For a new item MGB omits `in_reply_to_item_id`; when creating an actual reply it
sends the exact non-null request item ID. Krab always emits the response field,
using explicit `null` for a new thread and the exact request item ID for a
reply, and MGB requires that field on private item and inbox responses. Schema
7 omits the request field, accepts legacy omission or explicit null on
responses, and still rejects a present contradictory binding.

Atomic submission and verdict commands require selected contract 9. MGB
validates the updated claim, optimistic version, review round, receipt item,
claim link, creator/recipient route, response body, and notification sequence
as one correlated result. `changes_requested` returns the assigned claim to
`active`; `approved` completes it as `done`. The operation does not select a
reviewer, infer a workflow, or persist the untrusted submission/verdict body.

Closing a session is also explicit and idempotent. Krab permits it only for the
session creator or a project admin and only after every item is terminal.

## Cross-version compatibility proof

The development proof starts only an ephemeral loopback Krab server and uses
temporary Krab and MGB databases. It never probes or changes a registered Krab
instance. The caller must select the exact source database schema explicitly;
the proof maps only the already-published MGB wire contract for that source,
does not infer capabilities from a server version, and does not retry under
another contract.

```console
PYTHONPATH=src python scripts/check_live_krab_transport.py \
  --krab-source ../imitation-krab/src \
  --krab-schema 7 \
  --expected-source-commit <full-clean-commit>
```

When an expected commit is supplied, the checkout must resolve to that exact
40-character commit and be clean. The proof also reads Krab's published
resource schema and verifies that reply metadata is absent under schema 7 or
required, nullable, and private-surface-only under schema 8 or later. It then exercises
the live HTTP transport, idempotent replay, private inbox, project activity,
and interaction acceptance. Schema 8 additionally proves exact reply binding,
missing/wrong-link rejection, and exact/no-match/project/kind work-claim
filtering. Against database schema 9 or 10 it additionally verifies the exact
published submission/review schemas and drives a live submit, idempotent replay,
changes request, resubmission, and approval through MGB contract 9.

The proof creates only a temporary instance with the matching explicit MGB
contract. Running it with `--krab-schema 8`, `9`, or `10` does not activate or
modify any registered instance. Release evidence must pin an exact clean Krab
commit; a planning-branch pass is provisional evidence only.

## Intended use

This is an operator/coordinator edge over the existing typed Krab client. It is
not a worker capability: sandboxed agents continue to receive only their
run-scoped MGB gateway. It is also not an autonomous inbox consumer. A future
supervisor policy may decide when to read or acknowledge coordinator work, but
this surface makes those decisions possible without handing MGB or a worker an
unrestricted Krab command client.
