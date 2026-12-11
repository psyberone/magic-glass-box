# Execution roadmap

This roadmap is ordered by proof, not by calendar. Each milestone should leave
one demonstrable vertical slice and preserve the product contract in
[product-thesis.md](product-thesis.md).

## Foundation: reproducible sandboxed runs

**Status: complete**

- versioned project context and agent profiles;
- immutable run inputs and optimistic lifecycle transitions;
- tracked-files-only Git snapshots and pinned source revisions;
- digest-resolved, least-privilege Docker execution;
- named private-file credentials;
- Krab identity and metadata-only activity integration; and
- restart reconciliation and cleanup.

## Foundation extension: forge-neutral work intake

**Status: complete**

- Publish a strict, versioned work-item JSON contract.
- Atomically insert, update, or recognize unchanged imported work.
- Reject stale and same-revision conflicting imports.
- Preserve immutable content versions without provider payloads or outbound
  synchronization.
- Require every new run to pin one exact work-item version.

**Exit proof:** repeated import is idempotent, a newer import appends a version,
and a run created before that update continues to resolve its original title
and brief.

## Milestone 1: durable human interactions

Make a question part of durable work rather than a terminal call.

### 1A. Interaction ledger

**Status: complete**

- Introduce a versioned schema migration.
- Store interaction kind, state, recipient, run, and Krab object IDs.
- Never store question, answer, note, or transcript text.
- Couple opening, answering, cancellation, and run-state changes atomically.
- Enforce optimistic concurrency and one unresolved interaction per run.

### 1B. Krab transport

**Status: complete**

- Add strictly validated, idempotent session-item write and read operations.
- Correlate request and response item IDs in Magic Glass Box.
- Verify creator, recipient, project, and session metadata before accepting a
  delivery as an interaction transition.
- Treat all titles and bodies as untrusted content.

### 1C. Agent interaction gateway

**Status: complete**

- Give a sandbox a run-scoped local capability, not a reusable Krab token.
- Accept typed `question`, `approval`, and `choice` requests.
- Route the request to the authorized human through Krab.
- Permit only the response for that run and interaction to return to the
  worker.
- Keep Docker networking disabled and expose only a bounded committed-file
  mailbox whose run identity and capability allowlist are fixed by the
  orchestrator.

**Exit proof:** a run can wait for a private human response without Magic Glass
Box retaining its content, and the pending interaction survives an orchestrator
restart. Unit tests cover both directions and restart reconciliation; the live
Docker proof confirms direct egress is denied while `run.describe` crosses the
gateway.

## Milestone 2: scoped provider broker

**Status: complete**

- Add provider/model operations to the same run-scoped gateway contract.
- Resolve only credentials named by the pinned profile inside the trusted
  orchestrator; never copy reusable provider secrets into a worker.
- Give provider adapters explicit destination, method, model, request-size,
  response-size, timeout, and concurrency policy.
- Keep arbitrary bridge networking and administrator tokens unavailable to the
  worker.
- Record grants, revocation, and expiry as metadata without storing secret
  values.
- Atomically recheck live authority and reserve provider capacity immediately
  before dispatch, enforcing concurrency across control-plane processes.

**Exit proof:** a worker with Docker networking disabled can use one permitted
provider/model through the gateway while undeclared providers, destinations,
credentials, and direct network attempts fail closed.

This slice originally proved the worker boundary with credential resolution
inside the trusted orchestrator. Milestone 7D.2 has since narrowed the boundary
again: the core retains authority and reservations while a separate inference
connector owns every upstream provider credential and network call.

## Milestone 3: worker replacement and handoff

**Status: complete**

- Define a bounded, structured handoff envelope containing work state,
  decisions, artifacts, and pending interaction IDs—not a transcript.
- Re-queue interrupted waiting work after its response arrives.
- Resume from the pinned commit and immutable context with the same or a
  different runtime adapter.
- Distinguish attempts from the durable run so every worker start and outcome
  remains auditable.

**Exit proof:** terminate Agent A while it waits, answer later, and complete the
same run with Agent B. The automated vertical proof uses two distinct runtime
adapter identities, reconstructs Agent B's workspace from the commit pinned by
Agent A, and retains only the bounded handoff and interaction metadata.

## Milestone 3.5: durable multi-agent work memory

**Status: complete**

- Attach one durable coordination thread to the stable work item rather than a
  coordinator process or model session.
- Accept bounded, typed, append-only entries with orchestrator-supplied run,
  attempt, profile, and runtime provenance.
- Let coordinators publish optimistic checkpoints through the exact log head.
- Delegate bounded assignments to exact immutable profile revisions under
  reclaimable leases.
- Expose paging, append, checkpoint, assign, claim, and completion through the
  run-scoped gateway without forge comments or transcripts.

**Exit proof:** Claude- and Codex-identified workers claim separate assignments
and complete concurrently. A newly created coordinator reconstructs the same
work from the earlier checkpoint plus both independently authored result
entries. Stale checkpoints, wrong-profile claims, live-lease theft, changed
idempotent retries, and cross-thread references fail closed.

## Milestone 3.6: work completion and memory generations

**Status: complete**

- Require an explicit operator action rather than inferring work completion
  from one successful run.
- Refuse completion while runs or assignments remain active or the thread lacks
  a final typed outcome.
- Seal completed memory without deleting its append-only evidence.
- Keep imports lifecycle-neutral and require an optimistic explicit reopen.
- Start reopened work in a blank next-generation thread while historical runs
  retain their original thread.

**Exit proof:** an operator seals a quiescent thread at its exact version, old
runs retain read-only access, and no new run or write can target it. A later
import does not reactivate the item; explicit reopen creates generation two
with no log, checkpoint, or assignments.

## Milestone 3.7: execution integrity and retained results

**Status: complete**

- Separate short Docker command timeouts from a deliberate six-hour default
  agent runtime limit; operators may override the limit without making ordinary
  runs inherit a hidden 30-second ceiling.
- Give every active attempt an owner, heartbeat, and expiring lease so recovery
  cannot destroy another live orchestrator's container.
- Replace the generic operator transition command with an audited cancellation
  request that makes the owner stop the actual container before terminal state.
- Keep answered runs waiting while their original attempt is live, then queue
  the replacement only as part of attempt finalization.
- Capture a bounded, content-addressed file result on the trusted host before
  workspace cleanup, including nonzero and recoverable failure outcomes.
- Verify retained artifacts against their database-bound digest and apply them
  only after a complete affected-path conflict preflight.
- Execute every published JSON Schema against its examples and representative
  runtime rejection cases; cover assignment lease enforcement and exact
  completion replay directly.

**Exit proof:** a worker may run beyond 30 seconds, be durably cancelled and
stopped, or lose its orchestrator without a concurrent recovery process
touching a live lease. Its bounded edits survive snapshot deletion, tampering
and local checkout conflicts fail closed, and applying the result requires no
Git forge credential or outbound operation.

## Milestone 4: local control room

### 4A. Redacted operational projection

**Status: complete**

- Read users, projects, profiles, work generations, assignments, runs,
  attempts, interactions, results, and authority bindings in one SQLite read
  transaction.
- Keep every active run visible while bounding only terminal history.
- Elevate pending interactions, owners, blocker evidence, cancellation
  requests, expired leases, and unavailable authority into one attention list.
- Optionally verify configured Krab identities and overlay their live roles and
  issue/pull-request claim queues without storing that external state.
- Expose visible work-item and assignment titles as untrusted text while
  excluding briefs, objectives, message bodies, work-log text, handoffs,
  transcripts, result paths, and secret-bearing policy values.

**Exit proof:** one CLI call discovers every active local run and its linked
metadata without knowing an object ID in advance. The local view comes from one
read transaction; a live Krab failure degrades per identity without hiding
local state or exposing credential references.

### 4B. Operator action surface

**Status: complete**

- Show projects, users, roles, profiles, work claims, runs, attempts, and
  retained results.
- Make pending questions, approvals, owners, and blockers prominent.
- Expose policy and lifecycle metadata without private bodies or transcripts.
- Provide explicit cancel, retry, reassign, revoke, and reconcile actions.
- Serve the browser only on a loopback IP behind per-process access and CSRF
  capabilities, with no scripts or external assets.
- Model retry and reassignment as optimistic, audited successor runs rather
  than rewriting a terminal run or any of its immutable pins.

**Exit proof:** an operator can understand and safely control every active run
without entering an agent container or reading its private conversation. HTTP
tests exercise all five actions, reject cross-origin and malformed requests,
escape hostile visible titles, and prove that private fields are not rendered.

## Milestone 4.5: storage boundaries

**Status: complete**

- Preserve `magic_glass_box.db.Database` as the stable persistence facade.
- Isolate schema and migrations from connection ownership and aggregate stores.
- Split catalog, work-item, work-memory, run, attempt, interaction/provider,
  artifact, and query-projection persistence along durable-model boundaries.
- Give composite run projections one explicit SQLite read transaction and pass
  its connection into nested repository reads.
- Keep schema v9 and every public persistence operation behaviorally compatible.

**Exit proof:** `get_run`, `get_run_execution`, and active-run iteration each
open exactly one read connection, begin one snapshot, and commit or roll back
that snapshot as a unit. The existing migration, lifecycle, concurrency, and
immutability suite passes without a schema migration.

## Milestone 5: runtime adapter contract

**Status: complete**

- Publish the minimal adapter protocol and conformance tests.
- Support at least two meaningfully different headless agent runtimes.
- Keep runtime-specific prompts, flags, and output parsing outside the control
  plane.

The bounded Python protocol, registry, legacy `command` adapter, Codex JSONL
adapter, Claude Code JSON-result adapter, profile default, per-attempt override,
transient output capture, control-room visibility, explicit runtime-to-grant
binding, committed-file client, loopback vendor bridge, and buffered SSE
provider adapters are implemented. The hardening pass also binds provider
authority to a live attempt, delegates provider duration to the host policy,
detaches gateway cleanup from blocked upstream calls, tolerates transient lease
storage contention within the safety window, expands the bounded runtime-log
envelope, and captures results using the source revision's pinned Git ignore
rules. Legacy profiles retain their content digests.

The live proof builds one pinned image containing the real Codex and Claude
Code CLIs, then launches three containers through the coordinator, real Docker
executor, committed-file gateway, separate reference inference connector, and
a host-only deterministic SSE fixture. A Codex worker opens a durable
interaction and hands off; a clean replacement reads that handoff and accepted
answer before finishing. The first attempt also creates an ignored dependency
tree larger than the proof's result path ceiling, demonstrating that only its
intended file is retained. Claude Code exercises the second protocol. Every
container uses Docker network policy `none`; reusable credentials, private
interaction content, and transient model output remain outside durable worker
state.

**Exit proof:** the golden-path demonstration in the product thesis succeeds
with two interchangeable worker implementations, including a real
interaction/handoff/replacement cycle.

## Milestone 6: autonomous supervision and escalation

**Status: complete**

- Run reconciliation, queued execution, answered-work resumption, and bounded
  retry/backoff from one long-lived supervisor loop.
- Make automatic execution an explicit project or run policy rather than an
  implicit side effect of creating work.
- Attach aging policies to questions, idle attempts, expired ownership, and
  other operator-attention states.
- Emit deduplicated escalation events through Krab and the control room without
  retaining private message content.
- Preserve leader-safe, idempotent transitions so two orchestrators cannot
  launch or recover the same attempt.

**Exit proof:** queued work advances without a cron or button, an answered run
resumes automatically, an expired attempt is recovered without touching a live
lease, and an intentionally stalled question produces one bounded escalation
at each configured threshold.

The schema-v10 implementation pins an immutable policy to every run, defaults
to manual launch, persists version-bound actions and threshold-bound
escalations, and exposes both through the redacted control room. Action and
reminder failures use finite policy-owned backoff before becoming exhausted
attention. Krab reminders carry an empty body and a stable idempotency key.
The repeatable proof runs two competing supervisor identities against the real
durable state machine and satisfies every exit condition. See
[supervision.md](supervision.md). The end-of-milestone review additionally
proved SIGTERM-aware bounded draining, renewable action and reminder claims,
and isolation of reminder I/O from the main supervision loop.

The manual whole-tree checkpoint review found that the proofs had bypassed the
missing operator half of the interaction loop. The product now exposes
versioned answer actions in both the CLI and loopback control room; live Krab
evidence crosses that public boundary and confirms its receipt is metadata
only. Krab schema v8 subsequently added trusted `in_reply_to_item_id` metadata.
MGB accepts the nullable field during rolling compatibility and requires exact
request equality whenever it is present. Automatic inbox polling still waits
for a durable supervised cursor and acknowledgement loop. The same remediation
added recursive symlink-graph containment at capture, archive, and pre-apply
boundaries, full supervisor retry spacing with independent lease heartbeats,
and privacy-safe daemon diagnostics.

## Milestone 7A: trusted candidate kernel

**Status: complete**

- Materialize one immutable Git candidate from a database-bound retained result
  and its pinned source commit.
- Give the candidate a real parent commit and exact tree/head object IDs without
  applying the result to the operator checkout.
- Construct the tree through a private index and verified Git objects. Do not
  run source-local hooks or filters, recurse into submodules, or copy untracked
  operator files.
- Persist the candidate's project, work thread, producing run and attempt,
  context revision, base, head, tree, object format, result digest, and creator
  in the immutable candidate ledger introduced by schema v11, with query-backed
  indexes.
- Check succeeded/zero-exit attempt and result authority at candidate creation;
  later reads trust the immutable ledger rather than replaying completion
  evidence on every query.
- Share one derived cache per project and object format; make creation
  idempotent, reconstruct a missing cache or ref from SQLite plus the retained
  result and the pinned base (cached or read from the project repository), and
  use targeted commit/tree inspection instead of whole-store fsck.
- List candidates by recent activity, project, producing run, or work thread
  without opening the result or Git stores.

**Exit proof:** `candidate create` turns a retained result into a deterministic
child of its pinned source commit; addition, modification, deletion, executable
mode, and every file/directory/symlink transition are represented in raw Git
objects. LFS remains a pointer and checkout presentation such as CRLF is not
hydrated. Repeating creation returns the same record, source-local hooks and
filters do not execute, dirty operator files do not enter the tree, and neither
the source checkout nor a hosting service is modified. Common umasks work,
complete cache loss is repaired deterministically while the pinned source
commit remains available, and candidate listing reads only the durable ledger.
See
[candidates.md](candidates.md).

The 2026-10-14 end-of-slice internal checkpoint closed M7A after the frozen
tree passed 556 tests, 87% aggregate coverage with branch measurement, the 25-test real Git/SQLite
candidate proof, and a clean 25,686-mutant run with 21,558 killed (83.93%).
The review found and corrected hostile flat-directory enumeration, source
checkout proof gaps, and cache-recovery documentation that overstated what can
be rebuilt without the pinned base. Complete cache loss still requires that
base to remain available from the project repository. M7B was not started as
part of this checkpoint.

## Milestone 7B: exact-input gate ledger

**Status: complete**

- Pin one versioned gate policy to the candidate's repository identity,
  integration ref, expected base, head/tree, and policy revision.
- Record independent-review evidence with producer and reviewer provenance and
  an explicit separation rule; a distinct run alone is not sufficient proof of
  independence.
- Bind reviewer runs durably to the policy candidate, materialize that exact
  private tree for every attempt and retry, and reject revision-only claims as
  review authority.
- Run configured local validation against the materialized candidate tree and
  retain bounded evidence rather than command output or transcripts.
- Invalidate every affected gate when its candidate or policy input changes.
- Model provider-neutral evidence without pretending the core has queried a
  remote CI or approval service.

**Exit proof:** a producer cannot satisfy its own configured independent-review
gate, evidence for another head/base/policy tuple is rejected, and a candidate
becomes ready only when every gate required by its pinned policy passes.

The 2026-10-15 end-of-slice internal checkpoint closed M7B after the frozen
tree passed 588 tests, 86% aggregate coverage with branch measurement, the
25-test exact-input gate proof,
and a clean-tree 27,879-mutant run with 23,435 killed (84.06%). The final audit
removed run-only review separation because another run ID is not independent,
and aligned the public/runtime validation-command argument ceiling with the
executor's 1,024-byte contract. It also confirmed candidate-backed reviewer
workspaces, unbound-evidence rejection, separation across replacement paths,
isolated bounded local evidence, Docker-lazy review-only policies, complete
readiness derivation, and control-room visibility. M7C was not started as part
of this checkpoint.

## Milestone 7C: integration queue and manual landing

**Status: complete**

- Give work items explicit hard landing dependencies and reject dependency
  cycles.
- Serialize integration through a leased durable landing action.
- Materialize and validate the combined tree that would exist after landing.
- After every base advance, conservatively invalidate and re-fold every
  remaining sibling before it can become ready again. Selective contended-path
  invalidation is a later optimization, not an initial correctness mechanism.
- Produce a structured human-executable plan and accept a nonce-bound landing
  receipt. Record the assurance actually established; never claim an atomic
  base-and-head guarantee when the selected actuator cannot enforce both.

**Exit proof:** item B cannot land before prerequisite A; landing A advances the
base and makes sibling B unready until its folded tree is regenerated and
revalidated. A manual plan contains no unresolved revision, and its imported
receipt is accepted only for the authorized operation and records the immutable
landed revision at its truthful assurance level. See
[integration-gates.md](integration-gates.md).

The 2026-10-15 end-of-slice checkpoint closed M7C after 615 tests at 86% branch
coverage, a 21-test integration proof against real local repositories and a
bare remote, and a clean 31,180-mutant run with 26,326 killed (84.43%). The
final audit also closed an authority ambiguity: replaying an enqueue is
idempotent only for the exact policy, while requesting a different policy for
the same queued candidate now fails explicitly. The accepted mutation run
classified every generated mutant; three already-audited nontermination/FIFO
mutants required Mutmut's own timeout signal to be delivered manually after
its macOS watchdog thread failed to remain live.

## Milestone 7D: credential-isolated inference connectors

**Status: complete — M7D.1 through M7D.3 and the live golden proof pass**

M7D uses three honest internal checkpoints rather than one large cutover:
**M7D.1** establishes durable connector authority and the strict local carrier,
**M7D.2** moves normal dispatch across that boundary and proves credential
containment with a networkless worker, and **M7D.3** adds the optional
provider-specific OAuth integration and bounded live proof. Each checkpoint
receives its own quality gate and internal review.

- Preserve the existing networkless worker-facing `provider.invoke` contract,
  immutable grant binding, exact model/limit policy, revocation, expiry, and
  cross-process concurrency reservation.
- Move provider API keys and OAuth registration, access, refresh, and network
  transport out of the MGB process into a narrow versioned inference
  connector. A connector may be a local sidecar or an operator-managed
  external integration.
- Permit an explicitly approved provider-native configuration directory only
  inside the connector. MGB does not parse that credential format. For OpenAI,
  the connector owns its own supported Sign in with ChatGPT registration and
  renewable session; it never borrows another Codex installation's private
  credential record.
- Bind grants to a registered connector identity, semantic protocol, exact
  operator-approved model mapping, and credential-scope fingerprint without
  storing or resolving the upstream credential in MGB.
- Expose neither a raw provider CLI nor an arbitrary HTTP proxy. Workers cannot
  choose connector endpoints, upstream destinations, accounts, headers,
  credentials, or model overrides.
- Treat a lost response as potentially quota-consuming and do not
  automatically replay an ambiguous invocation.

**Exit proof:** a deterministic fake connector completes one authorized
invocation while wrong connector, grant, protocol, model, and limit tuples fail
closed. A canary upstream credential remains absent from the worker container,
MGB state directory and SQLite database, retained results, runtime output, and
logs. See [inference-connectors.md](inference-connectors.md).

The 2026-10-15 M7D.1 checkpoint adds schema-v15 connector registration and
lifecycle state, immutable connector-bound grants without credential
references, four public strict contracts, absolute-deadline Unix transport,
and a separately launched deterministic fake connector. Connector grants are
visible but cannot enter run authority at that checkpoint. Its normal quality
gate passes with 638 tests and 86% aggregate coverage with branch measurement.

The 2026-10-15 M7D.2 checkpoint advances to schema v16 and makes connector
dispatch exclusive for normal execution. MGB no longer creates direct grants,
resolves AI-provider credentials, or performs provider HTTP transport;
historical direct records remain readable and revocable. Every invocation
persists its exact connector authority tuple, lost post-dispatch replies are
durably ambiguous without automatic retry, and concurrency is enforced across
both a grant and its connector. The networkless Docker canary proof passes with
no credential exposure, and the real Codex and Claude Code CLIs both pass the
two-runtime proof through a separately launched reference connector and
deterministic host fixture. The normal gate passes with 650 tests, 964
subtests, clean lint, and 86% aggregate coverage with branch measurement. At that checkpoint, the
M7D.3 real-account proof remained due. The completed-slice mutation gate now
passes with 29,433 of 35,432 mutants killed (83.07%), 5,939 survived, 36
uncovered, 24 timed out, and zero suspicious classifications.

The 2026-10-15 M7D.3 implementation adds a separately launched OpenAI
connector with its own dynamic Sign in with ChatGPT registration, private
renewable session, account model discovery, RS256 ID-token validation, strict
Responses transport, and redacted failure semantics. The MGB process retains
only the registered connector authority and non-secret credential-scope
fingerprint. Codex now starts with provider-hosted web search disabled, while
the connector accepts only the pinned CLI's known request fields and local
function/namespace tool declarations; unknown fields, hosted tools, and nested
hosted tools fail before HTTPS dispatch. The rebuilt credential-free
two-runtime Docker proof passes with only local Codex tools. Browser consent
and account model discovery also pass. The first one-attempt real-account run
launched the networkless worker but failed before producing a result. That
attempt exposed two issues instead of being papered over: successful OpenAI
SSE may omit `Content-Type`, and the proof harness raised before scanning or
reporting bounded failure evidence. RED-first corrections now accept only a
headerless body with a valid completed SSE terminal, preserve structured SSE
error codes, and run the credential-leak audit on both success and failure.
The normal suite now passes with 708 tests and 86% aggregate coverage with branch measurement. The
clean mutation gate passes at 83.07%. On 2026-10-16, the operator separately
authorized one additional `gpt-6.1-sol` attempt with a six-invocation and
300-second ceiling. It passed using five connector invocations: the networkless
worker retained only `golden-proof.txt`, candidate creation and the exact
validation gate passed, and a two-command landing plan was issued but not
executed. The proof reported no credential exposure outside the connector
profile and denied direct worker networking. No automatic retry occurred. M7D
is complete.

## End-of-Milestone 7 operator golden proof

**Status: completed 2026-10-16**

This checkpoint does not add another product milestone. It exercises the
completed M1-M7 path with one real model account before budget work begins:

- Keep the deterministic, credential-free proofs as the mandatory repeatable
  gates. A paid or quota-consuming proof is explicit and never runs from
  ordinary test or CI targets.
- Build one project-specific worker image with its test and build dependencies
  already installed; the worker remains networkless.
- Begin with Codex through OpenAI's documented Sign in with ChatGPT flow. The
  inference connector owns its separately revocable OAuth registration and
  protected token record; MGB stores only its connector binding and bounded
  metadata. Neither component parses another Codex installation's private
  credential format, and no access or refresh token enters the worker.
- Use one deliberately small disposable work item, bounded wall time, no
  automatic retry, and an operator-configured app usage limit. Because this
  uses the same ChatGPT-plan quota pool as an interactive Codex session, the
  initial risk is treated like spawning one bounded subagent. Before M8A, that
  account-side limit is the quota backstop; MGB must not claim it enforced a
  dollar budget itself.
- Drive the work through real Docker execution, provider transport, retained
  result, candidate, exact-input gates, and the manual landing boundary, then
  inspect the redacted control room and durable evidence.

**Exit proof:** an explicitly opted-in real Codex run completes one disposable
task using the operator's ChatGPT-plan quota through the inference connector.
Reusable OAuth material remains absent from the container, MGB state and
SQLite, retained results, runtime output, and logs. The deterministic proofs
continue to cover all failure paths without spending quota. Subscription
authentication for any other runtime is not inferred from this proof and
requires its own supported connector.

The explicitly opted-in proof passed with one networkless Codex worker, five
connector invocations, one retained result path, a candidate at the exact
result revision, a passing validation gate, and an unexecuted landing plan.
The credential scan was clean and direct worker networking remained denied.

## Post-Milestone 7 external-audit stabilization

**Status: completed 2026-10-17 — R1 through R6 complete**

Three independent cold promise audits followed M7. This was a correctness and
boundary-hardening sequence, not a compressed feature milestone. Repairs were
grouped by invariant so overlapping findings produced one coherent change:

1. **R1 — dispatch ambiguity and bounded subprocesses (complete):** schema v17
   records provider-dispatch intent before the connector call and permits one
   terminal finalization; committed mailbox failures poison the worker bridge;
   candidate Git output is streamed to its actual memory ceiling; concurrent
   initializers re-read schema state under one exclusive migration lock.
2. **R2 — portable result-path identity (complete):** case/normalization alias
   collisions and alias-composed symlink escapes fail at hostile capture and
   target apply boundaries; one-for-one parent-directory case renames remain
   supported, and private retained state is not treated as adversarial.
3. **R3 — ownership and landing recovery (complete):** live integration claims
   are untakeable; expired attempt takeover advances versioned, audited owner
   authority and fences stale transition writers; a truthful third-revision
   `not_landed` receipt advances the observed ref and requires refold. Schema
   v18 preserves prior attempt events while adding the owner-change event.
4. **R4 — operational boundary resilience (complete):** live Krab failures are
   reduced to redacted categories; Docker output uses deterministic replacement
   decoding; stopped-worker read-only directory trees are reclaimable; all
   shipped Unix sidecars isolate malformed and idle clients and clean their
   sockets on controlled termination; queued cancellation stays independent of
   Docker construction.
5. **R5 — authority and protocol closure (complete):** retries, supervision,
   and the control room now account for the complete live connector authority;
   inactive local users cannot author control-plane mutations; interaction
   answers require a pristine post-question item from the bound active user;
   nested model overrides are removed centrally; and the OpenAI connector
   admits only text-bearing local-tool history. OAuth refresh, SSE parsing,
   raw-byte accounting, JSON frame expansion, and candidate blob/symlink
   identity collisions have matching regression proofs.
6. **R6 — lower-risk contract cleanup and final proof (complete):** remaining
   bounded Docker/CLI reads, strict timestamp and schema-checker alignment,
   CLI/UI and documentation cleanup, focused repros, full mutation,
   deterministic live proofs, and the internal promise audit.

Each checkpoint was RED-first with happy and sad paths. The completed boundary
passed all 773 tests, Ruff formatting and lint, 86% aggregate coverage with
branch measurement, and a
clean-from-scratch 83.18% mutation score (31,103/37,393). All mutants were
classified: 6,227 survived, 27 timed out, 36 had no selected tests, and none
were suspicious, skipped, interrupted, or crashed. Mutmut's timeout-checker
thread lost a process-exit race at the tail; its three verified overdue
children received the same `SIGXCPU` it had intended and were recorded as
timeouts.

The supervisor, live Krab transport, committed-file gateway, provider gateway,
and rebuilt Codex/Claude runtime proofs passed. The first real-account repeat
made exactly one successful upstream call, then failed closed locally on a
new bounded Codex assistant `phase` field; no rejected continuation reached the
provider. After a RED-first allowlist repair, the single authorized retry
passed with one attempt, five `gpt-6.1-sol` connector invocations, one exact
retained result path, an exact-revision candidate, a passing validation gate,
denied direct worker networking, no credential exposure outside the connector
profile, and two landing commands issued but not executed.

## Milestone 8A: provider usage and budget authority

**Status: completed 2026-10-17**

- Retain bounded normalized token and usage metadata from provider responses
  without retaining prompts, responses, or transcripts.
- Pin versioned per-run, per-project, and per-grant ceilings.
- Reserve a bounded invocation allowance before dispatch so concurrent calls
  cannot collectively overspend a ceiling that each observed independently.
- Surface reconciled usage, spend estimates, and remaining policy budget in the
  control room.

**Exit proof:** concurrent reservations fail closed at invocation, run, grant,
and project ceilings; account consumption survives new runs and policy
revisions; exact reported usage releases unused allowance; and ambiguous usage
consumes the full reservation without retaining prompts or responses.

Schema v19 and connector protocol v2 passed 792 tests, Ruff format and lint,
86% aggregate coverage with branch measurement, and a clean-from-scratch 82.82% mutation score
(31,619/38,180). All mutants were classified: 6,497 survived, 28 timed out, 36
had no selected tests, and none were suspicious, skipped, interrupted, or
crashed. A single authorized real-account proof used one worker attempt and
five `gpt-6.1-sol` connector calls, reconciled 39,997 tokens to 23,877 µUSD of
operator-pinned estimated accounting under a hard $5 ceiling, retained one
exact result, passed its validation gate, denied direct worker networking,
kept credentials inside the connector profile, and issued two landing commands
without executing them. The estimate is policy accounting, not a provider
invoice or a promise about external quota enforcement.

## Milestone 8B: quota-aware recovery

**Status: completed 2026-10-18**

- Classify provider quota exhaustion, rate limits, and overload separately from
  permanent upstream failure without converting ambiguity into replay.
- Honor bounded provider retry timing and move recoverable work into a durable
  paused state. Stop and close the disposable attempt as interrupted without
  failing the same run.
- Let the supervisor wake eligible work without a human acting as a timer,
  while preserving manual launch policy and waiting for active attempts and
  open human interactions to resolve.

**Exit proof:** a simulated quota outage pauses the same durable work, consumes
no calls while ineligible, and later resumes it under its original pinned
authority and remaining budget.

Schema v20 proves the complete path with an explicit connector failure,
bounded retry timing, atomic invocation/recovery publication, worker-stop
signal, interrupted-attempt cleanup, exact eligibility boundary, and
supervisor requeue. The golden path retains the original run, source revision,
connector-bound grant, and budget ledger; a second provider call occurs only
after recovery. Manual work stops at `queued`, cancellation prevents a future
wake, generic transitions cannot forge or bypass `paused`, and an unanswered
Krab interaction can be answered during the pause but blocks wake-up until it
is resolved.

Schema v20 and M8B passed 808 tests, Ruff format and lint, and 86% branch
coverage. The identical production source passed a clean-from-scratch 82.91%
mutation gate (32,175/38,808) before final survivor-driven test-only hardening;
all mutants were classified: 6,571 survived, 26 timed out, 36 had no selected
tests, and none were suspicious, skipped, interrupted, or crashed. A focused
review then added exact lexical, delay, identifier, and diagnostic-provenance
assertions and targeted reruns killed all 24 behaviorally meaningful M8B
survivors. The four remaining M8B-named survivors are reviewed equivalents:
two overwritten initializer values, the timezone predicate equivalence for
`datetime.fromisoformat`, and a private guard already enforced by the public
atomic finalizer.

## Milestone 9: destructive continuity proof

**Status: completed 2026-10-18**

- Kill a worker during active file edits rather than at a clean interaction
  boundary.
- Retain a bounded, trusted checkpoint of recoverable work product alongside
  the existing structured handoff and work-memory log.
- Start a compatible replacement from the pinned revision plus that checkpoint
  and prove it completes without silently dropping or redoing accepted work.
- Use “replacement recovery” rather than “resume” anywhere the stronger
  continuity contract is not demonstrated.

**Exit proof:** an adversarial mid-task kill followed by replacement produces
the expected final result and audit trail with no unaccounted file loss.

Schema v21 makes the existing verified result bundle the durable file
checkpoint for replacement recovery. Only results captured from `handed_off`
or `interrupted` attempts can become new recovery authority; failed,
cancelled, and successful attempts cannot promote incidental output. Each
replacement pins one immutable source attempt, result identity, source
revision, digest, path count, and byte count. The coordinator must stage the
pristine pinned revision, apply that exact checkpoint, verify the application
receipt, and record it before the replacement can enter `running`. Staging the
baseline first also keeps the replacement's eventual result aggregate against
the original revision instead of producing a patch-on-patch artifact.

The destructive golden proof launches a real child process in a real Git
snapshot workspace, waits until it has modified an accepted file, deleted a
tracked file, and written a partial new file, then kills it without a clean
handoff. Expired-owner reconciliation captures the untrusted workspace once,
validates and retains the exact result, removes the abandoned workspace, and
starts a replacement from a fresh snapshot plus that checkpoint. The
replacement observes the edit and deletion exactly, leaves the already
accepted file untouched, finishes the partial work, and produces an aggregate
result that reconstructs the expected final tree from a pristine snapshot.
The ledger and `run.describe` expose checkpoint provenance without exposing
manifest or file bodies.

Schema v21 and M9 passed 820 tests, Ruff format and lint, and 86% aggregate
coverage with branch measurement. The identical production source passed a
clean-from-scratch 83.06% mutation gate (32,513/39,146) before final
survivor-driven test-only hardening; all mutants were classified: 6,570
survived, 27 timed out, 36 had
no selected tests, and none were suspicious, skipped, interrupted, or crashed.
A focused review then added exact checkpoint-provenance, audit-receipt,
diagnostic, revision-mismatch, and cyclic-lineage assertions. Targeted reruns
killed all 37 selected behaviorally meaningful recovery-boundary survivors;
the remaining reviewed recovery-method survivor is SQLite keyword-case
equivalence for `BEGIN IMMEDIATE`.

## Post-Milestone 9 external-review stabilization

**Status: completed 2026-10-18**

Three independent cold reviews produced one boundary-focused remediation wave:

- reject Gitfile and `commondir` object-store redirects, symlinks or special
  entries beneath the object store, and non-empty local or HTTP alternates at
  source admission before snapshot and candidate import;
- retain every landing-plan nonce generation so a lost one-time nonce can be
  rotated without releasing the serialized ref lane, while exposing only the
  newest 32 generations in control-plane views;
- record current manual landing receipts as operator-attested evidence rather
  than claiming MGB independently verified the generated Git preconditions;
- require usage to be absent from failed or ambiguous inference replies, while
  retaining and charging successful provider-reported usage above the
  pre-dispatch estimate;
- separate worker request-byte authority from a 512-byte connector-owned model
  and output-limit expansion, and let workers narrow—but never raise—the pinned
  output-token ceiling;
- apply one monotonic HTTP deadline across all OpenAI and Krab phases, normalize
  allowed worker protocol headers case-insensitively, bound the worker bridge's
  idle sockets, and give the control room a capped daemon handler pool plus an
  absolute connection lifetime;
- validate the existing database state directory at entry, normalize direct
  work-item construction before chronological storage comparisons, and state
  the configured coverage metric accurately.

Schema v22 contains the append-only nonce authority and relaxed successful
reported-accounting constraint. The response-v2 portable contract now forbids
usage on non-success outcomes. The source repository is the hostile boundary;
once input is admitted, private control-plane state continues to use ordinary
permissions, transactions, digests, atomic publication, and locks rather than
same-user filesystem paranoia.

Schema v22 and the stabilization wave passed 841 tests, Ruff format and lint,
and 86% aggregate statement-plus-branch coverage. The candidate, gate, and
integration suites passed independently with 30, 25, and 25 tests. The
identical production source then passed a clean-from-scratch 83.09% mutation
gate (32,981/39,694): 6,642 survived, 35 timed out, 36 had no selected tests,
and none were suspicious, skipped, interrupted, or crashed.

## Milestone 10: provider-neutral service sidecars

**Status: completed 2026-10-19**

These service sidecars reuse the isolation pattern proven by the M7D inference
connector but expose different semantic capabilities and durable-effect
reconciliation. They are not model-inference connectors.

- Register a pinned sidecar protocol version, connector identity, operator-owned
  service/repository mappings, and advertised semantic capability families such
  as `work.*`, `change.*`, `checks.*`, `refs.*`, and `landing.*`.
- Keep integration effects supervisor-driven. A worker may receive separately
  authorized bounded service reads; it never receives a raw provider client or
  reusable credential.
- Bind each operation to an account and credential-scope fingerprint, exact
  inputs, limits, and a durable operation record.
- Reconcile uncertain outcomes after process or transport loss; a caller-side
  idempotency key alone is not treated as proof that a provider deduplicated the
  effect.
- Bound transport, response size, duration, rate, concurrency, logging, and
  typed error behavior without storing the credential or raw provider payload.

**Exit proof:** a deterministic fake sidecar loses a successful response, then
a replacement supervisor reconciles the already-created remote object rather
than duplicating it. Wrong connector, account, scope, repository, revision, or
capability requests fail before invocation. See
[service-sidecars.md](service-sidecars.md).

Schema v23 now carries immutable sidecar authority, durable semantic
operations, bounded dispatch attempts, leases, optimistic versions, typed
outcomes, rate/concurrency enforcement, and normalized receipts. Both the
deterministic client seam and the real Unix transport pass the lost-success
replacement proof with exactly one remote creation. The provider-specific
GitHub actuator and integration-queue binding intentionally remain M11.

Schema v23 and M10 passed 877 tests, Ruff format and lint, and 86% aggregate
statement-plus-branch coverage. The focused service-sidecar proof passed 33
tests and 24 subtests. The identical production source passed a
clean-from-scratch 83.23% mutation gate (34,506/41,459): 6,883 survived, 34
timed out, 36 had no selected tests, and none were suspicious, skipped,
interrupted, or crashed. A post-run survivor audit changed tests only and
reran all 1,291 mutants in the two M10 modules, killing 1,091 (84.51%) with
zero timeouts, uncovered mutants, suspicious results, skips, or crashes. This
killed meaningful authority, deadline, socket-boundary, retry, lease,
terminal-state, and reconciliation survivors.

### M10.1: M11-facing capability seams

**Status: completed 2026-10-19**

One bounded stabilization wave implemented the abstractions that the GitHub
reference provider immediately needs without introducing a generic plugin SDK:

- core-owned capability versions and read/effect modes, while leaving unknown
  syntactically valid extensions operator-only;
- explicit audited `(project, capability, version) -> sidecar mapping`
  bindings, with absence meaning disabled and no discovery or fallback;
- atomic operation-to-binding pins so unbinding cannot race new project-routed
  work into existence while already-created operations retain their history;
  and
- mode-aware recovery: ambiguous or expired reads are retryable, while effects
  remain uncertain and require reconciliation.

Schema v24 carries the bindings, append-only lifecycle events, and immutable
operation pins. The v1 repository mapping, provider-neutral transport, current
names, and direct operator-only operation path remain intact. M11 must use the
bound-operation path; it does not get a GitHub-specific project field.

Schema v24 and M10.1 passed 893 tests, Ruff format and lint, and 86% aggregate
statement-plus-branch coverage. A focused combined mutation pass over the two
changed service-sidecar contract/storage modules killed 170 of 212 selected
mutants (80.18%) with no timeouts, uncovered mutants, suspicious results,
skips, interruptions, or crashes. Survivor-driven tests closed project-scope,
inactive-project, protocol-version, identifier, and exact authorization gaps
before the score was accepted.

## Milestone 11: GitHub reference sidecar

**Status: completed 2026-10-21**

- Package GitHub mechanics outside the control-plane core and mount the user's
  explicitly approved `GH_CONFIG_DIR` only into that add-on.
- Implement the applicable semantic capability families for bounded work and
  change reads, refs, checks/approvals, and landing receipts.
- Use deterministic remote identities and read the provider's actual landed
  revision and closed-reference set after the operation settles.
- Report the guarantee a GitHub operation can actually enforce. Head-only merge
  preconditions are not represented as expected-base-and-head compare-and-swap.
- Consume schema v24 project bindings and atomically pinned operations rather
  than adding GitHub-specific routing state or resolving a controller in a
  separate transaction.

The current local implementation provides the separate
`magic-glass-box-github-provider` process, strict `GH_CONFIG_DIR` identity
fingerprinting, bounded `gh api` transport, exact candidate publication through
an allowlisted candidate root and `gh auth git-credential`, deterministic
change creation, paginated work/change metadata, import-ready exact work reads,
named latest checks/legacy statuses and reviewer decisions, and head-enforced
landing with actual-ref observation. Successful read receipts carry only a
bounded normalized result, never a raw GitHub response. Schema v25 atomically
binds integration authority to `landing.invoke`, records provider landing
requests/receipts, advances the actual provider revision, refolds on drift, and
projects pending operation state into the control room. Unit, schema,
migration, storage, CLI, and real-Unix carrier proofs are green.

The completed local checkpoint passes 974 tests and Ruff format/lint with 86%
aggregate statement-plus-branch coverage; the GitHub provider itself is at 90%.
The first focused provider/carrier/service-sidecar mutation wave killed an
effective 3,576 of 4,428 mutants (80.76%) after direct reruns of four timeout
mutants. The landing-ledger/service/storage wave killed an effective 5,304 of
5,943 (89.25%) after survivor-driven tests and direct reruns. A final clean pass
over the current GitHub provider killed 2,267 of 2,720 mutants (83.35%) with no
timeouts, uncovered mutants, suspicious results, skips, interruptions, or
crashes. Mutation-driven malformed-review tests then killed nine additional
semantic survivors directly, for an effective 2,276 of 2,720 (83.68%); the
remaining review-normalizer survivors change diagnostic wording only.

The authorized live proof used `psyberone/imitation-krab` at exact base
`50fcd1e55e8034e8ea3a931de0714e710e912b06`. The reference add-on published
candidate `f5c8d1fe58229a8e08515a0e07fba187a1758b33`, opened PR 1, passed its
bounded reads and zero-required-check gate, and squash-merged it. The harness
discarded the landing response and reconciled the already-landed PR to actual
base `83eaec71d6047e06f6a249852159c897871fc680` without issuing a second merge.
The first attempt found and then RED-first closed a carrier mismatch in which
`change.get` attached its head SHA to a metadata-only target; the head remains
available in the normalized result while the receipt now obeys the generic
target contract.

The post-live regression checkpoint passes 982 tests and Ruff format/lint with
86% aggregate statement-plus-branch coverage; the GitHub provider remains at
90%. A clean pass over the current provider killed 2,272 of 2,717 mutants
(83.62%) with no timeouts, unchecked mutants, crashes, or suspicious outcomes.
Survivor-driven assertions bind the exact-read HTTP status and require the
provider's merged-state field. The only surviving `change.get` mutants alter
its human-readable diagnostic label.

**Exit proof passed:** the reference add-on advanced one exact authorized
candidate, survived a lost response without duplication, and returned
provider-verified bounded evidence while its reusable credential remained
absent from the worker, core database, and logs. GitLab, Jira, and other
services remain independent add-ons that implement only the capability
families they support.

### First hands-on beta: producer/reviewer correction loop

**Status: complete, including live Imitation Krab exercise**

The first agent-written-code exercise uses `psyberone/imitation-krab` and two
ordinary durable runs: a producer and an independent reviewer with a different
profile and Krab identity. This remains an interim choreography rather than the
future workflow-template system.

Schema v26 closes the one missing return path. A reviewer requesting changes
must append
an actionable `review` work-log entry pinned to the exact candidate before the
attempt exits. `gate changes-create` accepts only the current failed
independent-review evidence and that exact reviewer-authored entry, then gives
a developer profile a fresh workspace rooted at the prior candidate.
Retries and reassignments keep the binding. A successful correction produces a
new child candidate with fresh gates; the prior candidate, policy, and
evidence are never rewritten. Reviewer profiles are structurally read-only,
and durable ancestry reconstructs corrected candidates after private-cache
loss.

The live proof must exercise both branches: request changes once and return the
feedback to the developer seat, then accept a freshly gated corrected candidate.
It must also retain the producer/reviewer negative preflight documented in the
internal beta contract.

The 2026-10-21 live proof did exactly that against Imitation Krab commit
`83eaec7`. The producer created a three-file health-command candidate. A
read-only reviewer requested a test-fixture correction because it attempted to create
temporary state inside the read-only source checkout. The developer correction
run began at that exact changes-requested head and changed only the test fixture. A new
reviewer approved the child, and the independent-review plus full-suite gates
became ready after all 102 tests passed. The negative preflight rejected both
the producer profile and a distinct profile sharing the producer identity.
Workers had no direct network or credential access; no branch, push, or pull
request operation ran. Accounted usage was $0.523237 against the $5 ceiling.

The exercise also proved restart recovery. The first connector process reached
an incorrectly configured 20-turn lifetime cap after the producer completed,
so the initial reviewer failed closed. MGB retained the producer candidate and
the failed policy-bound run; a fresh connector process and audited reviewer
retry resumed the exact candidate without rerunning the producer. The live
harness now defaults the connector lifetime cap to 64 turns while the durable
$5 budget remains the resource authority, and supports an explicit failed-
review resume path.

The first external product review then exposed a different missing boundary:
MGB had proved technical rigor but could not separately retain a maintainer's
judgment that a change belongs in Krab. Schema v27 adds an optional
exact-candidate maintainer gate, append-only `approved`/`changes_requested`
dispositions, and a provenance-preserving return path to the developer seat.
It also makes the project charter, work brief, and review gate explicit as
three different inputs. Passing technical gates no longer implies product
approval. The continuation proof must apply the four health-command
corrections, pass a fresh independent review and full suite, and stop at pending
maintainer approval rather than approving itself.

The 2026-10-22 continuation proof completed that choreography. The maintainer's
four-item disposition was bound to candidate `cnd_3b5a05d7530b5fe1306dcd314f25ca74`;
the producer returned a five-file child candidate
`cnd_5b49595ec00849e1193d36cbc913445d` at `6f0e67a`. A fresh read-only reviewer
approved the exact child after its 105-test suite passed, and MGB's separate
networkless full-suite validation passed. Readiness stopped at two passed gates
and one pending maintainer gate, so no landing authority or command was issued.
The continuation consumed $0.292140, bringing total live-beta accounting to
$0.815377 of the durable $5 ceiling. Credentials remained connector-only, both
workers had direct network denied, and the Imitation Krab checkout stayed clean
at its newer `50fcd1e` head. The report is retained in the private beta state as
`maintainer-round-report.json`; it is the honest preapproval checkpoint and was
not rewritten after the maintainer acted.

On 2026-10-23 the maintainer separately approved the exact candidate through
maintainer review `mrv_96825270dac45883decd5d0e2a3be406`. Readiness became
three of three gates passed. The operator then pushed exact head `6f0e67a`,
opened `psyberone/imitation-krab` PR 2, and the maintainer squash-merged it as
`7d70b045f0976985b493786ab138cebc81d65cc9`. The landed commit's tree
`f4b27729de354d16cfb7666e33bc024b3938aee3` exactly equals the approved
candidate tree. Imitation Krab subsequently released 0.6.4 on top. The target
checkout remained unmodified throughout the handoff.

That final step also exposed the next honest gap. The beta intentionally never
enqueued this candidate or issued a manual/provider landing plan, so MGB's
integration ledger correctly contains no landing receipt. It must not invent
one after the fact. `work-item complete` also correctly refused to seal the
thread: its latest entry is the independent review, not a coordinator-authored
final `outcome`. The code landed, but the operator still performed the
cross-stage choreography and closeout. Milestone 12 exists to make that proven
sequence durable and supervisor-driven.

The post-change local checkpoint passes 1,018 tests and Ruff format/lint with
86% aggregate statement-plus-branch coverage. A focused schema-v27 mutation
wave covered 5,780 mutants in every changed production function. It carried
forward 4,759 kills from the same production source, reran all 1,021 prior
survivors or unclassified mutants, and killed 562 of them. Survivor-driven
boundary and provenance assertions then killed 48 more, for a conservative
5,369/5,780 result (92.89%). The remaining survivors change diagnostic prose,
redundant internal fields, or pre-existing broad-function behavior outside the
new maintainer authority path. There were no timeouts, uncovered mutants,
suspicious outcomes, interruptions, or crashes in the focused waves.

The preceding schema-v26 checkpoint passed 1,002 tests and Ruff format/lint
with 86% aggregate statement-plus-branch coverage. A focused mutation wave
over the correction-run binding, replacement propagation, candidate creation and
recovery call site, review workspace, gate evidence, and execution projection
killed 82 of 98 mutants (83.67%). Survivor-driven tests added a genuinely cold
parent-cache recovery, the 64-byte work-item boundary, and exact review-evidence
metadata on replacement events. The 16 remaining mutants change diagnostic
labels or capitalization only; there were no timeouts, uncovered mutants,
suspicious outcomes, skips, interruptions, or crashes.

Because covered-line discovery did not instrument the newly imported recovery
module, a second isolated run deliberately mutated every one of its lines. The
first wave killed 73 of 92; direct survivor tests for cycles, the 32-ancestor
ceiling, every parent-identity field, recovery order, and exact result digests
killed ten more, for an effective 83 of 92 (90.22%). Its nine remaining
survivors change only `CandidateError` diagnostic text.

The broader [capability-provider model](capability-providers.md) does not expand
the M10 or M11 MVP. It names the semantic surface, provider implementation,
explicit project binding, and sidecar deployment separately. M11 remains one
GitHub provider. If a project binds no provider to an operation, that operation
is disabled; later Jira, GitLab, runner, or other providers are added only when
their real use cases justify a versioned capability contract.

## Milestone 12: bounded implementation workflow

**Status: complete, including live exit proof (2026-10-24)**

M11 proved every important step of one real change, but the operator still
selected and invoked those steps. M12 packages that exact practice as one
fixed, versioned `implementation-v1` prescription. It is not an arbitrary
workflow engine. See [workflow-templates.md](workflow-templates.md).

### M12A: immutable prescription ledger

**Status: complete (2026-10-23)**

- Store immutable built-in definition revisions, saved configuration versions,
  and workflow executions as three separate records.
- Bind producer and reviewer roles to exact active profile versions. A saved
  configuration may reduce limits but may not grant authority absent from the
  selected profiles or project.
- Pin each execution to its exact project context, work-item version, active
  work-thread generation, source revision, definition revision, and
  configuration revision.
- Expose a bounded redacted projection and audited cancel operation. Definition
  or configuration edits affect only future executions.

**Exit proof:** after a process restart, MGB reconstructs the exact definition,
configuration, roles, input revisions, and current stage. Stale work-thread,
inactive pinned-role, context, work-item, and configuration inputs—and malformed
source object IDs—fail before any run is created, and a repeated start is
idempotent. An active workflow also prevents its work thread from being sealed
underneath it; audited cancellation releases the thread.

Schema v28 implements that proof with the immutable built-in
`implementation-v1` definition, separately versioned saved configurations, an
optimistic execution/event ledger, CLI and service surfaces, and a redacted
control-room projection. Starts bind the exact work-thread generation as well
as its optimistic version, which closes the otherwise ambiguous
generation-two/version-one reopen case. M12A deliberately records authority
only; it creates no producer run and claims no orchestration yet.

The final checkpoint passes 1,037 tests and Ruff format/lint with 87% aggregate
statement-plus-branch coverage. The workflow policy model is at 100% and its
storage layer is at 92%. An all-line Mutmut wave over the storage boundary
killed 853 of 1,014 mutants (84.12%), with no timeouts, unchecked mutants,
crashes, or suspicious outcomes. Independent digest oracles bind every field
of both immutable authority envelopes rather than merely accepting a
self-consistent stored hash. A separate focused check killed 10 of the 11
mutations on the new work-thread lifecycle guard; the survivor changes only
diagnostic wording. Mutmut 3.6 does not generate mutations inside the decorated
workflow dataclasses; their parser and serialization branches are covered
exhaustively instead.

### M12B: build/review/correction director

**Status: complete (2026-10-23)**

- Drive ordinary producer, candidate, gate, reviewer, validation, and
  correction primitives through durable supervisor actions.
- Make transition decisions from authoritative object state, never agent prose.
  A producer handoff cannot satisfy a review gate, and approval applies only to
  the reviewed exact head.
- Deliver changes-requested evidence to the configured producer, create one
  child candidate, and require fresh review and validation. Retries after a
  dead supervisor cannot duplicate a reviewer or correction run.
- Enforce a bounded correction-round ceiling. Crossing it opens a durable
  coordinator/maintainer interaction instead of silently scheduling another
  round.

**Exit proof:** a deterministic workflow requests changes once, survives an
orchestrator restart at each transition boundary, resumes the exact child, and
stops at maintainer disposition with exactly one durable action per stage.

Schema v29 implements the durable director rather than a second orchestration
stack. Version-bound `workflow.advance` supervisor actions drive the existing
run, candidate, gate, evidence, and maintainer-review primitives. Producer and
reviewer runs are unique per execution round, the reviewer is pinned to the
gate's exact head, and only a policy-bound work-log v2 verdict can authorize an
approval or correction. Prose remains context, never gate authority. Validation
evidence is restart-reused, changes requested create a provenance-bound next
round, and every transition records its exact candidate, policy, evidence, and
round metadata.

Producer failure, reviewer failure or silence, validation failure, and the
configured correction ceiling now open one durable ruling instead of guessing
forward. Open rulings suspend automatic advancement. Maintainers may cancel any
ruling. A correction-limit ruling may explicitly continue one bounded round,
and a validation-failed ruling may retry the same immutable validation once;
each repeat failure stops at a new ruling. The absolute eight-round ceiling
cannot be overridden. CLI, service, control-room, and runtime surfaces expose
the ruling and typed-review contract without granting a worker landing
authority.

The final checkpoint passes 1,059 tests and Ruff format/lint with 86% aggregate
statement-plus-branch coverage; the director is at 92% and workflow storage at
86%. An expanded focused Mutmut wave exercised 967 mutants across the director
and its authority-bearing workflow, work-log, and supervisor seams, initially
killing 781 (80.77%) with no timeouts, uncovered mutants, suspicious outcomes,
or crashes. Survivor analysis added exact tests for producer-scoped gate
binding, stale stage and round rejection, metadata limits, ruling idempotency,
audit provenance, changed-execution fencing, cancellation, and the absolute
correction ceiling. Targeted reruns killed all 59 selected behavior-changing
former survivors, for a conservative effective result of at least 840/967
(86.87%). The remaining reviewed survivors are chiefly diagnostic/boundary-label
mutations and pre-existing generic supervisor branches outside the M12B path.

### M12C: landing and closeout director

**Status: complete, including live Imitation Krab exit proof (2026-10-24)**

- Enqueue only the ready exact candidate and preserve M7 dependency, serialized
  lane, refold, and gate recheck rules.
- Select the configured provider route or explicitly issue a manual landing
  plan. Absence of a provider means disabled or manual according to pinned
  configuration; there is no credential or provider fallback.
- Require a matching provider or nonce-bound manual receipt before producing
  the final bounded outcome and sealing the work thread.
- Keep externally performed, non-authorized changes distinguishable from MGB
  landing receipts; observations never inherit an enforcement claim.

**Exit proof:** a second live repository change goes from imported work item to
merged exact candidate and completed work thread, including one rejection
round, maintainer approval, restart recovery, and credential containment. No
human must remember which durable command advances the next mechanical stage.

Schemas v30-v31 implement the local choreography by binding the ready workflow
round to one integration-queue item and committing that binding with its
`workflow.landing_enqueued` event. Manual mode requires an explicitly issued
workflow plan and nonce-bound receipt. Provider mode requires an explicitly
pinned resource and merge method plus the project's active
`landing.invoke@1` capability; neither mode can fall back to the other.
Dependencies, serialized ownership, refolds, and gate rechecks remain the
existing integration queue's authority rather than being duplicated in the
director.

The first live correction exposed a necessary distinction: its final candidate
was a reviewed stack over the prior changes-requested head, while the provider's
integration ref still correctly remained at the workflow source. Schema v31
adds a bounded immutable chain authority for exactly that case. It verifies all
rounds, their policies, producer bindings, changes-requested provenance, shared
scope, contiguity, and final readiness before requeueing the exact final head.
Actual external ref movement still refuses chain acceptance and requires the
ordinary refold path.

Provider failures open a ruling bound to the exact failed landing, and one
explicit `continue` authorizes exactly one retry. Mismatched or cancelled
authority cannot be continued. The control room names missing manual plans and
receipts, manual retries, provider targets and capabilities, and required
refolds without exposing nonces or provider payloads. After a matching landed
receipt, one transaction writes a bounded control-plane-authored outcome,
records exact workflow completion provenance, seals the work thread, and
completes the execution. The transaction first rejects active runs,
unfinished assignments, stale gates, wrong-mode receipts, and wrong provider
targets.

The real-repository exit proof completed against `psyberone/imitation-krab` PR
#3. Four networkless worker runs produced and independently reviewed a
two-round correction stack. The maintainer requested one exact CLI-output test
correction, approved final candidate
`ee501a809338934f970fa0e7e1f6942773622b2d`, and separately authorized
landing. Five proof invocations demonstrated process replacement without
another model call after review; all four worker runs remained succeeded.

The first provider attempt truthfully returned `not_landed` because the old
director treated the final correction head as an independent candidate.
Schema v31 then accepted the complete immutable correction chain, requeued the
same final head, and opened a `landing_failed` ruling bound to that exact
attempt. An explicit `continue` authorized one retry. The GitHub controller had
also changed deployment identity during the repair, so the live harness
append-only rotated its sidecar registration, revoked the old controller, and
reused the already-successful publish/open receipts instead of replaying either
effect. Repository, account, credential scope, transport, limits, and semantic
surface remained exact; any such change or unresolved old effect would have
stopped closed.

The retry squash-merged PR #3 as
`84e7175b45aee5b5d4bb8cedd9f8f02020f6a0d6`. MGB retained head-enforced
provider receipt `lrc_b2c215748813673ebdca26e7ce0562a2`, wrote the bounded
outcome, sealed the work thread, and completed workflow
`wfx_64158b9425d2e899da40916d9c630db6` with no open ruling. The operator's
target checkout stayed clean at the pinned source while remote `main` advanced
to the recorded squash commit. Direct worker network remained denied; neither
ChatGPT nor GitHub credentials entered a worker plan. Accounted model use was
1,598,546 microusd under the pinned 3,775,000-microusd ceiling. The final
`workflow-report.json` digest is
`06671725cdabc521c6b3686537ec51eee7c3f44ee2ab9832fd0da8e0b2aae97c`.

The final local checkpoint passes 1,073 tests and Ruff format/lint with 86%
aggregate statement-plus-branch coverage. A focused Mutmut wave across the
landing director and workflow storage killed 1,626/1,858 mutants (87.51%). A
second, non-overlapping wave across landing issuance and the work-log receipt
seam killed 644/730 mutants (88.22%); survivor analysis then added exact tests
for inactive landing-stage workflows, the workflow-execution identifier bound,
independent work-log digest verification, and the exact final outcome contract.
Those tests killed all 13 selected behavior-changing former survivors, for a
conservative effective result of at least 2,283/2,588 (88.21%). Neither wave
produced timeouts, uncovered mutants, suspicious outcomes, or crashes.

The live-proof correction-stack follow-up passes 1,092 tests with 86%
aggregate statement-plus-branch coverage and clean Ruff format/lint. A fresh
final-code wave over queue seeding, chain acceptance, authority rechecks, and
the director's landing transition killed 115 of 145 selected mutants. Exact
survivor tests killed eight more: two in Mutmut's targeted rerun and six in
direct trampoline reruns where Mutmut's coverage mapper omitted the asserting
test. Counting all five no-test mappings against the denominator, the
conservative effective result is 123/145 (84.83%). The remaining reviewed
survivors are diagnostic changes, relationally equivalent guards, or trusted-
state inconsistency branches outside the accepted workflow path.

The deployment-rotation follow-up brings the suite to 1,099 passing tests with
the same 86% aggregate statement-plus-branch coverage and clean Ruff
format/lint. The changed production package remains the already measured v31
code; this follow-up changes only the live proof harness and its contract tests.
The completed proof above is the milestone's external golden test.

## Milestone 13: discovery and review prescriptions

**Status: complete; M13A-M13D landed and passed the live exit proof**

M13 does not turn workflows into an arbitrary DAG engine. Each prescription is
a versioned, immutable built-in with fixed roles, stages, workspace authority,
budgets, and output contracts. Configuration binds exact profile revisions to
the prescription's named roles. The existing implementation workflow remains
the only executable prescription until each new director and artifact contract
is proven independently.

### M13A: role-generic prescription foundation

**Status: complete in schema v32.**

- Replace the implementation-specific producer/reviewer columns on workflow
  configuration versions with immutable named-role bindings. Schema v32
  migrates both existing pins without rewriting the configuration digest or
  any execution authority.
- Parse and validate bounded built-in template definitions generically while
  retaining an exact local catalog. Unknown or altered definitions fail
  closed.
- Preserve the M12 implementation API, director, control-room projection, and
  producer/reviewer separation rules while moving their reads to the generic
  binding ledger.

Checkpoint evidence: 1,104 tests pass at 86% aggregate branch-aware coverage;
the generic definition parser is at 100%. A focused 66-mutant authority-seam
wave cleared at 100% after five initial survivors received direct regression
tests. The v31 migration preserves the exact configuration digest and active
execution role pins, and the implementation director rejects another
prescription before creating any execution state.

### M13B: bounded Discovery v1

**Status: complete.** Schema v33 completed the contract checkpoint: the
built-in definition, generic configuration parsing, exact investigator and
coordinator profile pins, and published typed configuration/trace/ruling
contracts. Schema v34 completes the execution-ledger checkpoint. It pins the
exact project context, work-item version, work-thread generation, source,
configuration, role/profile revisions, Krab routing, and human decision owner;
binds role-correct runs; retains typed traces and rulings with attempt
provenance; and exposes only the two bounded submission operations through the
worker gateway. Schema v35 completes the durable-director checkpoint: a
version-bound supervisor action creates each exact pinned role, waits for its
terminal run and typed evidence, records exact evidence provenance on the stage
transition, and completes restart-safely. Active Discovery now excludes an
implementation execution on the same work thread and prevents premature thread
closure. A dedicated `discovery` CLI now creates and revises typed
configurations, reads only Discovery configurations from the shared
prescription ledger, and starts, inspects, lists, or cancels exact executions
with explicit Krab session and optional claim pins. The control room completes
the operator proof with aggregate lifecycle counts, bounded active/history
projection, typed evidence provenance, failed-execution attention, durable
supervisor-action visibility, and a distinct browser table. It excludes
requests, evidence bodies, work-ready briefs, profile commands, credentials,
and private failure or cancellation text.

Checkpoint evidence: 1,113 tests pass at 86% aggregate branch-aware coverage;
the new Discovery contract module is at 97%. A focused 46-mutant contract and
role-authority wave killed 41 (89%); the five survivors change diagnostic prose
or field labels only. An initially masked missing-capability mutation received
an isolated regression test and is now killed independently of the read-only,
identity-separation, and credential guards.

Execution-ledger evidence: 1,129 tests pass at 86% aggregate branch-aware
coverage; the new storage module is at 86%. Its full 851-mutant wave killed 695
(81.67%) with no timeouts, uncovered mutants, suspicious outcomes, or crashes.
Happy- and sad-path tests cover stale pins, wrong roles and stages, inactive
attempts, source and work-item bounds, idempotent retries, immutable evidence,
decision-owner-only questions, final rulings after answers, cancellation
authority, and terminal event provenance.

Durable-director evidence: 1,139 tests pass at 86% aggregate branch-aware
coverage; the new director is at 98%. Its final-code mutation wave killed all
281 director mutants. A wider wave across the supervisor dispatcher, action
ledger, CLI wiring, and work-thread exclusion seams killed 1,035/1,140
(90.79%), with no uncovered mutants, timeouts, suspicious outcomes, or crashes.
The surviving cross-module mutants are older diagnostics, serialization form,
or previously measured lifecycle branches; the new Discovery dispatch and
version-obsolescence paths were killed. RED-first tests first exposed and then
closed both cross-prescription holes: implementation could otherwise start
during active Discovery, and a work thread could otherwise close beneath it.

Operator evidence: 1,145 tests pass at 86% aggregate branch-aware coverage; the
CLI is at 97%, the control-room projection at 92%, the browser renderer at 96%,
and the director at 98%. RED-first command-contract and dispatch tests cover
the complete bounded surface. Storage and service tests prove that the
Discovery namespace cannot return an implementation configuration, cannot
cross a project boundary, and can select an exact historical configuration
version. Control-room tests prove restart-safe projection of active,
`ASK_HUMAN`, completed, failed, and cancelled paths while excluding private
content.

The final shared-seam mutation wave over Discovery configuration reads and the
control-room projection initially killed 1,348/1,588 mutants. Three surviving
project-filter and multi-execution action-selection mutations received direct
regression tests and were then killed, for an effective 1,351/1,588 (85.08%).
A separate CLI/browser operator wave initially killed 531/540; its nine
survivors exposed an unasserted list default and two blank fixture columns.
Survivor-derived tests killed all nine on a targeted rerun, producing 540/540
(100%). Neither wave produced timeouts, uncovered mutants, suspicious outcomes,
or crashes.

- Add one read-only investigator and one read-only coordinator as the default
  fixed topology. A separate higher-assurance prescription may add another
  blind investigator; a running prescription never expands itself silently.
- Pin the project charter, work-item version, thread generation, source
  revision, role/profile revisions, and fixed inference budgets before work
  begins.
- Produce a structured trace and a coordinator ruling of `GO`, `NO_GO`, or
  `ASK_HUMAN`. `GO` emits a work-ready brief without changing source;
  `ASK_HUMAN` uses the durable interaction path.
- A brief may carry at most five `MUST` items, each traced to the immutable
  work brief or acceptance criteria. New ideas and unresolved scope become
  follow-up proposals rather than silently expanding the build.

### M13C: advisory review v1

**Status: complete.** The contract and configuration landed in schema v36,
the execution ledger in schema v37, and the worker gateway plus durable
director in schema v38. The bounded CLI and control-room surface complete the
operator checkpoint without a schema change.

Schema v36 registers one fixed `advisory-review-v1` prescription with three
read-only reviewers and a separate read-only coordinator. All four bindings
must use distinct profile revisions and distinct Krab identities. The reviewer
role requires run description plus blind and challenge submission; the
coordinator's advisory-specific submission surface contains only the final
report. Any model-provider authority remains an independently pinned property
of the selected profile. The immutable configuration also bounds findings,
challenges, and report items. Unknown or altered topology, workspace authority,
stages, definition digests, or required role capabilities fail closed.

Four published v1 schemas and matching immutable runtime types define the
configuration, blind review, challenge review, and triangulated report. Paths,
keys, list sizes, text sizes, and total canonical artifacts are bounded. A
clean review remains an explicit empty advisory result. The final report must
literally carry `authority: advisory_only`; its contract has no gate, approval,
landing, candidate-mutation, or maintainer-disposition field.

Schema v37 adds the immutable advisory execution and evidence ledger. One
execution pins the exact candidate and its Git identity, prescription and
configuration revision, project context, work-item version, work thread and
generation, requester, and all four role/profile revisions. Those four role
identities produce seven distinct phase-bound runs: three structurally blind
review runs, three fresh challenge runs using the same reviewer profile pins,
and one coordinator run. A role cannot reuse a run across phases. Candidate
reconstruction uses the exact pinned candidate without inventing gate
authority.

Blind reviews, challenge reviews, and the final report are typed, immutable,
bounded records tied to the exact running attempt that submitted them. Stage
advancement requires every prescribed run to have succeeded and every exact
artifact to exist, then records run, attempt, artifact, and digest provenance
in the transition event. Blind workers receive no peer evidence; challenge
workers receive all completed blind reviews but no challenge peers; only the
coordinator receives both complete sets. Advisory assignment data remains
separate from exact-candidate gate assignment data, and the final report
retains only `advisory_only` authority. An active advisory execution also
prevents premature work-thread completion.

Schema v38 makes the state machine autonomous and worker-facing without
widening its authority. The gateway accepts only the three typed advisory
artifacts from the mailbox-bound run and returns an exit instruction. One
version-bound `advisory.advance` supervisor action drives all four stages. The
bounded director creates exactly the three blind reviewers, three fresh
challenge reviewers, and separate coordinator; waits without spending retry
budget; fails explicitly on failed or evidence-free runs; and treats stale
actions as complete. Process replacement resumes from the ledger alone.

Checkpoint evidence: 1,157 tests pass at 86% aggregate branch-aware coverage;
the new advisory contract module is at 89%, and the generic template parser is
at 100%. The contract mutation wave initially killed 47/67 covered mutants.
Survivor-driven tests pinned exact numeric and collection limits, JSON-array
typing, invalid keys, unsafe paths, and the exact 64 KiB artifact boundary,
killing 16 more for an effective 63/67 (94.03%). The four reviewed survivors
are three diagnostic field-label substitutions and one redundant dot-part
check already implied by path normalization. A separate configuration seam
wave initially killed 121/133; direct regressions killed both behavior-changing
writer-guard survivors for an effective 123/133 (92.48%). Neither wave produced
uncovered mutants, timeouts, suspicious outcomes, or crashes.

Execution-ledger evidence: 1,170 tests pass at 87% aggregate statement-plus-
branch coverage; the new advisory storage module is at 88%. Its clean full
1,304-mutant wave killed 1,124 (86.20%), with no timeouts, uncovered mutants,
suspicious outcomes, or crashes. RED-first happy- and sad-path tests cover
stale and cross-project pins, role/profile/stage mismatches, structurally blind
assignments, fresh challenge runs, active-attempt and exact-head requirements,
configured artifact bounds, unknown and self-references, idempotent retries,
failed or incomplete phases, optimistic terminal transitions, requester-only
cancellation, exact candidate recovery, work-thread closeout exclusion, and
schema-v37 migration.

Gateway-and-director evidence: 1,177 tests pass at 87% aggregate statement-
plus-branch coverage, with the new bounded director at 98%. RED-first tests
cover typed and run-bound gateway submissions, partial-panel recovery, the
exact seven-run sequence, active waits, failed reviewers and coordinator,
successful runs missing each required artifact, stale actions, a lost
post-commit response, and schema-v38 migration. The focused director mutation
wave killed 269/275 mutants (97.82%) with no timeouts, uncovered mutants,
suspicious outcomes, or crashes. The six reviewed survivors only toggle
`zip(..., strict=True)` to its non-strict equivalents where both inputs are
constructed from the same fixed three-role tuple.

Operator evidence: 1,182 tests pass at 87% aggregate statement-plus-branch
coverage; the CLI is at 97%, the control-room projection at 92%, the browser
renderer at 95%, and the advisory director remains at 98%. RED-first command,
dispatch, projection, redaction, attention, bounded-history, and browser tests
cover all eight CLI operations plus active, failed, and fully completed
seven-run executions. The focused advisory-projection mutation wave killed six
of eight generated mutants. The two survivors only change SQLite keywords and
identifiers to lower or upper case, which SQLite defines as equivalent; the
effective result is 6/6 (100%) with no uncovered mutants, timeouts, suspicious
outcomes, or crashes.

The dedicated `advisory` CLI creates and revises typed configurations and can
start, inspect, list, or cancel an execution pinned to an exact candidate and
work-thread generation. The control room adds bounded active/history
projection, lifecycle counts, durable action visibility, failed-execution and
report-attention entries, and a separate browser table. It exposes only
identity, progress, provenance, digest, and attention metadata. Configuration,
request, finding, challenge, report, cancellation, and failure bodies remain
private. Every operator surface calls the result advisory-only and gives it no
gate, approval, landing, or maintainer authority.

No M13C work remains. M13D is the scope-discipline and live-proof checkpoint.

### M13D: scope discipline and live proof

- Carry `MUST` items only from the immutable work-ready brief. Reviewer
  `PROBE` findings are classified mechanically: a head-only regression blocks;
  a finding present on both base and head becomes a follow-up proposal.
- Keep role and inference budgets fixed. Exhaustion pauses or fails according
  to the pinned policy; no reviewer or coordinator can mint more authority.
- Prove Discovery -> implementation -> gate review plus one advisory review on
  a real repository, including an `ASK_HUMAN` or scope-ruling path and process
  replacement from durable state.
- Delta re-review remains off by default. Any later fast path requires an
  explicit path allowlist, mechanical diff classification, and its own proof;
  it is not required to complete M13.

The first M13D checkpoint publishes the bounded workflow scope-review
contract. Reviewers supply `MUST` outcomes and base/head `PROBE` observations;
they cannot supply classifications, gate outcomes, or verdict authority. MGB
derives the blocking result mechanically.

Schema v39 completes the durable Discovery-to-implementation lineage seam. An
optional implementation start pins one completed `GO` ruling only when every
project, context, work-item, thread, and source identity matches; its producer
and reviewer assignments receive the original immutable work-ready brief.

Schema v40 completes the enforcement seam. A scoped reviewer must submit the
bounded artifact through `workflow.scope-review.submit` from its active exact-
candidate attempt. Storage requires exactly the pinned Discovery `MUST` keys,
derives the outcome, and refuses a review-v2 work-log verdict that is missing
the artifact or contradicts that outcome. The workflow director records gate
evidence from the derived result and carries the scope-review ID into approval
or correction events. Unscoped workflows retain their prior behavior. The
real-repository replacement and advisory proof below closes M13.

Enforcement-checkpoint evidence: the full branch-aware suite passed at 87%.
The focused scope-authority mutation wave killed 44/54 mutants (81.48%), above
the 80% floor; survivors were reviewed before the live proof proceeded.

The live-proof harness now exists as `scripts/check_live_m13.py`. Its offline
contract tests prove strict scope-answer parsing, role-minimal gateway
capabilities, fixed budgets, and creation of all three prescriptions before
execution. The worker bootstrap explains each published artifact shape, while
`run.describe` supplies the immutable Discovery and advisory collection limits.

The first quota-backed process checkpoint ran on 2026-10-25 against exact
Imitation Krab revision `19caff352322f020e0c7d6328854d990b063c833`. An initial
attempt failed closed when the Discovery coordinator lacked exact interaction
and handoff payload instructions; a RED-first contract test captured that gap.
After the bounded bootstrap fix, a fresh networkless investigator submitted the
trace and a separate coordinator opened a real Krab choice, recorded its
`ASK_HUMAN` ruling, submitted a durable handoff, and exited. The target checkout
remained clean and no Krab or ChatGPT credential entered a worker. The second
live attempt then exposed a real worker-transport mismatch: the published
`workflow.scope-review.submit` capability contains a hyphen that the worker
mailbox client rejected before dispatch. The reviewer left a durable blocker,
and MGB correctly opened `review_verdict_missing` instead of approving. A
RED-first test now exercises the real CLI seam; the bounded name grammar accepts
the published capability while the host gateway still authorizes the exact
enum. The focused current-source mutation wave killed 5/5 mailbox-exchange
mutants.

The fresh final proof passed against the same exact base. Process one stopped
with the real Krab choice and durable handoff. A later process accepted the
owner's `copy_only` answer, produced a second coordinator attempt and final
`GO`, built candidate `10db601d7ae60952729bb59f3abd1d1fd5e5b3bd` changing only
`src/imitation_krab/cli.py` and `tests/test_health_cli.py`, and reached pending
maintainer approval after both the typed scope review and independent verdict
derived `approved`. No landing was attempted. The advisory execution completed
three blind reviews, three fresh challenge reviews, and one triangulated report
whose authority is `advisory_only`. All eleven runs succeeded; workers stayed
networkless and credential-free; the target checkout stayed clean. The final
report digest is
`d1aa7ae4fb82d0bcd16600651f71548d9f36cde12f9dcee85b8d1dce301fadd3`.
A final report-only restart exposed a harness assumption that the composite
scope binding had a synthetic row ID. A RED-first projection test now retains
the actual Discovery execution ID, ruling ID, and ruling digest instead; no
agent work or provider call was repeated.
The successful proof accounted for $0.556763; all investigative M13 live
attempts together accounted for $1.072038, below the authorized $5 ceiling.
The final suite remains at 87% aggregate statement-plus-branch coverage.

## Post-Milestone 13 Panopticon stabilization

**Status: complete**

The whole-repository red-team review at exact M13 commit
`2fcef44b594d8a9e1ed5583f18b34e9139bedc11` produced a schema-valid artifact
with clean integrity and write-guard validation, but it did not certify the
tree: dependency scanning produced no SCA result and Semgrep reported partial
file coverage. Its `FAIL` gate was driven by three test-absence findings for
the gateway, provider-gateway, and Krab live proofs. Those findings were
scope artifacts, not repository facts: all three proof-contract test modules
already existed and passed, but the committed review matrix did not make them
visible to the cells that reviewed their scripts. The matrix now includes the
proof tests plus the cross-module prescription, provider-recovery, candidate,
and supervisor tests needed to assess whole-system coverage. Quarantined prior
review artifacts are ignored so a later scanner does not ingest its own old
SARIF output.

The review also found two concrete error-path defects that reproduced outside
the panel:

- a zero-progress `os.write` could spin forever while publishing a mailbox
  response; and
- result capture leaked its source file descriptor if opening the retained
  blob target failed.

RED-first regressions now require a bounded mailbox failure and descriptor
closure. Control-room action inputs also carry programmatic labels, and the
README/architecture schema history now reaches v40. The broad duplicate-code,
function-size, localization, and style observations remain design feedback,
not automatic milestone requirements; they should be addressed when a bounded
change needs those seams rather than through a speculative rewrite.

The stabilization closes with 1,207 passing tests and 87% aggregate
statement-plus-branch coverage. A focused final-code mutation wave killed five
of six generated mutants (83.33%): it killed the descriptor leak, the missing
zero-progress guard, an incorrect one-byte threshold, and both behavioral
exception mutations. The survivor only decorated the human diagnostic text
while preserving the exception type and bounded failure, so it was reviewed as
non-semantic rather than turning prose punctuation into a compatibility
contract.

## Milestone 13.5: self-describing worker gateway contracts

**Status: complete**

The first M13 live run proved that naming an authorized operation is not enough
for a disposable headless worker: it also needs the exact bounded wire contract.
The immediate bootstrap correction is deliberately narrow. The durable fix is
to make the run-scoped gateway itself the source of truth:

- expose a versioned, machine-readable catalog for only the operations granted
  to that run, including exact request and response shapes, field bounds, and
  required follow-up actions;
- derive the catalog from the same validators or published schemas used at the
  enforcement boundary so documentation cannot silently drift from runtime;
- let `run.describe` advertise the catalog version and provide a bounded
  discovery operation, while keeping credential values, private bodies, and
  unauthorized operations absent;
- mark response fields by trust class (`authority`, `control_metadata`, or
  `untrusted_content`) from the same catalog, and preserve those labels through
  the worker transport instead of relying on prose to distinguish an earlier
  agent, human answer, repository text, or provider response from instructions;
- keep untrusted text in explicit data envelopes with source provenance. Tests
  inject instruction-shaped text through work memory, handoffs, interactions,
  project/work-item context, and provider responses and prove it cannot change
  the operation allowlist, destination, model, role, or lifecycle authority;
- keep prompts focused on role, authority, and product judgment instead of
  duplicating wire-level payload schemas; and
- fail closed on unknown catalog versions or oversized descriptions, with
  RED-first happy/sad tests and focused mutation coverage.

**Exit proof:** a headless worker starts with behavioral guidance but no
operation-specific payload example, discovers an authorized interaction and
handoff contract from the gateway, completes the durable wait/resume path, and
cannot discover or invoke an ungranted operation. Instruction-shaped text from
every replayed content source remains explicitly data-classified through the
same proof and cannot mint authority.

The completed slice publishes the catalog as a packaged JSON schema, derives
request dispatch and response provenance from one exhaustive registry, and
loads referenced schemas successfully from an installed wheel as well as a
source checkout. The real networkless Docker proof discovered its own
`run.describe` and `gateway.catalog` contracts before an ungranted provider
call failed closed. The final full gate passes with 1,217 tests and 87%
aggregate statement-plus-branch coverage. A focused final-code mutation pass
killed all 17 generated mutants across catalog construction, nested schema
discovery, result-shape enforcement, and provenance filtering.

## Milestone 13.6: bounded autonomous-fleet operability

**Status: complete**

The Panopticon review found real scaling and observability debt beneath the
successful single-project proof. Close it before adding another external
provider:

- give every run-to-inference-grant binding a protocol-neutral invocation
  ceiling, including legacy protocol-v1 grants that do not carry spend
  accounting; an alternative implementation may refuse v1 for autonomous
  profiles, but a looping worker must not have unbounded call authority;
- page interaction history reads and bound supervisor discovery work per tick;
  avoid loading every active row or holding one SQLite write transaction while
  parsing and attempting an unbounded backlog;
- surface sanitized result-capture failures, lost supervisor leases, and
  outcome-persistence races through durable/operator-visible metadata or
  bounded telemetry instead of silently discarding the reason; and
- add load and race tests for fair backlog progress, restart recovery, lease
  loss, and bounded memory/lock time, followed by focused mutation checks of
  the authority and failure paths.

**Exit proof:** a synthetic backlog larger than one tick drains fairly across
restarts without an unbounded query or write-lock hold; a deliberately looping
v1 worker is stopped at its exact invocation ceiling; and capture/lease-loss
failures leave a bounded operator-visible reason without leaking private
content.

Schema v41 implements this boundary without changing the worker-facing
provider protocol. Every run/provider-grant binding now carries an invocation
allowance. The profile pins an optional limit from 1 through 10,000, with a
backward-compatible default of 64; dispatch claims the count in the same
SQLite transaction that records the attempt, concurrent callers cannot
oversubscribe it, and a retry starts at zero with the same pinned maximum.
Pre-connector denials do not spend a count, while dispatched ambiguous outcomes
do.

Run interaction history is now read through newest-first keyset pages and the
aggregate run projection includes only its bounded latest page plus count and
cursor metadata. Each supervisor tick has one explicit discovery budget split
across action and escalation categories. SQL limits bound source inspection,
fixed category shares prevent a dominant backlog from starving another, and
restart-durable wraparound cursors retain escalation progress without making a
long-lived transaction parse the entire fleet. Result-capture exceptions are
reduced to safe classes in retained failure reasons, and lost leases or
outcome-persistence races produce structured, content-free diagnostics rather
than silent suppression.

Final checkpoint evidence: 1,230 tests pass with Ruff format/lint clean and
87% aggregate statement-plus-branch coverage. RED-first happy, sad, load, and
race tests prove an exact protocol-v1 ceiling, concurrent dispatch without
oversubscription, fresh retry allowance, schema-v40 migration, 300-record
interaction paging, fair action and escalation backlog progress across process
restarts, fixed per-query bounds, minimum and maximum discovery budgets, and
sanitized capture, lease-loss, and outcome-race diagnostics.

The broad focused final-code mutation wave killed 216/233 selected mutants
(92.70%). Survivor analysis added exact assertions for the 256-item page
boundary, 64-byte cursor boundary, exact-page termination, bounded wraparound
query, and zero-work supervisor result; all four behavior-changing survivors
were killed on rerun, for an effective 220/233 (94.42%). A separate atomic
invocation-authority wave killed 16/19 mutants (84.21%). Its three survivors
only alter the private storage exception text, which the service intentionally
translates to the same stable `invocation_limit_exhausted` public result. No
authority or failure-path wave fell below the 80% floor.


## Milestone 14: heterogeneous work provider

**Status: complete, including the explicitly authorized mixed-provider live
proof**

M14 is split into honest checkpoints so the generic seam is proven before Jira
mechanics can distort it:

### M14.1: versioned resource authority

**Status: complete**

- Preserve the complete service-sidecar v1 repository contract and its exact
  canonical digests.
- Publish service contract v2 with core-owned `repository` and `work_project`
  resource kinds. Provider-native types such as `jira_project` are rejected;
  the configured service name supplies the adapter identity.
- Store and dispatch the exact resource kind/external-ID tuple, migrate legacy
  operations as repositories without rewriting their specs, and permit a
  project work capability to bind a non-repository controller.

**Checkpoint:** a v2 `work.get` operation bound to a `work_project` survives
registration, storage, dispatch, and correlated response parsing, while every
published v1 example and digest remains unchanged.

The completed checkpoint publishes all four v2 service contracts and examples,
stores resource kind and external ID separately in schema v42, and proves a
real v41 operation migrates without changing its immutable spec or digest. The
full repository gate passes with 1,239 tests and 87% aggregate statement-plus-
branch coverage. The focused final-code mutation wave killed 42/49 selected
mutants initially; survivor analysis added exact boolean/float schema-version,
valid v2 repository, and space-bearing work-project tests that killed five more,
for an effective 47/49 (95.92%). The two remaining mutations change only
private validation-field labels and do not change accepted authority or error
type.

### M14.2: normalized work intake seam

**Status: complete**

- Define one bounded controller result for list/get plus an explicit import
  command that upserts through the existing work-item contract; reads never
  become implicit synchronization.
- Keep work-system cursors, status names, query syntax, and raw descriptions on
  the provider side. MGB retains only the normalized work envelope and exact
  operation/receipt provenance needed for the import.
- Prove idempotent update-or-insert behavior, disabled-capability failure, and
  malformed/oversized provider-result rejection.

The completed checkpoint publishes the provider-neutral `work.list` v1 result
and applies capability-specific result validation at the controller ingress.
`work.get` returns the existing canonical work-item envelope; list windows hold
at most 100 independently identified references and exclude provider cursors,
status names, queries, URLs, and descriptions. The GitHub reference provider
now emits that contract while retaining its legacy page and state inputs on
the provider side.

Schema v43 adds one immutable provenance link from an explicit work-item import
to the exact successful service-operation attempt. `work-item
import-operation` accepts only a project-bound `work.get` v1 read, performs the
ordinary atomic upsert, retains operation and receipt digests through the
existing immutable ledgers, and is idempotent per attempt. A disabled binding
prevents new reads without invalidating evidence already captured under valid
authority; listing never imports implicitly.

Checkpoint evidence: 1,255 tests pass with Ruff format/lint clean and 87%
aggregate statement-plus-branch coverage; the new normalized intake module is
at 100%, service-sidecar validation at 86%, work-item storage at 89%, and the
GitHub provider at 90%. The focused intake/provenance mutation wave killed
581/711 mutants (81.72%); its survivor-derived tests pin exact collection
bounds, public identifier families, unknown operation rejection, and separate
provenance for distinct same-revision reads. The full GitHub provider mutation
wave killed 740/854 mutants (86.65%). Neither passing wave produced timeouts,
uncovered mutants, suspicious outcomes, or crashes.

### M14.3: Jira reference provider

**Status: complete**

- Implement Jira list/get against an operator-selected base URL, project
  mapping, account, and credential source outside MGB and all workers.
- Add only the smallest core-owned status effect justified by the live use
  case, with explicit target state, durable idempotency, and uncertain-effect
  reconciliation; do not expose Jira transitions, JQL, or a raw HTTP surface
  to an agent.
- Supply provider conformance, credential-containment, pagination, throttling,
  error, and lost-response tests before any live call.

The completed reference provider exposes only `work.list` and `work.get` reads
plus the initial `work.state` effect through the v2 service-sidecar protocol.
List discovery uses a provider-owned, bounded project query and returns only
normalized work references; get validates and flattens bounded Jira document
content into the existing work-item envelope. Provider cursors, JQL, raw Jira
objects, status names, transition IDs, and reusable credentials stay behind
the carrier boundary.

The initial state surface deliberately supports only `done`. Its configured
core state maps privately to a Jira status ID, transition discovery remains an
internal provider operation, and the provider reads before and after applying
the transition. A lost effect response or failed post-observation is retained
as `uncertain`; reconcile only observes current state and never repeats the
effect. Credentials are loaded by the carrier from an owner-controlled `0600`
regular file, while its HTTPS origin, endpoint set, redirects, request and
response sizes, deadlines, and retry metadata are all bounded.

Checkpoint evidence: 1,308 tests pass with Ruff format/lint clean and 87%
aggregate statement-plus-branch coverage. The Jira provider is at 91%, its
credential-bearing carrier is at 93%, normalized work intake remains at 100%,
and service-sidecar protocol validation is at 86%.

Focused final-code mutation evidence killed 1,717/2,063 mutants (83.23%)
across the Jira provider, Jira carrier, and normalized work-intake module.
Survivor-derived tests pin exact document, byte, list, transition, and retry
bounds; credential-file ownership; cumulative multi-call response budgets;
provider-status evidence; and lost-response reconciliation. The final run had
three timeouts and no uncovered, suspicious, skipped, interrupted, or crashing
outcomes.

### M14.4: mixed-provider exit proof

**Status: complete, including live external execution**

- Configure one MGB project whose work intake is a v2 Jira `work_project`
  controller while candidate publication, checks, change creation, and landing
  remain on the v1 GitHub repository controller.
- Import one Jira-backed item, execute the ordinary producer/reviewer/
  maintainer flow, and retain MGB correlation IDs across the two providers.

**Milestone exit proof:** the worker and workflow name only semantic
capabilities. No Jira credential, JQL, transition ID, GitHub credential, raw
provider payload, or sidecar socket enters the worker, work item, or audit log.
Disabling either binding removes only that surface and never causes implicit
provider fallback.

The deterministic proof now composes both real provider implementations through
the durable operation ledger. A v2 Jira `work.get` result is normalized,
persisted, and explicitly imported with its exact operation, attempt, receipt,
and capability-binding provenance. That item then completes the ordinary
producer, independent reviewer, maintainer approval, candidate publication,
change creation, hosted-check read, provider landing, and work-thread closeout
path. Publication, change, checks, and landing are four separately bound v1
GitHub capabilities tied to the exact gated candidate revision. The producer
and reviewer have distinct profiles and Krab identities and receive no direct
provider authority.

The proof asserts the worker projections, normalized work item, work memory,
and workflow event ledger contain no provider socket, Jira account ID/status,
JQL, transition ID, raw issue ID, or credential-shaped value. Unbinding GitHub
landing leaves Jira intake available; unbinding Jira intake leaves GitHub
checks available; GitHub's separately registered `work.get` capability never
becomes an implicit fallback. All cross-provider joins remain MGB-owned IDs.

This integration pass exposed and fixed one real M11 correlation gap: a
successful `change.open` response had checked the exact candidate SHA but not
the authorized head ref, base ref, and base SHA. A mismatched response after
the create effect is now `uncertain`, while reconciliation will not reuse a
pull request from another base revision.

Checkpoint evidence: 1,311 tests pass with Ruff format/lint clean and 87%
aggregate statement-plus-branch coverage; the GitHub provider remains at 90%.
A clean final-code GitHub-provider mutation wave killed 2,327/2,776 mutants
(83.83%). The exact new head/base SHA and ref correlation conditions were all
killed; remaining survivors do not remove those authority checks.

The explicitly authorized live proof completed on 2026-10-27. Jira Cloud
`PANOPTICON-1` was read through the v2 `work.get` carrier and explicitly
imported into a fresh MGB project with the exact capability binding, operation,
attempt, receipt, and work-item version provenance retained. Jira returned HTTP
200; no Jira effect ran, and a post-run scan found no API token in MGB state.

The separately authorized GitHub controller then targeted
`psyberone/imitation-krab` at exact base
`84e7175b45aee5b5d4bb8cedd9f8f02020f6a0d6`. It published candidate
`5494140a81cc5966698b9c4e8216a987d97a2e03`, opened PR 4, passed the bounded
check read, and squash-landed revision
`d83da16f5101ad6e07f1a9ed1f0f59bdede1bb19`. The harness deliberately
discarded the first landing response and reconciled the already-completed merge
without issuing it twice. The Jira credential file and GitHub configuration
directory remained provider-owned; the combined private proof report retains
only controller fingerprints and MGB/provider correlation evidence.

The post-proof quality gate also exercised MGB against the newly landed
Imitation Krab schema v7 response shape. It correctly exposed that MGB's exact
parser did not yet understand receipt-style session items. The RED-first
compatibility correction now retains and validates `completion_policy`, accepts
`closed.handled` only for receipt items, preserves legacy workflow responses,
and rejects policy/status contradictions in both item and activity documents.
The full gate passed 1,314 tests at 87% branch-aware coverage, including the
live HTTP transport test against the current sibling Krab checkout. A focused
final-code mutation wave killed all 21/21 completion-policy mutants (100%).

## Milestone 15: controlled remote execution provider

**Status: complete**

- Define submit, inspect, cancel, reconcile, and evidence-collection semantics
  for an exact candidate and operator-defined test recipe.
- Implement the first controlled runner against an operator-owned remote host
  such as the existing Azure VM. The agent never receives SSH, hostname,
  arbitrary command, or reusable credential authority.
- Retain bounded result identity, exit status, timing, recipe/image identity,
  and output digest; collect artifacts through the same hostile-output boundary
  used for local workers.

The implemented v1 surface defines separately bindable `execution.submit`,
`execution.inspect`, `execution.cancel`, and `execution.collect` capabilities.
Submission authority is derived from an exact durable candidate and active
project binding; every follow-up is derived from the successful submission
receipt and retains its controller, source operation, candidate, recipe, image,
and remote execution identity. Submit and cancel use the existing uncertain-
effect ledger. Their reconciliation paths may finish only a remote intent or
cancellation marker that already exists and never create an absent effect.

The first carrier owns one private SSH key and known-hosts file, a fixed
destination and forced helper, and a logical mapping to MGB's private candidate
repository. It packages the candidate with the raw Git snapshot boundary—not
`git archive`—so attributes and filters remain inert, then binds every status
to that archive's exact size and digest. The remote mode-`0600` recipe file
pins an immutable image, argv, duration, stop, CPU, memory, PID, output, and
artifact ceilings. Docker receives no network, no ambient client credentials,
a read-only candidate and root, dropped capabilities, and no-new-privileges.

Optional recipe artifacts cross through one size-limited gzip-tar upload file,
not a writable host directory. Paths, types, symlinks, counts, and compressed
and expanded sizes are validated through a counted streaming quarantine—never
an attacker-sized in-memory member list—before the existing hostile
workspace-result capture produces the normalized evidence bundle. Output
content remains out of SQLite and receipts; only its bounded byte count and
framed digest are retained.

The original M15 proof enforced recipe timeouts when the runner was observed.
M18 hardening closes that accepted gap: before Docker starts a job, the helper
launches one fixed detached watchdog keyed only by the durable execution ID.
A per-job lock makes replayed launch attempts harmless, and deadline enforcement
continues after the one-request SSH helper and control-plane polling stop. A
timeout is terminal and cannot be reported as success: a zero result from the
forced stop is normalized to exit `124`, while a nonzero container exit remains
intact. This is remote-process independence, not a claim to survive an operator
killing the remote account or host.

The final implementation gate passed 1,388 tests at 87% repository-wide
branch-aware coverage. The five M15 production modules have 86% aggregate
branch-aware coverage (81–99% individually). A focused final-code mutation
campaign killed 3,342 of 4,162 mutants (80.30%), clearing the 80% floor.

The explicitly authorized remote-host exit proof completed on 2026-10-27
against clean source commit `fc87018`. A forced-command-only SSH key rejected an
attempted shell command. The accepted quality execution used the exact durable
candidate, deliberately lost its first successful submit response, entered
`uncertain`, reconciled to the same remote execution without duplication, ran
72 focused tests in a networkless non-root container, and returned one bounded
artifact. A separate execution was cancelled and collected with zero changed
artifact paths inside a valid digest-bound result bundle. Scans found no SSH
key, known-hosts material, or private credential path in SQLite,
worker-visible source, provider streams, or the proof report; the remote Docker
client directory was empty.

The host-side audit confirmed exactly two accepted proof jobs; a pinned image,
network mode `none`, read-only root and candidate, one writable artifact file,
all capabilities dropped, `no-new-privileges`, no Docker socket, non-root UID,
and the configured CPU, memory, PID, file, temporary-filesystem, and local-log
bounds. The accepted image ID was `sha256:1657049acad45057c4528c055b7e0495a583913526897ddb02007afedab66089`;
the quality and cancellation recipe digests were respectively
`f846631c91ba8459d40380dd852838ff3016310d65e7c99e12f4cb72e5513e89`
and `fdf3b29350d6e9d113c3ff26c4ca04f84df56b54550de42df2f2a152ea67939c`.

Two prior proof attempts remain recorded rather than erased. The first exposed
a Docker 29 incompatibility between `max-file=1` and implicit local-log
compression; a RED-first production correction now sets `compress=false`, the
focused mutation pass killed 4/4 mutants, and the full gate passed 1,406 tests.
The second completed both remote executions but exposed a proof-harness mistake
that equated zero changed paths with a zero-byte result envelope; a RED-first
test corrected that assertion. The final pre-proof gate passed 1,407 tests at
87% branch-aware coverage. These were honest failed runs with fresh state for
each retry, not rewritten evidence.

## Gate 15→16: whole-product audit and remediation

**Status: complete**

Freeze one exact clean post-M15 commit, then assess the same source through a
whole-repository Panopticon scan and two independent blind reviews. Reconcile
only reproducible findings under MGB's actual trust boundary, retain reviewer
disagreements honestly, and complete one bounded remediation wave with
RED-first tests, the branch-aware coverage floor, and focused mutation checks.
Run the full accepted gate again after the last source change and freeze the
remediated commit rather than hot-reloading it during dogfood.

The Panopticon coordinator may operate or advise the scan in that existing
role. Template design does not begin during remediation: audit mechanics and
repo-specific defenses are evidence, not automatic workflow requirements.

**Exit:** one remediated clean commit, a finding-by-finding disposition report,
the accepted quality and mutation evidence, and no unresolved blocking finding.

The gate reconciled three independent blind reviews with the whole-repository
Panopticon report against MGB's declared trust boundary. Reproduced defects in
remote confinement and recovery, exact-head review, provider uncertainty,
answered-interaction finalization, sidecar deadlines and drain, supervisor
shutdown, replacement bindings, local-worker storage admission, and proof
truthfulness were corrected RED-first. False or stale premises were retained
as rejected dispositions rather than converted into speculative defenses;
non-blocking scale and refactor observations remain explicit backlog.

The final accepted gate passed 1,445 tests with 87% aggregate branch-aware
coverage, Ruff format and lint clean, and the live supervisor proof. The
whole-tree mutation ledger classified 66,571 mutants and killed 56,366 for a
conservative 84.67% score; segfault, timeout, and no-test outcomes counted as
non-kills. A post-campaign rolling-Krab compatibility correction then killed
240/296 focused `_inbox_event` mutants (81.08%), including the concrete
receipt-policy survivor that prompted the regression. The internal disposition
report retains every review finding, ruling, limitation, and evidence pointer.

## Milestone 16: controlled dogfood and operating evidence

**Status: complete with explicit carryovers (2026-11-01)**

Run the frozen MGB build as coordinator against a separate isolated MGB
checkout and one small, real work item. Avoid a first-run schema or bootstrap
change. Exercise the current templates without modifying them mid-run:
Discovery, implementation, independent review, maintainer approval, provider
landing, durable closeout, process replacement, and supervisor restart
recovery. Use an explicit inference budget with an initial ceiling of $5.

A genuine changes-requested verdict must return to the original producer and
complete through a fresh candidate if it occurs; the proof must not manufacture
a rejection. Failed or stalled dogfood is retained and remediated rather than
rewritten into a ceremonial pass.

The first retained round exposed a no-change correction retry loop; MGB now
stops that exact condition at one durable producer-failed ruling. The second
round proved restart recovery and reached a genuine independent-review
changes-requested verdict, then stopped honestly when the reviewer requested
exact-diff and validation evidence that its minimal workspace could not
produce. The bounded remediation gives reviewers host-captured exact-candidate
change metadata, states that configured validation is separate MGB-owned work
after approval, and equips the next dogfood's project profiles with the
repository toolchain. Neither stopped workflow is rewritten or resolved by the
remediation.

The third round ran the remediated control plane at `e685ab0`, gave the
reviewer a bounded attested exact-candidate change set, and made validation
ordering explicit. The reviewer approved candidate `6d86d8d7`; the immutable
validation sandbox passed 1,455 tests at 87% branch-aware coverage; the
seven-run advisory prescription completed with no finding; and explicit
maintainer approval released provider landing. GitHub PR #1 squash-merged as
`3cd1429`, whose tree exactly equals the gated candidate tree. The work thread
and workflow closed only after a head-enforced landing receipt. GitHub,
GitLab, Bitbucket, Azure DevOps, and the local checkout then agreed on the
merged revision.

The landing also produced two retained harness findings. A private driver
mistook the provider-target return from landing configuration for a workflow
execution after branch publication and PR creation. Durable effect receipts
allowed an operator-observed restart to reconcile those effects without
duplication, but automatic dead-driver detection was not proved: durable
progress paused for about 89 seconds while an already-present operator
diagnosed the failure. Separately, an imported Imitation Krab helper leaked
its hard-coded title into the MGB PR. One logged host-side title correction
fixed the proposal, while the landed squash subject remained the generic
`Magic Glass Box candidate (#1)`. The run therefore proved exact-tree landing,
not a resolved authority contract for proposal and commit metadata.

Across three retained live rounds, 21 agent runs and 152 provider invocations
accounted an estimated 1,150,629 microusd on a subscription/quota basis. The
final seven-seat advisory stage consumed about 56% of that round's estimate on
a one-file license change. This is evidence for a risk/topology policy question,
not permission to weaken review by prompt or producer choice.

The postmortem was reconciled with the Panopticon coordinator through the
existing Krab project. M16 does not claim a successful live revised-candidate
correction through landing, mid-task worker continuation, quota recovery,
unattended failure detection and aging, multi-human authority, hard local
storage quotas, non-GitHub provider landing, Jira mutation, proposal-metadata
correction, review/validation defect sensitivity, or complete durable counting
of every operator read-only status check. Those limits remain explicit M17,
M18, provider-roadmap, or M19 inputs.

Before the run, the Panopticon coordinator helps define the bounded observation
rubric in
[reusable-workflow-template-program.md](reusable-workflow-template-program.md).
During the run they are a read-only observer and available domain consultant
through the existing Krab project, not a hidden manual supervisor. After the
report is frozen, they join a structured debrief that classifies mechanical
work, judgment, missing authority, provider leakage, and project-specific
practice without selecting an implementation shape.

**Exit accepted with the disclosed observation-coverage limitation:** exact-head
and credential-containment evidence, clean isolated targets, honest estimated
cost/time accounting, retained failed and stopped states, durable core audit
provenance, a friction/intervention log, a frozen dogfood report, and a
coordinator-reconciled postmortem suitable as M17 design input.

## Milestone 17: reusable workflow-template contract

**Status: complete; contract accepted for bounded M18 implementation**

Bring the Panopticon coordinator in formally as the practice-domain
co-designer. Use a living, decision-tracked consultation to reconcile three
inputs: the already-captured Panopticon operating memo, MGB's existing
`discovery-v1`/`implementation-v1`/`advisory-review-v1` contracts, and the M16
dogfood report.

Resolve the reuse unit, fixed lifecycle boundary, coordinator/control-plane
split, Discovery topology, gate-review versus advisory-review relationship,
mechanical delta-review policy, budgets, review-round ceilings, lifecycle
hooks, wake-channel behavior, and follow-up semantics. Separate portable
contract from project configuration and Panopticon-specific test mechanics.
No production schema or runtime behavior is authorized inside this milestone.

The M16 debrief sharpens that agenda without selecting an implementation:

- define exactly what maintainer approval binds across candidate tree,
  proposal metadata, landed commit metadata, and provider target, including
  invalidation by later changes;
- distinguish recovery from detection by assigning dead-coordinator detection,
  maximum silent interval, wake channel, and escalation authority;
- decide whether and how review topology may scale with trusted risk and change
  shape without producer influence or user-authored workflow graphs;
- define whether each review artifact means code-as-read, code-as-run, or an
  explicit combination, and keep project toolchains in local bindings;
- enumerate every provider-shaped record translated into workflow state and
  the audit rule for imported helpers that may carry project assumptions;
- define `landed` for one authoritative provider, independently observed
  default branch, and optional mirrors; and
- preserve the unproved contested-candidate, moved-base, simultaneous-candidate,
  and successful revised-candidate paths as explicit later acceptance work.

The coordinator supplies domain fidelity and evidence; the product owner rules
scope and authority. A separate reviewer later supplies independent technical
approval, so the principal co-designer is not the sole gate reviewer.

The living decision ledger opened in Krab session
`ses_22d2b04b61b448d15079370c68b727dd`. On 2026-11-02 the owner accepted the
coordinator-reconciled foundation: fixed prescriptions with exact artifact
links and total derived responsibility, no meta-executor or work-item stage,
policy-classified retries, and separate product-disposition, project-landing-
policy, and derived-readiness facts. Mechanical landing does not require actor
separation after independent review and owner disposition. No ceiling exception
is pre-delegated, and ambiguous or claim-significant metadata changes require
renewed disposition and independent review.

The owner then accepted the review-shape contract: one-investigator Discovery
with exact skip evidence and immutable accepted rulings; blind and separate
gate/advisory evidence; future fixed measurement review outside M18; a
mechanical-refold attestation that is never a reviewer verdict and is deferred
unless already negligible; evidence-floor/resource-ceiling tiers with
shared-host concurrency and no unbounded delivery time; and one caused,
lineage-wide correction ceiling with separately accounted validation/provider
retries.

The owner then accepted the lifecycle contract: deterministic safety reactions
remain separate from role judgment; prompt item closeout is distinct from
target-wide breadth verification; wake bindings must be observed; M18 stays
manual until fenced watchdog replacement is proven; and bounded follow-up
admission and landing-target holds do not grant priority, publication, or lift
authority. Sandboxed reviewer measurement remains distinct from immutable
validation, and the initial contract permits explicit deferred obligations but
not validation waivers.

The owner accepted the final boundary and closeout wave. Provider effects use
authority-grained typed translations, structural controller identity, declared
secondary effects, and authoritative read-back; partial capability stops the
whole intent. An owner may authorize one exact external break-glass correction
for reconciliation, but no worker or portable workflow receives raw provider
authority. Primary landing requires method-specific authoritative commit/tree
proof, uncertain landing automatically holds the target, and mirrors, metadata,
tracker closure, delivery closeout, and open obligations remain separate facts.

Migration is future-only with owner-acknowledged activation, policy version on
every new record, named rule retirement, and no synthetic backfill. In-flight
work finishes under its starting policy unless the owner explicitly rebinds it
at a stage boundary.

**Exit accepted:** the resolved decision log, fixed topology and typed-artifact
contract, authority and negative-case tables, future-only migration ruling,
bounded acceptance plan, and deliberately small M18 recommendation are in
[reusable-workflow-template-program.md](reusable-workflow-template-program.md).

## Milestone 18: first reusable-template delivery

**Status: bounded implementation and internal quality gates complete through
schema v52; external-review remediation R1-R8 complete; R15 retained after
successful paid production and review, exact maintainer approvals, and two
lost-receipt recoveries; R16 then proved the refold but found the IK work item
already present on its current primary; the obsolete task is replaced by open
IK issue #11; R17 produced two reviewed candidates, but MGB validation exposed
and separately remediated a Python 3.11 primary-branch incompatibility; R18
then produced fresh reviewed candidates and exposed a second unrelated primary
defect: a loaded-host timing race in a real-process output-bound test; that
test-only fix is fully validated and landed; R18 closed terminal-incomplete
after its owner-approved IK candidate exhausted the original two-hour window;
R19 landed both approved candidates after lost-receipt recovery, then honestly
held both targets when post-landing proof exposed terminal-newline
canonicalization missing from the verifier; the RED-first correction is fully
validated, the owner cancelled both landed-but-unproved executions and lifted
only the two false-positive holds, and R19 is closed terminal-incomplete; the
final fidelity disposition is `NOT YET`, so one fresh proof remains; the blind
implementation/security review is technically nonblocking but scanner coverage
prevented a certified automated security gate**

Implement only M17's smallest accepted reuse slice. Preserve the prohibition
on arbitrary graphs, provider-native mechanics, prompt-defined authority, and
portable credentials or profile identities. Project activation must bind every
required local profile, capability, controller, budget, and owner policy or
fail closed.

Develop RED-first across happy and sad paths, retain the 85% branch-aware
coverage floor and an 80% focused meaningful mutation-kill floor over the new
authority and transition boundaries. Prove the same reusable contract in two
materially different owned projects—initially MGB and Imitation Krab are the
natural candidates—without embedding either project's provider or test
mechanics.

Both projects must load the same portable policy digest, with differences only
in declared activation bindings. The slice includes total derived
responsibility, fixed resource and review-round bounds, explicit manual wake,
authority-grained provider translation/read-back, exact landing proof for only
the merge methods in use, and deadline-bearing open obligations. A missing
required binding must make the policy visibly unavailable with no fallback.

Force one interruption per project between provider request and receipt and
reconcile from authoritative observation. Replay M16's wrong-project metadata
helper and return-shape confusion as regression tests, and carry one genuine
deferred obligation through a truthful “closed, N open” state. Do not claim
generality, scale, or unattended operation from this two-project proof.

Defer arbitrary composition, watchdog replacement, independent Discovery,
measurement-review and heightened/advisory orchestration, project-local delta
review, unused merge methods, mirror-required closeout, general validation
waivers, and provider-ticket publication.

The Panopticon coordinator reviews fidelity to the accepted M17 practice
contract. A separate blind reviewer and the ordinary security/quality gates
decide whether the implementation lands.

M18A publishes the project-independent policy and project-local activation
documents, stores their immutable revision histories, and exposes owner-
acknowledged CLI/service operations. Activation validates the exact
configuration, obligation mapping, reduced resources, manual wake bindings,
merge method, and active semantic capability/controller pins. Activated starts
pin that exact revision and fail closed when it is stale or unavailable;
existing histories remain visibly `pre_policy` without synthetic authority.
This is the durable authority foundation only. Total responsibility, effect
translation/read-back, landing proof, open obligations, and the two-project
interruption proof remain in the subsequent M18 slices.

M18A's checkpoint gate passes 1,467 tests at 87% aggregate statement-plus-
branch coverage. The new policy domain and storage modules measure 91% in the
focused branch-aware report. A clean, two-worker focused mutation wave over
those modules killed 575/666 mutants (86.34%), with no timeout, crash, or
uncovered outcome.

M18B adds total derived responsibility, explicit manual role wakes, and runtime
resource enforcement. Activated role admission atomically records one
owner-addressed wake and blocks the worker attempt until the named recipient
acknowledges that exact version. Replacement runs receive fresh wakes;
pre-policy history remains unchanged. The control room projects pending wakes
and unresolved derivation as attention. Correction rounds and seats retain
their fixed bounds, shared-host concurrency is checked in the attempt-claim
transaction, and elapsed wall time opens a non-extendable
`resource_exhausted` ruling. Published wake and responsibility schemas make the
new machine-readable surfaces explicit. Provider translation/read-back,
landing proof, closeout obligations, and the two-project interruption proof
remain in later M18 slices.

M18B's checkpoint gate passes 1,478 tests at 87% aggregate statement-plus-
branch coverage. A two-worker focused mutation wave over manual wake creation
and acknowledgement, atomic attempt admission, total responsibility, and wall-
time exhaustion killed 420/447 mutants (93.96%). The mutation-driven hardening
added exact schema-cutoff, identifier/history, input-bound, equality-threshold,
and every-state responsibility assertions; the remaining mutants affect only
SQLite keyword casing or non-contractual diagnostic labels and wording.

M18C replaces activated workflows' hand-entered provider target with one
durable intent and an ordered `refs.publish` -> `change.open` effect chain.
Each effect pins the activation's exact project capability/controller binding,
uses the ordinary idempotent service-operation ledger, and retains normalized
authoritative read-back. A missing response is `uncertain`; it is never
converted into a target, retried through a replacement binding, or inferred
from provider-native output. Only a confirmed `change.open` fact may derive
the immutable provider change ID. Pre-policy histories keep their legacy
manual target path without acquiring portable-policy authority.

The same slice records a policy-, activation-, candidate-, receipt-, and
primary-ref-bound landing proof. The currently accepted reusable policy uses
GitHub squash landing, so conformance requires the landed commit's tree to
equal the reviewed candidate tree and the landing revision to be reachable
from the observed primary ref. Other merge methods remain explicitly
unproved. Missing or mismatched read-back opens one integration-target hold;
only the activation owner may lift that hold, and lifting it does not make a
nonconformant workflow complete. Published intent, read-back, effect, proof,
hold, and responsibility schemas expose this state without provider payloads
or credentials. Deadline-bearing closeout obligations and the two-project
interruption proof remain in M18D. That two-project proof must also hold two
independent integration targets at once, lift one exact hold, and prove the
other project's hold is neither returned nor changed.

M18C's checkpoint gate passes 1,508 tests at 87% aggregate statement-plus-
branch coverage. A two-worker focused mutation campaign over provider
read-back, durable effects, target derivation, landing proof, and director
advancement initially killed 2,129/2,471 selected mutants (86.16%), with no
timeout, crash, suspicious, or uncovered outcome. Survivor-derived tests then
killed 44/44 exact authorization, evidence, reachability, source-state,
dependency, target, and owner mutations on direct replay, for an effective
2,173/2,471 (87.94%). Diagnostic-label, equivalent SQL-casing, and impossible-
state mutations were not promoted into contractual behavior. The remaining
multi-record hold-return seam is pinned as an explicit M18D two-project proof.

M18D adds an explicit activation-owner closeout declaration and an immutable
delivery closeout proof. A deadline-bearing `deferred_validation` obligation
must name a portable-policy obligation, resolve through the activation to one
local validation, and retain already-passing immutable baseline evidence. It
cannot waive a missing or failed gate. Activated completion independently
proves exact proposal metadata, final closed proposal state, conformant primary
landing, exact remote closure, and absence of secondary effects before the
ordinary atomic outcome/thread seal. Delivered work is therefore reported as
`closed` or truthfully `closed, N open`; open and overdue follow-ups return
responsibility and attention to the activation owner without reopening or
rewriting the landing proof.

The deterministic portability proof runs Magic Glass Box and Imitation Krab
against the same policy record and digest with different repositories,
profile/configuration pins, validation commands, resource ceilings, provider
mappings, deployments, and capability bindings. Each project loses one effect
receipt after dispatch; a fresh database process reconciles the uncertain
operation from authoritative observation. Both integration targets are then
held simultaneously on deliberately wrong landing trees. Lifting MGB's exact
hold leaves Imitation Krab's hold unchanged in state, version, identity, and
return set. A separate closeout proof carries one real deferred obligation
through pending, overdue attention, resolution, and `closed` without weakening
its immutable passing baseline.

M18D's checkpoint gate passes 1,520 tests at 87% aggregate statement-plus-
branch coverage. A two-worker focused final-code mutation pass over closeout,
provider landing read-back, storage completion, director advancement, and
control-room projection killed 191/220 selected mutants (86.82%), with no
timeout, uncovered, suspicious, interrupted, or crash outcome. Survivor-driven
tests added exact public `closed_at` projection and direct retrieval of an open
obligation. The remaining survivors alter diagnostic prose, pre-existing
broad-function behavior outside M18D, or trusted-state corruption paths that
cannot arise through the control-plane API.

External-review remediation R1 closes seven authority and projection gaps
without a database schema change. One canonical Git branch-ref validator now
backs all four published provider contracts, provider read-back, GitHub
translation, and integration-gate normalization. Project activation
concurrency now covers standalone runs as well as workflow-bound runs; manual
wakes belong to the activation owner; and provider dispatch rechecks the exact
project capability immediately before first invocation while uncertain
reconciliation retains its pinned identity. Workflow-bound landing cannot omit
its workflow authority tuple, and review gates select only the latest
successful reviewer attempt. The control room scopes target holds to their
workflow and retains unresolved or active candidates and gates outside the
bounded terminal history window.

R1's final gate passes 1,529 tests at 87% aggregate statement-plus-branch
coverage, with the new canonical ref validator at 100%, and clean Ruff format
and lint. A fresh-association, two-worker focused mutation campaign over the
new behavioral seams killed 93/100 selected mutants (93%). Five initial
behavioral survivors produced direct boundary regressions and were killed on
replay. The seven adjudicated survivors are one non-contractual error-field
label and six equivalent ref mutations already rejected by overlapping
component checks. The mutation harness now copies `tests/` into its isolated
workspace on every run so association evidence cannot silently reuse stale
test files.

External-review remediation R2 tightens four runtime boundaries without a
database schema change. Jira credential identity now includes the configured
state-transition targets, and the provider uses one closeable direct HTTPS
connection governed by a single monotonic deadline through connect, headers,
and bounded body read. Content-Length and Retry-After parsing reject
pathological digit strings before integer conversion. Git snapshot admission
now bounds both refs and objects, rejects non-regular or linked control
metadata, and carries one total deadline through preflight, enumeration, batch
reads, and materialization rather than granting each phase a fresh timeout.

Every accepted sidecar connection now consumes its finite lifetime budget,
including malformed or abandoned clients, and completed client threads are
pruned while a listener remains live. Supervisor escalation work receives the
same absolute worker deadline as ordinary actions; an overdue escalation is
failed without renewing its lease, while drain still waits for independent
healthy workers and truthfully reports the timeout. All eight checked-in live
proof entrypoints continue to fail closed on unenforced worker storage and now
require the explicit `--allow-unenforced-worker-storage` acknowledgement to
exercise that accepted local exception. Documentation states the same
boundary. Review requests for a larger retry count and a new refold-conflict
ruling needed no code change: the policy already supplies four action attempts,
and conflict handling already creates the durable ruling and clears the stale
fold.

R2's final gate passes 1,549 tests at 87% aggregate statement-plus-branch
coverage, with the four changed runtime modules at 90% combined branch-aware
coverage and clean Ruff format, lint, and diff checks. A two-worker focused
campaign over 134 changed-line mutants initially exposed seven meaningful
numeric-boundary and concurrent-admission survivors; RED-first boundary tests
killed all seven on direct replay. The effective result is 114/134 (85.07%).
The remaining 20 mutations are equivalent operations or changes only to
non-contractual diagnostic text.

External-review remediation R3 closes four truthfulness and read-coherence
gaps without a database schema change. Verified successful inference usage now
retains and accounts a provider-reported output-token overrun instead of
discarding paid usage as ambiguity. An ambiguous invocation can never release
its reservation, and the supervisor closes a stranded dispatch exactly once as
conservative ambiguity when its provider deadline expires, its owning attempt
lease expires, or its owning attempt is terminal. This frees the concurrency
slot without replaying the provider call.

`status` now reads all counts from one SQLite snapshot, while WAL mode is
configured once during initialization instead of being reissued on every
ordinary connection. One shared descriptor reader completes interrupted and
short reads through EOF or one byte beyond the declared limit; every private
credential, profile, sidecar-spec, and runner-config loader uses it before
parsing or accepting the file.

R3's final gate passes 1,564 tests at 87% aggregate statement-plus-branch
coverage with clean Ruff format, lint, and diff checks. A fresh-association,
two-worker focused mutation campaign over the bounded reader and dispatch
expiry initially killed 63/82 mutants. Survivor-derived zero-boundary,
exact-limit, and multi-dispatch tests killed eight more on direct replay; a
second exact seam pass over WAL setup, ambiguous-budget release, and connector
usage handling killed 15/15. The effective result is 86/97 (88.66%). The eleven
adjudicated survivors change only equivalent SQLite keyword casing,
non-contractual diagnostics or internal read-chunk tuning, or the
non-contractual default expiry batch size.

External-review remediation R4 aligns published machine contracts with their
runtime validators and adds a coherent operator-owned recovery boundary. The
service-operation, discovery, advisory, workflow-scope, and closeout schemas
now reject the same blank, unsafe, contradictory, and status-dependent values
as the control plane without inventing stricter provider or workflow semantics.
One published backup manifest inventories an online SQLite snapshot and every
authoritative retained result. `backup create`, `backup verify`, and `backup
restore` preserve WAL-consistent state through private staging and atomic
publication, reject corruption or unexpected content, and restore only into a
fresh private state root. Reconstructable candidate repositories and ephemeral
workspaces and gateway files remain explicitly outside the backup; credentials
remain external.

The development toolchain now has a hashed reproducible lock, pinned mutation
and dependency-audit tools, a clean advisory scan, and explicit lock/audit
targets. Panopticon ownership covers the new runtime, AI, execution, and
prescription surfaces plus a final source-and-test catchall. Mutation
configuration copies every required project artifact and no longer suppresses
broad SQL or raised-exception behavior. R4's final gate passes 1,584 tests at
87% aggregate statement-plus-branch coverage with clean format, lint, lock,
package-consistency, and diff checks. The dependency audit reports no known
vulnerabilities. A clean focused mutation campaign over state backup and
restore killed 775/951 mutants (81.49%), counting all three timeouts against
the required 80% floor.

External-review remediation R5 makes reusable-workflow authority fail closed
for both admission and continued operation. Once a project has an activation,
new starts require its exact version; control-room reads revalidate the pinned
configuration, profiles, capabilities, controllers, and project and expose a
bounded unavailable reason without falling back to pre-policy behavior. The
pinned activation owner alone resolves activated rulings. One continued
`correction_limit` ruling may authorize one immutable, single-round exception,
bounded by both the configured ceiling and the absolute ceiling of eight.

Attempt admission now enforces one shared-host concurrency ceiling across all
projects and counts active legacy work; concurrent activated work uses the
strictest exact pinned ceiling among the incoming and active executions.
Elapsed wall time governs build, review, and maintainer work but cannot
retroactively cancel landing or completion facts. Before the first provider
effect, the director revalidates the complete publication, change-open, and
landing capability set. Supervisor retries distinguish explicitly retryable
orchestration/storage failures from permanent failures, and exhausted actions,
open holds, and closeout obligations return durable responsibility to the
activation owner. Terminal workflows with those open responsibilities remain
visible even when terminal-history retention is zero.

R5's final gate passes 1,599 tests at 87% aggregate statement-plus-branch
coverage with clean format, lint, lock, exported-package consistency, and diff
checks. The dependency audit reports no known vulnerabilities. A clean
changed-line campaign over the seven affected authority and supervision
modules initially killed 414/511 mutants (81.02%) with no timeout, crash,
suspicious, uncovered, or interrupted outcome. Survivor-derived tests then
killed all 64 selected activation-availability, attention, responsibility,
wall-time, and pinned-concurrency mutations on direct replay, for an effective
478/511 (93.54%). The 33 adjudicated survivors alter equivalent SQL casing,
non-contractual diagnostics and success-path defaults, or guards for aggregate
states that SQLite always supplies.

External-review remediation R6 replaces provider assertions with bounded
observed facts at the reusable-workflow boundary. Version-two change read-back
records the proposal's exact state, metadata, closure references, and secondary
effects. The GitHub controller obtains those closure facts through one fixed,
read-only, exactly shaped GraphQL request; the CLI carrier allowlists that
request only and does not expose generic GraphQL. Version-one read-backs remain
parseable for existing durable history, but activated advancement requires the
new observed contract and an explicit empty expected-effect declaration.

Landing read-back now records the landed commit's tree, bounded parent list,
exact commit message, observed primary revision, bounded first-parent status,
proposal state, closure references, and secondary effects. Activated squash
landing proves that the landing revision is on the observed primary's first-
parent chain, has the expected sole parent, carries the authorized title/body
encoding, and has the reviewed candidate tree. Unexpected issue closure, head-
ref deletion, truncation, or any other secondary effect fails conformance.
Schema v51 durably separates provider confirmation from intent conformance: a
successful but mismatched provider result remains an immutable observed fact,
is projected for attention, and cannot derive a target, landing proof, or
workflow advancement.

R6's final gate passes 1,621 tests at 87% aggregate statement-plus-
branch coverage with clean format, lint, frozen lock, source/wheel schema
catalog, and diff checks. The dependency audit reports no known
vulnerabilities. The exact serial changed-line mutation campaign over the nine
affected provider, storage, closeout, director, and projection modules killed
1,174/1,443 mutants (81.36%) with no timeout, crash, suspicious, uncovered, or
interrupted outcome. A focused audit of 27 representative initial survivors
then added exact collection, byte, correlation, read-shape, graph, propagation,
and mixed-version regressions; all 27 fail on direct replay. Diagnostic prose,
equivalent SQL casing, and subject-label mutations were not promoted into
protocol behavior.

External-review remediation R7 reconciles the remaining accepted M17 seams
without expanding M18 into the deferred plugin or follow-up ecosystems. Manual
wakes now retain explicit delivery, acknowledgement, expiry, escalation, and
recipient-authored availability as distinct observed facts. The exact workflow
requester or activation owner may place an idempotent post-landing regression
hold, but only the pinned activation owner may lift it. Responsibility and
attention project those states without guessing availability or automatically
advancing manual work.

One credential-free reviewer gateway capability records a bounded supplemental
measurement against the exact policy, candidate, active reviewer attempt,
read-only profile, and observed sandbox image. The artifact retains non-zero
execution counts, relevant tool presence/version, and the declared meaning of
its structured result fields. It deliberately cannot create gate evidence or
satisfy readiness. Every correction round now carries an
immutable typed reviewer or maintainer cause, and the replacement producer is
bound from that cause rather than re-deriving the latest surrounding feedback.
At the correction ceiling, the ruling retains the final cause plus a canonical
finding-class summary across the loop. Mid-flight executions continue to use
their starting activation version; tests exercise that pin after a newer
activation changes the local concurrency contract.

The owner-approved R7 boundary defers the full follow-up proposal/admission/
disposition system, external break-glass reconciliation, stage-boundary
activation rebind, and a separate measurement-review topology until after the
M18 live proof. None receives inferred authority in this slice.

R7's final gate passes 1,639 tests at 87% aggregate statement-plus-branch
coverage with clean format, lint, frozen lock, source/wheel schema catalog,
dependency audit, and diff checks. A broad serial changed-surface mutation
sample killed 1,194/1,473 mutants (81.06%) with no timeout, crash, suspicious,
or uncovered outcome before it was deliberately stopped when the measured
remaining associations projected beyond 100 hours. Complete bounded replays
then killed 317/354 reviewer-measurement mutants (89.55%), 201/234 reviewer
storage mutants (85.90%), and 182/204 typed-round-cause mutants (89.22%). All
ten selected manual-wake transition/availability mutants and the lost gateway
idempotency propagation mutant also fail on direct replay. Remaining reviewed
survivors alter non-contractual diagnostics, equivalent SQL casing, bounded
defaults outside the published contract, or checks already implied by a
stronger validated invariant.

External-review remediation R8 closes the live proof's validation-to-producer
correction seam without weakening the existing explicit retry ruling. An
activation owner may pair a `validation_failed` ruling's `continue` decision
with the current exact-policy `changes_requested` maintainer review recorded by
that same actor. The workflow then consumes one configured correction round,
records an immutable `validation_failure` round cause, returns to `build`, and
delivers the exact bounded request to the original producer role. Omitting the
review identity retains the old exact-validation retry; a stale, foreign,
approved, cross-policy, wrong-ruling, or over-ceiling request fails closed. The
CLI exposes only the exact review identifier and the durable review remains the
authority artifact rather than transient validation output.

R8's final gate passes 1,645 tests at 87% aggregate statement-plus-branch
coverage with clean Ruff format and lint. A fresh-association, serial focused
mutation pass killed 12/14 generated mutants on the new correction path
(85.71%). The two survivors alter only defensive diagnostic prose for an
unreachable corrupt configuration and the already-substring-bound correction-
limit message; neither changes authority, routing, state, or the published
artifact.

External-review remediation R9 closes the retry-authority and evidence-truth
gaps exposed by the first two-project live attempt. The reviewed attempt is a
retained partial proof, not an M18 exit: both product candidates were genuine,
but the controller did not interrupt an in-flight effect, exercise activated
landing and closeout, or report every replacement execution and run
generation. R9 is deliberately split into three honest checkpoints before the
next live attempt.

R9A makes failure retry a workflow ruling transition rather than a generic run
operation. For an activated execution, ordinary retry and reassignment cannot
create or substitute a workflow-bound successor. An activation-owner
`continue` decision atomically creates at most one exact successor for the
failed predecessor, execution version, correction round, and role. A succeeded
predecessor, stale or foreign run, pre-created successor, resolved ruling,
inactive or expired execution, or another open ruling fails closed. Admission
rechecks active execution state, open rulings, and elapsed wall time. Failure
retry does not consume a correction round; it has a separate durable ceiling
of one retry per execution, round, and role unless a future owner-authorized
single-use extension is explicitly designed and reviewed.

R9B records why a run failed before deciding whether retry is appropriate.
Attempt failure distinguishes agent failure, gateway timeout, ambiguous
provider transport, and no-candidate-changes judgment. Gateway ambiguity is
reconciled against durable gateway/provider records before the workflow can
classify the attempt as safely retryable; an ambiguous call is never replayed.
No-candidate-changes remains a judgment outcome and cannot use the
infrastructure retry path. The live 409 mailbox/latch failure must be diagnosed
and regression-tested before another paid live retry.

R9C makes the proof report lineage- and generation-complete. It aggregates
every execution for each prepared work item, including cancelled and replaced
executions, every workflow-bound run generation, every ruling, candidate,
provider invocation, token count, and accounted or estimated cost. Per-
execution totals and grand totals are both retained. Every invocation records
the controller commit and a dirty-tree digest; continuing an evidence
directory under a changed controller fails closed unless the activation owner
records an explicit code-change observation. Harness-authored wake facts are
labelled as such, and genuine change requests derive from their durable round
cause rather than a round counter.

The first R9 live attempt exposed a Docker Desktop carrier defect before the
single MGB producer retry was authorized: container-to-host request commits
were visible, but the already-running container retained an empty cached view
of host-rewritten response inodes. The host held the correct committed bytes
and a newly started container saw them, ruling out provider failure and MGB's
marker encoding. Buffered writes, raw writes, atomic replacement, consistency
flags, and alternate host paths all reproduced the same one-way boundary.

R9 now treats the bind mount as request-only transport. The host mirrors every
committed response through bounded Docker stdin to a fixed root helper, which
installs it in a 32 MiB root-owned container tmpfs. The agent remains non-root,
networkless, and unable to modify the response side; response content is
absent from argv and logs. RED-first tests cover exact framing, digest
verification before replacement, split-mailbox reads, immutable response
permissions, pre-start attachment, and bounded engine delegation. A
credential-free M18 preflight then passed two 116 KiB round trips, including a
delayed second response, through the rebuilt real worker image. The prior live
state and its one open retry ruling remain untouched until the affected gates
and focused mutation checks pass.

Those carrier gates now pass. The complete suite passes 1,676 tests at 86%
aggregate statement-plus-branch coverage, with clean Ruff format/lint,
compilation, and diff checks. The serial focused mutation pass killed 41/50
selected mutants (82%). The nine first-pass survivors comprised eight
meaningful boundary variants and one whitespace-equivalent variant; direct
RED-first regression tests now pin all eight meaningful behaviors. A requested
survivor replay began rebuilding associations instead of executing the nine
targets, so it was stopped at the declared 20-minute stability ceiling rather
than risk another memory-pressure incident. It does not replace or inflate the
accepted 41/50 result. The credential-free two-round-trip Docker preflight also
passes after the root helper was pinned to its absolute immutable-image path.

The first post-ruling continuation then failed closed before worker launch or
quota use because the GitHub sidecars remained immutably registered to the
pre-remediation controller deployment. R9 now keeps that separation honest:
an owner-observed controller upgrade retains each exact registered authority,
recovers its source from the prior observed commit into private proof state,
verifies both the registered deployment identity and a full-tree digest, and
launches the sidecar only from that pinned source. Provider subprocesses also
disable bytecode writes so the recovered tree remains immutable. A real
two-commit Git-history regression test proves that orchestration can advance
on newer code without floating credential-bearing provider code or changing
the registered authority. The resulting complete gate passes 1,678 tests at
86% aggregate statement-plus-branch coverage with clean format, lint,
compilation, and diff checks.

The repaired continuation then proved the carrier under the real paid path.
The sole MGB producer retry completed successfully through the networkless
worker, adding ten successful provider invocations without replaying the
failed predecessor; its retained result remained available for later candidate
materialization. IK's earlier producer result was materialized as a candidate.
Before either review could advance, however, the IK execution reached its
original 7,200-second wall-clock ceiling because the live-state remediation
itself had occupied that elapsed interval. The director correctly opened a
non-extendable `resource_exhausted` owner ruling. That state remains an honest
partial proof rather than being cancelled, rewritten, or described as an M18
exit. It records 20 total successful provider invocations and 163,553 microusd
of accounted subscription-equivalent usage. The exit proof therefore restarts
from fresh state under the already-remediated controller; the partial evidence
directory remains preserved for the audit trail.

The first fresh-state run under the repaired controller then passed the
credential-free carrier preflight and completed both producers plus both
independent reviewers. Both candidates were genuine and both reviewers
approved their exact candidate. Imitation Krab's full validation passed and
reached maintainer disposition. Magic Glass Box's 1,669 candidate tests passed
at 86% branch-aware coverage, but its subsequent wheel build correctly failed
closed: the validation recipe asked setuptools to create `egg-info` inside the
deliberately read-only candidate workspace. The resulting
`validation_failed` owner ruling and pinned recipe remain untouched as a
second honest partial proof; neither an approval nor passing tests were treated
as readiness.

The corrected recipe still runs quality directly against the immutable
candidate, then copies that exact tree into the existing bounded validation
tmpfs solely for wheel construction. A RED-first contract test rejects the old
workspace-writing recipe. An exact non-root replay against the pinned
validation image passed all 1,669 candidate tests at 86% coverage, and the
scratch-copy build produced the wheel without creating anything in the source
mount. The controller remediation gate passes 1,679 tests at 86% aggregate
statement-plus-branch coverage with clean Ruff format and lint. Because an
activated validation command is immutable authority, the failed execution is
not rewritten or retried with a silently changed recipe; the final eligible
two-project proof starts from a new state root under the committed controller.

That new state pinned clean controller commit `1282eaf`, passed the real
credential-free carrier preflight, and began both producers. Each first
provider dispatch sent 43,432 request bytes and received an HTTP 200 stream of
109,185 bytes, but the connector could not verify either stream as a successful
terminal response and correctly recorded ambiguous outcomes. No candidate or
downstream provider side effect followed.
The preserved state conservatively accounts 3,400,000 microusd-equivalent;
together with the two earlier preserved R9 states, cumulative conservative and
reported accounting is 3,880,533 under the explicitly authorized $5 ceiling.
One additional ambiguous reservation would exceed that authority, so no paid
diagnostic call or retry was made.

The event names were already supported; the live finding was that every
post-dispatch parser rejection collapsed to the same `upstream_ambiguous`
code. The RED-first correction now validates the documented completed, failed,
and incomplete terminal shapes, retains a bounded incomplete reason, and
distinguishes invalid UTF-8, event JSON, terminal shape, usage, content type,
missing terminal, and conflicting terminals without retaining the response
body. It deliberately does not infer which category caused the already-
discarded streams. The next paid continuation requires a committed controller,
an explicit code-change observation for the preserved state, and fresh budget
authority sufficient for the conservative reservation before it can gather
that evidence.

The remediation gate passes 1,680 tests at 86% aggregate statement-plus-branch
coverage with clean Ruff format and lint. Mutmut's incremental changed-line
sample generated nine mutants: four died on the first run and two additional
behavioral error-code mutants died after a survivor-driven assertion. The
three remaining variants alter only inner exception prose that the public
client deliberately replaces with its stable redacted diagnostic; they do not
change outcome, error code, accounting, or replay authority. The effective
meaningful score is therefore 6/6 (100%), above the 80% floor. Association
generation and mutant execution were serial and completed without memory
pressure.

On 2026-11-07 the owner authorized a separate additional $5 live-proof epoch.
The earlier states and their accounting remain immutable. Fresh state root
`m18-20261107-r10` pinned clean controller `b438c88`, passed the credential-free
carrier preflight, and began both projects serially. Each producer again sent
43,432 request bytes and received an HTTP 200 stream, now 109,238 bytes. The
repaired connector classified both as `upstream_stream_conflicting_terminals`;
no candidate or downstream provider effect followed. The new epoch accounts
3,400,000 microusd-equivalent, leaving 1,600,000—less than the next 1,700,000
conservative reservation—so no further call was made. Lifetime conservative
and reported accounting across the two authorizations is 7,280,533
microusd-equivalent under their combined $10 ceiling.

The stream bodies remain deliberately unrecoverable, so the checkpoint cannot
honestly distinguish a duplicate lifecycle event from a success/failure
mixture. A second RED-first diagnostic refinement preserves that boundary while
splitting multiple terminals into repeated completed/failed/incomplete/error,
completed-plus-failure, or multiple-failure categories. It also carries the
already bounded request and response byte counts into the durable proof report.
None of these diagnostics authorizes replay; another paid call remains gated
on new explicit budget authority after this controller change is committed and
observed.

The refinement's serial Mutmut generation, clean-suite check, and forced-fail
guard completed without memory pressure. Both mutations generated for the
changed `_sse_terminal` control-flow boundary were killed (2/2, 100%). The
subsequent whole-cache display pass was stopped after 5,707 of 66,758 entries
because it was only walking retained repository-wide results; it is not claimed
as a fresh whole-repository mutation sweep. The exact final tree then passed
all 1,681 tests at 86% branch-aware coverage, Ruff, and the formatting gate.

The owner then authorized a third separate $5 live-proof epoch. Fresh state
root `m18-20261107-r11` pinned clean controller `852bfe8`, preserved the prior
source revisions, passed carrier preflight without a provider call, and ran the
two producers serially. Both calls again sent 43,432 bytes and received the
same 109,238-byte HTTP 200 stream. The refined parser established that neither
stream contained a completion and that each contained multiple distinct
failure-terminal types. MGB returned
`upstream_stream_multiple_failure_terminals`, created no candidate or provider
effect, and stopped at the workflow ruling boundary. The epoch accounts
3,400,000 microusd-equivalent and retains 1,600,000, below another 1,700,000
reservation. Lifetime conservative and reported accounting across the three
separate $5 authorizations is 10,680,533 microusd-equivalent under their
combined $15 ceiling.

Official OpenAI guidance treats only `response.completed` as success and
handles failed, incomplete, explicit-error, and interrupted streams as
non-success paths. The connector already buffers the complete bounded body
before returning anything to the worker. A third RED-first refinement therefore
keeps any completion conflict ambiguous, but reconciles a fully validated set
of failure-only terminals as an explicit failure. It carries the first bounded
provider code as `multiple_failure_<code>`, retains conservative accounting,
and preserves quota/rate markers for normal recovery classification. This does
not accept partial output or expose the response body; it lets the next
authorized checkpoint reveal whether the stable 109,238-byte failure is an
output cap, quota limit, or another provider failure.

Fresh serial mutation generation scoped to `_sse_terminal` produced 128
mutants and passed both the clean-suite and forced-failure guards. The first
pass killed 94. Review classified 25 survivors as equivalent encodings,
unobservable internal tuple labels, or changes only to non-contractual
diagnostic prose. RED-first assertions for CR/LF normalization, comment frames,
multiline `data:` fields, malformed failed shapes, and absent provider errors
killed the other nine on direct replay. The effective meaningful result is
103/103 (100%), above the 80% floor without binding product behavior to
incidental implementation text. The exact reconciled tree then passed all
1,682 tests at 87% aggregate statement-plus-branch coverage, Ruff, and the
formatting gate.

On 2026-11-08 the owner authorized a fourth separate $5 live-proof epoch.
Fresh state root `m18-20261108-r12` pinned clean controller `ac93d3e`, retained
the same source revisions and images, and passed carrier preflight without a
provider call. Both producers sent 43,432 request bytes and received 109,238
response bytes. The connector reconciled each fully validated failure-only
stream as an explicit
`multiple_failure_subscription_sharing_usage_limit_exceeded` outcome. This is
the provider's subscription-sharing quota limit, not a successful or ambiguous
completion. MGB created no candidate or downstream provider effect, paused the
runs, and durably woke eligible work after the bounded 15-minute recovery
delay. The epoch accounts 3,400,000 microusd-equivalent and retains 1,600,000,
below another 1,700,000 reservation.

The wake exposed a separate local seam: the resumed worker had insufficient
MGB budget, but the loopback bridge translated each `budget_exhausted` denial
to generic HTTP 502. The vendor CLI retried that apparently transient error 30
times. All 30 requests were rejected before connector dispatch, carried zero
request and response bytes in the provider ledger, and spent no additional
quota, but the fan-out was operationally wrong. A RED-first regression now
requires one redacted HTTP 402 response without `Retry-After`, while preserving
HTTP 429 and bounded delay for real quota and rate-limit recovery. Official
[OpenAI stream guidance](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)
likewise treats only `response.completed` as success and permits quota failures
to arrive through `response.failed`. No further paid continuation is authorized
until the controller change is committed and observed, the subscription quota
is available, and fresh budget can fund the conservative reservation.

The exact remediation tree passes all 1,683 tests at 87% aggregate
statement-plus-branch coverage with clean Ruff format and lint. Fresh serial
Mutmut association generated ten variants over the new classification and HTTP
mapping. The tests killed all seven meaningful variants: corrupt, inverted, or
misspelled budget classification and missing or incorrect 402 responses. Three
survivors change only the internal exception prose that the HTTP boundary
deliberately redacts, for an effective meaningful score of 7/7 (100%). The
mutation clean-suite guard also exposed a pre-existing load-sensitive
action-accounting test whose one-second production-action deadline was not part
of its assertion. That test now allows ten seconds; the separate deterministic
deadline tests and production timeout behavior are unchanged.

The owner then authorized a separate $10 R13 epoch. The harness gained an
explicit durable ceiling capped at 10,000,000 microusd-equivalent, while
retaining the separate live-quota acknowledgement. Fresh state root
`m18-20261108-r13` pinned clean controller `dee91d0`; its prepare-only report
and immutable provider grant both proved the exact $10 ceiling with zero usage
before the connector started. Five real calls each sent 43,432 request bytes,
received 109,238 response bytes, and reconciled to the same explicit
subscription-sharing usage-limit failure. R13 therefore accounts 8,500,000 and
retains 1,500,000, below another conservative reservation. Thirty subsequent
budget denials remained local with zero request bytes, response bytes, or
additional quota.

R13 also proved that committing a controller fix is insufficient when the
frozen worker image still carries the old bridge. The host had the terminal
HTTP 402 mapping, but `magic-glass-box/worker:m18r9-81a5cf8` still translated
the same denial to HTTP 502 and triggered those 30 retries. M18 preparation now
runs a synthetic `budget_exhausted` exchange through the actual selected
networkless worker image and requires HTTP 402 without `Retry-After`, in
addition to its bidirectional carrier proof. The exact stale image fails that
preflight; rebuilt `magic-glass-box/worker:m18r13-14582ae` passes it. The M18
worker and validation Dockerfiles accept an explicit runtime-proof base and
default to the rebuilt controller image. No future paid M18 invocation may
start with this host/image behavior mismatch. The exact remediation tree passes
all 1,684 tests at 87% aggregate statement-plus-branch coverage with clean Ruff
format and lint; the stale-image rejection and rebuilt-image acceptance also
pass against real networkless Docker sandboxes without a provider call.

R14 expired its workflow wall-time during preparation and spent no provider
quota. After the owner confirmed the subscription-quota reset and authorized a
fresh $10 ceiling, R15 started from a new state root and completed both genuine
producer runs, both independent review runs, and both pinned validation gates.
Thirty-nine successful provider invocations account 343,336 microusd-equivalent
of subscription usage: 582,859 input tokens, including 96,768 cached input
tokens, and 7,609 output tokens, including 306 reasoning tokens. The exact MGB
candidate `d184e35aea854b310c3cb5e1341fb3beb50554ee` and exact Imitation Krab
candidate `1edbca33d710dc0cd43462142f990fb29db0e1a3` each received a durable
maintainer approval.

R15 then discarded one accepted `refs.publish` receipt per project. In both
cases a replacement controller observed the already-published remote ref and
reconciled the original operation without replay. The subsequent
`change.open` effects failed closed with `github-revision-conflict`: the proof
had pinned MGB to local-only revision `81a5cf8` while GitHub primary was
`1965ca4`, and it had pinned Imitation Krab to `cc07784` while its remote
`0.7.0` primary was `73e9e2c`. No proposal opened and no landing occurred.
Those exact approved candidates and published branches remain retained audit
evidence, but approval does not transfer to a new refolded candidate hash.

That honest provider conflict exposed a live-harness defect rather than a core
authority defect: durable `provider_effect_unresolved` control-room attention
was correctly recorded, but the harness recognized only rulings and uncertain
effects as technical stops and would otherwise wait until its three-hour proof
timeout. A RED-first regression now requires the driver to drain and stop on
any durable workflow responsibility with `status=attention`, recording only
the bounded execution, holder, and reason metadata. The next fresh proof pins
the two observed remote primaries and may spend only the unconsumed 9,656,664
microusd-equivalent of the owner's R15 authorization.

R16 pinned those exact remote primaries under clean controller `41d3228` and
passed the credential-free worker-image preflight. Both producers completed 24
successful calls accounting 193,320 microusd-equivalent, but Imitation Krab's
producer truthfully returned no candidate: remote `0.7.0` already contained
the requested liveness-help wording. The director opened the expected
`no_candidate_changes` owner ruling and the harness stopped without review,
publication, or landing. This is retained as a no-op detection checkpoint, not
described as progress toward the two-candidate exit proof.

The next fresh proof replaces only that obsolete project-local brief with open
Imitation Krab issue #11, “Clarify participant handles and message body limits
in CLI help.” The imported brief preserves its non-goals: handles remain the
only participant identifier, the 16 KiB UTF-8 body ceiling does not change,
and no profile or discovery feature is added. The MGB task, portable policy,
activation shape, validation authority, provider capabilities, and two-project
exit criteria remain unchanged. Its ceiling is at most 9,463,344
microusd-equivalent, the unconsumed remainder of the same owner authorization
after R15 and R16.

R17 pinned clean controller `b314c45`, the same two observed primaries, and the
replacement IK brief. Both producers and both independent reviewers completed
through 52 successful calls accounting 557,902 microusd-equivalent: 1,011,454
input tokens, including 257,792 cached input tokens, and 11,661 output tokens,
including 1,101 reasoning tokens. IK candidate
`3d213a7a8aca7dd9972525421e019c7964ced65e` changed README and CLI guidance plus
happy/sad boundary tests; its independent review and full pinned validation both
passed. MGB candidate `92e068db94facef60a2c9b46e0bd9f37b53329eb`
retained the narrow license-metadata diff and received an approving independent
review.

The planned replacement-controller checkpoint then recorded MGB's immutable
validation failure. An exact replay showed that format and lint passed, but the
remote primary's existing controller-source recovery test called
`TarFile.extractall(filter="data")`, an interface absent from the pinned Python
3.11.2 validation image even though MGB declares Python 3.11 support. The
packaging candidate did not cause that failure and must not absorb the unrelated
fix. No maintainer disposition, provider intent, publication, or landing was
recorded for either R17 candidate.

The separate RED-first remediation validates every archived member as a unique,
bounded regular file or directory beneath `src/magic_glass_box`, rejects unsafe
paths and file ancestors, and materializes those files directly into the
private empty deployment directory without `extractall`. Focused compatibility
and traversal tests pass under the exact Python 3.11.2 image. Its full
read-only, networkless validation-image gate passes all 1,687 tests at 86%
aggregate statement-plus-branch coverage with clean Ruff format and lint. This
primary-branch fix must land separately before another fresh proof refolds both
candidates; the remaining cross-state authorization is at most 8,905,442
microusd-equivalent after R15, R16, and R17.

R18 pinned clean controller `5c25e0a`, corrected MGB primary
`6705d6541fba6d47eb582a9912630c6e008c1dbf`, and unchanged IK 0.7.0 primary
`73e9e2c954e144bb1fc106b27c2e25905c69f389`. Its prepare-only invocation
accounted zero provider usage and verified the two immutable source snapshots,
credential-owning host processes, denied worker network, portable activation,
and 8,905,442 microusd-equivalent durable state-local ceiling. Two paid
invocations made 49 successful calls accounting 537,799 microusd-equivalent:
929,884 input tokens, including 166,144 cached input tokens, and 11,438 output
tokens, including 1,139 reasoning tokens.

IK candidate `a9aab9273c0d9f3e2703ae09808c3c27e4261851` changed README and CLI
guidance plus focused client and service boundary tests. Its independent review
and full pinned validation passed, leaving only exact maintainer disposition.
MGB candidate `2eac46ab311adbf4190cc447d3348b1c57703b8c` retained the narrow SPDX
license and setuptools-bound change with durable metadata tests. Its independent
review passed, but immutable validation recorded a failure and correctly opened
an unresolved owner ruling before maintainer approval or any provider effect.

The retained validation evidence deliberately contained the command, image,
candidate identity, exit, duration, byte count, and output digest rather than
the output body. A production-plan replay under the same read-only workspace,
network denial, Python 3.11 image, two CPUs, 2 GiB memory, and 256 MiB tmpfs
reproduced the actual primary defect: the existing
`test_real_process_output_stderr_timeout_and_exit_are_bounded` used a single
0.1-second process deadline for output-bound, timeout, and exit-code assertions.
Under host load the deadline could expire before the child wrote enough bytes,
so a legitimate timeout incorrectly failed a test expecting the output ceiling.
The packaging candidate neither caused nor should absorb that defect.

The separate test-only remediation gives the real stdout/stderr and exit-code
checks a bounded five-second deadline while retaining the 0.1-second deadline
only for the deliberate sleep/timeout check. The focused real-process test
passes 25 consecutive runs. The exact read-only, networkless validation image
passes all 1,687 tests with one skip, 86% aggregate statement-plus-branch
coverage, and clean Ruff format and lint. After this fix lands, MGB must refold
onto the new primary rather than overriding or retrying the stale failed gate;
the independently validated IK candidate remains unaffected. R18 leaves at
most 8,367,643 microusd-equivalent of the cross-state authorization.

R18 also exposed a diagnostic usability question for later design: validation
evidence is durable and tamper-evident but a digest alone cannot explain a
failure. A future slice should evaluate a bounded, explicitly untrusted
validation diagnostic artifact with independent size and access policy; it must
not silently turn worker transcripts or reasoning streams into retained logs.

The owner approved exact IK candidate
`a9aab9273c0d9f3e2703ae09808c3c27e4261851` and cancelled the stale MGB
validation workflow rather than overriding its failed gate. Resuming the
surviving IK execution then truthfully opened a non-extendable
`resource_exhausted` ruling: the original 7,200-second activation window had
continued through its overnight maintainer wait, as required by the accepted
pre-landing wall-time contract. No provider effect or additional model call
occurred. The owner cancelled that expired execution; its approval remains
durable evidence but cannot authorize landing outside the expired workflow.
R18 is therefore retained as `terminal_incomplete`, not called a successful
proof.

The harness now retains one unambiguous cancelled or completed sibling while
continuing another active project and reports mixed terminal outcomes without
claiming both completed. R19 is a fresh two-project proof pinned to MGB primary
`3935100d8c5802f1d821f0405e71510a4abd753d`. Its owner-approved workflow
window is the schema's finite maximum of 604,800 seconds so asynchronous human
disposition does not repeatedly invalidate otherwise bounded evidence. This
does not widen the 1,800-second run timeout, two-seat ceiling, single shared-host
concurrency slot, review-round bounds, credential or network boundary, or the
remaining 8,367,643 microusd-equivalent cross-state authorization.

R19 produced and independently approved MGB candidate
`406aca0e66d83ce764f23996ffcd09bbe631673f` and IK candidate
`f0b4f16c535727c86d10a1bd8c0d28cb20fe9a43`; both exact pinned validations
passed before owner approval. Fifty-one provider calls reported 567,880
microusd-equivalent. One recovered `subscription_sharing_user_unavailable` 503
had no invoice amount and retained the policy's conservative 1,700,000 reserve,
so durable accounting is 2,267,880 and the remaining ceiling is 6,099,763.

Both `refs.publish` success responses were deliberately discarded after GitHub
accepted them. Replacement-controller reconciliation recovered the exact
published candidate refs without replaying either effect. GitHub PR #2 then
squash-landed MGB as `fc36272f6a46aac1dac29a2f4ee6dbd66a8cbfbd` on `main`,
and GitHub PR #13 squash-landed IK as
`9cf4c0e6ae2e29450a6a3604285b48e8208c1850` on `0.7.0`. Authoritative
read-back proved both approved trees, exact expected first parents, closed
changes, and no undeclared secondary effects.

The immutable post-landing proofs nevertheless classified both landings as
mismatches because each approved change body ended in one LF while GitHub's
canonical squash-commit message omitted that terminal LF. Every other expected
and observed byte matched. The fail-closed behavior correctly retained both
proofs, placed target holds, and requested owner rulings rather than silently
calling the workflows complete. A RED-first regression now canonicalizes only
terminal LF characters in the expected Git commit message; internal message
changes and all tree, parent, ref, and secondary-effect mismatches remain
failures. The focused regression plus all 70 workflow-director tests pass; the
full gate passes 1,691 tests at 87% aggregate statement-plus-branch coverage
with clean Ruff format and lint.

The owner resolved the first exact `landing_authority_mismatch` ruling as
`cancel`, then explicitly acknowledged corrected controller
`6a9e0be583c0052afccd367e53d4b8705b3b0ddd` before resolving the second exact
ruling the same way. Only the two known false-positive target holds were lifted,
at version 2. The immutable mismatch proofs remain intact; no proof was rewritten
or relabeled. The final supervisor pass made no provider call, retained the
2,267,880 microusd-equivalent accounting total, observed both executions as
cancelled, and stopped `all_terminal_incomplete`. R19 is therefore closed
`terminal_incomplete`: both approved changes are landed on their intended
primaries, but the original activation did not establish successful landing
proof under its then-pinned verifier.

The Panopticon coordinator independently reproduced all frozen R19 hashes,
policy bindings, lost-receipt reconciliation, candidate and landing objects,
immutable mismatches, owner dispositions, provider accounting, and controller
history. Its final disposition is `NOT YET`. R19 never recorded a conformant
landing proof under a pinned corrected verifier, never reached completion or
created a closeout declaration and genuine open obligation, and did not exercise
a missing required binding in either live project. Exact candidate reviews are
valid workflow evidence but do not replace the separate blind technical and
security approval required for the M18 implementation.

The next proof must start from fresh state under a clean controller at or after
`6a9e0be583c0052afccd367e53d4b8705b3b0ddd`. Before any paid worker starts, it
must refuse one unavailable-binding start per project and restore authority with
a new activation version. During landing it must explicitly place two isolated
coordinator holds, lift one, read the other still open, and then lift the second.
It must retain one interruption and authoritative reconciliation per project,
record conformant landing proofs for both, and finish with genuine
deadline-bearing deferred-validation obligations and truthful `closed, N open`
closeout. A fresh live budget requires separate owner authorization.

The non-paid preflight remediation now makes those proof requirements executable:
fresh preparation refuses one deliberately unavailable `landing.invoke` binding
per project before rebinding under activation version 2; landing places two
project-scoped holds, reads the second still open after lifting the first, and
recovers if the controller dies after the second lift; completion declares one
genuine seven-day deferred-validation obligation per project; receipt-loss
evidence is re-read after the supervisor drain; and bounded execution-lineage
reads fail visibly at their cap. The report carries only the structured
missing-binding and hold-isolation observations. Landing-verifier regressions
also cover one or many provider-trimmed terminal LFs, title-only messages,
internal message changes, and provider-request return-shape refetching. No live
provider call was made and the fresh budget remains gated on owner authority.

The initial remediated tree passed Ruff plus all 1,705 tests at 87% aggregate
statement-plus-branch coverage. A serial final-code mutation campaign over the
eight exercised live-harness boundaries and the extracted observation-evidence
projection killed 922/1,092 mutants (84.43%), above the 80% floor; the projection
itself killed 28/28. Two loop mutations timed out. The remaining survivors alter
diagnostic prose, equivalent false-like list arguments, already-rejected later
guards, or older harness branches outside this remediation rather than weakening
the accepted proof facts.

The independent changed-delta Panopticon red-team review then accepted all 26
review cells, seven primary advisor entries, two adversarial backups, and 24
tool-advisor entries. It reported grade S, LOW risk, health 100, no independently
confirmed medium-or-higher finding, and no finding contributing to the failure
threshold. Its gate remained `INCONCLUSIVE` only because tool breadth was not
certifiable: Semgrep covered the tree only partially, Bandit produced no usable
output, and no applicable SCA tool produced output. This is nonblocking human
technical and security evidence, not a falsely claimed automated certification.

The review did expose one worthwhile operational hardening seam and two test
gaps. Controller Git diff and untracked inventories now spill through bounded
temporary files before allocation; untracked contents are member- and
aggregate-size-bounded, resolved inside the repository, restricted to regular
files, and streamed into the identity digest. Observation recovery reads only
its configured maximum plus one byte. The lost-receipt proof now asserts the
exact delegate invocations rather than only their counts. RED-first boundary
tests bind exact accepted limits, aggregate accounting, multi-chunk reads,
inventory drift and path rejection, subprocess timeouts, bounded diagnostics,
and physical read ceilings. Their focused final-code mutation campaign killed
227/235 mutants (96.60%); the eight survivors are equivalent encoding or
path-resolution variants. The exact reviewed-and-remediated tree passes Ruff
plus all 1,720 tests at 87% aggregate statement-plus-branch coverage. No live
provider call was made; M18 still requires its fresh paid two-project proof and
the resulting final dispositions.

The third R20 pre-live remediation wave closes two remote-execution findings
without widening worker authority. A fixed detached watchdog enforces each
durable recipe deadline after the one-request SSH helper and controller polling
are gone, while a per-job nonblocking lock makes replayed watchdog launches
harmless. Worker artifacts now stream into one pre-created, host-persistent
upload file whose Docker `fsize` limit equals the recipe byte ceiling;
collection performs the hostile-file boundary read and existing archive
validation before the container can be forgotten. The exact checkpoint passes
Ruff plus all 1,750 tests at 87% aggregate branch-aware
coverage, with the changed remote-runner module at 85%. A fresh-association,
two-worker focused mutation campaign over the watchdog, Docker command, and
upload boundary killed 283/319 mutants (88.71%); three additional loop mutants
timed out. The 33 reviewed survivors change diagnostic wording or
platform-equivalent path, flag, and default-argument spellings rather than the
enforced deadline or byte boundary. No live provider call was made.

The fourth R20 pre-live remediation wave closes the remaining three confirmed
runtime-boundary findings from the same review. The destructive GitHub proof
now starts both credential inspection and provider service through an absolute
Python executable with isolated-path mode, a trusted controller source working
directory, and a minimal safe-path environment; neither project proof can
import provider code from its untrusted source checkout. The M15 proof drains
stdout and stderr concurrently under one 4 MiB ceiling, enforces its deadline,
and terminates the complete subprocess group before propagating timeout or
oversize failure. The runtime proof image now packages the declared JSON
schemas, with the Docker context explicitly admitting only those schema files.

The exact checkpoint passes Ruff plus all 1,755 tests at 87% aggregate
branch-aware coverage. A fresh-association, two-worker focused mutation
campaign over the new provider-launch and bounded-process boundaries killed
157/178 mutants (88.20%) with no timeouts or suspicious exits. The 21 reviewed
survivors change diagnostic payloads or behaviorally equivalent selector and
chunking details rather than weakening isolated imports, deadlines, process
termination, or the combined byte ceiling. The real M15 proof image passed 91
focused tests as a non-root, networkless container with a read-only root and
workspace, and emitted one bounded evidence archive. A separate read-only,
networkless runtime-image inspection found all 80 packaged schema documents,
including `handoff-v1.schema.json`. No live provider call was made, and the
frozen R20 proof directory was not changed.

The fifth R20 pre-live remediation wave closes five review entries across three
underlying gaps. API-key OpenAI Responses requests are now stateless by
contract: they must set `store` to false and cannot supply a conversation,
previous-response, or item-reference history selector; every denial occurs
before network dispatch. The inference documentation now states the implemented
output-token contract honestly: request bounds are enforced before dispatch,
while a provider-completed overrun remains a successful, fully accounted result
rather than being relabeled as malformed usage. Git fixture helpers in both
candidate and workflow-director tests now carry explicit 30-second subprocess
timeouts. Mutmut's isolated checkout also copies the documentation and
Docker-ignore inputs exercised by the quality gate.

RED-first happy and denial tests cover all five forbidden provider-history
shapes, the finite Git timeouts, and the corrected machine-facing contract. A
fresh-association mutation check over the changed provider guard killed 14/15
focused mutants (93.33%); the sole survivor only decorates the denial message
and cannot permit dispatch. The exact checkpoint passes Ruff plus all 1,759
tests at 87% aggregate branch-aware coverage. Its optional live Krab transport
proof also passes against the declared 0.6.6 compatibility surface and records
that the legacy response carries no reply binding; deterministic tests continue
to enforce exact trusted binding whenever schema-v8 metadata is present. No live
provider call was made.

R9's acceptance tests include non-owner, succeeded-predecessor, stale and
foreign predecessor, successor-before-ruling, second-continue, exhausted retry
ceiling, expired execution, inactive execution, open-ruling admission, typed
failure routing, ambiguous-provider reconciliation, lineage aggregation, and
controller-drift refusal. RED-first happy and sad paths retain the 85%
branch-aware coverage floor and an 80% focused meaningful mutation-kill floor.
R9's pre-live implementation gate passes 1,667 tests at 87% aggregate
statement-plus-branch coverage with clean Ruff format/lint, compilation, and
diff checks. The fresh-association focused mutation campaign initially killed
233/311 selected mutants; direct replay after strengthening exact
classification, successor-event, identifier-boundary, and audit assertions
killed 28 more meaningful survivors, for an effective 261/311 (83.92%).
Reviewed survivors that change only equivalent SQL keyword/identifier casing
or non-contractual diagnostic prose and labels were not promoted into product
behavior.

The pre-live internal review also found that a durable ambiguous service-sidecar
effect could be stranded by exhausting its supervisor action. The director now
defers that exact action at zero consumed attempts, and a replacement controller
reconciles the same operation rather than replaying it. The M18 harness starts
both exact registered GitHub sidecars, deliberately discards one accepted
effect receipt per project, stops on the newly uncertain operation, records only
bounded hash/receipt metadata, and requires a later controller invocation to
reconcile it. Terminal completion and failed-invocation reporting are explicit,
so the proof neither spins after both projects complete nor loses its controller
and sandbox evidence when a run fails.

After R9 passes internal review, the next clean two-project proof must pin the
controller before preparation, force and reconcile one real interruption per
project, exercise provider intent/effect, simultaneous hold isolation,
missing-binding negatives, the M16 regressions, primary landing, and truthful
closeout with one deferred obligation. Only the frozen record from that run is
eligible for the Panopticon coordinator's final M18 fidelity disposition.

**Exit:** two-project live evidence, restart and genuine correction-loop
coverage when naturally triggered, truthful budget and closeout records,
coordinator fidelity disposition, and independent technical approval.

## Post-M18 proof order

M18 must complete its retained two-project live proof and receive the required
technical and coordinator dispositions before implementation begins on the next
milestone. The future sequence is deliberately dependency-shaped:

| Order | Slice | Why it comes here |
| --- | --- | --- |
| M19A | Quota-backed worker storage | Removes the accepted local storage escape before adding another execution deployment. |
| M19B | Containerized remote runner | Standardizes the remote substrate on top of enforceable storage and the proven M15 authority contract. |
| M20 | Work readiness and approved plans | Establishes durable product and plan authority before a UI exposes actions for it. |
| M20.5 | Python 3.13 runtime baseline | Raises and proves the minimum interpreter and shipped-image baseline before drift observation and human surfaces multiply the environments that must be migrated. |
| H-CI | GitHub CI gate hardening | Applies the proven small-project gate pattern after the runtime migration without turning multi-hour mutation or live infrastructure into a per-PR tax. |
| M21 | Project baseline drift awareness | Makes external repository movement an explicit fact that can stale plans and candidates before the workspace renders them. |
| M22 | Read-only project workspace | Proves one truthful human view of the existing ledger before adding browser mutations. |
| M23 | Human developer actions | Adds identity-bound, versioned actions only after the read model is coherent. |
| M24 | Agent parity and shared dogfood | Proves humans and agents use the same meanings and authority after both surfaces exist. |
| M25+ | Provider breadth by demonstrated need | Adds vendors only in response to a real semantic gap, not to collect logos. |

The Anthropic Console connector remains an optional provider track, eligible
only after M18 exits and never a hidden prerequisite for M19-M24. The Furies
remains a quarantined horizon concept after the ordinary control plane,
execution substrate, shared-project dogfood, and review templates have proved
themselves.

## Cross-project track: Imitation Krab 0.7.0 consumer integration

**Status: all three consumer checkpoints implemented after bounded IK contract
review; exact 0.7.0 candidate `6a8212e` is deployed; production schema 8 is
explicitly selected at contract version 2 and the strict live-consumer proof
passes; the linked activation evidence is IK-maintainer-approved and closed**

This is a parallel compatibility track, not a new MGB milestone and not a
reason to compress M19-M24. Imitation Krab owns the transport contract in its
`docs/krab-0.7.0-roadmap.md` and published schemas. MGB owns response-acceptance
policy. A concrete incompatibility is returned to the IK developer with the
exact request, response, schema, and failed consumer assumption; MGB does not
silently reinterpret the field or move orchestration policy into Krab.

The accepted 0.7.0 surface contains two bounded additions:

- schema 8 adds immutable, server-attested `in_reply_to_item_id` metadata to
  item creation, participant item detail, private session queues, and private
  project inboxes; project activity remains unchanged; and
- issue and pull-request queues accept one exact, case-sensitive match on the
  opaque stored external ID. Missing matches return a successful empty page.
  MGB adds no fuzzy matching, suffix matching, forge parsing, or remote lookup.

MGB already accepts omitted legacy reply metadata, preserves field presence on
session-item responses, can send the optional request field through its typed
client, and rejects a present null or wrong response binding while retaining
project, session, route, state, version, and ordering checks. Consumer work must
close the remaining gaps:

- preserve absent versus explicit-null reply metadata on private inbox events;
- expose reply creation through the coordinator surface without giving workers
  a raw Krab client;
- expose and validate the exact external-ID queue filter with project and kind
  isolation; and
- record an explicit operator-selected schema contract for each Krab instance,
  defaulting existing registrations to schema 7. MGB never guesses capabilities
  from a server version string and never silently falls back after schema 8 is
  selected.

The compatibility matrix is:

| MGB contract | Krab server | Required behavior |
| --- | --- | --- |
| schema 7 | 0.6.6 | Accept omitted reply metadata; do not send the new field or exact-ID query. |
| schema 7 compatibility | 0.7.0 before activation | Accept and preserve required nullable metadata; reject any present wrong response link; keep 0.7-only writes disabled. |
| schema 8 active | 0.7.0 | Require reply metadata on private item/inbox shapes, omit the creation field for a new item, send the exact non-null request-item link for responses, and permit exact external-ID queries. |
| schema 8 active | 0.6.x | Refuse the incompatible contract visibly; never downgrade or retry without the field. |

Implementation proceeds RED-first in three checkpoints: tolerant-reader and
typed-query preparation, deterministic cross-project fixtures and live checks
against both exact 0.6.6 and final 0.7.0 release-candidate commits, then explicit
schema-8 activation after the coordinated deployment decision. Stable branch
`0.6.6` and candidate branch `0.7.0` are the only compatibility authorities;
IK `main` is an unstable integration branch and is not a deployment source or
MGB compatibility target. MGB does not require the link before activation.
Tests cover legacy omission, explicit null, exact round-trip, correct-link
acceptance, missing/wrong-link rejection, retained route and state checks,
exact match and no-match behavior, project/kind isolation, replay, malformed
values, and bounded responses. The ordinary 85% branch-aware coverage and 80%
meaningful mutation-kill floors apply.

Checkpoint 1 completed on 2026-11-13 without activating schema 8. The typed
client now preserves omission versus explicit null on private inbox reply
metadata, applies IK's published bounded opaque external-ID grammar to requests
and responses, sends one exact queue filter, accepts a successful empty page,
and rejects a response that violates the requested exact match. The legacy live
transport proof remains green against the sibling 0.6.6 checkout. The full
serial gate passes 1,763 tests at 87% branch-aware aggregate coverage. A fresh
focused mutation run killed 178 of 199 affected mutants (89.45%); the surviving
mutants change diagnostics or guards unreachable behind the existing 1 MiB
HTTP response ceiling. Per-instance contract selection and every schema-8 write
remain disabled pending the next checkpoints.

The IK contract review of exact MGB commit `a277ac9` found one bounded consumer
omission: an exact external-ID query still accepted two distinct claims carrying
the same matching ID even though IK guarantees zero or one result. RED-first
commit `81922b8` now rejects that response only for filtered reads; unfiltered
queues retain their normal cardinality. All semantic mutants around the new
bound are killed, and the complete `work_claims` function scores 123 of 143
(86.01%); remaining survivors are diagnostic changes or guards unreachable
behind the HTTP response ceiling.

Checkpoint 2 has a deterministic cross-project harness. Its tests materialize
clean local IK worktrees at exact stable 0.6.6 commit `9557e79` and exact 0.7.0
candidate `6a8212e`, require an explicit schema 7 or 8 selection, verify the
exact source commit and published private-item schema, and refuse mismatched
contracts without fallback. Candidate `6a8212e` has first parent `1291ada` and
stable parent `9557e79`; GitHub and GitLab publish the same candidate head. Both
matrix rows pass live ephemeral HTTP proofs. The schema-8 row proves
required-null private response metadata, exact reply round-trip and replay, private-inbox
preservation, project-activity non-disclosure, missing/wrong-link rejection,
and exact/no-match/project/kind claim isolation. No contract mismatch was found,
and neither the proof nor this checkpoint activates or deploys schema 8. The
serial quality gate passes 1,767 tests at 87% aggregate branch-aware coverage
with clean Ruff format and lint checks.

Checkpoint 3 records a schema contract and optimistic contract version on each
Krab instance. Schema 54 migrates every existing registration to schema 7 and
backfills an immutable initial selection event; later 7↔8 selections append a
versioned event and are projected into the control room. The coordinator CLI
can select the contract explicitly, create a reply, and query an exact opaque
external ID. Under schema 7 MGB omits reply metadata, refuses reply creation
and exact-ID filters locally, and accepts legacy omission while rejecting a
present contradictory response link. Under schema 8 MGB omits the request key
for a new item, requires its presence on private item and inbox response shapes,
sends exact non-null links for replies, and does not downgrade or retry.
Interaction requests, answer acceptance, and response rereads use
the same per-instance selection. No registered instance was advanced to
schema 8 by this implementation work. The serial quality gate passes 1,773
tests at 87% aggregate branch-aware coverage with clean Ruff format and lint
checks. The focused final-code mutation campaign over explicit-null transport,
claim-filter forwarding, and contract-event projection initially killed 20 of
24 mutants. Survivor-driven assertions bound the status and assignee filters
and killed both semantic survivors on direct replay, for an effective 22/24
(91.67%). The two remaining mutants only change SQLite keyword and identifier
casing.

Production activation completed on 2026-11-29 without capability inference or
fallback. Imitation Krab 0.7.0 was deployed from exact candidate `6a8212e`; the
live loopback service subsequently advanced to patch release 0.7.1 while
retaining the same selected wire contract. MGB first retained a consistent
schema-43 recovery point, migrated the default private control database through
the supported 43-to-55 path, verified `quick_check` and zero foreign-key
violations, and retained an independently verified native schema-55 backup. The
`local-krab` projection then advanced through audit event sequence 2 from
contract 7 to contract 8 at optimistic contract version 2.

The strict registered-instance proof parsed required reply metadata across the
private inbox, read the live smoke response with its exact immutable request
link, and received the required successful empty result for an exact opaque
external-ID query. MGB then created evidence response
`itm_68418c3b8f357c2cacb803913b80c113` through the coordinator surface, read
back its exact link to deployment request
`itm_54db0f6eaf7a73b826b7673b1524d397`, and submitted that request for IK
maintainer review. This live operation did not expose a raw Krab client, infer
the contract from the server version, or retry under schema 7.

IK maintainer events 8835 and 8836 subsequently advanced the deployment
handoff through `open.approved` to `closed.approved`. The 0.7 consumer track is
therefore closed; its retained recovery points and immutable Krab/MGB audit
records remain the evidence rather than being rewritten after approval.

**Exit proof:** the MGB and IK developers accept one affected-surface list,
compatibility matrix, and decision log; the schema-7 path still passes; IK's
published schema-8 fixtures pass without consumer reinterpretation; both live
server versions demonstrate their declared row of the matrix; schema-8
activation is explicit and auditable; and MGB selects the pinned contract
without guessing from a server version string.

## Cross-project track: Imitation Krab 0.8.3 consumer compatibility

**Status: complete. Contract 9 is implemented and proved against exact stable
tag `v0.8.3`, with the serial quality and focused mutation gates closed.**

The earlier preview is now grounded in stable Krab tag `v0.8.3`, exact commit
`19eae8ba451e42a898d9ececbe1c1826390989a8`, its published schemas, and a clean
detached-source live proof. Stable 0.8.3 serves database schema 10. MGB records
contract 9 as the explicit minimum wire surface it consumes; the selection is
not inferred from either the release string or database schema.

MGB accepts and preserves the descriptive `held` status in typed issue and
pull-request queues and permits the exact `status=held` filter. Only
`available` is unassigned; a held claim retains its assignee. MGB adds no hold
owner, reason, dependency, deadline, scheduling rule, or automatic transition.

Contract 9 adds typed, idempotent `claim-submit` and `claim-review` operations.
The client validates the exact updated claim, optimistic version, server-owned
review round, receipt notification, claim link, creator/recipient route,
notification sequence, nullable reply response field, and echoed untrusted
body as one correlated result. The coordinator surface checks the notification
creator against the authenticated Krab identity. Contract 7 or 8 refuses these
operations locally; there is no fallback to the legacy status-only transition.

Krab 0.8.1's optional ordinary-inbox `capacity_warnings` are accepted as
bounded typed metadata, including exact route identity, count, remaining
capacity, and truncation. MGB does not yet expose the separate `inbox-open`
projection, and it does not treat capacity metadata as workflow authority. The
0.8.3 named-container host allowlist is also deliberately outside this
checkpoint: MGB's control-plane client remains loopback-only until a separate
dual-opt-in network-trust slice is justified.

The exact-tag live matrix uncovered and corrected an older MGB contract error.
MGB had conflated a required nullable *response* field with the item-creation
request and sent explicit null for a new item. Krab's published 0.7-and-later
contract permits the creation field only as a non-null exact reply target; a
new item omits it. The earlier schema-8 harness also created its temporary MGB
instance at the default contract 7, so it failed to exercise that producer
path. The harness now selects the declared temporary contract, omits null on
creation, still requires null in the private response, and reruns schema 7, 8,
and stable database-schema-10 rows without touching a registered instance.

The stable row drives a real producer submission, exact idempotency replay,
reviewer changes request, producer resubmission at review round two, and final
reviewer approval to `done`. All submission and verdict prose remains transient
and credential resolution remains outside worker sandboxes.

The final serial quality gate passes 1,878 tests at 86% aggregate
statement-plus-branch coverage with clean Ruff formatting and lint. The
isolated, single-process focused mutation campaign selected 774 mutants across
the bounded warning parser, inbox integration, atomic submit/review and result
correlation, and the corrected item-creation producer. It killed 655/774
(84.63%) without excluding any survivor from the reported score. The atomic
submit/review subset killed 310/348 (89.08%). Survivor-driven RED-first tests
pin the meaningful 0.8.3 boundaries found by the first pass: warning count and
full-capacity bounds, duplicate routes, action and optimistic-version
validation before transport, event-sequence lower bounds, independent receipt
status/version checks, and required-null reply binding. The checkpoint is
therefore closed with unit, migration, CLI, service-gating, cross-version,
exact-tag live, coverage, and mutation evidence.

## Milestone 19: enforced execution substrate

**Status: complete. M19A's quota-backed storage proof and M19B's
preferred-rootless remote appliance proof are accepted.**

Close the accepted execution-substrate debt before adding workflow or product
surface area. Storage enforcement applies to every local or remote worker;
containerizing the remote runner then changes deployment mechanics without
inventing a second authority model.

### M19A: quota-backed worker storage admission

M19A is implemented in three honest checkpoints. M19A.1 adds the portable
authority seam only: profile-pinned byte/inode demand, an operator-registered
pool, atomic aggregate reservation, immutable lifecycle evidence, and restart
reconciliation inputs. It does not claim that a filesystem quota exists.
M19A.2 supplies the reference Docker transport: hard byte and inode ceilings
cover the copy-on-write workspace and worker-writable gateway request files;
trusted seed/export paths cross the worker boundary once under bounded checks.
M19A.3 wires cleanup and restart reconciliation through the coordinator and
runs the local exhaustion/concurrency/live proof. A checkpoint cannot satisfy
the milestone exit on its own.

M19A.1 completed on 2026-11-13. Schema 55 records profile-pinned byte/inode
demand, operator-registered Docker-tmpfs pool authority, atomic per-attempt
reservations, activation evidence, bounded release measurements, immutable
lifecycle events, CLI/service operations, and control-room visibility. The
exact checkpoint passed 1,784 tests with 87% branch-aware coverage overall and
94% coverage for the new storage ledger. Focused mutation killed all 619
behavior-changing ledger mutants; the 207 raw survivors were exhaustively
classified as 134 SQLite case-only equivalents and 73 diagnostic-only label or
message rewrites. This checkpoint remains accounting authority, not filesystem
enforcement: M19A.2 must activate it through the hard-quota transport before
the unenforced-storage escape can be retired.

M19A.2 completed on 2026-11-13. Enforced Docker workers no longer receive a
host workspace bind: one exact admitted authority is partitioned between a
quota-backed `/workspace` tmpfs and, when needed, a separate worker-writable
gateway request tmpfs. A fixed image-owned root supervisor seeds a
deterministic bounded archive, verifies the actual filesystem and byte/inode
limits from kernel evidence, drops the agent to the non-root run identity,
stops every remaining process with that identity, and exports a stopped
copy-on-write tree through the same bounded validation boundary. Trusted
control and response carriers remain separate from worker-writable capacity.
Local Docker checks proved deletion/change/addition round trips, exact byte and
inode exhaustion, process-group escape cleanup, and the gateway partition plus
committed-request relay. The serial gate passes 1,815 tests at 86%
branch-aware coverage. A survivor-driven focused mutation campaign killed
1,371 of 1,640 checked mutants (83.60%); eight additional invalid-guard or
reversed-wait mutants timed out and are not counted as kills. The freshly
regenerated archive slice killed 65 of 76 mutants (85.53%). At that checkpoint,
durable activation/release, restart reconciliation, and the retained milestone
proof remained deliberately assigned to M19A.3.

M19A.3 completed on 2026-11-13. `run execute`, the supervisor, and the control
room now accept an explicit `--worker-storage-pool`. The coordinator reserves
capacity before container creation, activates the concrete container/image and
tmpfs partitions before start, and releases exact measured use only after
labeled-container cleanup. An unstarted reservation releases as exact zero. A
lost exact measurement releases the admitted maxima with immutable
`measurement_kind: upper_bound` evidence. Reconciliation ignores live leases;
after expiry it claims ownership, removes every labeled container, and only
then releases capacity. Declared profile demand never downgrades through
`--allow-unenforced-worker-storage`.

The retained real-Docker proof completed a quota-backed result round trip,
stopped byte and inode exhaustion within the 16 MiB/128-inode authority,
produced one success and one refusal from simultaneous exact-pool admission,
and hard-killed a coordinator with an active worker. A premature reconciler
left the live lease and reservation untouched; the restart reconciler removed
the container after expiry and released a conservative upper bound with no
capacity leak. The serial gate passed 1,825 tests at 86% branch-aware coverage,
including 100% for the lifecycle policy and 94% for the ledger. A
survivor-driven focused mutation campaign killed 260 of 280 lifecycle mutants
(92.86%); all 20 survivors were diagnostic exception-message substitutions.

- Replace the interim local-executor storage escape with a quota-backed worker
  storage transport or admission controller that enforces aggregate byte and
  inode ceilings for copy-on-write workspaces and gateway request files.
- Give each admitted worker an exact storage authority and retain bounded
  reservation, measured-use, release, and refusal evidence without exposing a
  host path to the worker.
- Fail closed when the configured enforcement backend is unavailable or cannot
  cover the requested workspace. There is no silent downgrade from enforced to
  acknowledged-only storage.
- Keep `--allow-unenforced-worker-storage` visibly exceptional for unsupported
  development environments. It cannot satisfy M19A, a live proof, or a claim
  that storage quotas were enforced.
- Prove concurrent workers cannot oversubscribe the same ceiling, byte and
  inode exhaustion stop safely, cleanup and restart reconciliation release only
  the correct reservation, and result capture cannot escape its admitted
  boundary.

**Checkpoint proof:** local networkless workers complete happy-path gateway and
result-capture work under exact byte and inode ceilings; deliberate byte and
inode exhaustion, concurrent admission, crash, and cleanup cases fail or
recover without quota bypass, cross-run deletion, or guessed capacity.

### M19B: containerized remote runner appliance

Package the M15 remote runner as a pinned, already-running controller image so
an SSH target needs only OpenSSH, Docker, the image, private durable state, and
a dedicated forced key. SSH becomes a framed transport into one exact
controller container rather than a way to invoke installed MGB or toolchain
commands on the host.

Checkpoint 1 is implemented. Remote-runner configuration schema 2 binds an
immutable controller image, canonical configuration digest, persistent-state
identity, protocol version, engine mode, and controller limits. Host-authority
mode requires an explicit acceptance bit and rootless mode refuses that bit.
The pinned image installs the MGB runner plus Docker/Git clients, runs as
numeric non-root, and holds a long-lived controller while invocations remain
separate fixed `docker exec` processes. The retained local appliance smoke
starts it with a read-only root, no network, private seeded state, and exact
resource bounds, then verifies the image and deployment identities from inside
the live controller. This is packaging and local identity proof only; it does
not yet satisfy the forced-SSH or full remote milestone exit. The checkpoint
gate passes 1,833 tests at 86% aggregate branch-aware coverage; the isolated
deployment authority is at 100% coverage and its focused mutation campaign
killed 134 of 149 mutants (89.93%). The 15 survivors are diagnostic exception
text substitutions or behaviorally equivalent encoding/canonicalization
changes.

Checkpoint 2 is implemented. The image now includes an operator-side
`magic-glass-box-remote-appliance inspect` entrypoint which accepts one exact
controller ID, performs only fixed bounded `docker container inspect` and
`docker info` reads, and verifies the live controller's immutable image,
entrypoint, numeric user, hardening flags, resource limits, restart/logging
policy, exact mount set, signed runner deployment, and declared Docker engine
mode. Its canonical non-secret result binds those facts to the literal
`docker --context <default|rootless> exec -i --user 65532:65532 <exact-id>
... invoke` forced command and an inspection digest. The retained local
host-authority proof enters through the configured numeric user and consumes
this exact inspector. The serial gate
passes 1,844 tests at 86% aggregate branch-aware coverage, with 100% for the
deployment authority and 97% for its CLI. Focused mutation killed 931 of 1,027
mutants (90.65%); surviving mutations are diagnostic text or behaviorally
equivalent validation/encoding forms.

At checkpoint 2, the implementation did not yet include the forced-SSH
checkpoint or satisfy the milestone exit. Installation of the dedicated forced
key, proof that caller command text is ignored, fail-closed remote
substitution/stoppage, remote restart/reconciliation, the full M15 operation
matrix, job isolation, and preferred rootless-engine proof remained.

Checkpoint 3 is implemented and passed live on `forge`. A repeatable,
explicitly confirmed proof loads or verifies the exact pinned image, provisions
only proof-prefixed controller state, and installs a temporary restricted,
one-hour-expiring Ed25519 authorization pinned to the checkpoint-2 controller
ID and entrypoint. The dedicated client discards ambient SSH configuration,
uses an authenticated host key obtained over the trusted administrative
channel, and disables passwords, TTY, forwarding, local commands, and extra
identities. Cleanup authority is claimed before every uncertain remote effect.

The accepted `forge-20261113-d` run ignored caller host-command text, succeeded
through the fixed runner protocol, rejected stopped and missing IDs, rejected a
running same-name replacement, and restored access after restart. It used no
host MGB install and labelled the ordinary rootful engine `host_authority`.
Post-proof inspection found no key marker, recovery backup, controller,
volume, or ephemeral private key; the exact image and mode-`0600` report were
retained. The run also exposed and fixed the M15 carrier's handling of
known-hosts paths containing spaces: OpenSSH-config path values are now
explicitly quoted and token/control characters fail closed.

The checkpoint's serial gate passes 1,850 tests at 86% aggregate branch-aware
coverage. A focused mutation campaign for the shared OpenSSH quoting boundary
killed 21 of 26 mutants (80.77%); all survivors changed diagnostic text only.

Checkpoint 4 is accepted live in explicit `host_authority` mode. Its first
real-job preflight found that a controller named volume and the host Docker
daemon do not share a path namespace: `/var/lib/magic-glass-box` inside the
controller was not the same bind source on the host. Appliance state is now an
operator-private bind mounted at one identical absolute source/destination,
and inspection rejects any mismatch. The retained matrix reuses M15 to cover
exact-candidate lost response, controller restart before reconciliation,
cancellation, unpolled watchdog timeout, evidence collection, two-job
contamination, worker credential/Docker isolation, and unique exact host
mounts.

The accepted `forge-20261113-j` run inspected five job containers. It retained
the exact `uncertain -> succeeded` lost-response sequence across a controller
restart with one execution ID, explicit cancellation, a watchdog-enforced
timeout with exit code `124` and no client poll, and two successful isolation
jobs bound to one token digest. Every job used the pinned proof image, numeric
non-root user, network-none/read-only runtime, credential-free environment,
and two unique exact state-directory binds. Post-run verification found no
proof controller, job container, state directory, config volume, SSH marker,
backup, or ephemeral private key; both exact images and private mode-`0600`
reports were retained.

The live waves also found and fixed read-only-controller archive spooling, an
overloaded artifact/file-size limit, and result-bundle evidence unwrapping.
Archive rollover now stays in private durable state, the job-wide 64 MiB file
bound remains separate from the 1 MiB collected-artifact ceiling, and quality
and isolation evidence must match the canonical result manifest, exact path,
blob size, and blob digest. The preferred rootless engine still remains before
claiming the M19B exit.

The accepted checkpoint's final serial gate passes 1,860 tests at 86%
aggregate branch-aware coverage. Its exact changed-boundary mutation selection
killed 5 of 5 mutants (100%), including removal of the private spool directory
and every generated mutation in `DockerCLI.create`. The broader focused
deployment-authority campaign remains at 785 of 874 killed mutants (89.82%).

The preferred-rootless checkpoint is implemented. Both engine modes
now pin a literal Docker context, so installing rootless Docker cannot redirect
a later compatibility invocation through mutable current-context state.
Rootless inspection requires the exact per-user socket source, exactly one
numeric supplementary group, and Docker's rootless security marker;
compatibility inspection requires the exact rootful socket. The full five-job matrix accepts
`--engine-mode rootless --runner-account mgb-runner` and does not abbreviate
the accepted lost-response/restart, cancellation, unpolled-timeout, evidence,
isolation, mount, or cleanup checks.

The administrative SSH alias and the rootless authority are deliberately
separate. Before any remote effect, the harness resolves the dedicated account
from the host identity database, requires one primary group, a canonical home
and login shell, and no runner-side sudo, then validates that the account's
named `rootless` context resolves only to `/run/user/<uid>/docker.sock`. Every
Docker, state, configuration, forced-key, and cleanup operation is thereafter
executed as that account; the forced client also logs in as it directly. This
keeps the rootless daemon away from the human operator's sudo and credentials.

Forge was provisioned on 2026-11-20 with `uidmap`, a locked-password
single-group `mgb-runner` account, subordinate ID ranges, lingering, and an
enabled rootless Docker user service. An execute-only ACL on the host-hardened
Docker CLI avoids adding the account to the rootful `docker` group; the
rootful socket remains unreadable. The first live attempt found that dockerd
made its socket namespace GID `988`, mapped to host subordinate GID `297595`,
rather than the assumed namespace GID `0`. A disposable networkless,
read-only, cap-dropped probe now discovers the exact socket group before the
controller is created. The second attempt crossed that boundary and was
correctly stopped by the dirty-repository guard while the fix was uncommitted;
both attempts completed exact remote cleanup.

The correction gate passes 1,865 tests at 86% aggregate branch-aware coverage;
the deployment-authority module is at 100% statement and branch coverage. A
clean serial full-module mutation campaign killed 814 of 908 mutants (89.65%)
with no untested mutants, above the 80% floor. That left the same matrix to
pass from the clean exact commit before M19B or M19 could close.

`forge-20261120-rootless-c` passed that clean exact-commit boundary against
source `30b1552b4cd81fb8446a38fe4861f40fbf50f2ac`, controller image
`sha256:b6cae518b378ebccf3358e611cf01037462935a812673749b998857af3d54ac6`,
and workload image
`sha256:a135f33ba0b5d058eab84a2a32ed29239313e65d02c14fb27905f96300f4d851`.
All five distinct jobs passed: uncertain-submit reconciliation after a real
controller restart, cancellation, unpolled timeout with exit 124, two-job
isolation, evidence validation, and containment. The private mode-`0600`
report records `status=passed` and `cleanup=passed`; independent inspection
confirmed no proof controller, job container, volume, state directory, forced
key, backup, or ephemeral private key remained. M19B and the overall M19 exit
are therefore accepted.

- Pin the forced command to `docker --context <exact-mode> exec -i` against one
  exact controller container ID and one fixed runner entrypoint. Ignore caller
  command text, environment, TTY, forwarding, and container selection.
- Keep the long-lived controller separate from disposable job containers.
  `docker exec` enters only the runner protocol; operator-authored,
  digest-bound recipes continue to run in fresh pinned job containers with
  per-job resource and evidence boundaries.
- Prefer a dedicated rootless Docker daemon. A controller using the rootful
  Docker socket is explicitly labelled host-authority mode and requires an
  operator acceptance; containerization alone does not constrain that socket.
- Preserve the M15 exact-candidate, uncertain-effect, cancellation, timeout,
  and evidence contracts. Add deployment inspection for controller image,
  configuration, state identity, protocol version, engine mode, and recipe
  authority.
- Prove fail-closed behavior for a missing or substituted controller,
  restart/reconciliation without duplication, job-to-job isolation, absence of
  host prerequisites beyond Docker/OpenSSH, and continued credential and
  host-mount containment.

There is no generic agent-facing `exec(command)` operation. A “raw” command is
eligible only after the operator turns it into a bounded recipe, and it still
runs in a disposable job container rather than the controller. The complete
design and acceptance boundary are in
[containerized-runner-appliance.md](containerized-runner-appliance.md).

**Milestone exit:** M19A's local enforcement proof and M19B's repeatable
preferred-rootless remote appliance proof both pass. The accepted
`host_authority` compatibility proof does not by itself complete M19. An
appliance that standardizes deployment while still requiring the
unenforced-storage acknowledgement does not complete M19 either.

## Milestone 20: work readiness and human-approved plans

**Status: M20A implementation complete; Five Gates remediation active; M20B
follows acceptance**

M20 is implemented and reviewed as four honest checkpoints. Later checkpoints
consume the authority established by earlier ones; they do not widen an earlier
checkpoint after it has been accepted:

- **M20A — durable planning authority kernel:** add the project-local selector
  and plan-disposition authorities, immutable selection/readiness/plan/
  disposition records, exact work-item/context/source/environment/profile pins,
  optimistic versions, bounded typed artifacts, and stale, duplicate, and
  self-approval rejection. This checkpoint records authority but does not start
  an agent or an implementation workflow.
- **M20B — pinned planner execution:** add the read-only planning prescription,
  gateway submissions, restart-safe director, incomplete-work return path, and
  same-role planning correction loop. Add the explicit owner ruling or replan
  action required when the pinned correction ceiling is reached; no agent may
  silently extend or bypass that ceiling. Planner runs must author the M20A
  records through exact run and attempt provenance; transcripts are never
  authority.
- **M20C — producer admission and provenance:** require the current approved
  plan before the implementation director can create its initial producer,
  invalidate admission when any material pin changes, and carry the plan
  identity through candidate, review, validation, closeout, and audit records.
- **M20D — operator surface and live exit proof:** expose the bounded CLI and
  control-room read/actions, prove reconstruction across restarts, and execute
  the deliberately incomplete-item, changes-requested, approval, and producer
  admission scenario in the milestone exit below.

Each checkpoint receives its own RED-first happy/sad-path tests, internal
review, coverage check, and focused mutation pass. M20A may introduce durable
records and local authority grants, but it must not make a generic workflow
engine or make a work-log `plan` entry authoritative.

M20A completed on 2026-12-02. Schema 57 now records versioned project-local
selection and disposition authority, exact immutable selection pins, bounded
typed readiness/plan/disposition documents, exact live planner run-and-attempt
provenance, optimistic state transitions, the planning correction loop, stale
approval projection, and an append-only event chain. The kernel reconstructs
the current authorized state after restart and rejects stale inputs, duplicate
or wrong-plan dispositions, unauthorized actors, and planner self-approval. It
does not launch a planner or producer, expose an operator surface, or admit an
implementation workflow; those remain M20B-M20D work. In the full local
integration layout, where the sibling imitation-krab checkout is available,
the final serial gate executes 1,911 unittest cases at 87% branch-aware
coverage overall, with 89% for the planning storage and 98% for its domain
contracts. An isolated checkout executes 1,905 cases with one class-level skip
covering the six live Krab transport methods; that is the expected GitHub
`quality` layout, not a different product result.

The 2026-12-10 Five Gates remediation added revocation and cross-project proofs,
single-current-approval projection, rollback injection, exact correction
feedback links and ceilings, complete planner provenance checks, bounded
listing, immutable-plan/disposition/event proofs, non-empty migration evidence,
and the missing plan execution/evidence fields. A locked GitHub Actions
workflow now supplies the repository `quality` check. Live main-branch
protection requires that named context; strictness, status-app binding, and
administrator enforcement remain repository-administrator policy outside MGB.

The second Five Gates remediation orders bounded selection reads by the
monotonic admitted-selection event, so the current non-superseded selection
remains reachable after more than 100 historical selections even when wall
clock timestamps collide. It proves the limit on both filtered and unfiltered
reads and covers every readiness, plan, disposition, and planning-event
immutability trigger for both update and deletion. The multi-hour clean
mutation campaign remains an explicit milestone/release gate rather than an
impractical per-PR hosted job; GitHub `quality` enforces lint, the unittest
suite, and the 85% branch-aware coverage floor. Main branch protection requires
the context, while its non-strict, app-unpinned policy and administrator bypass
remain visible repository settings rather than source-tree guarantees.

The documented `make quality` gate executed 1,911 unittest cases in 460 seconds
for this remediation because the sibling imitation-krab checkout was present.
Five Gates reproduced 1,905 cases with one class-level skip in isolated clones
of both `2c4aa0e` and `35edd71`; GitHub `quality` checks out only this repository
and therefore has the same standalone shape. The six-case difference is fully
accounted for by the live Krab transport class rather than a disagreement about
test discovery or the M20A coverage result.

Focused fault injection then reproduced the remaining evidence gaps directly.
Replacing the state-filtered limit with `1000` failed the bounded-list test;
restoring the old timestamp/random-ID ordering against 100 deliberately tied
timestamps also failed because it hid the current selection;
neutralizing the readiness-update, plan-delete, disposition-delete, and
event-delete triggers produced four independent failures in the append-only
test. Restoring the production implementations returned both focused tests to
green. This supplements, without relabelling or rerunning, the prior exported
2,269/2,579 mutation result.

The fix-only rescore then exercised the rewritten selection query itself. The
listing proof now creates an eventful selection and a selected item in a second
project, and asserts both filtered and unfiltered reads remain duplicate-free,
bounded, and project-local. Three independent fault injections—removing the
unfiltered project predicate, removing the filtered project predicate, and
removing the unfiltered selected-event kind predicate—each fail that focused
test before the unchanged production query returns it to green. The rescore
also established the environment-dependent 1,911/1,905 test-count explanation
above. The resulting full local `make quality` gate ran 1,911 cases in 543
seconds at 87% branch-aware coverage overall, with planning storage at 89% and
its domain contracts at 98%. The required `quality` context was already present
in live main-branch protection; this remediation does not claim stronger
strictness, app identity, or administrator enforcement than that configuration
provides.

Human triage of the rescore found that moving the original selection to
`ready` had left exactly 100 rows in the `selected` state, so the filtered
default limit could again be ignored without changing the result. The bounded
fixture now retains 101 matching selected rows. Replacing the filtered limit
with `1000` therefore fails independently while the production query continues
to return only the newest 100. The final local `make quality` gate for this
triage ran 1,911 cases in 409 seconds at the same 87% overall, 89% planning-
storage, and 98% planning-contract coverage levels.

Planning-authority grant and revocation remain internal, operator-only storage
administration in M20A. They are not exposed through the service, worker
gateway, CLI, or control room, and selection or disposition authority cannot
grant more authority. A public administrative surface requires a later,
separately reviewed capability rather than being smuggled into ordinary plan
actions.

The reproducible clean-cache mutation gate now generates only
`work_planning.py` and `storage/work_planning.py`, runs serially, and enforces
the repository's 80% floor. Its clean pass killed 2,122/2,579 mutants (82.28%)
with no timeout, suspicious, or untested outcomes. Survivor-driven exact
authority-envelope and read-projection assertions then killed another 147
mutants; the exported evidence is 2,269/2,579 (87.98%). The remaining sampled
survivors are diagnostic-label changes, SQLite keyword-case equivalents, or
branches that require violating trusted schema/transaction invariants. Final
value assertions found during that classification were added without inflating
the published score. M20A therefore preserves the accepted boundary: validate
untrusted inputs at admission, then trust MGB's private control-plane state
rather than manufacturing corrupt-database tests.

Extend the fixed implementation prescription with an explicit pre-build
boundary. An authorized human or agent may select a work item for consideration,
but selection is only an admission fact: it does not authorize implementation.
A pinned planning role first evaluates the exact imported work-item version
against the project charter and a small declared work-readiness standard. Work
that is sufficiently specified advances to planning; work that is not returns
durable, actionable deficiencies to its human owner for refinement.

This is not a generic ticket-writing agent, an arbitrary workflow graph, or a
forge-specific status machine. MGB does not silently fill in missing product
decisions and does not need write access to the source ticket system. A human
may revise the ticket at its source or revise the imported work item; either
path creates a new pinned version that must pass readiness again.

The initial readiness contract asks only whether the agent has enough
authoritative information to avoid starving or inventing scope:

- an identifiable problem or desired outcome;
- bounded acceptance evidence that can distinguish success from failure;
- the relevant project context, constraints, and known non-goals; and
- no unresolved ambiguity that would materially change product behavior,
  authority, destructive effects, or the expected validation boundary.

The assessment is a versioned artifact with `work_ready` or
`needs_refinement`, exact work-item and context identities, a bounded rationale,
and specific missing-information items. A failure returns responsibility to the
selector or configured human owner and cannot create a producer run. Reminder
or provider synchronization may be added later through narrow sidecar effects;
the portable workflow itself records only the durable MGB state.

Once ready, the same configured planning role may produce a versioned plan. The
plan pins the work-ready brief, project-context version, source revision, and
declared execution environment, and records:

- proposed scope and explicitly excluded work;
- intended changes and affected components at an appropriate level of detail;
- RED-first verification, relevant happy and sad paths, and required evidence;
- dependencies, sequencing, risks, assumptions, and unresolved questions; and
- any expected provider or remote-execution effects without granting authority
  to perform them.

A human with the project-local plan-disposition authority records `approved` or
`changes_requested` against the exact plan digest. The planner cannot approve
its own plan. Changes requested return the same planning role to a new plan
revision with the prior feedback attached. Approval authorizes the workflow to
create the implementation producer against that exact plan; it does not approve
the resulting code, waive independent review or validation, grant landing
authority, or permit material scope expansion. A material change to the work
item, project context, source baseline, environment, or plan invalidates the
approval and requires an explicit replan or owner ruling rather than guessed
continuation.

M20A fails closed when the pinned correction ceiling is exhausted: it neither
extends the ceiling nor admits another same-pin selection. Until M20B supplies
the explicit owner-ruling/replan action, the only available retry is a material
pin change that creates a genuinely new planning selection. M20D must expose
that later action as bounded operator authority before the planning loop is used
unattended.

Every transition uses optimistic versions and immutable artifact links. A
restart reconstructs selection, readiness responsibility, the current plan,
its disposition, and the single next authorized action without reading an
agent transcript. Unauthorized selection, self-approval, stale plan approval,
duplicate disposition, implementation before approval, and implementation
against a superseded plan all fail closed.

**Exit proof:** select one deliberately incomplete owned work item, return it
with actionable readiness deficiencies, import its corrected version, produce a
plan, exercise one human `changes_requested` planning round, approve the exact
revised plan, and prove that only then can the pinned producer begin. Repeat
across coordinator restarts, reject a stale approval and a planner self-
approval, and carry the approved plan identity through candidate review,
validation, and the final audit trail without treating plan approval as product
or landing approval.

## Milestone 20.5: Python 3.13 runtime baseline

**Status: planned after M20 and before M21**

Raise MGB's minimum supported Python version from 3.11 to 3.13 before the
baseline observer and human workspace add more deployment and presentation
surfaces. Python 3.13 is the new support floor, not merely an additional CI
matrix row. A newer compatible interpreter may also be tested, but it cannot
substitute for proving the oldest declared version.

Treat the change as one bounded runtime migration. Update package metadata,
the locked development toolchain, Ruff's target, CI, operator examples, live
proof defaults, and every shipped control-plane, provider, worker, and remote-
appliance image that embeds Python. Container bases remain digest-pinned. Audit
runtime-sensitive behavior such as SQLite transactions and migrations,
subprocess and signal handling, multiprocessing, filesystem boundaries,
archive handling, and datetime or serialization behavior; do not rewrite
working code merely to consume new language features.

The migration must remain honest at every entry point. A clean install on
Python 3.13 succeeds from the published metadata and lock, while installation
on Python 3.12 is rejected by the declared floor. Documentation and diagnostic
output must not imply continued 3.11 or 3.12 support, and no container or
remote path may retain an accidental older-runtime fallback. Provider or
platform incompatibilities discovered during the upgrade are either corrected
within this bounded slice or recorded as explicit blockers; they are not hidden
behind an untested compatibility claim.

**Exit proof:** build and install the package and optional connector surface in
a clean Python 3.13 environment; run the full lint, test, branch-coverage, and
focused mutation gates at the 85% coverage and 80% mutation floors; exercise
database creation plus migration/restart; and complete representative local
CLI, networkless worker/provider gateway, and rebuilt remote-appliance smokes
from digest-pinned Python 3.13 images. Prove the package metadata rejects Python
3.12, then record the exact interpreter, lock, image, and platform identities
that M21 will treat as baseline facts.

## Housekeeping track: GitHub CI gate hardening

**Status: planned after M20.5 and before M21; not a product milestone**

A local peer-repository sweep found a useful progression rather than one gate
to copy wholesale. Five Gates uses commit-pinned actions, read-only authority,
and bounded jobs. Imitation Krab adds minimum-and-newest Python jobs, a clean
wheel smoke, and one always-reporting required-check aggregator. Whodunnit adds
a pinned runner, pull-request-aware cancellation, workflow-policy tests,
package isolation, mutation and planted-fault lanes, and a stable aggregate
check. Panopticon additionally audits workflows with actionlint and zizmor and
separates expensive or hostile integration and security work from the ordinary
merge gate. Fire Sprite and OCRDb demonstrate the smaller baseline but do not
carry enough policy for MGB's authority surface.

Apply the proportionate common pattern to MGB after Python 3.13 becomes the
declared floor:

- keep workflow and third-party actions pinned to immutable commits, pin the
  runner image, set explicit least-privilege permissions, and disable persisted
  checkout credentials;
- cancel superseded pull-request runs without cancelling evidence for pushes
  already admitted to `main`;
- run the deterministic gate on Python 3.13 and the newest supported stable
  Python, with branch-aware coverage measured once rather than accidentally
  weakened across partial matrix jobs;
- build the wheel, install it without source-tree or dependency leakage in a
  clean environment, and smoke every shipped console entry point that does not
  require external credentials or infrastructure;
- make one stable, always-reporting aggregate context fail when any required
  lane fails, is cancelled, or is unexpectedly skipped, so matrix reshaping
  does not silently change branch protection;
- lint and security-audit the workflow definitions and pin their intended
  invariants in tests, including triggers, timeouts, permissions, action pins,
  checkout credentials, required dependencies, and the aggregate job; and
- document and verify the matching GitHub ruleset or branch-protection policy,
  including the exact required context and the chosen strictness, app binding,
  review, and administrator-bypass posture. Repository settings remain
  external facts and must not be overstated as source-tree guarantees.

Keep nondeterministic or high-cost evidence separate. Dependency audit and
CodeQL may receive bounded pull-request or scheduled lanes with explicit outage
behavior and least privilege. The multi-hour clean mutation campaign remains a
milestone/release gate, while focused mutation remains required for changed
authority seams. Real Docker, SSH, provider, and paid inference proofs remain
explicit live gates. Do not import Panopticon's `pull_request_target`, fork
label, scanner-baseline, or hostile-fixture machinery unless MGB later develops
that exact threat and contributor model.

**Exit proof:** deliberately fail each lint, test, coverage, supported-version,
wheel-install, entry-point, and workflow-policy lane and prove the one required
aggregate context cannot report success through failure, cancellation, or
skip. Prove pull-request supersession cancels only the older pull-request run,
the checkout has no persisted GitHub credential, Python 3.13 and the newest
supported stable Python both pass from the locked toolchain, actionlint and
zizmor pass, and the live repository policy requires the exact aggregate
context it documents. Record dependency/security lanes and their outage
semantics separately from that deterministic merge verdict.

## Milestone 21: project baseline drift awareness

**Status: planned repository-truth slice after M20 and before the project
workspace**

MGB may operate beside human developers and other automation that advance the
authoritative repository independently. Add a provider-neutral, read-only
baseline observer so MGB can detect and route those changes without silently
pulling code into a running workspace. This milestone does not expand M18-M20;
it consumes their exact base, environment, plan, and invalidation facts before
the human workspace depends on them.

Track three identities independently:

- the latest authoritative remote head and tree;
- the project baseline MGB has admitted; and
- the exact base, dependency resolution, toolchain, and image pinned to each
  execution.

Classify each observation as `in_sync`, `remote_ahead`, `local_ahead`,
`diverged`, `rewritten`, or `unknown`. A changed remote creates an append-only
drift event with old and new identities, bounded path/diff metadata, manifest
and lockfile changes, declared and resolved dependency-version changes, and
toolchain or image changes. Remote content remains untrusted at ingestion: do
not execute hooks, package-manager scripts, or changed code merely to describe
the delta.

Reactions depend on execution state:

- work not yet started uses the latest accepted baseline and context;
- an approved plan whose pinned baseline changes becomes visibly stale and
  cannot authorize a producer until replanned or explicitly ruled upon;
- in-flight work keeps its immutable workspace and receives a durable,
  exact-revision drift notice that requires acknowledgement;
- review or landing readiness is invalidated and follows the accepted
  refold/fresh-evidence path; and
- closed work retains the observation for audit and future planning without
  being reopened automatically.

A coordinator or maintainer records `unaffected`,
`context_refresh_required`, `candidate_refresh_required`, `stop`, or
`owner_ruling_required`. MGB may mechanically identify changed paths,
manifests, locks, and versions; it may not decide that a breaking or semantic
change is harmless. A repository title, release note, or commit message is
evidence to inspect, not authority.

Keep machine-managed project facts separate from authored documentation.
Observed baseline, lockfile digest, resolved versions, and image digest may
advance after bounded validation. Project context or repository documentation
receives a proposed amendment with exact provenance; acceptance creates a new
context revision and visibly stales dependent work. An execution always
reports what its environment actually contained, so a repository that now
declares library v2 cannot make an in-flight v1 container appear current.

Expose observation through narrow capabilities such as
`repository.refs.observe@1` and `repository.delta.describe@1`, not raw forge or
Git commands. Credentials remain in the controller/sidecar boundary. The
feature never auto-pulls, rebases, edits documentation, changes an agent's
workspace, or grants provider authority.

**Exit proof:** exercise remote advance before dispatch, after plan approval,
during execution, and before landing; divergence and history rewrite; a
human-landed breaking dependency update; declared-versus-resolved version
mismatch; durable notification and acknowledgement; accepted and rejected
context amendments; and unavailable observation without guessed fallback.
The approved-plan, control-room read projection, review, and landing records
must all agree on the exact stale or current baseline identity.

## Collaborative project workspace program

**Status: planned as three separately gated milestones after M21**

Turn the completed M4 control room and the run-scoped worker gateway into two
purpose-built views of one durable project. A human developer should be able to
follow work visually and take authorized action without entering an agent
container; an agent should be able to inspect and advance the same project
through narrow typed capabilities without receiving a human session, reusable
credential, or generic control-plane API.

This program does not create a second workflow engine, ledger, or chat store.
The browser, CLI, and agent gateway use the same service operations, optimistic
versions, project/work-item/thread identities, candidates, gates, rulings, and
audit events. Krab remains the private message carrier, and MGB continues to
retain only bounded interaction metadata rather than message bodies or
transcripts.

## Milestone 22: read-only project workspace and process map

**Status: planned read surface after M21**

- Add a project switcher and one project home that presents the charter and
  context revision, admitted work queue, assignments, active seats, runs,
  candidates, gates, provider effects, closeout obligations, and attention
  items from one coherent read snapshot.
- Give each work item a visual process map derived from its pinned workflow
  policy: current stage, completed stages, active role/seat, readiness
  disposition, plan revision and approval, pending human action,
  correction-loop count, validation and review gates, maintainer approval,
  landing readiness, and open closeout obligations. The renderer may display
  only declared topology; it never invents transitions or turns a portable
  policy into an arbitrary graph language.
- Present the append-only audit trail as a linked event timeline with exact
  actor, role, run, attempt, candidate, evidence digest, transition, and time
  provenance. Visible untrusted titles and labels remain escaped. Private
  prompts, responses, work-log bodies, handoffs, provider payloads, credential
  references, and transcripts remain excluded.
- Preserve the existing redacted fleet overview as the fast operational view.
  The project workspace is an authorized detail surface, not a reason to make
  the global control-room projection less conservative.
- Start with accessible server-rendered HTML and local CSS on the loopback-only
  control room. Keyboard navigation, semantic status text, usable contrast,
  narrow-screen layout, and a clear manual refresh path are acceptance
  requirements. Automatic refresh or streaming is a later security-reviewed
  enhancement, not a prerequisite for the first slice.

**Exit proof:** a human can open one project and accurately identify
what is running, who or what owns it, what has already happened, why it is
blocked, and the single next authorized action. Restarting the web process
reconstructs the same view solely from durable state. Cross-project records,
private content, and stale terminal history outside the declared bound do not
leak into it.

## Milestone 23: human developer action surface

**Status: planned action surface after M22**

- Bind every browser session to one active MGB user and its authorized project
  role/Krab identity. Per-process access and CSRF capabilities remain necessary
  transport controls; they do not substitute for durable human authority.
- Expose the existing versioned operations needed for ordinary development:
  select work for readiness review, return actionable refinement needs, approve
  or request changes on an exact plan, start or cancel approved work,
  claim/reassign an assignment, retry an eligible run, answer a
  question/approval/choice, reconcile uncertain work, inspect a candidate,
  record a review verdict, request changes, return the exact work to its
  authorized developer seat, record maintainer approval, and close the work
  item when its obligations permit it.
- Make every action preview its target, expected version, authority, effect,
  and likely next state. A stale page, inactive user, wrong project, wrong
  role, wrong candidate head, or already-consumed action fails closed and
  returns the refreshed durable state rather than guessing.
- Show suggested local Git commands and a proposed pull-request title/body when
  the accepted workflow reaches manual landing. The workspace does not gain
  forge credentials or silently push, open, approve, or merge a change.
- Keep administrative configuration and ordinary developer work visually
  distinct. Rare authority changes remain deliberate operator actions rather
  than convenient buttons beside routine review and correction controls.

**Exit proof:** two separately authorized humans cannot answer, approve,
cancel, or review on one another's behalf. A maintainer can request changes,
the same authorized developer role receives the durable correction round, and
no browser action bypasses the existing service/storage authority checks.

## Milestone 24: agent parity and shared-project dogfood

**Status: planned shared-surface proof after M23**

- Publish a bounded project-workspace capability map for agents using the
  existing self-describing gateway. It composes narrow operations such as
  project/run description, work listing and claim, work-log append/checkpoint,
  interaction open/poll, handoff, result/candidate submission, and the exact
  review or correction operations authorized for that role. There is no
  generic database, HTTP, shell, or workflow-transition escape hatch.
- Define a parity matrix that names which durable facts and actions are human
  only, agent only, shared, or deliberately redacted. Both surfaces must refer
  to the same IDs and versions; presentation differences cannot create a
  second meaning for project, work item, assignment, candidate, gate, or
  completion.
- Dogfood one complete correction loop on an owned project: a human or
  authorized agent selects the work; the planning role records readiness and a
  plan; a human approves its exact revision; a developer agent claims the
  authorized implementation and records progress; the agent asks a durable
  question; the human answers; the agent submits a candidate; an independent
  reviewer requests changes; the original developer seat resumes; fresh exact-
  head evidence passes; and a maintainer approves closeout. The project
  workspace must visibly follow every transition without reading a transcript
  or polling private agent state.
- Repeat the proof across an orchestrator restart and with one intentionally
  stale browser action. Cross-project access, wrong-role agent operations,
  stale versions, duplicate submissions, and replayed human actions must fail
  closed while the shared timeline remains coherent.

**Exit proof:** a human developer and at least two independently authorized
agent roles collaborate on the same durable project from their respective
surfaces, approve an exact implementation plan, complete a code
changes-requested loop, and produce one truthful visual audit chain from work
selection through maintainer disposition. Usability testing confirms that a
developer unfamiliar with the implementation can find the current stage,
owner, blocker, approved plan, evidence, and next action without consulting the
database or CLI help.

Defer native desktop/mobile clients, a separate TUI, customizable dashboards,
arbitrary workflow drawing, provider-specific panels, transcript search, and
plugin-supplied browser code until this shared-project proof is complete.

## Milestone 25+: provider breadth by demonstrated need

**Status: candidates, not commitments**

The live test estate now contains synchronized copies of this repository on
GitHub, GitLab.com, Bitbucket Cloud, and Azure DevOps Repos. That covers the
four major cloud forge families and gives later adapters one owned repository
and one plausible candidate history on each service without committing MGB to
implement all four at once. Self-hosted GitLab, Gitea/Forgejo, and other forges
remain separate conformance targets, not assumed equivalents of their cloud
namesakes.

- M15 and its audit/dogfood gate are complete, so the Jira write surface is now
  eligible when a real workflow needs it. Start from the smallest demonstrated
  provider-neutral operations beyond the existing `done` transition—such as a
  bounded comment or additional lifecycle state—and give each operation its
  own explicit effect binding. Assignment or field edits require a concrete
  use case; agents never receive arbitrary Jira update, transition, or REST
  authority.
- Add legacy self-hosted Jira as a distinct conformance target. The known work
  deployment is older Jira Server, predates PAT support, and exposes REST v2
  through Basic username/password authentication. Do not reinterpret the Jira
  Cloud v3 adapter by changing its base URL: bind the exact Jira product,
  version, context path, API version, authentication mode, project, and
  normalized capabilities to a separate inspected deployment.
- Track Jira Data Center as a third Jira-family target, separate from both
  Cloud and legacy Server. The owner has no authorized Data Center fixture, so
  it remains documentation/research-only until a user or contributor supplies
  a reproducible version-pinned environment. MGB makes no Data Center
  compatibility claim from API documentation or shared Jira ancestry alone.
- GitLab is the first second-forge candidate because its cloud mirror is now
  available. It must pass the capability conformance suite and expose only the
  operations it truthfully supports; GitHub mechanics are not copied by
  assumption.
- Bitbucket Cloud and Azure DevOps Repos are also available as live targets.
  Their adapters, raw Git actuators, additional work systems, interaction
  carriers, hosted agents, local agents, and inference providers remain
  independent additions selected by real use cases.
- Provider breadth does not weaken the rule that no binding means no
  capability. MGB never guesses a controller or exposes a provider-native
  escape hatch to an agent.

### Eventual work-system conformance targets

Work-provider breadth is selected by semantic coverage rather than vendor
count. Repository presence alone does not prove the corresponding work
system: GitLab Issues and Azure Boards remain distinct adapters and live
conformance targets even though MGB already has owned GitLab and Azure DevOps
repositories.

Treat the three Jira families explicitly:

| Target | Evidence status | Initial authentication boundary |
| --- | --- | --- |
| Jira Cloud | Implemented and live-proven | Account plus API token against the pinned Cloud REST v3 surface |
| Legacy Jira Server | Known older-enterprise target; version-matched fixture still required | Basic username/password against the exact REST v2 deployment |
| Jira Data Center | Watch/contributor target; no owner-accessible fixture | Whatever PAT, OAuth, or Basic mode the exact inspected version truthfully supports |

The legacy Jira Server target keeps its username and password only in the
credential-owning provider process. Basic authentication is sent only over
verified HTTPS; an internal CA must be explicitly pinned rather than bypassing
certificate validation. Its credential-scope fingerprint includes the exact
host and context path, reported product/version, authentication mode, account,
secret digest, project mapping, state mapping, and CA identity. Data Center
uses a separate inspected deployment and credential binding even when a
particular endpoint resembles Server or Cloud. There is no silent fallback
between authentication modes and no Jira credential reaches MGB core or a
worker.

Before implementation, obtain an authorized reproducible fixture or bounded
captured contract for the actual legacy version. Prove REST v2 pagination,
field and transition differences, permission-limited service-account behavior,
CAPTCHA/authentication denial, lost-response reconciliation, non-root context
paths, and version-unavailable failure without probing a production work system
outside its owner's approval.

The eventual candidate order is:

1. **Legacy Jira Server, Azure Boards, and GitLab Issues.** Jira Server is the
   first known older-enterprise compatibility target, but implementation waits
   for an authorized version-matched fixture. Investigate Azure Boards and
   GitLab Issues in parallel only when their owned cloud projects supply the
   demonstrated need. Azure's configurable work-item processes are a
   particularly useful test that MGB's normalized work surface does not assume
   Jira fields or GitHub issue states. Jira Data Center remains adjacent
   research, not an implementation candidate, until a reproducible fixture is
   available.
2. **Linear and YouTrack.** These are the leading additional engineering-native
   commercial candidates. Linear represents a modern cloud and GraphQL
   surface; YouTrack represents a mature REST surface available in both cloud
   and self-hosted deployments. Neither is scheduled until the operator has
   investigated account, licensing, and least-privilege test-fixture options.
3. **Plane.** Treat Plane as the first modern open-source standalone tracker
   candidate, subject to confirming API-version stability and a reproducible
   disposable cloud or self-hosted fixture.
4. **Gitea and Forgejo.** Use one or both as self-hosted forge-plus-issues
   conformance targets. Shared ancestry is not evidence of interchangeable
   behavior; each implementation must pass the same contract before MGB claims
   support.
5. **OpenProject and Redmine.** Retain these as established open-source and
   legacy compatibility candidates. Begin with captured contract fixtures;
   promote either to the continuous live matrix only when a real deployment or
   user need justifies its operating cost.

Shortcut remains on the watch list while its current API generation is alpha.
Bitbucket's built-in issue tracker is lower priority than Jira-backed Bitbucket
workflows because it is unavailable in some current workspace models. Asana,
monday.com, and ClickUp are large general work-management systems whose
arbitrary board and field models require an explicit configurable mapping
contract before they can truthfully implement MGB's work surface. ServiceNow
incidents, problems, and changes belong to a later service-management domain,
not a Jira-shaped adapter. Bugzilla, Mantis, Taiga, Trac, and similar systems
remain demand-driven or community-provider candidates.

Before any candidate becomes a milestone, its investigation must record:

- whether the test targets cloud, self-hosted, or both, and how a disposable
  fixture can be reproduced;
- stable API and pagination contracts, versioning policy, rate limits, and
  least-privilege credential scopes;
- an exact project boundary and bounded mappings for `work.list`, `work.get`,
  and only the semantic state effects the provider can honestly support;
- provider-private treatment of query languages, custom-field identifiers,
  workflow/status identifiers, credentials, and raw response bodies;
- idempotency and lost-response reconciliation for every effect; and
- the maintenance cost of deterministic fixtures, optional live smoke tests,
  and a continuously operated live conformance target.

An initial operator-accessible eventual matrix may therefore cover Jira Cloud,
one exact legacy Jira Server version, GitHub Issues, GitLab Issues, Azure
Boards, Linear, YouTrack, Plane, and one Gitea/Forgejo deployment. Jira Data
Center joins only when a reproducible authorized fixture exists. This is a
research backlog, not an instruction to implement every target or a condition
on M19 through M24.

## Optional provider-auth track: Anthropic Console OAuth connector

**Status: designed but unscheduled; eligible after M18 exits and non-blocking
for M19-M24**

This track is intentionally outside the numbered milestone sequence. It may be
promoted into M25+ when a demonstrated inference-provider need justifies it, or
run earlier as explicitly approved parallel work after M18. Pulling it forward
never silently displaces an existing core milestone.

> **DESIGN ONLY — NOT IMPLEMENTED:** No Anthropic connector module, CLI,
> private configuration, example, or live proof exists yet. Claude Code
> currently runs only through the API-key reference connector.

Verified 2026-10-17: Anthropic publishes no equivalent of OpenAI's Sign in
with ChatGPT. Its Claude Code terms forbid third-party applications from
offering claude.ai login, routing requests through Free, Pro, or Max plan
credentials, or intermediating session tokens. Anthropic also publishes no
supported third-party route for presenting those subscription tokens outside
Claude Code. The M7D connector shape, which re-originates the HTTPS request
from its own process and holds the token in a connector-private store, is
exactly that prohibited pattern for a subscription token. MGB therefore
builds no subscription pass-through for Anthropic and never imitates Claude
Code's identity headers to obtain one. The supported analog is a Claude
Console OAuth profile: the ChatGPT connector's operator experience (sign in,
no static secret, short-lived refreshable token, revocation, non-secret scope
fingerprint) with API-rate billing to the Console organization, the same
economics as the existing API-key route.

**Subscription-auth watch:** revisit this boundary only when Anthropic
publishes a supported third-party flow for Claude subscription credentials.
That event triggers a fresh design and legal review; it does not automatically
reorder this roadmap. Any resulting adapter must preserve connector-owned
credentials and the existing worker-network isolation.

- Delegate sign-in to Anthropic's own `ant auth login`, passing
  `--no-browser` and `--workspace-id` through. Anthropic currently publishes
  no third-party OAuth client-registration flow, so the connector implements
  no authorization, token, or refresh exchange of its own. It runs the CLI with
  `ANTHROPIC_CONFIG_DIR` pointed at a connector-private directory and the
  fixed profile name `mgb`, and never reads `~/.config/anthropic`,
  `~/.claude`, or any other installation's credentials.
- Obtain the bearer token per invocation from
  `ant auth print-credentials --profile mgb --access-token`, which
  refreshes the roughly ten-minute token itself. The connector holds the
  token only for the duration of one invocation, serializes CLI calls
  under one lock, and never caches, logs, or returns it.
- Derive the credential-scope fingerprint from non-secret profile metadata
  read through `ant profile get --profile mgb --format json`: the SHA-256
  of canonical JSON `{"base_url", "organization_id", "workspace_id"}`. A
  profile whose authentication type is not `user_oauth`, whose base URL is
  not `https://api.anthropic.com`, or which lacks either ID fails closed.
- Send `Authorization: Bearer`, `anthropic-version: 2023-06-01`, and the
  profile's `anthropic-workspace-id`, and merge `oauth-2025-04-20` into
  the worker-forwarded `anthropic-beta` list by flag name, as the official
  SDK does. The connector sends neither `x-api-key` nor any Claude Code
  identity header; its user agent names this connector.
- Accept only the pinned Claude Code request shape before HTTPS dispatch,
  mirroring the OpenAI allowlist. A 2026-10-17 capture of
  `claude --print --bare` 2.1.302 sends `POST /v1/messages?beta=true`
  with exactly `messages`, `system`, `max_tokens`, `stream`, `tools`,
  `metadata`, `thinking`, `context_management`, and `output_config` (plus
  `model`, which the worker bridge removes); declares only the local
  `Bash`, `Edit`, and `Read` tools with `name`, `description`, and
  `input_schema`; and requests the betas `claude-code-20250219`,
  `context-1m-2025-08-07`, `interleaved-thinking-2025-05-14`,
  `thinking-token-count-2026-05-13`, `context-management-2025-06-27`,
  `prompt-caching-scope-2026-01-05`, `per-turn-control-2026-07-01`, and
  `effort-2025-11-24`. The capture is repeated against the image-pinned
  CLI before the allowlist is frozen, and each route pins its allowed
  beta set. Content is limited to `text`, `tool_use`, text-only
  `tool_result`, `thinking`, and `redacted_thinking` blocks with optional
  `cache_control`; `tool_choice` may name only declared tools; `metadata`
  is exactly `{"user_id": <string>}`; and the trailing `system`-role
  message carrying only `output_config.effort` is accepted solely when
  `per-turn-control-2026-07-01` is forwarded. Any other top-level field,
  beta flag, tool `type` (server, built-in, or MCP tools), `image`,
  `document`, or hosted-tool block fails closed.
- Replace the worker-selected model with the grant's pinned model, require
  `stream: true`, and clamp `max_tokens` (Claude Code asks for 64,000) to
  the v2 budget's `max_output_tokens`.
- Normalize Messages usage for M8A: `input_tokens` plus
  `cache_creation_input_tokens` from `message_start` become
  `input_tokens`, `cache_read_input_tokens` becomes `cached_input_tokens`,
  the final `message_delta` count becomes `output_tokens`, and reported
  thinking tokens become `reasoning_output_tokens`. A completed stream
  missing either usage object fails closed; cache-write premiums stay an
  estimate.
- Preserve Anthropic's machine-readable error type (`authentication_error`,
  `rate_limit_error`, `overloaded_error`, and so on) and HTTP status as
  bounded failure metadata so M8B can classify quota and overload
  responses. A truncated stream, non-SSE success body, or any
  post-dispatch loss is ambiguous and is never replayed.

If scheduled, this track lands as three internal checkpoints with M7D's
RED-first gates, the normal quality gate at each checkpoint, and the clean
mutation gate at the completed boundary:

1. **Anthropic.1 — profile ownership and operator surface:** add
   `src/magic_glass_box/anthropic_console.py` with an `AntCLI` protocol,
   `AntProcessCLI`, `AnthropicProfile`, `AnthropicConnectorRoute` (with an
   explicit `betas` list), and `AnthropicConnectorConfig`; add
   `src/magic_glass_box/anthropic_console_cli.py` with `login`, `status`,
   `models`, and `serve`; register the
   `magic-glass-box-anthropic-connector` entry point and
   `scripts/anthropic_console_connector.py`; and move the framed
   request/response helpers from the OpenAI CLI into `sidecar.py` so both
   connectors share one carrier. `AntProcessCLI` runs `ant` with only
   `PATH`, `HOME`, and `ANTHROPIC_CONFIG_DIR` in its environment, a
   30-second timeout, and a 64 KiB output ceiling; the profile directory
   must be an operator-owned mode-`0700` directory that is not a symlink.
   Tests in `tests/test_anthropic_console.py` and
   `tests/test_anthropic_console_cli.py` inject a fake CLI and prove that
   `status` never prints a token, that a scrubbed environment and explicit
   profile reach the CLI, that non-`user_oauth` and non-default base URL
   profiles are refused, and that the fingerprint is stable. No Python
   dependency is added.
2. **Anthropic.2 — bounded Messages transport:** add `AnthropicMessagesClient`
   over the existing `BoundedHTTPSClient` and `AnthropicConsoleConnector`,
   whose authority check mirrors `OpenAIChatGPTConnector` with
   `provider == "anthropic"` and `protocol == "anthropic-messages"`.
   Tests replay the captured request through the allowlist, assert the
   merged beta and bearer headers, reject every disallowed field and tool
   type before HTTP, classify terminal, error, and truncated streams, and
   fail closed on missing usage. The deterministic runtime proof
   additionally records the tool names Claude Code declares and asserts
   `Bash`, `Edit`, and `Read`, so a CLI bump that adds hosted tools fails
   the gate. The reference connector and `ClaudeCodeRuntimeAdapter` are
   unchanged: `scripts/reference_inference_connector.py` resolves its
   credential once at startup and `provider.py` lets static headers
   override forwarded ones, so neither can carry a rotating bearer token
   with a merged beta list.
3. **Anthropic.3 — bounded live proof:** add
   `scripts/check_live_anthropic_console.py` and
   `tests/test_live_anthropic_console.py` modeled on the OpenAI proof:
   `--i-understand-this-bills-the-console-org` is required, one attempt,
   no replay, `--max-invocations 6`, a 300-second ceiling, v2 budgets with
   a $1 per-call maximum and a $5 run/project/grant ceiling at rates
   pinned to the most expensive allowed model's list price, networkless
   worker and gate containers, the credential-leak audit on success and
   failure, and a recorded `ant --version`. Add
   `examples/inference-connector-anthropic.json` and
   `examples/inference-grant-anthropic.json`, and document the operator
   flow in [inference-connectors.md](inference-connectors.md).

**Exit proof:** a deterministic fake `ant` and SSE fixture complete one
authorized `anthropic-messages` invocation through the new connector while
wrong provider, protocol, scope, model, beta, tool type, and limit tuples
fail before HTTPS. One explicitly opted-in Claude Code run then completes a
disposable task billed to the operator's Console workspace; the token
exists only inside the connector process and Anthropic's own profile
directory, never in the worker container, MGB state or SQLite, retained
results, runtime output, or logs. The proof reports reconciled usage under
the pinned ceiling and stops at an issued landing plan. Subscription
authentication is not inferred from this proof. A Workload Identity
Federation profile for a daemonized connector is a later option that reuses
the same module. See Anthropic's
[CLI authentication](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/authentication)
and
[Claude Code legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)
pages.

## Horizon: The Furies

**Status: quarantined concept; not scheduled**

The Furies does not enter the numbered roadmap merely because its design notes
exist. Reconsider it only after M19's execution substrate, M24's shared-project
dogfood, the capability-provider boundaries, and the reusable review templates
have all produced operating evidence. The first eligible slice is a reviewed
safety case, kill switch, and local containment harness with no live-target
agent—not an adversarial fleet. The complete boundary and deletion rule remain
in [the-furies.md](the-furies.md).

## Continuous gates

Every milestone retains the existing RED-first workflow, happy-path and
sad-path coverage, at least 85% aggregate coverage with branch measurement,
and at least an 80% mutation kill rate. Security-sensitive boundaries also
require a live integration test against the real local dependency where
practical.
