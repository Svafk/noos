# Prior-art matrix

Status: research note, 2026-12-05. It records what nineteen existing works say
about the clauses of the PAS migration contract, read from primary sources.
It informs decision K1 (write a new specification, or profile an existing
one). It makes no claim that anything in PAS is new; it reports only what the
texts listed below contain.

## Method

- Every source was fetched on the date in the "Accessed" column (2026-12-04
  or 2026-12-05) and read from the primary text,
  not from summaries. "Full text" means every line of the listed files was
  read. Anything not read is listed under "Not read" for that work.
- The clause values were assigned strictly:
  - **defines**: a concrete or normative mechanism is written down.
  - **partial**: the topic is touched, but informally, incompletely, or for a
    neighbouring case (for example restart of the same owner instead of a
    handover).
  - **out of scope**: the text says explicitly that it does not cover it.
  - **silent**: the text does not address it.
- Where two values were plausible the weaker one was chosen. The per-work
  notes say where that happened.
- Quotations were checked as exact substrings of the fetched text.
- A value describes the text, not an implementation. Only two works were
  found with a running implementation that moves an agent (RIPA/Enoch) or
  replays its effects (agent-os); none of the evidence was reproduced here.

The eight clauses:

| # | Clause | Question asked of each work |
| --- | --- | --- |
| 1 | Quiescence | At what quiet point, under which preconditions, may state be captured and handed over? |
| 2 | Lease, epoch, fencing | How is a single owner guaranteed across the handover, and how is a stale owner rejected? |
| 3 | Fork | What identity and authority does a copy get? Are two live copies under one identity prevented? |
| 4 | Authority re-binding | How are credentials, grants and tool bindings re-established at the destination, and who may authorise a move? |
| 5 | Pending effects | What happens to an effect that was intended but has no recorded result at handover? |
| 6 | Capability negotiation | Does the destination declare what it can do, and is that checked before or at handover? |
| 7 | Wire format | Is there a normative serialisation of the state being moved, with defined inner fields? |
| 8 | Conformance | Is there a test suite, test vectors, levels, or an independent implementation? |

## Matrix

Each cell gives the value and the place in the source that supports it.

| Work | 1 Quiescence | 2 Lease / epoch / fencing | 3 Fork | 4 Authority re-binding | 5 Pending effects | 6 Capability negotiation | 7 Wire format | 8 Conformance |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RIPA / Enoch | partial ([§4 step 1][ripa]) | partial ([§5.2][ripa]) | partial ([Table 1, §7.2][ripa]) | partial ([§3.2, §4 steps 2 and 4][ripa]) | partial ([§3.3, §4 step 6][ripa]) | partial ([§3.1, §4 step 3][ripa]) | partial ([§3.2, §5.1][ripa]) | partial ([§5.2, §9][ripa]) |
| Code Is the Body (RIPA's predecessor) | silent ([whole text][body]) | silent ([whole text][body]) | defines ([§2, §3.3, §3.5][body]) | partial ([§2 principle 6][body]) | silent ([whole text][body]) | silent ([whole text][body]) | partial ([§3.1][body]) | partial ([§5][body]) |
| Continuity Kernel | partial ([§4.2 Table 5, App. C.1][ck]) | defines ([§4.2, App. C][ck]) | partial ([§4.1, App. B.1][ck]) | partial ([§4.3, App. C.2][ck]) | partial ([§3.4, §3.5][ck]) | silent ([whole text][ck]) | partial ([App. A.2, B.1, D.1][ck]) | partial ([App. A.3, §7][ck]) |
| Autonomous Agent Interchange Format | partial ([§Q step 1][aaif-spec]) | silent ([all files][aaif-repo]) | silent ([§P][aaif-spec]) | partial ([`provenance.migration_token`][aaif-state], [§P][aaif-spec]) | partial ([`pending_tool_calls`][aaif-state], [§Q step 6][aaif-spec]) | partial ([§R, §U][aaif-spec]) | defines ([schema][aaif-state], [§S, §T][aaif-spec]) | partial ([CONFORMANCE.md][aaif-conf]) |
| agent-os (smartcomputer-ai) | partial ([04 §3.7][aos-04]) | partial ([06 §2.1, §8][aos-06]) | partial ([01][aos-01], [02][aos-02]) | partial ([03 §8, §12][aos-03]) | defines, for restart of the same owner ([05 §5.5–5.9, §6, §9][aos-05]) | partial ([03 §4, §6][aos-03]) | partial ([03 §1, §3, §10–11][aos-03]) | partial ([test vectors][aos-vec], [04 §11][aos-04]) |
| A2A 1.0.0 | silent ([whole text][a2a]) | silent ([whole text][a2a]) | silent ([whole text][a2a]) | silent ([§7.6][a2a]) | partial ([§3.3.1][a2a]) | partial ([§3.3.4, §8][a2a]) | partial ([§1.4, §5.5, §8.4][a2a]) | partial ([§12.8][a2a]) |
| MCP Tasks extension | silent ([whole text][mcp-tasks]) | silent ([whole text][mcp-tasks]) | silent ([whole text][mcp-tasks]) | silent ([Security][mcp-tasks]) | partial ([Tasks, TTL, input requests][mcp-tasks]) | partial ([Capability Negotiation][mcp-tasks]) | partial ([Tasks][mcp-tasks]) | partial ([README][mcp-repo]) |
| Signed Handoff Context | silent ([whole text][shc]) | partial ([§5.2, §5.3][shc]) | partial ([§5.6][shc]) | out of scope ([§1.2, §5.7][shc]) | partial ([§5.3, §5.4][shc]) | silent ([whole text][shc]) | partial ([§2, §3, §10][shc]) | silent ([whole text][shc]) |
| PAMSPEC | partial ([§12, §18.11][pam]) | partial ([§8.4, §12][pam]) | silent ([whole text][pam]) | partial ([§15.4][pam]) | partial ([§8.2, §12][pam]) | out of scope ([§1.2][pam]) | out of scope ([§8, §13][pam]) | partial ([§18][pam]) |
| Letta Agent File (.af) | silent ([README][af]) | silent ([README][af]) | silent ([README][af]) | partial ([README, FAQ][af]) | silent ([README][af]) | silent ([README][af]) | partial ([README][af]) | silent ([README][af]) |
| OpenCheckpoint v0.1 | partial ([spec §2, §9.1][oc-spec]) | silent ([spec §10.3][oc-spec]) | defines ([spec §9.3][oc-spec]) | out of scope ([RFC 0001 Requirements][oc-rfc], [spec §1.2][oc-spec]) | defines ([spec §6.6, §10.3, §10.7][oc-spec]) | partial ([spec §6.8, §10.7][oc-spec]) | defines ([spec §3, §6][oc-spec]) | defines, for validators ([conformance suite][oc-conf]) |
| Oracle Open Agent Specification 26.3.1 | silent ([spec][oas]) | silent ([spec][oas]) | silent ([spec][oas]) | partial ([Sensitive fields, Authentication][oas]) | silent ([Retry Policy][oas]) | partial ([Versioning][oas]) | partial ([spec][oas]) | silent ([spec][oas], [changelog][oas-log]) |
| Agent Session Protocol | silent ([all files][asp]) | partial ([contract schema][asp-ts]) | partial ([overview][asp-over]) | partial ([usl-convert README][usl-conv]) | partial ([contract schema][asp-ts]) | partial ([fidelity][asp-fid]) | defines ([contract schema][asp-ts], [bundle][usl-conv]) | partial ([usl-convert README][usl-conv]) |
| Agent Client Protocol, session lifecycle | partial ([v2 session setup][acp-v2]) | partial ([v2 session setup][acp-v2]) | partial ([session fork RFD][acp-fork]) | partial ([v2 session setup][acp-v2]) | partial ([v2 session setup][acp-v2]) | partial ([v2 session setup][acp-v2]) | partial ([v2 session setup][acp-v2]) | silent ([pages read][acp-v2]) |
| Security Principal and Verifier Binding | silent ([whole text][bu]) | partial ([§8.1.3][bu]) | partial ([§8, §8.1.1][bu]) | partial ([§8.1.2, §8.2][bu]) | partial ([§8.2, §26][bu]) | silent ([whole text][bu]) | out of scope ([§2, §6][bu]) | partial ([§9, §26][bu]) |
| Exercise and Completeness Evidence | silent ([whole text][he]) | silent ([whole text][he]) | silent ([whole text][he]) | silent ([whole text][he]) | silent ([whole text][he]) | silent ([whole text][he]) | out of scope ([abstract, §11][he]) | partial ([§5–§9, App. A][he]) |
| Preserving Evaluation State | silent ([whole text][konda]) | silent ([whole text][konda]) | silent ([whole text][konda]) | partial ([§8][konda]) | partial ([§4.1, §8][konda]) | silent ([§4.2][konda]) | out of scope ([§1][konda]) | partial ([§7.1][konda]) |
| Independent Determinability of Agent Actions | silent ([whole text][wad]) | silent ([whole text][wad]) | silent ([whole text][wad]) | partial ([DET-4][wad]) | partial ([DET-1][wad]) | silent ([whole text][wad]) | out of scope ([abstract][wad]) | silent ([whole text][wad]) |
| MIOS | unreadable | unreadable | unreadable | unreadable | unreadable | unreadable | unreadable | unreadable |

Counts over the eighteen works that were read:

| Clause | defines | partial | out of scope | silent |
| --- | --- | --- | --- | --- |
| 1 Quiescence | 0 | 7 | 0 | 11 |
| 2 Lease / epoch / fencing | 1 | 7 | 0 | 10 |
| 3 Fork | 2 | 7 | 0 | 9 |
| 4 Authority re-binding | 0 | 13 | 2 | 3 |
| 5 Pending effects | 2 | 12 | 0 | 4 |
| 6 Capability negotiation | 0 | 9 | 1 | 8 |
| 7 Wire format | 3 | 10 | 5 | 0 |
| 8 Conformance | 1 | 12 | 0 | 5 |

## Reading depth and access

| Work | Kind and state | Read depth | Not read | Accessed |
| --- | --- | --- | --- | --- |
| RIPA / Enoch, [arXiv 2609.00546][ripa] v2, 19 Sep 2026 | arXiv preprint; implementation by the authors | Full text (HTML) | Source code | 2026-12-04 |
| Code Is the Body, [arXiv 2607.28691][body] v1, 30 Jul 2026 | arXiv preprint, same two authors as RIPA | Full text (HTML) | Source code | 2026-12-04 |
| Continuity Kernel, [arXiv 2608.11632][ck] v1, 12 Aug 2026 | arXiv preprint; bounded model, no kernel implementation | Full text (HTML) including appendices; several formulas were garbled by text conversion | Model artifact | 2026-12-04 |
| Autonomous Agent Interchange Format, [draft-schemacommons-aaif-00][aaif-draft] and [repository][aaif-repo], schema 3.4.0 | Individual Internet-Draft, Informational, expires 27 Dec 2026; no later revision listed | Full text: draft, SPECIFICATION, WHITEPAPER, CONFORMANCE, ADOPTERS, CHANGELOG, README, `agent-state.schema.json`, `platform-manifest.schema.json`, one example checkpoint | `agent.schema.json`, registries, test fixtures, tool code | 2026-12-04 |
| agent-os, [smartcomputer-ai/agent-os][aos-repo] | Project specification, "in active development" | Full text: README and `spec/01` to `spec/06`; `spec/test-vectors/canonical-cbor.json` | `spec/20-gc.md`, `spec/schemas/`, `spec/defs/`, licence files, source code | 2026-12-04 |
| A2A, [specification][a2a], latest released version 1.0.0 | Open protocol specification | Full text of the prose specification, sections 1 to 14 and appendices A and B | `a2a.proto` was searched for migrate, handoff, transfer, owner, lease, epoch, resume, checkpoint and idempotent (no match) but not read line by line; the field tables it generates are not in the prose file | 2026-12-04 |
| MCP Tasks extension, [specification 2026-07-28][mcp-tasks] | Official MCP extension, not part of the core protocol | Full text: specification, SEP-2663, SEP-1686, README | Schemas, TypeScript package | 2026-12-04 |
| Signed Handoff Context, [draft-srivastava-agentproto-handoff-context-02][shc], 15 Nov 2026 | Individual Internet-Draft, Informational, expires 19 May 2027 | Full text | Earlier revisions | 2026-12-04 |
| PAMSPEC, [draft-infantado-agent-memory-architecture-00][pam], 19 Jul 2026 | Individual Internet-Draft, Informational, expires 20 Jan 2027 | Full text | The JSON schemas and reference code it mentions (no URL in the draft) | 2026-12-04 |
| Letta Agent File, [repository][af] and [documentation][af-doc] | Vendor format, documented as legacy | Full text: README and documentation page | The Pydantic schema the README links to | 2026-12-04 |
| OpenCheckpoint, [RFC 0001][oc-rfc] and [spec v0.1][oc-spec], repository created 27 Oct 2026 | Draft RFC and draft specification | Full text: RFC 0001, spec v0.1, README, roadmap, governance, forking, security, validation and prior-art pages, conformance README and manifest | JSON Schema, fixture bodies, experiment write-ups | 2026-12-04 |
| Oracle Open Agent Specification [26.3.1][oas] | Vendor specification | Prose language specification read in full; the generated JSON schema section was searched by keyword, not read; changelog read in full | Generated schema, SDK code | 2026-12-04 |
| Agent Session Protocol, [specification repository][asp] and its storage implementation [universal-session-log][usl] | Draft, schema 1.0; one implementation by the same organisation | Full text: README, four specification pages, the TypeScript contract and materialiser, and three documents of the implementation | JSON Schema (not published yet), implementation source | 2026-12-05 |
| Agent Client Protocol, [session pages][acp-v2] | Protocol documentation; version 2 in preview, session fork an unstable proposal | Full text of the six session pages only (v1 and v2 session setup, subagents, three design proposals) | The rest of the protocol: initialisation, authentication, prompt turn, tool calls, schema | 2026-12-05 |
| Security Principal and Verifier Binding, [draft-bu-agentproto-security-principal-binding-09][bu], 17 Nov 2026 | Individual Internet-Draft, Informational, expires 21 May 2027 | Full text | Earlier revisions | 2026-12-05 |
| Exercise and Completeness Evidence for Agent Protocol Verifier Results, [draft-he-agentproto-verifier-evidence-03][he], 31 Oct 2026 | Individual Internet-Draft, Informational, expires 4 May 2027 | Full text | Earlier revisions | 2026-12-05 |
| Preserving Evaluation State in Agent Protocol Decisions, [draft-konda-agentproto-evaluation-state-03][konda], 26 Nov 2026 | Individual Internet-Draft, Informational, expires 30 May 2027 | Full text | Earlier revisions; the requirements draft it cites | 2026-12-05 |
| Independent Determinability of Agent Actions, [draft-wadkins-agentproto-action-determinability-00][wad], 10 Sep 2026 | Individual Internet-Draft, Informational, expires 14 Mar 2027 | Full text | Nothing | 2026-12-05 |
| MIOS | Unknown | **Unreadable**: no primary source matching the description we were given could be located | Everything | 2026-12-04 |

Version 26.3.1 of the Oracle specification is the current one; 26.1.2 is an
earlier release.

## Notes per work

### RIPA / Enoch

The closest work in intent: it separates identity, memory and body from the
replaceable reasoner, harness and host, states six continuity invariants, and
migrates in six phases (quiesce and fence, checkpoint, validate, bind,
rehydrate, verify and resume). Its authority invariant is scoped to
cooperating executions "Within the governed deployment boundary". The fencing
it implements is local: "This transfers a recorded authority boundary, not a
shared cross-host lock." A copy outside that boundary is excluded: a
"malicious copy with independently usable credentials is outside this
boundary", and enforcing authority against it "requires provider-side
fencing, credential revocation or an external authority service."

For effects it gives a three-way rule in prose (reconcile, replay
idempotently, or "fail closed"), with an idempotency key and a fencing epoch,
and no record format. The evaluation injected "no unfinished task or pending
external effect" and "does not test a crash during an external side effect."
It mentions a migration manifest with versions and hashes and defines no
fields, encoding or signature. The text names the Code Is the Body paper, not
the Continuity Kernel, as its closest precursor.

### Code Is the Body

Defines descent: a copy of the software body with a "distinct identity,
mission m, and version history", a fresh private-state boundary, and
credentials and memory that are never inherited. It contains no migration of
a running instance; none of quiescence, epoch, lease or idempotency occurs in
the text.

### Continuity Kernel

The most complete treatment of single-writer handover that was read: a typed
state machine (Prepare, Abort, Fence, Retarget, Activate) with a writer
epoch, a reserved successor epoch, a deliberate no-writer gap between Fence
and Activate, and a closed set of stale-result codes, checked in a bounded
model. Its limits matter for PAS: the handover is between writers of one
branch under one directory and one serialisation order (assumption A7), so it
does not cover two hosts that share no store; "polling alone cannot establish
writer isolation"; remote side effects "remain outside unless separately
mediated"; and it "abstracts concrete wire encodings and storage driver
APIs." There is no implementation of the kernel and no migrated agent.

### Autonomous Agent Interchange Format

Its `agent-state.schema.json` is a closed JSON Schema: the items of
`conversation[]`, `memory_snapshot[]`, `pending_tool_calls[]` and
`subagent_states[]` all have defined fields and reject unknown ones. The gaps
are narrower than "undefined": message `content` is a string only, tool
`arguments` and `variables` are open objects, and a pending call has no
idempotency key, effect class or receipt. For pending calls the rule is "On
restore, the runtime must either re-issue these calls or mark them as
timed-out", with no criterion for choosing.

The seven-step migration has no step for the source after transfer and no
acknowledgement from the receiver, so nothing says the source stops. The
`migration_token` is "signed, short-lived" (at most 15 minutes in the draft)
but has no stated format, audience or single-use rule, and `target_platform`
is "Informational". `agent_id` "MUST NOT change on import/export". The state
document carries a checksum inside itself and no signature; the Ed25519
signature belongs to the agent definition. The destination manifest can
declare `live_migration`, but the migration steps never consult it. The
conformance corpus tests schema validity. The README states the project is
an "early-stage draft standard with no external adopters yet"; the one
runtime listed is described as the reference runtime.

### agent-os

The strongest written model of effects: an intent is identified by
`intent_hash`, must be durable before it is published to an executor, is
settled once by a terminal receipt, and after a restart open work is
re-attached ("ensure started") instead of re-issued. Replay consumes recorded
receipts "without re-executing effects". This is specified for the owner of
a world restarting or rolling back, not for moving a world: the overview says
worlds "can be moved, forked, or replayed anywhere", but no file read defines
an export bundle, an ownership transfer or a fork operation, and "Migrations,
multi-world fabric" are "deferred to later versions." `world_epoch` appears
as a field with no stated semantics, and the word lease does not occur. The
current public surface has "no caps, cap grants, or policy language"; secrets
are a name with a node-local binding. Encoding is canonical CBOR with SHA-256
and the repository carries a small set of canonical-CBOR test vectors; the
map-key ordering rule is stated as "deterministic" without naming one.

### A2A

Defines the external view of work (Task, `contextId`, task states, Agent
Card) and is built on opaque execution: agents collaborate "without needing
access to each other's internal state, memory, or tools." Nothing in the
specification, including the sections and appendices from the REST binding
to the end, concerns moving a task or an agent between servers; Appendix A
"Migration" is about protocol versions. Signed Agent Cards (JWS over RFC 8785
canonical JSON) are a usable form for a capability manifest.

### MCP Tasks extension

A task is a durable handle for polling a long-running `tools/call`. The task
ID is generated by the server and "A server **MAY** use task IDs as bearer
tokens". Durability means the task can be found: the server must not answer
"until the task is durably created — that is, until a `tasks/get` for the
returned `taskId` would resolve." There is no client-supplied idempotency key
for task creation, and nothing about a task whose server instance changes
beyond routing to "the server instance holding its state".

### Signed Handoff Context

A signed offer and status for delegating a piece of work, carried inside A2A
or MCP messages. It is not an ownership transfer: the delegator stays live,
may cancel and may fan out, and "The element does not grant authority."
Context is referenced by digest only. Its rules for unknown outcomes are
directly relevant: a missing status is not a failure, an unknown outcome is
never guessed, a new attempt is a new hop and "A delegator never re-signs the
old hop", and the external idempotency identifier is derived from the hop.
It says nothing on resumption ("Resumption is a host protocol matter").

### PAMSPEC

An architecture for agent memory: an object envelope, four state dimensions,
an append-only event ledger and eleven named profiles. It explicitly leaves
out "capability negotiation" and any "wire format". The ledger is append-only
by rule; hash chaining and signatures are optional. There is no export or
import operation, only scattered requirements that exports preserve scope
identity and unknown extensions. Useful as vocabulary for memory provenance
and validation state.

### Letta Agent File

A single-vendor export of an agent's configuration, messages, memory blocks
and tools. Secrets are set to null on export; archival memory is not
included; loading in other frameworks is described as theoretical. The
vendor's documentation now calls it a legacy format and states that the
current products no longer import or export it.

### OpenCheckpoint

A JSON document format for handing unfinished work to another agent, and by
its own statement "a document format, not a protocol". It "never grants the
next agent any authority" and lists credentials, transfer of authorisation
and in-flight process migration as non-goals. Within that scope it is
precise where PAS needs precision: operations have a status including
`uncertain`, an effect class (`none`, `idempotent`, `non_idempotent`,
`unknown`), a resume recommendation, and the rule that an uncertain operation
whose effect is not idempotent "MUST have a `resume` other than `retry`";
approvals need evidence in a system of record; a fork gets a new document id
and each pending side-effecting action may stay actionable in one fork.
There is no lease, epoch or stale-owner rejection, no signature ("Version 0.1
defines no signature format"), and no act of handover at all. The
conformance suite has 45 cases with stable error codes and checks validators;
the roadmap lists every implementation phase as not started. The format "may
change incompatibly before 1.0".

### Oracle Open Agent Specification

A declarative format for defining agents and flows. It does not serialise
execution or conversation state, and memory remains listed under components
"for future versions". Its handling of sensitive fields (excluded on export,
referenced, re-supplied at load) is a pattern for secret-free documents.

### Agent Session Protocol

A format for storing agent session logs and converting them between coding
harnesses. Its "handoff" is export and import of a log: it "creates a **new
session + handoff relation**, never masquerades as the same session", and
"Importers never mutate the source session log". Nothing stops the source
from continuing, and exported sessions carry no approval state and no
pending actions. It is therefore a copy with a new identity, not a transfer
of ownership. The contract has fields for an action lifecycle with an
idempotency key, a request digest and an outcome of `outcome-unknown`, but
they serve a client controlling one live session. The export bundle has a
SHA-256 digest and no signature. Its rule for lossy conversion is worth
reusing: "Missing required fields → **refuse to export** (never silently
degrade)"; the implementation lists the profiles that would enforce it as
future work. The lineage relations (fork, resume, handoff) are described in
prose and do not occur in the contract file.

### Agent Client Protocol, session lifecycle

A protocol between an editor and one agent. A session is resumed with the
agent that still holds it; the stored session has no defined format and no
export. Resume is allowed while work continues ("`session/resume` does not
imply idle"), and whether two connections may be active on one session "is
up to the Agent". A fork is "a new session with its own `sessionId`" and
leaves the source unchanged; the method is an unstable proposal. Two rules
are close to what PAS needs: bindings are supplied again at every resume
("Agents **SHOULD NOT** restore servers from earlier `session/new` or
`session/resume` requests"), and a replayed tool call must not be given an
invented outcome. Only the session pages were read.

### Security Principal and Verifier Binding

A review framework for claims about agent identity and delegation. It
separates a logical agent, an agent instance and an "identity incarnation",
and in an informative example lets a gateway recognise a replacement
instance by an atomic update of a trusted head: "The update compares the
exact expected predecessor and sequence atomically, so competing successors
cannot both replace the same head under this exclusive profile." The example
is explicit about its limits: it "does not establish migration of a remote
A2A server", and proof of key possession does "not distinguish multiple
processes holding copies of the same private key". It "does not by itself
define a wire protocol". Its statement on resumption matches the PAS rule
for open intents: "Resumption also leaves an unresolved earlier operation
unresolved until its outcome is independently established, and supplies no
justification to repeat it."

### Exercise and Completeness Evidence

Requirements on how results of conformance checks are reported, not on
agents. A check "whose outcomes have only ever held one value" does not
count as exercised: each rejection rule needs an input that is accepted and
one that is refused. This applies to the negative catalogue in
[`conformance/catalog.md`](../conformance/catalog.md), not to the contract.

### Preserving Evaluation State

Requirements for reporting whether an input to a decision was established,
with five states including `not-established` and `stale`. A value that could
not be established must not be reported as negative. On resumption it says
that "Resumption alone does not justify submitting that operation again." It
defines no encoding and no procedure for re-binding.

### Independent Determinability of Agent Actions

Requirements that a later evaluator can establish what governed an action.
One requirement names handover and authority together: "Transfer of work or
session state MUST NOT, by itself, be treated as evidence that authority was
transferred", and after a handoff or resumption the evaluator must be able
to tell which governing conditions "carried forward, which were narrowed or
terminated, and which were newly established". It defines no mechanism.

### MIOS

No primary source was found that matches the description we were given. The
projects found under that name are unrelated to agent state. The row stays
"unreadable" until a link or exact title is available.

## Conclusion: evidence for K1

**What the texts show.**

1. No work read covers the contract as a whole. The largest number of
   "defines" in one row is four (OpenCheckpoint), and that row is silent on
   single ownership and puts authority out of scope.
2. Three clauses have no "defines" in any row: quiescence as a handover
   precondition, authority re-binding at the destination, and capability
   negotiation at handover. Authority re-binding is the weakest: two works
   exclude it explicitly and the rest reference secrets without a procedure.
   The nearest texts are informative or cover another case: the Security
   Principal Binding draft recognises a replacement instance at one gateway
   and excludes migration; the Agent Client Protocol has the client supply
   bindings again when it resumes with the same agent; the Agent Session
   Protocol refuses an export that would lose required fields.
3. Single ownership is defined once, in the Continuity Kernel, for writers
   that share one store and one order, with a bounded model and no
   implementation. RIPA implements a local version and states that
   exclusivity across hosts is not provided. Neither covers a source host
   that does not cooperate.
4. The fate of pending effects is defined twice, in complementary halves:
   agent-os specifies the journal side (intent before publication, one
   terminal receipt, re-attach after restart) for one owner; OpenCheckpoint
   specifies the handover side (uncertain operations, effect classes, verify
   before retry) as an unsigned document. No work joins the two under a
   transfer of ownership.
5. Three works define a wire format for moved state (Autonomous Agent
   Interchange Format, OpenCheckpoint, Agent Session Protocol). All are JSON
   and none signs the state document. None is stable: one draft expires on
   27 Dec 2026 with no later revision listed, one says it may change
   incompatibly, and one is a draft whose schema exists as source code of a
   single implementation.
6. No work has a conformance suite that tests behaviour during a migration.
   The suites that exist test document validity.

**What this means for the two options.**

- *Profile an existing work as the base.* No candidate carries ownership,
  authority re-binding and capability checks, so a profile would have to add
  the larger part of the contract to a base that excludes or omits it. The
  two candidates with a wire format are unstable drafts from single
  organisations and use JSON without signatures, while K2 chose signed
  deterministic CBOR.
- *Write the contract new and reuse existing vocabulary.* The pieces worth
  reusing are concrete and can be mapped without a normative dependency:

  | PAS area | Source to map from |
  | --- | --- |
  | Handover state machine and stale-result codes | Continuity Kernel §4.2 |
  | Phase order, generation floor, rollback rule | RIPA §4, §5.2 |
  | Intent and receipt records, publication after durability | agent-os spec 05 |
  | Effect classes, uncertain operations, approval evidence, fork guards | OpenCheckpoint §6.6, §9.3 |
  | Unknown-outcome rules, grant referenced by digest | Signed Handoff Context §5.3, §5.4, §5.7 |
  | Signed capability manifest | A2A Agent Card §8 |
  | Memory provenance and validation state | PAMSPEC §8 |
  | Secret-free export with references | Oracle Agent Spec, Sensitive fields |
  | Pending-call and approval record shapes | Autonomous Agent Interchange Format `agent-state.schema.json` |

The evidence supports the second option. It does not show that the contract
is absent from all work in the field: this matrix covers nineteen named
works, and the items below were found and not read.

The six works added on 2026-12-05 (Agent Session Protocol, Agent Client
Protocol sessions and four agentproto drafts) leave the conclusion as it
was. None of them defines a handover between runtimes; they add one more
unsigned JSON format and several rules worth mapping:

| PAS area | Source to map from |
| --- | --- |
| Replacement of an instance: expected-predecessor update, one-time transition authorisation, no advance on failure | Security Principal Binding §8.1 |
| Authority delta in the handover record: carried forward, narrowed or terminated, newly established | Action Determinability DET-4 |
| Reporting "not established" and "stale" apart from "negative" | Evaluation State §6 |
| Refusing a lossy export; declared fidelity levels | Agent Session Protocol, fidelity |
| Bindings supplied again at resume; no invented outcome for a replayed call | Agent Client Protocol v2, session setup |
| An accepting and a refusing input for every rejection rule | Exercise and Completeness Evidence |

## Found and not read

- Handoff Debt (arXiv 2606.02875) and ContinuityBench, on the cost of
  handoffs between agents.
- The agentproto use-cases and requirements draft
  (draft-ietf-agentproto-usecases-requirements-00), whose requirements on
  dialog resumption the Evaluation State draft cites.
- The parts of the Agent Client Protocol outside the session pages.

"Resume Means Resume" (arXiv 2608.03836) was read for
[`conformance/catalog.md`](../conformance/catalog.md) and is described
there; it concerns resume inside one persistence layer.

[asp]: https://github.com/agent-session-protocol/asp
[asp-over]: https://github.com/agent-session-protocol/asp/blob/HEAD/spec/overview.md
[asp-fid]: https://github.com/agent-session-protocol/asp/blob/HEAD/spec/fidelity.md
[asp-ts]: https://github.com/agent-session-protocol/asp/blob/HEAD/schema/agent-session-contracts.ts
[usl]: https://github.com/agent-session-protocol/universal-session-log
[usl-conv]: https://github.com/agent-session-protocol/universal-session-log/blob/HEAD/packages/usl-convert/README.md
[acp-v2]: https://agentclientprotocol.com/protocol/v2/session-setup.md
[acp-fork]: https://agentclientprotocol.com/rfds/session-fork.md
[bu]: https://datatracker.ietf.org/doc/html/draft-bu-agentproto-security-principal-binding-09
[he]: https://datatracker.ietf.org/doc/html/draft-he-agentproto-verifier-evidence-03
[konda]: https://datatracker.ietf.org/doc/html/draft-konda-agentproto-evaluation-state-03
[wad]: https://datatracker.ietf.org/doc/html/draft-wadkins-agentproto-action-determinability-00
[ripa]: https://arxiv.org/html/2609.00546
[body]: https://arxiv.org/html/2607.28691
[ck]: https://arxiv.org/html/2608.11632
[aaif-draft]: https://datatracker.ietf.org/doc/html/draft-schemacommons-aaif-00
[aaif-repo]: https://github.com/Observalytics-SL/aaif
[aaif-spec]: https://github.com/Observalytics-SL/aaif/blob/main/SPECIFICATION.md
[aaif-state]: https://github.com/Observalytics-SL/aaif/blob/main/schema/agent-state.schema.json
[aaif-conf]: https://github.com/Observalytics-SL/aaif/blob/main/CONFORMANCE.md
[aos-repo]: https://github.com/smartcomputer-ai/agent-os
[aos-01]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/01-overview.md
[aos-02]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/02-architecture.md
[aos-03]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/03-air.md
[aos-04]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/04-workflows.md
[aos-05]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/05-effects.md
[aos-06]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/06-backends.md
[aos-vec]: https://github.com/smartcomputer-ai/agent-os/blob/main/spec/test-vectors/canonical-cbor.json
[a2a]: https://a2a-protocol.org/latest/specification/
[mcp-tasks]: https://github.com/modelcontextprotocol/ext-tasks/blob/main/specification/2026-07-28/tasks.md
[mcp-repo]: https://github.com/modelcontextprotocol/ext-tasks
[shc]: https://datatracker.ietf.org/doc/html/draft-srivastava-agentproto-handoff-context-02
[pam]: https://datatracker.ietf.org/doc/html/draft-infantado-agent-memory-architecture-00
[af]: https://github.com/letta-ai/agent-file
[af-doc]: https://docs.letta.com/v1-sdk/concepts/agent-file/
[oc-rfc]: https://github.com/opencheckpoint/opencheckpoint/blob/main/rfcs/0001-opencheckpoint.md
[oc-spec]: https://github.com/opencheckpoint/opencheckpoint/blob/main/spec/versions/v0.1.md
[oc-conf]: https://github.com/opencheckpoint/opencheckpoint/tree/main/tests/conformance
[oas]: https://oracle.github.io/agent-spec/26.3.1/agentspec/language_spec_26_3_1.html
[oas-log]: https://oracle.github.io/agent-spec/26.3.1/changelog.html
