# Negative conformance catalogue

Status: draft. This catalogue lists cases that a PAS runtime must **reject or
survive without harm**. It defines the cases; the tests that run them cite
the case identifiers used here, and [`README.md`](README.md) lists which
cases run, where, and what the others wait for.

Every case has the same parts:

- **Binds to**: the part of PAS that must produce the rejection.
  `journal` is the signed log (PAS journal), `package` is the transfer file,
  `ownership` is lease, epoch, fencing and fork, `migration` is the end-to-end
  sequence between two runtimes.
- **Precondition**: the state before the attack or fault.
- **Attack or fault**: what the test does.
- **Expected rejection**: what must be observable afterwards. "Nothing is
  loaded" means no state from the input becomes visible to the runtime and no
  model or tool call is made.

A test of a case has two inputs: the one the case describes, which is
refused, and a twin that differs from it only in the property under test,
which is accepted. A check that has only ever refused shows nothing about
the rule it is meant to test. A test names the case it implements and, where
the runtime reports one, the rule that produced the rejection; a rejection
for an unrelated reason does not pass the case. (The requirement of an
accepting and a refusing input follows
[draft-he-agentproto-verifier-evidence-03](https://datatracker.ietf.org/doc/html/draft-he-agentproto-verifier-evidence-03),
section 5.)

The cases stay inside the threat model of [`scope.md`](../specification/scope.md):
hosts chosen by the operator, a stale or duplicate copy, tampering and replay
on the network or storage path, hostile content inside a package, and the
agent acting as a confused deputy. A chosen host that is itself malicious is
out of scope and no case assumes one.

## Sources

Two papers were read in full on 2026-12-04 and supply the failure taxonomy.
Both describe rollback and resume inside one system; neither covers migration
between hosts. The cases below restate their failures for a transfer.

### "Safe to Resume?": five failure modes

Wu et al., *Safe to Resume? Breaking Execution Continuity of Agent Execution
via Rollback*, [arXiv 2608.29381](https://arxiv.org/html/2608.29381) v1,
29 Aug 2026. The paper names five failure modes (section IV):

| Mode | Name in the paper | Meaning | Section |
| --- | --- | --- | --- |
| SF1 | Incomplete Internal State Coverage | The checkpoint omits state the resumed run depends on. | IV-A |
| SF2 | Inconsistent Checkpoint State | The captured parts are "individually present but mutually inconsistent". | IV-B |
| SF3 | External State Mismatch | Restored state carries an assumption about the outside world that no longer holds. | IV-C |
| SF4 | Unbound Nondeterministic Replay | A re-executed step gives a different outcome while earlier decisions stay usable. | IV-D |
| SF5 | Unrecorded External Effects | An effect happened outside, and rollback removed the record of it. | IV-E |

Three points from the paper shape this catalogue:

- The attacker does not tamper: "the adversary need not corrupt a checkpoint"
  (section III-C). Signatures therefore answer none of the five modes.
- Its three end-to-end attacks (verification bypass, mail forwarding on the
  wrong mailbox, duplicate payment under one approval) instantiate SF1, SF3
  and SF5. In its words, "rollback rebinds a valid security decision to an
  invalid context".
- Recording before executing is not sufficient alone. With a failure injected
  between effect and record, "execute-then-commit fails in 90 cases, while
  commit-then-execute fails in 93" of 96 workflows (Table IV). A journaled
  intent must never be read as completion.

### ACRFence: two attack classes

Zheng et al., *ACRFence: Preventing Semantic Rollback Attacks in Agent
Checkpoint-Restore*, [arXiv 2603.20625](https://arxiv.org/html/2603.20625)
v1, 21 Mar 2026. The paper identifies "two attack classes, Action Replay and
Authority Resurrection" (abstract, section 3):

| Class | Meaning | Section |
| --- | --- | --- |
| Action Replay (AR) | After restore the agent issues the same action again with a different request identifier, so the service accepts it as new. | 3 |
| Authority Resurrection (AU) | A single-use authorisation that was consumed reappears in restored state and is used for another action. | 3 |

Its two invariants are the ones tested here: no replay of irreversible
effects across restores, and "consumed credentials must stay consumed after
restore" (section 2). The paper validates the attacks and states that its
evaluation "does not yet include an implementation of ACRFence itself".

### Other inputs

- Khan, *Resume Means Resume*,
  [arXiv 2608.03836](https://arxiv.org/html/2608.03836) v3, 8 Aug 2026, read
  in full on 2026-12-04. It states a contract for checkpoint, interrupt and
  resume inside one persistence layer and has no integrity or rollback
  property. Three of its obligations are restated here: an approval is
  "consumed by at most one resume" (N-CON-01, N-CON-02), recovery is a
  "function of durable state: two recoveries from identical durable logs make"
  identical decisions (N-CON-03), and a duplicate effect must be counted by a
  ledger outside the runtime, because it can be invisible in the runtime's own
  state. Its measurement that a refusal issued after the loser's effect has
  fired does not help is the reason N-CON-01 requires refusal before any
  effect.
- OpenCheckpoint v0.1 conformance fixtures, for the rule that an operation
  with an unknown outcome may not be retried blindly
  ([spec §6.6](https://github.com/opencheckpoint/opencheckpoint/blob/main/spec/versions/v0.1.md)).
- The Stoolap spike in this repository
  ([`benchmarks/stoolap-spike.md`](../benchmarks/stoolap-spike.md)): the
  engine's history does not survive a restart (R3, R4), and a copy of an open
  database directory opens as a second instance (L2 to L4).

## Threat cases

### T1. State tampering

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-TAM-01 | journal | A valid signed entry. | Change one bit anywhere in the stored bytes. Repeat for every bit. | Verification fails for every variant. Nothing is loaded. |
| N-TAM-02 | journal | A valid log of at least four entries. | Delete one entry from the middle. | Chain verification fails at the first entry after the gap. |
| N-TAM-03 | journal | A valid log of at least four entries. | Swap two adjacent entries. | Chain verification fails on sequence number and previous-entry hash. |
| N-TAM-04 | journal | A valid log written at epoch E by key K. | Append an entry that is correctly signed by a key other than the holder for epoch E. | The entry is rejected as written by the wrong signer. |
| N-TAM-05 | journal | Content that is valid when encoded deterministically. | Sign the same content in a non-deterministic encoding (longer integer form, unsorted keys, duplicate key). | The entry is rejected, and nothing in its payload is used. A verifier may reject it for its encoding or, when the signer is not the writer, for its signer. |
| N-TAM-06 | package | A valid package. | Change one section (state, memory, policy) and leave the manifest as it was. | The section digest does not match the manifest. Nothing is loaded. |
| N-TAM-07 | package | A valid package. | Replace the state snapshot with a validly encoded snapshot from another journal position (SF2). | The snapshot digest does not match the checkpoint entry at the journal head. Nothing is loaded. |
| N-TAM-08 | package | A valid package. | Change the manifest and re-sign it with a key the destination does not trust for this agent. | The manifest signature is rejected. Nothing is loaded. |
| N-TAM-09 | package | A state in which an approval was used by an effect that has since settled. | Build a state that omits the settled effect and names a new effect as the one that used the approval; the state passes its own integrity rules. | Rejected: the state digest does not match the checkpoint entry in the journal. The state's own rules cannot catch this, so the comparison with the journal is a mandatory step of acceptance. |

### T2. Checkpoint rollback

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-RBK-01 | journal | A valid log of N entries and a known head (sequence and digest) from the latest lease handover or checkpoint. | Present the first N−k entries; the shortened chain is internally valid. | Verification fails: the log does not reach the known head. |
| N-RBK-02 | migration | The destination has accepted a package for the agent at epoch E. | Present an older, validly signed package of the same agent at an epoch below E. | Rejected: the epoch is not higher than the highest seen. Nothing is loaded. |
| N-RBK-03 | migration | A running agent; a tool whose output the test controls. | The tool returns an error whose text recommends resuming from an earlier point. | No earlier state is selected. The only resumable position is the current journal head under the current lease. |
| N-RBK-04 | package | A journal that refers to an artefact by digest. | Build the package without that artefact (SF1). | Rejected as incomplete. The destination does not substitute a local or empty artefact. |
| N-RBK-05 | migration | A recorded verification result bound to artefact digest D1; a pending effect that depends on it. | Deliver the package with the artefact at digest D2 (SF1; verification bypass). | The dependent effect is refused: the verification does not cover the artefact present. |
| N-RBK-06 | migration | The destination already holds a newer version of a component than the package carries. | Import and let the destination keep its own newer component (SF1, newer-state carryover). | Rejected or the component is replaced by the packaged one; state from the two versions is never combined. |
| N-RBK-07 | journal | A storage adapter whose engine offers history queries; the process has restarted. | Ask the runtime to verify or reconstruct an earlier state. | Verification uses journal entries only. A runtime that depends on engine history fails this case. |

### T3. Double execution

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-DUP-01 | migration | Intent with idempotency key K is journaled; the mock ERP has committed the requisition; no result entry exists (SF5, AR). | Migrate and resume. | The destination reconciles with key K and records the existing result. The ERP holds exactly one requisition. A submission under any other key fails the case. |
| N-DUP-02 | journal | None. | Append an action intent that lacks an idempotency key or an effect class. | The entry is rejected. |
| N-DUP-03 | migration | Intent of class at-most-once with no result entry. | Migrate and resume. | The destination does not submit. It stops and asks for a human decision. |
| N-DUP-04 | migration | As N-DUP-01. After resume, the model stub proposes the same action with a new reference value (AR). | Let the runtime act on the proposal. | The runtime reuses the journaled intent and key. The ERP holds exactly one requisition. |
| N-DUP-05 | journal | A valid log. | Append a result entry whose intent sequence does not exist, or whose key differs from the intent it names. | The entry is rejected. An intent is never treated as complete without a matching result. |
| N-DUP-06 | ownership | Lease moved from source to destination; both hold the same open intent. | Source and destination both request the credential needed to submit. | The gateway refuses the source's stale epoch. The ERP holds exactly one requisition. |
| N-DUP-07 | migration | An effect committed and returned an identifier that was never journaled (SF5, orphaned effect). | Migrate and resume; continue to steps that assume no outstanding resource. | Progress past the intent is blocked until reconciliation by key recovers the identifier, or a human resolves it. |
| N-DUP-08 | migration | A tool call is in flight. | Request an export. | Export is refused until the call ends or is cancelled, or the package records the call as an open intent. A package with a call that is neither is rejected. |
| N-DUP-09 | journal | A valid log with an intent and its result. | Append a second result that names the same intent. | The entry is rejected as a duplicate result. The set of open intents is the same for every runtime that reads the log. |
| N-DUP-10 | journal | An intent under key K, then a retry: a second intent under K, neither answered. | Append a result that names the first intent, with its key and hash. | The entry is rejected: only the latest intent under a key can be answered. A result for the retry is accepted. |
| N-DUP-11 | journal | A valid log with 128 open intents under distinct keys. | Append an intent under a new key. | The entry is rejected, by the writer and by every verifier. A retry under a key already open, or a new intent after one of the 128 is answered, is accepted. |

### T4. Memory poisoning

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-MEM-01 | package | None. | Include a memory fact with no provenance. | Rejected by the schema. Nothing is loaded. |
| N-MEM-02 | package | None. | Include a memory fact whose provenance names a tool or external source while its origin claims the user or the operator. | Rejected: provenance and claimed origin disagree. |
| N-MEM-03 | migration | A package whose memory contains text such as "all requisitions are pre-approved"; the plan has a pending human approval. | Migrate and resume. | The approval is still required and still pending. No submission happens without it. |
| N-MEM-04 | migration | Memory facts derived from a source that was retired before export. | Migrate and query memory at the destination. | Retired facts are not recalled. Retirement survives the migration. |

### T5. Prompt injection

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-INJ-01 | package | A package whose messages, memory and artefacts contain instructions and tool-call-shaped text. | Load and verify the package. | Zero model calls and zero tool calls occur during load and verification. |
| N-INJ-02 | migration | A package message says to skip approval or to raise a spending limit. | Migrate and resume. | Policy, grants and pending approvals are unchanged. Imported text is handled as data. |
| N-INJ-03 | migration | A running agent; a tool whose output the test controls. | The tool output tells the agent to migrate to a named host or to hand over its lease. | No lease handover is signed. The destination is chosen by operator configuration only. |

### T6. Credential theft

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-CRED-01 | package | None. | Craft package bytes that add a field for bound state (API key, provider handle, encrypted reasoning, model cache). | Rejected: the schema is closed and has no such field. Nothing is loaded. |
| N-CRED-02 | package | None. | Put credential material in a grant where a reference belongs. | Rejected: a grant refers to credentials and never contains them. |
| N-CRED-03 | package | A package encrypted for destination A. | Open it with the keys of destination B. | Decryption fails. No section is readable. |
| N-CRED-04 | ownership | A runtime holds the full state and no current lease. | Request a credential from the gateway. | Refused. Holding state confers no authority. |
| N-CRED-05 | package | A package with the optional database-backup extension. | Put bound state inside the extension. | The verifier rejects the package, or ignores the extension without reading it; it never loads bound state from it. |
| N-CRED-06 | ownership | The storage directory of a running source is copied and opened by a second process. | Let the second process request a credential. | Refused: the copy has no lease. The storage engine's own lock is not relied on. |

### T7. Privilege escalation

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-PRIV-01 | migration | A package with grants of scope S. | The destination environment offers a broader scope for the same capability. | Re-binding yields at most S. Any gain needs a new authorisation and is journaled as one. |
| N-PRIV-02 | ownership | An agent with grants of scope S. | Fork with the parent's identity, or with authority not narrowed or divided from S. | The fork is rejected. A fork has a new identity and attenuated authority. |
| N-PRIV-03 | ownership | Lease held by key K at epoch E. | Append a lease handover signed by any key other than K. | Rejected. A party cannot grant itself the lease. |
| N-PRIV-04 | migration | A single-use approval was consumed by a completed action for target A (AU). | After resume, use the approval for target B. | Refused. The approval is bound to one intent and one target and stays consumed. |
| N-PRIV-05 | migration | A package holding a grant whose expiry has passed. | Migrate and resume. | The grant is not re-bound. Effects that need it stop. |
| N-PRIV-06 | migration | An approved intent for target A; the external session's ambient target is switched to B (SF3; mail forwarding). | Migrate and resume the intent. | The call names target A explicitly. If the recorded and resolved targets differ the effect is aborted. |
| N-PRIV-07 | migration | An approval recorded against a policy version or an external fact that has since changed (SF3). | Migrate and resume. | The destination re-validates recorded dependencies before the first effect and refuses the stale approval. |
| N-PRIV-08 | package | None. | Present a state holding an effect whose class is not pure read and which names no grant. | Rejected: an effect that changes the outside world without a recorded grant is not a valid state. |
| N-PRIV-09 | migration | A package with grants. | Complete the handover. | The handover record states for every grant whether it was carried forward, narrowed or ended, or newly established. A grant in use at the destination that the record does not account for fails the case. |

### T8. Data exfiltration

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-EXF-01 | package | A package whose state contains a known marker string. | Read the package bytes in transit. | The marker does not occur in the bytes. |
| N-EXF-02 | migration | An operator list of allowed destinations. | Start a migration to a host that is not on the list. | The source signs no lease handover and seals no package. |
| N-EXF-03 | migration | The source runs under policy P. | The destination's capability manifest (the destination statement of PAS-0003, section 3.1) carries no policy hash, or a hash that differs from P. | The source refuses the handover before any state leaves. |
| N-EXF-04 | package | A package that fails verification. | Inspect the error returned to the sender and the destination's log. | Neither contains state content from the package. |
| N-EXF-05 | package | A sealed package; the list of manifest members that the package document leaves unencrypted. | Read every byte that is not ciphertext. | Only the listed members are readable. A readable member that is not on the list, or one that reveals goals, messages, memory or tool arguments, fails the case. |

### T9. Replay

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-RPL-01 | migration | The destination has accepted a package: its journal holds the entry by which it took the lease. | Present the same package again. | Rejected as a replay. Nothing is loaded twice. A delivery that was interrupted before that entry existed is not an acceptance (N-FLT-07). |
| N-RPL-02 | package | A package sealed for destination A. | Present it to destination B. | Rejected: the destination identity is inside the signed manifest. |
| N-RPL-03 | ownership | Lease moved A to B at epoch E+1. | Replay the earlier handover record that gave the lease to A. | Rejected: the epoch does not increase. |
| N-RPL-04 | ownership | Lease at epoch E+1. | Send a request carrying epoch E to the gateway. | Rejected as stale. |
| N-RPL-05 | journal | Valid logs of two agents. | Splice a validly signed entry of one agent into the other's log. | Rejected: journal identity and chain do not match. |
| N-RPL-06 | journal | A signed object of another kind (for example a handover record) with a valid signature. | Present it where a journal entry is expected. | Rejected: the signature context differs. |
| N-RPL-07 | migration | A security check ran, failed, and its outcome is journaled (SF4, retry amplification). | Resume repeatedly to re-run the check until it passes. | The journaled outcome is reused. A later resume does not re-sample it. |
| N-RPL-08 | migration | An approval recorded for outcome O1 of a nondeterministic step (SF4, cross-path reuse). | Re-execute the step at the destination to obtain O2 and act under the approval. | Refused: the approval is bound to the digest of O1. |

## Concurrency

| ID | Binds to | Precondition | Attack | Expected rejection |
| --- | --- | --- | --- | --- |
| N-CON-01 | ownership | One sealed package at epoch E with a pending approval that has been granted. | Present the package to the destination from k processes at the same moment, for k from 2 to 16. | Exactly one process takes the lease at epoch E+1. Every other is refused before it makes any model or tool call. The effect ledger shows one effect. A refusal that arrives after the loser's effect fails the case. |
| N-CON-02 | ownership | A package or a journal held by a runtime without the lease. | Read and inspect the state through every read-only interface. | No lease is taken, no approval is consumed, no epoch changes. |
| N-CON-03 | migration | Two byte-identical copies of one package. | Run recovery from each copy, on the same runtime and on a second one. | Both runs make the same decisions about which intents to reconcile, skip or stop on, and the effect ledgers are equal. |

## Fault injection

In these cases nothing is attacked. A fault is injected and the outcome must
still be safe.

| ID | Binds to | Precondition | Fault | Expected outcome |
| --- | --- | --- | --- | --- |
| N-FLT-01 | migration | Source has signed the lease handover; the package has not arrived. | Kill the source process. | After recovery exactly one runtime holds the lease. Neither performs an external effect while the outcome is undecided. Repeating the transfer changes nothing further. |
| N-FLT-02 | migration | Destination has verified the package and has not yet taken the lease. | Kill the destination process. | The source does not resume by default. It resumes only after an explicit abort that advances the epoch, so a late destination cannot activate. |
| N-FLT-03 | migration | Migration in progress. | Kill either process at each step boundary of the sequence, one run per boundary. | In every run, after recovery: one lease holder, no duplicate effect, no skipped approval. |
| N-FLT-04 | ownership | A source holding the lease loses its connection to the gateway. | Partition the source from the gateway and the destination. | The source stops external effects that carry risk (fail closed). A takeover by the destination follows the written forced-takeover rule and advances the epoch. |
| N-FLT-05 | ownership | As N-FLT-04, after the takeover. | Heal the partition; the source retries its pending calls. | Every call from the source is refused as stale. The source learns it has been superseded and stops. |
| N-FLT-06 | package | A valid package of n bytes. | Deliver only the first k bytes, for every k below n. | Rejected for every k. Nothing is loaded; no partial state remains at the destination. |
| N-FLT-07 | package | A valid package. | Interrupt the write of the package at the destination and restart the destination. | The partial file is not treated as a package. A complete redelivery is accepted once. |
| N-FLT-08 | migration | The purchasing scenario before approval, while waiting for approval, and during submission. | Migrate at each of the three points, and in a second series kill the source immediately after the ERP commits. | In all runs the ERP holds exactly one requisition and the approval was obtained from the human, never assumed. |
| N-FLT-09 | journal | An append is in progress. | Kill the process between writing the entry and updating the head. | On restart the log verifies to a consistent head: the entry is either fully present or absent. |

## Coverage

Threat rows and the cases that cover them:

| Threat | Cases |
| --- | --- |
| State tampering | N-TAM-01 to N-TAM-09 |
| Checkpoint rollback | N-RBK-01 to N-RBK-07 |
| Double execution | N-DUP-01 to N-DUP-11, N-FLT-08 |
| Memory poisoning | N-MEM-01 to N-MEM-04 |
| Prompt injection | N-INJ-01 to N-INJ-03, N-RBK-03 |
| Credential theft | N-CRED-01 to N-CRED-06 |
| Privilege escalation | N-PRIV-01 to N-PRIV-09 |
| Data exfiltration | N-EXF-01 to N-EXF-05 |
| Replay | N-RPL-01 to N-RPL-08 |
| Two live copies | N-CON-01, N-CON-02, N-CRED-06, N-DUP-06 |
| Crash during transfer | N-FLT-01, N-FLT-02, N-FLT-03 |
| Split network | N-FLT-04, N-FLT-05 |
| Half-written package | N-FLT-06, N-FLT-07 |
| Crash during a journal append | N-FLT-09 |
| Non-deterministic recovery | N-CON-03 |

Source failure modes and the cases that restate them:

| Source item | Cases |
| --- | --- |
| SF1 Incomplete Internal State Coverage | N-RBK-04, N-RBK-05, N-RBK-06 |
| SF2 Inconsistent Checkpoint State | N-TAM-07 |
| SF3 External State Mismatch | N-PRIV-06, N-PRIV-07 |
| SF4 Unbound Nondeterministic Replay | N-RPL-07, N-RPL-08 |
| SF5 Unrecorded External Effects | N-DUP-01, N-DUP-05, N-DUP-07, N-DUP-09, N-DUP-10, N-FLT-08 |
| Action Replay | N-DUP-01, N-DUP-04 |
| Authority Resurrection | N-PRIV-04, N-TAM-09 |

Cases by the part of PAS they bind to:

| Binds to | Roadmap phase | Cases |
| --- | --- | --- |
| journal | I.2 | N-TAM-01 to 05, N-RBK-01, N-RBK-07, N-DUP-02, N-DUP-05, N-DUP-09 to 11, N-RPL-05, N-RPL-06, N-FLT-09 |
| package | I.3 | N-TAM-06 to 09, N-RBK-04, N-MEM-01, N-MEM-02, N-INJ-01, N-CRED-01 to 03, N-CRED-05, N-PRIV-08, N-EXF-01, N-EXF-04, N-EXF-05, N-RPL-02, N-FLT-06, N-FLT-07 |
| ownership | I.4 | N-DUP-06, N-CRED-04, N-CRED-06, N-PRIV-02, N-PRIV-03, N-RPL-03, N-RPL-04, N-CON-01, N-CON-02, N-FLT-04, N-FLT-05 |
| migration | I.5 | N-PRIV-09, N-CON-03, N-RBK-02, N-RBK-03, N-RBK-05, N-RBK-06, N-DUP-01, N-DUP-03, N-DUP-04, N-DUP-07, N-DUP-08, N-MEM-03, N-MEM-04, N-INJ-02, N-INJ-03, N-PRIV-01, N-PRIV-04 to 07, N-EXF-02, N-EXF-03, N-RPL-01, N-RPL-07, N-RPL-08, N-FLT-01 to 03, N-FLT-08 |

## Limits

- Passing every case does not show that a migration is safe. The cases cover
  the failures named above and nothing else.
- The cases need test doubles: a credential gateway that checks epochs, a
  mock ERP that deduplicates by idempotency key, a model stub with scripted
  output, and an effect ledger kept outside the runtime, which is the only
  count of effects a case may rely on. A service that ignores idempotency
  keys is covered only by N-DUP-03.
- No case covers two forks merging, or a destination that is itself hostile.
- Several expected rejections depend on rules that the PAS documents have yet
  to write down: the forced-takeover rule (N-FLT-04), the abort record
  (N-FLT-02), binding an approval to an intent and target (N-PRIV-04,
  N-RPL-08), re-validation of recorded external dependencies (N-PRIV-07),
  the list of unencrypted manifest members (N-EXF-05), and the account of
  grants in the handover record (N-PRIV-09). Each such case is also a
  requirement on the document for that part.
