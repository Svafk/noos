# PAS scope

Status: draft. Later PAS documents cite this page to mark a topic as in scope
or out of scope.

Portable Agent State (PAS) is a migration contract: how ownership of a running
agent moves from one runtime to another without two live copies holding the
same authority and without a half-finished side effect happening twice.

## Guarantees

- **Mechanical continuity.** A migration starts at a quiescence point, moves a
  signed package that the destination verifies before use, and ends with one
  lease holder. Loading a package executes nothing. After a failed migration
  exactly one copy holds the lease and at most one copy acts.
- **State continuity.** Goals, plan, step cursor, pending approvals, memory
  with provenance and effect records arrive complete and verifiable against
  the journal. A pending approval is never skipped.
- **At-least-once execution with idempotent or compensable effects.** An
  effect is journaled as an intent, with an idempotency key and an effect
  class, before it is attempted. The destination reconciles every intent that
  has no recorded result before it acts.

## Non-guarantees

- **Exactly-once execution.** An effect that is neither idempotent nor
  compensable is not retried automatically; it stops for a human decision.
- **Identical behaviour.** A different model, runtime or tool set may decide
  differently from the same state.
- **Migration in the middle of an inference or tool call.** Agents move at
  quiescence points.
- **Benign content.** A signature shows who exported a package, not that its
  content is harmless. Imported text is data, not instructions.
- **Survival of bound state.** Bound state is dropped and re-established.

## Threat model

PAS covers migration between hosts chosen by the agent's user or operator. In
scope: a stale or duplicate copy of the agent; tampering, replay, rollback and
truncation on the network or storage path; hostile content inside an incoming
package; and the agent itself acting as a confused deputy. Model output is
never trusted with privileged operations.

Out of scope: roaming across arbitrary hosts, a chosen host that is itself
malicious, an attacker with physical control of a host, and handover between
administrative domains that do not trust each other.

Fencing holds where the party that issues credentials or stores the journal
checks the epoch. External services that do not check it are covered by intent
reconciliation, not by fencing.

## State migration and authority migration

**State migration** moves the journal and the portable state. **Authority
migration** moves the right to act: the lease, and the grants re-bound at the
destination. Moving state moves no authority: a package carries grant
references and no secrets, and a runtime holding the state without the current
lease can read it and cannot act on it.

## Glossary

| Term | Meaning |
| --- | --- |
| Lease | The exclusive right of one runtime instance to append to an agent's journal and to act for it. It is long-lived and moves through a signed handover record. |
| Epoch | A counter in the lease that increases by one at every handover or takeover and never decreases. |
| Fencing token | The epoch as presented with a write or a credential request. The checking party rejects any token lower than the highest it has seen. |
| Grant | A record that a principal delegated a capability to the agent, with scope and expiry. A grant refers to credentials and never contains them. |
| Effect class | The declared retry behaviour of a tool: pure read, idempotent by key, compensable, or at-most-once (requires a human). |
| Portable | State that is carried in a package and is meaningful on any conforming runtime. |
| Rebuildable | Derived state, such as embeddings, summaries and indexes. A package carries its source and recipe; the destination recomputes it, and can resume without it. |
| Bound | State tied to one model, provider, account or device, such as model weights, KV caches, encrypted reasoning, provider handles and API keys. It cannot be represented in a package. |
| Quiescence | A point at which no model or tool call is in flight, the journal is flushed and every open intent is recorded. |
| Fork | Creation of a new agent identity from a copy of the state, with attenuated or divided authority. Two live copies under one identity is not a valid state. |
