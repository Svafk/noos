# NOOS

NOOS is an open initiative for agent-native computing: a platform where AI
agents are the unit of execution and hardware is a permissioned resource they
run on.

Its first work item is **Portable Agent State (PAS)**, a migration contract
for AI agents.

> Status: early design. Nothing in this repository has been validated by a
> prototype yet, and no stability is promised.

## Portable Agent State

PAS answers one question: how does ownership of a running agent move from one
runtime to another

- without two live copies holding the same authority, and
- without a half-finished side effect happening twice?

PAS is a contract, not a storage format. It specifies the points at which an
agent may be moved, how ownership is handed over, what happens to effects that
were in flight, and how authority is re-established at the destination.

### Design principles

- **State continuity, not identical behaviour.** A migrated agent keeps its
  goals, plan, pending approvals, memory and transaction records. PAS does not
  promise that a different model behaves identically.
- **At-least-once execution with idempotent or compensable effects.** PAS does
  not promise exactly-once.
- **Secrets never travel.** A package carries references to grants; credentials
  are re-issued at the destination.
- **Single writer.** An agent identity has one active instance. A fork is a new
  identity with attenuated authority.
- **A journal is the source of truth.** Execution state is a signed,
  hash-linked, append-only log. Snapshots, embeddings and indexes are derived
  and can be rebuilt.
- **Storage-engine independent.** The normative format is the logical state
  and the journal. Databases are replaceable adapters.
- **The model decides, a deterministic layer enforces.** Model output is never
  trusted with privileged operations.

### Scope

PAS targets hosts chosen by the agent's user or operator. It does not claim
safe roaming across arbitrary, untrusted hosts.

## Roadmap

| Phase | Goal |
| --- | --- |
| 0. Foundations | Scope statement, verification of prior art, repository layout |
| I. PAS | State model, journal core, package format, lease and fencing, one end-to-end migration, negative conformance tests, storage adapters, a second independent runtime |
| II. Fabric | The same contract across devices and administrative domains |
| III. Core | A runtime without a conventional operating system, migrating to and from hosted runtimes |

## Repository layout

The repository is being set up. Planned directories:

| Path | Content |
| --- | --- |
| `specification/` | PAS specification drafts and recorded decisions |
| `core/` | Reference implementation in Rust (`no_std`-compatible core) |
| `storage/` | Storage adapters |
| `conformance/` | Conformance and negative test suite |
| `benchmarks/` | Reproducible measurements |
| `examples/` | Worked scenarios |
| `research/` | Prior-art comparison |

## Related work

PAS builds on a long line of work on agent mobility, durable execution,
capability systems and checkpointing, and on recent proposals for agent state
interchange. A comparison with existing work will be published under
`research/`.

## License

A license has not been chosen yet. Until one is added, all rights are
reserved.
