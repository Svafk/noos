# NOOS

NOOS is an open initiative for agent-native computing: a platform where AI
agents are the unit of execution and hardware is a permissioned resource they
run on.

Its first work item is **Portable Agent State (PAS)**, a migration contract
for AI agents.

> Status: early design. The journal, the state model, the package and the
> lease are drafts with a reference implementation and tests. A migration
> between two runtimes has not been run yet, and no stability is promised.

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

The repository is a Rust workspace. Any directory under `core/`, `storage/`,
`adapters/`, `conformance/`, `benchmarks/` or `examples/` that holds a
`Cargo.toml` is a workspace member.

| Path | Content | State |
| --- | --- | --- |
| `specification/` | PAS specification drafts and recorded decisions | Scope statement (`scope.md`), decisions (`decisions.md`), and drafts of the journal with test vectors (`journal.md`), the state model (`PAS-0001.md`), the package format with test vectors (`PAS-0002.md`), migration (`PAS-0003.md`) and ownership (`ownership.md`) |
| `core/` | Reference implementation in Rust (`no_std`-compatible core) | `core/cbor` (`pas-cbor`): deterministic CBOR codec; `core/journal` (`pas-journal`): signed, hash-linked journal and storage trait; `core/model` (`pas-model`): state model; `core/package` (`pas-package`): packer and verifier; `core/lease` (`pas-lease`): lease authority, fencing and fork |
| `storage/` | Storage adapters for the journal | `storage/stoolap` (`pas-storage-stoolap`), shared tests in `storage/testkit` |
| `adapters/` | Runtime adapters, one crate per agent runtime | `adapters/reference` (`pas-runtime-reference`, binary `pas-node`): reference runtime that migrates the procurement agent between two processes |
| `conformance/` | Conformance and negative test suite | Negative case catalogue (`catalog.md`) of 74 cases, each with a running test: 15 in `conformance/journal` (`pas-conformance-journal`), 29 in `conformance/migration` (`pas-conformance-migration`, two `pas-node` processes, stopped, killed and started again, with a scripted model) and 30 beside the package and lease crates. Some run with a limit, which `conformance/README.md` states case by case. A package verifier written from `PAS-0002.md` alone (`conformance/package-verifier`, binary `pas-verify-package`) reads the package test vectors |
| `benchmarks/` | Reproducible measurements | Migration between two processes (`migration.md`), Stoolap spike (`stoolap-spike.md`), storage scale measurement (`storage-scale.md`), torn copy of a journal store (`storage-torn-copy.md`) |
| `examples/` | Worked scenarios | `examples/enterprise-procurement`: state of a purchase requisition at its migration points |
| `research/` | Prior-art comparison | Prior-art matrix (`prior-art-matrix.md`) |

## Development

The Rust toolchain is pinned in `rust-toolchain.toml` (currently 1.98.1);
`rustup` installs it on first use. One command checks the workspace, and CI
runs the same command on every push and pull request:

```sh
cargo fmt --check && cargo test -q && cargo clippy --all-targets -- -D warnings
```

CI also builds every crate under `core/` for a bare-metal target
(`thumbv7em-none-eabi`) to keep them free of `std`.

The workspace warns on undocumented public items and the check treats
warnings as errors, so every public item needs a doc comment.

The Stoolap storage adapter sets the lower bound on the toolchain:
Stoolap 0.5.1 as published on crates.io declares `rust-version = "1.88"`, and
its `main` branch declares 1.89 (both read on 2026-12-04). The pinned
toolchain satisfies both. The workspace does not declare a minimum supported
Rust version of its own yet.

## Related work

PAS builds on a long line of work on agent mobility, durable execution,
capability systems and checkpointing, and on recent proposals for agent state
interchange. [`research/prior-art-matrix.md`](research/prior-art-matrix.md)
compares nineteen existing works with the clauses of the migration contract.

## License

A license has not been chosen yet. Until one is added, all rights are
reserved.
