# Adapters

Runtime adapters: glue between PAS and a specific agent runtime or framework,
one crate per runtime.

| Crate | Content | Status |
| --- | --- | --- |
| `reference/` (`pas-runtime-reference`, binary `pas-node`) | Reference runtime: runs the procurement scenario of `examples/enterprise-procurement` against the testbed of `conformance/testbed`, keeps its journal on Stoolap, and migrates the agent between two processes in the order of PAS-0003 | Draft; no model, the next step comes from `next_action` |

## `pas-node`

```text
pas-node run --dir D --migrate-at POINT --package F --to-sign HEX32
             --to-encrypt HEX32 --authority HEX32 --gateway HEX16
             --instance HEX16 [--abort] [--allow FILE] [--statement FILE]
pas-node receive --dir D --package F --seed HEX32 --authority HEX32
                 --gateway HEX16 --instance HEX16
```

- `run` is the source. It deploys the agent in the empty directory `D`,
  takes the lease, and runs the plan to `POINT` (`before-approval`,
  `awaiting-approval` or `during-submission`). It then appends the
  checkpoint and the lease transfer, begins the handover at the authority,
  and writes the sealed package to `F` under a temporary name, synced and
  renamed. With `--abort` it then aborts the handover, journals the
  certified transfer and finishes the plan itself.
- `receive` is the destination. It keeps a copy of `F` in `D`, reads the
  authority's head, accepts the package (PAS-0002 §7 and the three rules of
  PAS-0003 step 9), imports the journal, takes the lease, journals which
  package it accepted, reconciles every open intent by its class, and runs
  the plan to its end.

Both renew the lease with the entries since the authority's head before
every ERP call, and make every ERP call through the gateway. A node reads
time only from the testbed. Its standard input and output carry the
testbed's frames; it reports on standard error.

Before it migrates, `run` makes the checks of PAS-0003, section 3.1:
`--allow FILE` names the operator's list of allowed destinations (one a
line: signing key and encryption key in hexadecimal), and `--statement
FILE` the destination's signed statement, which
`pas-node statement --seed HEX32 --policy HEX32 --issued-at MS --out FILE`
writes. Without a list that names the destination and a statement under
the agent's policy, the source writes nothing of the migration and exits 6.
`pas-node restart` and `--stop-after`, `--class` and the outcome line are
described in `reference/src/cli.rs`.

Exit status: 0 done; 1 failed; 2 the package was refused; 3 a person must
decide; 4 the lease authority refused a request, or the lease is another
instance's; 5 stopped, as asked; 6 the source does not migrate to this
destination; 64 bad arguments.

What the scenario takes from the example rather than from a model or a
person: the deployment (entries 0 to 6 and the state that reflects them),
the call each step makes, the model's assessment after the budget check,
and the text of the approval request and answer. The state at each
migration point is built by the runtime from typed fields; the tests
compare it with the example's state at that point. It differs only in the
requisition's document, for which the runtime carries real bytes.
