# Conformance

The conformance suite, including negative tests: cases an implementation must
reject, such as a tampered journal, a rolled-back checkpoint or a call made
under a stale epoch.

| Path | Content |
| --- | --- |
| [`catalog.md`](catalog.md) | The negative cases: precondition, attack or fault, expected rejection, and the part of PAS each case binds to. |
| [`journal/`](journal/) (`pas-conformance-journal`) | The cases bound to the journal, run against `pas-journal`. |

Each test is named after the case it implements (`n_tam_01_…` for
N-TAM-01). Each case also has an accepting twin (`n_tam_01_twin`): the same
setup without the attack, which must be accepted, so that a rejection is
shown to come from the attack and not from a broken setup.

The tests use only the public interface of the implementation. Bytes that a
correct writer never produces (a payload that is not deterministic, an
intent without an idempotency key, an object signed under another context
label) are built from `specification/journal.md` by the suite itself, not
by the implementation; one twin checks that the suite's encoding and the
implementation's writer produce the same bytes.

```sh
cargo test -p pas-conformance-journal
```

## Cases bound to the journal

| Case | Test | State |
| --- | --- | --- |
| N-TAM-01 | every bit of every entry of a six-entry journal flipped, 10,576 variants | Runs |
| N-TAM-02 | each middle entry removed | Runs |
| N-TAM-03 | each pair of adjacent entries swapped | Runs |
| N-TAM-04 | entry signed by another key, before and after a lease transfer | Runs |
| N-TAM-05 | longer integer form, unsorted keys and duplicate key in the content, longer integer form in the header | Runs |
| N-RBK-01 | journal cut before a head known from a lease transfer or from the last entry; journal rolled back and continued by the previous writer | Runs |
| N-DUP-02 | intent without key, without class, without both; undefined class; key of the wrong length | Runs |
| N-DUP-05 | result naming a message, with another key, with another intent's hash, or naming an entry at or after itself | Runs |
| N-DUP-09 | second result, by the same writer and by the next writer after a lease transfer | Runs |
| N-DUP-10 | result for an intent that a retry under the same key has replaced | Runs |
| N-DUP-11 | intent under a new key with 128 intents open | Runs |
| N-RPL-05 | entry of another agent's journal, written by the same key | Runs |
| N-RPL-06 | entry payload signed under another context label | Runs |
| N-RBK-07 | | Waits for a storage adapter whose engine keeps history (I.7b) |
| N-FLT-09 | | Waits for a durable storage adapter and a process that can be killed mid-append (I.7b) |

The cases bound to the package, to ownership and to migration wait for the
parts of PAS they test (I.3, I.4, I.5).
