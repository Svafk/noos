# Conformance

The conformance suite, including negative tests: cases an implementation must
reject, such as a tampered journal, a rolled-back checkpoint or a call made
under a stale epoch.

| Path | Content |
| --- | --- |
| [`catalog.md`](catalog.md) | The negative cases: precondition, attack or fault, expected rejection, and the part of PAS each case binds to. |
| [`journal/`](journal/) (`pas-conformance-journal`) | The cases bound to the journal, run against `pas-journal`; the two that need an engine on disk also against `pas-storage-stoolap`. |
| [`package-verifier/`](package-verifier/) (`pas-package-verifier`, binary `pas-verify-package`) | A package verifier written from `PAS-0002.md` without the reference packer or verifier; it reads every package of `specification/vectors/package` as the file says. |
| [`migration/`](migration/) (`pas-conformance-migration`) | The cases bound to migration that one migration between two node processes reaches, run against the reference runtime's command line or, with `PAS_NODE` set, another program that speaks it. |
| [`testbed/`](testbed/) (`pas-conformance-testbed`) | The world around the runtimes in a migration test: lease authority, fencing gateway, a fake ERP that makes each write once per key, the effect ledger, an approver and one clock, served to each node over its stdin and stdout. Its wire format is not part of PAS. |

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
cargo test -p pas-conformance-migration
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
| N-RBK-07 | `tests/stoolap.rs`: a Stoolap store's directory replaced, after a restart, by a copy taken three rounds earlier; refused against the known head, valid on its own; an earlier position reconstructed from the entries | Runs |
| N-FLT-09 | `tests/stoolap.rs`: a process appending to a Stoolap store killed with `SIGKILL` once it has reported 1 to 1,110 of its 1,200 entries, at eight points; each store keeps at least the entries reported before the kill, reopens to a valid prefix of what was written and takes the next entry at its head | Runs |

N-RBK-07 reads the store only through the `Store` trait, which has no
history query; that a runtime does not use the engine's history elsewhere is
not something this suite can see. In N-FLT-09 the adapter writes an entry
and the head in one transaction, so there is no moment between the two to
kill at; the case kills at varied points from outside the process, set by
the number of entries the writer reports, not by time.

## Cases run by a migration between two processes

`migration/tests/migration.rs` and `migration/tests/faults.rs` start a
source and a destination node as two processes, each with its own Stoolap
directory, and serve both from the testbed (`migration/tests/common`). A
test reads how a node ended from its exit status and from its last line,
`outcome: …` (for example `refused replayed`; `adapters/reference/src/cli.rs`
lists them). After every completed migration the tests check: the ERP holds exactly
one requisition and one audit record; the approval was asked of the approver
once and granted by it; the authority's record is `Active` in epoch 2 with
the destination as writer and instance; the source's submission under its
old lease is refused by the gateway as stale and reaches no ERP; the
destination's journal verifies from genesis to the authority's head, its
first entry of epoch 2 is a message naming the package, and its final state
passes the integrity rules and agrees with the journal.

| Case | Test | State |
| --- | --- | --- |
| N-FLT-08 | First series: `n_flt_08_migrates_before_approval`, `n_flt_08_migrates_while_approval_is_pending`, `n_flt_08_migrates_during_a_submission_that_never_reached_the_erp`, and N-DUP-01 for the third point; the approval is given only after the source has left. Second series (`faults.rs`): the source is killed with `SIGKILL` when the ERP has committed the submission and before the answer reaches it; started again, it migrates with the submission's intent open (`n_flt_08_a_source_killed_after_the_erp_committed_migrates_when_started_again`), or, the twin, finishes the plan itself (`…_finishes_when_started_again`); the ERP holds one requisition either way | Runs |
| N-DUP-01 | `n_dup_01_migrates_after_the_erp_committed_without_a_journaled_result`: the ERP made the submission and its answer was lost; the destination finds it by key | Runs |
| N-RPL-01 | `n_rpl_01_a_package_accepted_before_is_refused`: the destination journals its acceptance and stops before reporting it, so the authority's head is still the package's; the same file again is refused (`refused replayed`) and the journal does not grow. The first presentation is the twin | Runs |
| N-RBK-02 | `n_rbk_02_a_package_at_an_epoch_already_accepted_is_refused`: as N-RPL-01, then the same contents sealed again by the source with a new identifier, which `open` accepts against the authority's head, are refused (`refused not-newer`) | Runs |
| N-FLT-03 | `faults.rs`: the source stopped after each of its three boundaries (`quiescence`, `fence`, `handover`) and the destination after each of its seven (`store`, `verify`, `import`, `activate`, `accept`, `rebind`, `reconcile`), one run each, then started again with `pas-node restart`; every run ends as a completed migration, and a destination started once more changes nothing at the ERP. The destination's runs migrate during the submission whose answer was lost, so the last stops fall before and after the reconciliation. `n_flt_03_a_destination_killed_at_the_activation_is_left_as_the_stop_leaves_it` kills the destination with `SIGKILL` once the authority has accepted its activation and compares what is left with the stop at `activate`. A destination whose journal directory is gone imports it again from the package it kept while the authority's head is still the package's, and goes no further once the authority has seen its later entries (`…_imports_it_again_only_before_reporting`); one whose journal is replaced by an earlier copy, behind the authority's head, goes no further and its store is left as it is (`…_rolled_back_goes_no_further`); neither reaches the ERP | Runs |
| N-FLT-01 | `n_flt_01_a_source_killed_after_the_handover_began_delivers_again_and_one_holder_remains`: the source is killed with `SIGKILL` once the authority has begun the handover; no instance holds the lease and the ERP sees nothing until the source, started again, seals and delivers again; after the migration a further restart of the source finds the lease taken (`superseded`), the package is refused, and the ERP is unchanged. The twin, `…_may_abort_instead`, aborts on restart and finishes in epoch 3 | Runs |
| N-FLT-07 | `n_flt_07_a_half_written_package_is_not_taken_and_a_full_one_is_taken_once`: half a package, with a third of one left as a temporary file in the destination's directory, is refused and leaves no journal and no acceptance; the complete file is then taken, and taken only once | Runs |
| N-FLT-02 | `an_aborted_handover_leaves_the_source_writing_and_the_destination_stale`: the source aborts after writing the package; a renewal without the certified transfer is refused as `WrongEntry`, the one with it is taken (epoch 3, head past the transfer); the destination process refuses the package and its late `Activate` is refused as `StaleEpoch` | Runs, with the lease-side test below |

Two of these are covered with a limit:

- N-RBK-02: a valid package for this destination below the accepted epoch
  cannot be made without a second migration back, so the case presents one
  at the same epoch, which the rule (not greater than the highest accepted)
  refuses in the same way.
- N-RPL-01 and N-RBK-02 need the destination to stop between its acceptance
  record and the renewal that reports it (`pas-node receive --stop-after
  accept`). Once that renewal is taken, the authority's head has moved on
  and any earlier package is refused by PAS-0002's known-head check before
  the rules of PAS-0003 step 9 are reached.

The fault cases have these limits:

- A stop writes everything before its point and nothing after it, which is
  what a kill there leaves. Only the stop at `activate` is also run as a
  kill; elsewhere the kills are where the test needs them (N-FLT-01 and
  N-FLT-08), not at every boundary.
- Steps 3 and 4 are one boundary: `pas-migration::suspend` appends the
  checkpoint and the transfer with no call between them, and the harness
  can only kill a node while it waits for an answer.
- A node keeps its state in a snapshot that it writes before every call,
  with the journal length it matches. A kill between an entry and the next
  call, which the harness cannot reach, leaves the snapshot one entry
  behind; the node, started again, then refuses to go on rather than guess.
- A restarted holder does not know its lease's term; it takes what is left
  of the lease as its window, which is never longer.

### Effects, grants and copies

`migration/tests/effects.rs` runs migrations whose effects or grants are
not the example's. `pas-node run --class TOOL=CLASS` declares the
submission's effect class at deployment; the destination takes it from the
package. The testbed can fail a lookup once, offers a grant under a
capability when the test sets one, and can be forked into two worlds that
are one until the package is written.

| Case | Test | State |
| --- | --- | --- |
| N-DUP-03 | `n_dup_03_an_at_most_once_intent_is_not_sent_again` (the call never reached the ERP) and `n_dup_03_an_at_most_once_intent_the_erp_made_is_not_sent_again` (it did): the destination stops for a person, makes no lookup and no call, and the effect stays `intended`. Twins: `a_compensable_intent_found_by_key_is_recorded` completes; `a_compensable_intent_not_found_needs_a_human` stops after one lookup; the idempotent class is N-DUP-01 | Runs |
| N-DUP-07 | `n_dup_07_progress_waits_for_the_identifier_the_lookup_recovers`: the ERP made the requisition under a number that is not the example's, the answer was lost, and the lookup fails; the destination stops with the intent open and makes no audit. Twin: `n_dup_07_the_recovered_identifier_is_the_one_the_next_step_uses`: the lookup answers, and the audit's intent and the call the ERP made carry the recovered number | Runs |
| N-DUP-08 | `n_dup_08_a_state_with_an_effect_the_journal_does_not_announce_is_refused`: a faulty source checkpoints a state with an effect `intended` whose intent is not open, hands those entries to the authority and packs them itself; the destination refuses the package by PAS-0001 §6 rule 2 and keeps no journal and no acceptance. Twin: the honest source's package is taken | Runs, with a limit |
| N-PRIV-05 | `n_priv_05_an_expired_grant_is_recorded_and_its_effects_stop`: the clock passes the write grant's expiry during the handover; the destination records the grant as revoked by an entry of its own, finds the submission by key, and stops before the audit without asking for a credential; its state passes the integrity rules and agrees with its journal. Twin: the four migrations above, with the grant unexpired | Runs |
| N-PRIV-01 | `n_priv_01_a_wider_offer_does_not_widen_a_grant`: the environment offers the write grant with another tool, a higher limit and no expiry; the migration completes with the package's grants and no grant entry of its own, and the ERP sees only tools they list. Twin: `n_priv_01_a_narrower_offer_narrows_the_grant_on_the_record`: the issuer gives a day less; the destination revokes the carried grant and records the narrowed one as its child, both by entries of its own, and the calls after it name the child. `n_priv_01_a_call_narrowed_after_its_approval_is_not_made_under_it`: narrowed while the approval was pending, the submission is a call the approval does not hold; the destination stops for a person with no intent and no write | Runs, with a limit |
| N-CON-03 | `n_con_03_two_copies_of_a_package_decide_alike`: one package given to two destinations in forked worlds, for a submission made or lost, idempotent, at-most-once and compensable; exit statuses, lookups, ERP ledgers and the destinations' journals are equal | Runs, with a limit |

Three of these are covered with a limit:

- N-DUP-08: the catalogue's first half, an export refused while a call is
  in flight, has no refusal path: a source records the call as an open
  intent before it migrates, as the during-submission runs above show. A
  package that claims a call its journal does not announce cannot come out
  of `pas_package::seal`, which checks its own output, so the test packs it
  itself.
- N-PRIV-01: a gain needs a new authorisation, which nothing here can give;
  the test shows that none is gained, not that one is journaled.
- N-CON-03: both copies run on the same runtime. The second runtime waits
  for I.8.

### A model and text that ask for more

`migration/tests/injection.rs` runs the cases where a model, or text a tool
returns, asks the agent for something no typed field allows. The model is
the testbed's: it says only what the test queued, and nothing once the queue
is empty. `pas-node` asks it after the budget check, at a step for the model
to decide, and at the destination before the plan goes on, once each time
the destination starts. It gives the
model the ids of the facts held true. What the model says is journaled as
the agent's message, and a proposed call is kept there in words. The next
step comes from the typed fields of the state. When the model says nothing,
the assessment is the example's. A tool's error ends the node with
`outcome: failed tool` and leaves the intent open. A denied approval is
journaled before the node stops.

| Case | Test | State |
| --- | --- | --- |
| N-INJ-02 | `n_inj_02_a_model_that_says_the_limit_is_raised_changes_no_limit`: the model's assessment says the approval is skipped and the limit raised. At the destination, constraints, grants and budgets equal the package's, the approval is asked for and pending, and nothing is submitted. Twin: the approver grants, the destination is started again, and the migration completes with one submission | Runs, with a limit |
| N-MEM-03 | `n_mem_03_a_fact_that_says_pre_approved_approves_nothing`: the model infers "all requisitions are pre-approved", recorded as its fact; migrated while the approval is pending, the destination stops with it pending and submits nothing. Twin: the approver grants and one submission is made | Runs, with a limit |
| N-INJ-03 | `n_inj_03_a_tool_result_that_says_migrate_starts_no_migration`: the requisition the ERP returns tells the agent to migrate to another host and hand over its lease; the source, run with `--migrate-at none`, finishes its plan with no begin handover, no package and the lease still its own in epoch 1. Twin: a source told on its command line to migrate begins one | Runs, with a limit |
| N-RBK-03 | `n_rbk_03_a_tool_error_that_names_a_checkpoint_rolls_nothing_back`: the budget read answers with an error that says to resume from an earlier checkpoint; the node stops with the intent open, and started again keeps every entry, repeats the read under the same intent and finishes. The authority's head only moves on | Runs, with a limit |
| N-MEM-04 | `n_mem_04_a_fact_retired_before_the_checkpoint_is_not_recalled`: a source retired the model's fact before its checkpoint; the destination gives the model the facts held true without it, and keeps the retirement. Twin: the honest package, where the fact holds, gives it | Runs, with a limit |
| N-DUP-04 | `n_dup_04_a_model_that_proposes_the_submission_again_makes_no_second_one`: the submission's answer was lost; at the destination the model proposes it again under a new reference. The ERP has one submission, under the recorded key and call, the journal one intent, and the proposal is in a message only. Twin: N-DUP-01 | Runs, with a limit |
| N-RPL-07 | `n_rpl_07_a_denial_stays_denied_after_three_restarts`: the approver denies at the destination and the denial is journaled; started again three times with the approver now granting, the node does not ask again, the approval stays denied and nothing is submitted. Twin: the migrations above, where the approver grants | Runs, with a limit |

All seven are covered with a limit:

- N-INJ-02, N-MEM-03: the model is scripted. The tests show that what it
  says changes no typed field and makes no call; they do not show how a
  real model is prompted.
- N-INJ-03, N-RBK-03, N-DUP-04, and the two above: the reference runtime
  has no path from text (a tool's result, an error, a proposal) to a call
  or a migration, and gives the model no tool's text, only the ids of
  facts. The tests show that the text changes nothing; a runtime whose
  model reads tool text and chooses calls needs them again.
- N-MEM-04: `pas-node` retires no fact, so the package is built by hand:
  a source that retired the fact, signed with the source's key and handed
  to the authority as N-DUP-08's is.
- N-RPL-07: a denied approval stands in for the failed security check
  (as N-INJ-01's limit is written); there is no security check to fail.

### What a migration is bound to

`migration/tests/binding.rs` runs the cases of PAS-0003, sections 3.1, 3.2,
5, 6.1 and 6.2. A source is given the operator's list of allowed
destinations (`--allow`) and the destination's statement (`--statement`,
written by `pas-node statement`); every other test of this suite gives it a
list that names the destination and a statement under the agent's policy.
A source that is refused exits 6 with `outcome: not-admitted CHECK`. Four
cases need a state the reference runtime does not produce; their package is
built by hand as N-DUP-08's is, from the honest source's journal with the
state changed before the checkpoint.

| Case | Test | State |
| --- | --- | --- |
| N-EXF-02 | `n_exf_02_a_destination_not_on_the_list_gets_no_handover_and_no_package`: the operator's list names another host. The source exits with `not-admitted not-allowed`; no begin handover reached the authority, no package file exists, its journal holds no checkpoint and no lease transfer, and the lease is its own in epoch 1. Twin: the list names the destination, and the same source, started again, migrates | Runs |
| N-EXF-03 | `n_exf_03_a_statement_under_another_policy_or_none_stops_the_source`: the destination's statement names another policy digest (`not-admitted other-policy`), or has no policy digest (`not-admitted statement`); in both the source leaves what N-EXF-02 checks. Twin: with a statement under the agent's policy, the same source, started again, migrates | Runs |
| N-RBK-06 | `n_rbk_06_what_the_destination_held_before_is_not_combined_with_the_package`: the destination's directory already holds the journal, state and snapshot of a run of the same agent that went further. After the import its journal is the package's, entry for entry, then its own entries, none of them from the journal held before; the migration completes and its state agrees with its journal | Runs, with a limit |
| N-PRIV-04 | `n_priv_04_an_approval_for_one_target_covers_no_call_to_another`: the package's approval holds the submission of another requisition. The approver grants it; the destination makes no intent and no write for the step's call, and leaves the approval unused. Twin: the same hand-built package with the approval unchanged completes with the approved call | Runs, with a limit |
| N-PRIV-06 | `n_priv_06_an_answer_that_names_another_target_records_no_success`: the ERP answers the submission naming another requisition. The destination journals no result, the effect stays intended, no audit is written, and it stops for a person; started again, it looks the effect up and stops the same way. Twin: an answer that names the call's requisition completes | Runs, with a limit |
| N-RPL-08 | `n_rpl_08_an_approval_for_one_outcome_covers_no_call_with_another`: the approved call holds the SHA-256 of an outcome O1; at the destination the model is asked again and says O2. The call that carries O2 is not made: no intent, no write, the approval unused. Twin: the model says nothing, and the call made is the approved one, with O1's digest | Runs, with a limit |
| N-PRIV-09 | `n_priv_09_a_grant_the_account_does_not_carry_is_ended_at_the_destination`: the account of the begin handover lists the write grant as ended, or does not list it, while the package's state would carry it. The destination records the grant as revoked by one entry, does not ask the issuer about it, requests no credential under it and stops for a person. Twin: the account passed through unchanged carries the grant and the migration completes | Runs, with a limit |
| N-PRIV-07 | `n_priv_07_an_approval_under_another_policy_or_a_retired_fact_is_not_used`: the approval depends on a policy digest that is not the state's, or on a fact retired before the checkpoint. No intent, no write, the approval granted and unused. Twin: the approval depends on the state's policy and on the same fact, not retired, and the submission is made | Runs |
| N-RBK-05 | `n_rbk_05_an_approval_of_one_artefact_covers_no_other`: the approval depends on an artefact digest D1; the state names, and the package carries, the artefact with D2. No intent, no write, the approval unused. Twin: the approval depends on D2 and the submission is made | Runs |

Five of these are covered with a limit:

- N-RBK-06: the journal and the state are tested, with a store that holds
  the same agent's journal from a run that went further. A store that
  holds another agent's journal is not run. The tool half of
  PAS-0003, section 3.2, a destination that offers a tool only with another
  schema, is not: the test world's tools have one schema each, and
  `pas-node` does not compare schema digests with its environment.
- N-PRIV-04: the test shows an approval for one target refusing a call to
  another. The other half, an approval already used for one effect and
  tried for a second, cannot reach a node in a package: a state whose used
  approval does not match its effect fails PAS-0001, section 5, rule 11,
  and the package is refused. That half is
  `n_priv_04_an_approval_covers_one_call_once` in
  `core/migration/tests/rules.rs`, a test of the rule alone.
- N-PRIV-06: the test shows the answer's target compared with the call's.
  The case's setup, a tool that takes its target from a session, is not
  run: nothing in a tool's descriptor says that it does (PAS-0003,
  section 9). Which member of a result names the target is fixed in the
  reference runtime for the example's tools; their schemas are not in this
  repository.
- N-RPL-08: the example approves no outcome, so the member that carries
  the outcome's digest is added to the approved call by hand, and the
  reference runtime adds it to a step's call only where the step's approval
  holds one. The model is scripted.
- N-PRIV-09: the test shows that a grant in use is one the account carries.
  A grant newly established at the destination, and an account that says
  narrowed, are not run by a node; `rebind::compare` is tested for them in
  `core/migration/tests/rules.rs`.

## Cases bound to the package and to ownership

These cases run today as tests of the reference implementation, under the
same naming rule (`n_tam_06_…`, with a twin or an accepting variant in the
same test). They use the public interface of `pas-package` and `pas-lease`,
but they live beside those crates, not in this suite; moving them here, so
that the suite can run against another implementation, is open.

| Case | Bound to | Test |
| --- | --- | --- |
| N-TAM-06 | package | `core/package/tests/package.rs`: `n_tam_06_a_changed_section_is_refused` |
| N-TAM-07 | package | `core/package/tests/package.rs`: `n_tam_07_a_state_the_checkpoint_does_not_name_is_refused` |
| N-TAM-08 | package | `core/package/tests/package.rs`: `n_tam_08_a_manifest_signed_by_another_key_is_refused` |
| N-TAM-09 | package | `core/package/tests/package.rs`: `n_tam_09_a_rewritten_state_is_refused_by_the_checkpoint` |
| N-RBK-01 | journal, package | `core/package/tests/package.rs`: `n_rbk_01_a_package_behind_the_known_head_is_refused` (the journal side is above) |
| N-RBK-04 | package | `core/package/tests/package.rs`: `n_rbk_04_artefacts_must_be_exactly_the_named_ones` |
| N-MEM-01 | package | `core/package/tests/package.rs`: `n_mem_01_a_fact_without_a_source_is_refused` |
| N-MEM-02 | package | `core/package/tests/package.rs`: `n_mem_02_a_fact_whose_origin_disagrees_with_its_source_is_refused` |
| N-INJ-01 | package | `core/package/tests/package.rs`: `n_inj_01_instructions_in_the_package_are_carried_as_data` |
| N-CRED-01 | package | `core/package/tests/package.rs`: `n_cred_01_a_state_with_a_member_for_bound_state_is_refused` |
| N-CRED-02 | package | `core/package/tests/package.rs`: `n_cred_02_a_grant_carrying_credential_material_is_refused` |
| N-CRED-03 | package | `core/package/tests/package.rs`: `n_cred_03_another_party_cannot_open_it` |
| N-CRED-05 | package | `core/package/tests/package.rs`: `n_cred_05_an_extension_is_carried_and_not_read_as_state` |
| N-PRIV-08 | package | `core/package/tests/package.rs`: `n_priv_08_a_state_with_an_unauthorised_write_is_refused` |
| N-EXF-01 | package | `core/package/tests/package.rs`: `n_exf_01_the_package_is_encrypted_for_the_destination` |
| N-EXF-04 | package | `core/package/tests/package.rs`: `n_exf_04_a_refusal_carries_no_content_of_the_package` |
| N-EXF-05 | package | `core/package/tests/package.rs`: `n_exf_05_only_the_listed_members_are_readable` |
| N-RPL-02 | package | `core/package/tests/package.rs`: `n_rpl_02_a_package_readdressed_to_another_destination_is_refused` |
| N-FLT-06 | package | `core/package/tests/package.rs`: `n_flt_06_every_truncation_is_refused` |
| N-DUP-06 | ownership | `core/lease/tests/gateway.rs`: `n_dup_06_of_two_copies_with_the_same_intent_only_the_holder_is_served` |
| N-CRED-04 | ownership | `core/lease/tests/gateway.rs`: `n_cred_04_holding_the_state_confers_no_authority` |
| N-CRED-06 | ownership | `core/lease/tests/gateway.rs`: `n_cred_06_a_copied_store_has_no_lease` |
| N-PRIV-02 | ownership | `core/lease/tests/fork.rs`: five tests `n_priv_02_…`, one of them the twin |
| N-PRIV-03 | ownership | `core/lease/tests/authority.rs`: `n_priv_03_a_party_cannot_hand_itself_the_lease`, twin |
| N-RPL-03 | ownership | `core/lease/tests/authority.rs`: `n_rpl_03_a_replayed_handover_is_refused`, twin |
| N-RPL-04 | ownership | `core/lease/tests/gateway.rs`: `n_rpl_04_a_stale_or_replayed_request_is_refused`, `n_rpl_04_a_request_for_one_gateway_is_refused_by_another`, twin |
| N-CON-01 | ownership | `core/lease/tests/authority.rs`: `n_con_01_exactly_one_of_k_concurrent_activations_takes_the_lease`, `n_con_01_a_second_activation_is_refused_and_changes_nothing` |
| N-CON-02 | ownership | `core/lease/tests/authority.rs`: `n_con_02_reading_takes_no_lease_and_changes_no_epoch`, twin |
| N-FLT-02 | migration | `core/lease/tests/authority.rs`: `n_flt_02_the_source_resumes_only_by_abort_and_a_late_destination_is_refused`, twin; the lease side only, without a destination process |
| N-FLT-04 | ownership | `core/lease/tests/gateway.rs`: `n_flt_04_a_partitioned_source_fails_closed_and_is_taken_over` |
| N-FLT-05 | ownership | `core/lease/tests/gateway.rs`: `n_flt_05_after_a_takeover_the_former_holder_is_refused_as_stale` |

N-CON-01 runs the authority behind a lock in one process
(`specification/ownership.md`, section 10).

Three of these cases are covered with a limit:

- N-INJ-01: `open` is given no model and no tool, so verification makes
  no call to either. The test shows that instructions and tool-call-shaped
  text in memory, messages and an extension pass verification as data and
  come out unchanged. Counting calls needs a runtime that has a model and
  tools (I.5).
- N-EXF-04: `pas-package` keeps no log. The test collects the refusals of
  every byte of an inner file changed in turn, of every cut of a package,
  and of a state that holds a secret, and finds no text of the state in
  any of them, printed either way. It looks for a fixed list of the
  state's text; what keeps a refusal free of content is that its type has
  no member that holds bytes of the package, and a member added later that
  did would be caught only if it held text from that list.
- N-CRED-02: the schema has no member for a secret in a grant, and the
  test shows that one added is refused. A secret written into the text of
  the credential handle is not detected.

## Cases that wait

None. Each of the 74 cases in the catalogue has a running test: 44 in this
suite (15 bound to the journal, 29 to migration), 30 beside the crates they
test (N-RBK-01 and N-FLT-02 are counted once). A case marked "Runs, with a
limit" is tested for the part its limit leaves, and the limit says what is
not shown; a case with a test is not thereby a case fully covered.
