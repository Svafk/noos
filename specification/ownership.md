# Ownership: lease, epoch, fencing and fork

Status: draft, version 0. This document grows with the reference
implementation in `core/lease` and is not stable.

An agent has at most one owner at a time: one runtime instance that may
append to its journal and act for it. This document specifies how ownership
is held, handed over, taken back and taken over, how parties outside the
runtime refuse a former owner, and how a new agent is forked from an
existing one. It builds on the journal ([`journal.md`](journal.md)), whose
lease transfer entry records every change of writer, and on the state model
([PAS-0001](PAS-0001.md)).

Two live copies of one agent acting under the same identity is not a valid
state. The rules below do not make it impossible for a copy to exist; they
make it impossible for a copy without the lease to append a journal entry
that any verifier accepts, or to obtain a credential from a party that
checks the epoch.

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html).

## 1. Parties

- **Holder.** The runtime instance that owns the agent. It holds the private
  key of the journal's current writer and an instance identifier, 16 random
  bytes it chose when it started. Several processes may hold the same
  writer key (for example several workers of one destination); only one of
  them is the holder.
- **Authority.** The lease authority of the agent. It keeps the lease
  record (section 2), decides every change of ownership by comparing and
  swapping that record, and signs certificates (section 5). In this version
  the authority is one process; a distributed authority is out of scope
  (section 10).
- **Gateway.** A party that issues credentials or performs effects for the
  agent and checks the fencing token (section 7) before it does.
- **Principal.** The party the agent acts for. Its public key is registered
  with the authority and authorises a forced takeover (section 6.3).

## 2. The lease record

The authority keeps one record per agent:

| Field | Content |
| --- | --- |
| `journal` | The agent identifier. |
| `epoch` | The epoch of the journal's current position. |
| `writer` | The public key of the writer of that epoch. |
| `head` | `seq` and hash of the last journal entry the authority knows of, or none for an empty journal. |
| `principal` | The public key of the principal. |
| `state` | `Pending { deadline, source }` or `Active { instance, expires }`. |

An agent is registered by the operator of the authority with its genesis
position (identifier, first writer, first epoch) and its principal, in state
`Pending` with no head; or by a fork (section 8).

`epoch`, `writer` and `head` describe the position the journal has reached as
far as the authority knows: its **known position** (`journal.md`, section
5.3). A verifier that asks the authority uses it to detect a journal that
was truncated or that continued on another branch.

`Pending` means the writer of the epoch has been named but no instance has
taken the lease: after registration, after a handover and after a
takeover. After a handover, `source` is the writer and the instance that
held the lease before it, which alone may abort (section 4.3); otherwise it
is none. `Active` means
the instance `instance` holds the lease until the authority's clock reaches
`expires`.

## 3. Requests

Every request to the authority is a signed object (`journal.md`, section 3)
under the context label `pas.lease.request.v0`. Its payload names the
operation, the agent, the epoch the requester believes is current, and the
requester's clock:

```cddl
request = {
  0 => 0,                  ; format version
  1 => agent-id,           ; journal
  2 => uint,               ; epoch the request expects
  3 => uint,               ; at: requester's clock, ms since 1970
  4 => operation
}

operation = [0, instance, entries]              ; renew
          / [1, instance, entries, grants]       ; begin handover
          / [2, instance]                        ; activate
          / [3, instance]                        ; abort
          / [4, writer: key, deadline]           ; take over
          / [5, instance, agent-id, writer: key, principal: key]
                                                 ; fork (section 8)

instance = bstr .size 16
entries  = [* bstr]        ; signed journal entries since the head, in order
key      = bstr .size 32
deadline = uint
grants   = [* [grant-id: uint, disposition: 0 / 1 / 2 / 3]]
           ; carried, narrowed, ended, new (section 4.2)
```

A request is accepted only if all of the following hold, and otherwise it
is refused and changes nothing:

1. Its `journal` names a registered agent and its `epoch` is equal to the
   record's `epoch`. A request with another epoch is refused as stale,
   whoever signed it, and the refusal names the current epoch: a former
   holder learns that it was superseded.
2. It verifies under `pas.lease.request.v0` against the key the operation
   requires (the sections below name it).
3. For an operation of the holder (renew, begin handover, fork), its `at`
   is greater than the `at` of the holder's last accepted request; the
   activation sets the first. A renewal cannot be replayed to extend the
   lease of a holder that has gone. The other operations change the epoch
   or the state they require, so a replay of them fails rule 1 or rule 4.
   Clocks of different parties are never compared.
4. The record is in the state the operation requires, compared with the
   expected `epoch`, `head` and `state` in one atomic step. A refused
   request does not advance the head, does not consume a handover, and
   cannot be made to succeed by repeating it; a retry is a new request with
   fresh values.

A party that only reads (inspects the record, verifies a journal or a
package) sends no request, takes no lease and changes no epoch.

## 4. Holding and handing over

### 4.1 Activation and renewal

**Activate** (`[2, instance]`), signed by the record's `writer`, in state
`Pending` before its deadline: the record becomes `Active { instance,
expires: now + T }`. Of several instances that request activation for the
same epoch, exactly one succeeds; the others are refused because the state
is no longer `Pending`.

A runtime MUST be activated before it makes any model call, tool call or
credential request for the agent, and before it appends to the journal. It
MUST stop on refusal.

**Renew** (`[0, instance, entries]`), signed by the `writer`, in state
`Active` with the same `instance`: `entries` are the journal entries the
holder has appended since `head`, in order, possibly none. The authority
accepts them one after another from `head` by the rules of `journal.md`
section 5.2, with its own key as the authority key, so each must link to
the one before and be signed by the writer of its epoch or certified by
the authority. Every entry MUST be of the record's `epoch`, none may be a
handover (section 4.2 reports those), and after them the head MUST be at
the record's `writer` and `epoch`: after an abort or a takeover the holder
reports its certified transfer first, and a renewal without it, even one
with no entries, is refused. If all of this holds, `head` becomes
the position after the last entry and `expires` becomes `now + T`;
otherwise the renewal is refused and `head` does not move. The head
therefore never names an entry that no journal holds.

A renewal is accepted while no takeover has happened, also after
`expires`: until then nobody else can hold the lease, and the holder,
which stopped acting at `T − M` (section 6.1), may resume once the renewal
is accepted.

The authority learns of the journal only through renewals and handovers.
Entries appended after the last accepted renewal are known only to the
holder (section 6.4). The authority checks the entries it is sent and
keeps only the position they reach; it does not store them.

**Renew before a risky effect.** Before it calls a tool whose effect class
is compensable or at most once, the holder MUST renew with the entries up
to and including the intent of that call, and MUST NOT make the call
unless the renewal is
accepted. The authority's head therefore always includes every intent of a
risky effect that was attempted.

### 4.2 Handover

A voluntary handover moves the lease to a destination whose writer key is
`K'`, in the sequence of the migration protocol (PAS-0003, section 3): the
source fences itself, the destination verifies the package, then activates.

1. **Fence.** The holder appends a lease transfer entry naming `K'` and the
   epoch `E + 1`, where `E` is the current epoch. From this entry on, the
   journal accepts nothing signed by the source (`journal.md`, section 5.2).
2. **Begin handover** (`[1, instance, entries, grants]`), signed by the
   `writer`, in state `Active` with the same `instance`: `entries` are the
   entries since `head`, accepted as for a renewal, and the last of them
   is that lease transfer. The record becomes `epoch: E + 1`, `writer: K'`,
   `head`:
   the transfer, `state: Pending { deadline, source }` with the source's
   writer key and instance, and `deadline` is `now` plus the authority's
   handover window. The transfer MUST move to exactly `E + 1`. `grants`
   accounts for every
   grant of the state: whether it is carried unchanged, narrowed, ended at
   the handover, or newly established at the destination. Moving the state
   does not by itself move authority; the account states what moves. The
   authority checks only its form. It keeps the account of an accepted
   begin handover beside the lease record, as the account of the epoch the
   handover began, and gives it unchanged to whoever asks for it with the
   record. It is not a field of the record of section 2: the record keeps
   its form, and how the account is asked for is the authority's interface,
   which this document does not specify. The account is dropped when the
   epoch changes again: by an abort, a takeover or the next handover. An
   authority may bound the length of the account it keeps and refuse a
   begin handover whose account is longer; the reference authority in
   `core/lease` keeps at most 32 grants. That is a limit of the
   implementation, not of the format.
   Comparing it with the grants of the state is the destination's
   (PAS-0003, section 5).
3. **Activate.** The destination, after it has verified the package against
   the authority's known position, activates as in section 4.1.

Between fence and activation no instance holds the lease. This interval is
deliberate: nothing acts for the agent while ownership is undecided.

### 4.3 Abort

**Abort** (`[3, instance]`), signed by the `source` writer with the
`source` instance, in state `Pending` with a `source`: the handover is
cancelled. The record becomes `epoch: E + 2`, `writer`: the source, `state:
Active { instance, expires: now + T }`, and the authority issues a
certificate (section 5) for epoch `E + 2` and the source as writer. The
source appends a certified lease transfer with it and continues. Epoch
`E + 1` is never used.

A destination that activates after an abort is refused: the record's epoch
is no longer the one it expects. The source MUST NOT resume after it has
fenced itself unless its abort was accepted; a destination that verified
the package and then failed does not give the lease back by failing.

An abort is accepted also after the handover's `deadline`, as long as no
destination has activated and no takeover has happened: whichever of
abort, activation and takeover the authority accepts first decides, and the
others are then refused because the state or the epoch has changed.

## 5. Certificates

A certificate is a signed object under the context label
`pas.lease.certificate.v0`, signed by the authority:

```cddl
certificate = {
  0 => 0,                  ; format version
  1 => agent-id,           ; journal
  2 => uint,               ; seq of the lease transfer it authorises
  3 => digest,             ; prev: hash of the entry that transfer follows
  4 => uint,               ; epoch: the new epoch
  5 => key,                ; writer: the new writer
  6 => 0 / 1               ; reason: abort, takeover
}
```

The authority issues a certificate only for its own `head`: `seq` is the
`seq` of `head` plus one and `prev` is the hash of `head`. A certificate
cannot attach to an earlier entry, so a takeover cannot cut off entries
that the authority knows of.

A certificate is carried in field 2 of a lease transfer entry, which is then
signed by the new writer, not by the current one (`journal.md`, section
5.2). Abort and takeover are both recorded in the journal this way; there
is no other way for a writer that did not sign the preceding entry to
continue a journal.

## 6. Takeover and failure

### 6.1 Fail closed

A holder keeps the time `r` at which it sent its last accepted renewal, by
its own clock. It MUST NOT start an external effect of a class other than
pure read, or request a credential, at or after `r + T − M`, where `M` is
the safety margin, until a later renewal is accepted. A holder that cannot
reach the authority therefore stops acting before its lease expires.

`M` MUST cover the largest difference in clock rate between the holder and
the authority over `T` and the time a renewal takes to arrive.

### 6.2 Expiry

The authority MUST NOT issue a takeover certificate for a record in state
`Active` before its clock reaches `expires`, nor for a record in state
`Pending` before its `deadline`.

### 6.3 Forced takeover

**Take over** (`[4, writer, deadline]`), signed by the
`principal`, in state `Active` after `expires`, or in state `Pending` after
`deadline`: the record becomes `epoch: epoch + 1`, `writer`: the named
writer, `state: Pending { deadline, source: none }`, and the authority
issues a takeover certificate for that epoch and writer. A writer that is
not a valid public key is refused. The new writer appends the certified
lease transfer after `head`, and activates as in section 4.1.

The new holder needs the journal up to the authority's `head`. A copy that
lacks entries up to `head` cannot append the certified transfer, because
the certificate binds the hash of `head`.

A former holder that comes back after a takeover is refused by the
authority (its epoch is stale) and by every gateway (section 7). Entries it
appended after `head` are on a branch that no verifier with the known
position accepts (`journal.md`, section 5.3). It MUST stop.

### 6.4 What a takeover can lose

Entries the former holder appended after its last accepted renewal are not
part of the journal after a takeover. By section 4.1 none of them is the
intent of a compensable or at-most-once effect, and by section 6.1 the
holder started no such effect after `r + T − M`.

For example, with `T` = 30 s, renewals every 10 s and `M` = 5 s, a holder
whose renewals stop arriving at time `r` keeps acting until `r + 25 s` by
its clock. The authority allows a takeover from `r + 30 s` by its clock.
What a takeover can lose is what the holder appended in those 25 s:
messages, memory facts, and intents and results of pure-read and idempotent
effects. An idempotent effect it repeats under the same idempotency key has
no further effect. A risky effect whose result was lost leaves its intent
open in the journal, and the new holder reconciles it before acting.

## 7. Fencing

The **fencing token** is the epoch, presented with every credential request
and every effect request to a gateway, together with the instance and a
signature of the writer:

```cddl
credential-request = {
  0 => 0,                  ; format version
  1 => agent-id,           ; journal
  2 => uint,               ; epoch: the fencing token
  3 => instance,
  4 => idempotency-key,    ; the effect the credential is for
  5 => bstr .size 16,      ; nonce, random
  6 => bstr .size 16       ; the gateway the request is for
}
```

It is a signed object under the context label `pas.lease.credential.v0`,
signed by the writer of the epoch. A gateway MUST refuse the request
unless all of the following hold:

0. The request names this gateway, so that a request one gateway admitted
   cannot be presented to another, which has not seen its nonce.
1. The epoch is not lower than the highest epoch the gateway has seen for
   the agent.
2. The authority's record for the agent is `Active` and not expired, with
   this epoch, this instance, and this writer.
3. The nonce has not been used before in this epoch. A gateway that can no
   longer remember the nonces of the epoch refuses the request rather than
   risk admitting a replay.

The gateway reads the authority's record when it checks a request. Rule 1
holds across restarts of the authority's view only if the gateway keeps the
highest epoch it has seen. Rule 2 compares the gateway's clock with the
authority's `expires`; the difference between the two clocks MUST stay
within the margin `M` of section 6.1, or a gateway could serve a holder
after the authority has let another take over.

Holding the state, the journal or a copy of the holder's storage confers no
authority: without an activation by the authority, a copy is refused by
rule 2.

## 8. Fork

A fork creates a new agent from a copy of an existing one. It has a new
agent identifier, a journal of its own that starts at its own genesis, and
authority that is narrowed or divided from its parent's. A fork never
continues the parent's journal and never acts under the parent's identity.

**Fork** (`[5, instance, agent-id, writer: key, principal: key]`), signed
by the parent's writer, in state `Active` with the same instance: the new
agent, its first writer and its principal. The authority refuses it if the
new identifier is the parent's or is registered already, or if the writer
or the principal is not a valid public key (`journal.md`, section 4), and
otherwise
registers the new agent in state `Pending` at epoch 0, with its own genesis
position. Its fork origin (PAS-0001, section 4.1) is the parent's
identifier and the parent's `head`. The parent's lease is not changed.

Every grant of the fork MUST be attenuated from a grant of the parent,
named by its `parent` field, and the parent grant MUST NOT be revoked:

- the capability is the same, and the tools are a subset of the parent
  grant's tools;
- if the parent grant expires, the fork's grant expires no later;
- if the parent grant is bound to a device, so is the fork's grant;
- if the parent grant has a limit, the fork's grant has a limit in the
  same unit, and what the parent has spent under the grant, together with
  the limits given to all forks from it, does not exceed it.

The limit is divided, not copied: what a fork is given is no longer the
parent's. After a fork, the parent may spend under the grant only its
limit less the limits given to its forks, and a party that checks the
parent's spending against the grant (a gateway, or the parent's own budget)
MUST use that remainder. Parent and forks together never spend more than
the parent's limit.

The check is made against the parent's grants as they are in the parent's
verified state, by the party that keeps the sums of limits given to forks
(in the reference implementation, `Shares` beside the authority). A fork
whose grants fail it is refused as a whole and takes no share. In this
version the fork request does not carry the grants, so the authority's
registration and the grant check are two steps; binding them in one
request is an open point (section 10).

## 9. Trust anchors

The verifier of a journal takes the genesis position and the authority's
public key from its own configuration, not from a package or a journal: an
attacker who can choose the authority key can certify any writer. A
package carries copies of them only to be compared (PAS-0002, section 1).

A destination compares the head in a package's manifest with the
authority's known position before it accepts the package. The manifest is
signed by the source; only the authority's head shows that the source did
not package an earlier point of the journal.

## 10. Open points

- The authority is one process. A distributed authority, and what a holder
  may do during a partition of the authority itself, are for a later phase.
- Changing the authority's key is not specified. It could be done with a
  certified entry signed by the old and the new key.
- The test of N-CON-01 in the reference implementation runs the authority
  behind a lock in one process. It shows that the compare-and-swap rule
  admits one holder; it does not show anything about concurrency across
  hosts.
- A journal that cannot be appended to, for example because a faulty
  writer filled the table of open intents, can be continued only by a
  takeover whose new holder first records results for the open intents.
  That such a holder can always do so is not shown.
- A result of an attempt that a retry replaced cannot be recorded
  (`journal.md`, section 5.4). Reconciling an idempotent effect does not
  need it (PAS-0003, section 6). Where such a late result is kept, which
  matters for compensable effects, is still open (PAS-0003, section 9).
- The fork request registers the identity; the check of the fork's grants
  is a separate step against the parent's verified state. Carrying the
  fork's grants, or their digest, in the request would let the authority
  refuse the registration itself.
- The authority checks the entries it is sent but does not store them. A
  new holder after a takeover needs the journal up to the authority's head,
  which it can get only from a copy that has it: a replica, or the former
  holder's storage. Keeping the entries at the authority, so that a
  takeover can always be completed, is for the distributed authority.
- The account of grants in a handover is checked only for its form; the
  authority keeps it (section 4.2) and does not compare it with the state.
  How the source and the destination each decide the disposition of a
  grant, and how the destination compares its decision with the account, is
  PAS-0003, section 5.
- A gateway that keeps nonces per epoch refuses every request of a holder
  that has used up its capacity until the epoch changes. A real gateway
  would bound the nonces it keeps by time: a timestamp in the request,
  requests outside a window refused, the nonces inside it remembered.
- A holder chooses the identifier of its fork, so it can register an
  identifier another party meant to use. Deriving the fork's identifier
  from the parent's identifier and head, or requiring the operator's
  approval of a registration, would prevent this; neither is specified.
- `T`, `M` and the renewal interval are deployment choices; this document
  gives no defaults beyond the example of section 6.4.
