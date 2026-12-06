# PAS journal

Status: draft. This document grows with the reference implementation in
`core/journal` and is not stable. It covers the encoding of signed objects,
the signature envelope, the journal entries, the hash chain and what is
required of storage. The rules of ownership that build on the lease transfer
entry are in [`ownership.md`](ownership.md).

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html).

## 1. Principles

1. Everything that is hashed or signed is encoded in the deterministic CBOR
   subset of section 2. A value has exactly one accepted encoding.
2. Hashes and signatures are computed over encoded bytes. An implementation
   stores and forwards the bytes of a signed object exactly as they were
   signed. It MUST NOT decode and re-encode an object in order to verify it,
   hash it or pass it on.
3. A decoder accepts only what an encoder is allowed to produce. An object
   that breaks any rule of this document MUST be rejected as a whole; there
   is no lenient mode.

These follow from decision K2 in [`decisions.md`](decisions.md).

## 2. Deterministic encoding

Signed objects are encoded in CBOR
([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html)) following its core
deterministic encoding requirements (section 4.2), restricted and completed
by the rules below. The rules do not depend on any deterministic-encoding
profile outside RFC 8949.

### 2.1 Data items

Only these data items are used:

| Item | Major type | Notes |
| --- | --- | --- |
| Non-negative integer | 0 | 0 to 2^64 - 1 |
| Negative integer | 1 | -2^63 to -1 |
| Byte string | 2 | definite length |
| Text string | 3 | definite length, valid UTF-8 |
| Array | 4 | definite length |
| Map | 5 | definite length |
| `false`, `true`, `null` | 7 | simple values 20, 21, 22 |

An encoder MUST NOT produce, and a decoder MUST reject:

- tags (major type 6);
- floating-point values of any width;
- any simple value other than `false`, `true` and `null`, including
  `undefined`;
- indefinite-length byte strings, text strings, arrays and maps, and the
  break code;
- the reserved additional-information values 28 to 30;
- a negative integer below -2^63.

Text strings are compared and ordered as bytes. No Unicode normalisation is
applied: two strings that differ in their bytes are different strings.

### 2.2 Shortest form

The argument of every data item (an integer value, a string length, or a
count of elements or pairs) MUST use the shortest of the encodings that can
represent it:

| Argument | Encoding |
| --- | --- |
| 0 to 23 | in the initial byte |
| 24 to 255 | one following byte |
| 256 to 65535 | two following bytes |
| 65536 to 2^32 - 1 | four following bytes |
| 2^32 to 2^64 - 1 | eight following bytes |

A decoder MUST reject an argument that a shorter encoding could have carried.

### 2.3 Maps

- A map key MUST be an integer or a text string.
- The keys of a map MUST be sorted in the bytewise lexicographic order of
  their encodings, as RFC 8949 section 4.2.1 requires. Because of the
  shortest-form rule this places non-negative integers first, in ascending
  order; then negative integers, from -1 downwards; then text strings,
  shorter before longer, and strings of equal length in bytewise order.
- A map MUST NOT contain the same key twice.

A decoder MUST reject a map whose keys are of another type, out of order or
repeated, at any nesting level.

### 2.4 Limits

- Arrays and maps MUST NOT be nested more than 16 levels deep. A scalar at
  the top level has depth 0, and each enclosing array or map adds one.
- An encoded object is exactly one data item. Bytes after it MUST cause
  rejection.

## 3. Signature envelope

A signed object is a `COSE_Sign1` structure
([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html), section 4.2),
restricted to one fixed profile. In CDDL
([RFC 8610](https://www.rfc-editor.org/rfc/rfc8610.html)):

```cddl
signed-object = [
  protected:   bstr .cbor protected-header,
  unprotected: {},
  payload:     bstr .cbor any,
  signature:   bstr .size 64
]

protected-header = {
  1 => -8,             ; alg: EdDSA
  4 => bstr .size 32   ; kid: the signer's Ed25519 public key
}
```

- The structure is not tagged.
- The whole structure, the serialised protected header and the payload are
  each encoded by the rules of section 2. The protected header therefore has
  one possible encoding for a given key: the bytes `a2 01 27 04 58 20`
  followed by the 32 bytes of the key.
- The protected header contains exactly the two parameters shown. The
  unprotected header is empty. The payload is attached; a detached payload
  is not allowed.
- The payload is a byte string that holds exactly one data item encoded by
  the rules of section 2.
- The signature algorithm is Ed25519
  ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)), without
  prehashing and without a context. There is no algorithm negotiation in
  this version; an object that names another algorithm is rejected.
- The key identifier is the public key itself. It states which key the
  object claims to be signed by. It does not establish that the key is
  authorised to sign; that is decided by the verifier (section 3.3).

### 3.1 Signed bytes

The signature is computed over the `Sig_structure` of RFC 9052 section 4.4,
encoded by the rules of section 2:

```cddl
Sig_structure = [
  context:      "Signature1",
  protected:    bstr,   ; the protected header, as in the signed object
  external_aad: bstr,   ; the context label of section 3.2
  payload:      bstr    ; the payload, as in the signed object
]
```

### 3.2 Context labels

The `external_aad` is a context label that names the class of object being
signed. A verifier supplies the label of the class it expects, so a
signature made for one class of object does not verify as another.

| Label (ASCII bytes) | Object |
| --- | --- |
| `pas.journal.entry.v0` | A journal entry |
| `pas.lease.certificate.v0` | A certificate of the lease authority ([`ownership.md`](ownership.md), section 5) |
| `pas.lease.request.v0` | A request to the lease authority ([`ownership.md`](ownership.md), section 3) |
| `pas.lease.credential.v0` | A credential request to the gateway ([`ownership.md`](ownership.md), section 7) |
| `pas.package.manifest.v0` | The manifest of a package ([`PAS-0002.md`](PAS-0002.md), section 5) |
| `pas.migration.destination.v0` | A destination statement ([`PAS-0003.md`](PAS-0003.md), section 3.1) |

Further labels are defined together with the objects that use them.

### 3.3 Verification

To accept a signed object, a verifier that expects an object of a given
class, signed by a given public key, MUST perform all of the following and
reject the object if any step fails:

1. Check that the bytes are exactly one data item of the form in section 3,
   encoded by the rules of section 2, with the protected header, the
   unprotected header and the signature length exactly as specified.
2. Check that the payload is exactly one data item encoded by the rules of
   section 2.
3. Check that the key in the protected header is equal to the expected
   public key.
4. Check that the public key decodes to a point on the curve and is not of
   small order.
5. Build the `Sig_structure` from the stored bytes of the protected header
   and the payload and from the expected context label, and verify the
   signature over it as RFC 8032 section 5.1.7 describes, rejecting a
   signature whose `S` is not in canonical form.

The payload MUST NOT be acted on before all steps have succeeded.

### 3.4 Hash

The hash of a signed object is the SHA-256 digest
([FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)) of its
complete bytes, signature included. This is the value by which one journal
entry refers to another.

## 4. Journal entries

A journal entry is a signed object (section 3) under the context label
`pas.journal.entry.v0`. Its payload is a map with exactly the eight fields
below. The schema is closed: a payload with a missing field, an additional
field, or a field of another type MUST be rejected.

```cddl
entry = {
  0 => 0,          ; format version
  1 => agent-id,   ; journal: the agent the journal belongs to
  2 => uint,       ; seq: position in the journal, starting at 0
  3 => digest,     ; prev: hash (section 3.4) of the preceding signed entry
  4 => uint,       ; epoch: the ownership epoch the entry was written in
  5 => uint,       ; at: the writer's clock, milliseconds since
                   ;     1970-01-01T00:00:00Z
  6 => uint,       ; kind
  7 => any         ; body, determined by kind (section 4.1)
}

agent-id = bstr .size 32
digest   = bstr .size 32
```

- An entry of a format version other than 0 is rejected by an implementation
  of this version.
- The first entry of a journal has `seq` 0 and a `prev` of 32 zero bytes. An
  entry with any other `seq` MUST NOT have a `prev` of 32 zero bytes, and an
  entry with `seq` 0 MUST NOT have any other `prev`.
- `at` is informational. The order of a journal is its sequence; `at` MUST
  NOT be used to order entries or to decide between writers.

### 4.1 Kinds and bodies

| `kind` | Entry | Body |
| --- | --- | --- |
| 0 | Message | `content` |
| 1 | Action intent | `{0 => idempotency-key, 1 => effect-class, 2 => content}` |
| 2 | Action result | `{0 => idempotency-key, 1 => uint, 2 => digest, 3 => content}` |
| 3 | Memory fact | `content` |
| 4 | Grant | `content` |
| 5 | Lease transfer | `{0 => bstr .size 32, 1 => uint, ? 2 => bstr}` |
| 6 | Checkpoint | `{0 => digest}` |
| 7 | Schema declaration | `{0 => uint}` |

```cddl
idempotency-key = bstr .size 16
effect-class    = 0 / 1 / 2 / 3   ; pure read, idempotent, compensable,
                                  ; at most once
content         = any             ; defined by the state model
```

An entry with any other `kind` MUST be rejected.

`content` is a value of the state model (PAS-0001): a message, a tool call,
a tool result, a memory fact or a grant. The journal carries it as one data
item encoded by the rules of section 2 and does not interpret it. Whether it
is a valid value of the model is checked by the layer that uses it.

What the journal itself acts on is in the frame, not in the content:

- **Action intent.** Every tool call is recorded as an intent before the
  call is made. The intent carries the idempotency key under which the
  effect is attempted and the declared effect class of the tool; neither is
  optional, and an intent without them, or with an effect class outside the
  four defined values, MUST be rejected. A retry of the same effect carries
  the same key.
- **Action result.** Field 0 is the idempotency key of the intent the result
  answers, field 1 is the `seq` of that intent, which MUST be lower than
  the `seq` of the result, and field 2 is the hash (section 3.4) of the
  signed bytes of that intent. Section 5.4 states how a result is matched to
  its intent.
- **Lease transfer.** Field 0 is the public key of the next writer, which
  MUST decode to a point on the curve that is not of small order, and field
  1 is the epoch the next writer writes in. Field 2, if present, is a
  certificate of the lease authority: the signed bytes of a certificate
  ([`ownership.md`](ownership.md), section 5). Without a certificate the
  transfer is a **handover**, signed by the current writer, and field 1 MUST
  be greater than the `epoch` of the entry. With one it is a **certified
  transfer**, by which the lease authority lets the next writer continue the
  journal after an abort or a takeover; section 5.2 states how it is
  accepted. The rules of ownership that build on this entry are in
  [`ownership.md`](ownership.md).
- **Checkpoint.** Field 0 is the hash of an encoded state. PAS-0001
  section 8 specifies which state: a checkpoint at entry `c` names the state
  captured at entry `c` − 1.
- **Schema declaration.** Field 0 is the schema version of the state model
  that the content of later entries follows.

## 5. The chain

### 5.1 Position

A position is the point at which the next entry of a journal attaches. It
consists of:

- `journal`: the agent the journal belongs to;
- `seq`: the sequence number of the next entry, which is the number of
  entries so far;
- `prev`: the hash of the last entry, or 32 zero bytes if there is none;
- `epoch`: the current epoch;
- `writer`: the public key of the writer of the current epoch;
- `authority`: the public key of the lease authority, or none.

The genesis position of a journal has `seq` 0 and a `prev` of 32 zero bytes.
Its `journal`, `writer`, `epoch` and `authority` are the trust anchor of the
journal: a verifier learns them from outside the journal. A verifier without
an authority key accepts no certified transfer.

### 5.2 Accepting an entry

A signed entry continues a journal at a position if all of the following
hold. A verifier MUST check all of them and reject the entry otherwise.

1. The signed bytes are at most 65536 bytes long.
2. The bytes verify as a signed object under `pas.journal.entry.v0` against
   the `writer` of the position (section 3.3), and the payload is an entry
   (section 4).
3. The `journal` of the entry is equal to the `journal` of the position.
4. The `seq` of the entry is equal to the `seq` of the position.
5. The `prev` of the entry is equal to the `prev` of the position.
6. The `epoch` of the entry is equal to the `epoch` of the position.

A certified transfer is accepted by other rules, because it is signed by
the next writer and written in the next epoch. A signed object whose
payload is an entry (section 4) of kind lease transfer with a certificate
is a certified transfer, whoever signed it; a lease transfer without a
certificate is accepted only by the rules above. The writer a certificate
names may be the current writer: the authority may certify the same key
again, for example after a takeover by another instance that holds it; the
epoch still advances. A certified transfer continues the journal if all of
the following hold, and is rejected otherwise:

1. The signed bytes are at most 65536 bytes long.
2. The position has an `authority`.
3. The certificate verifies as a signed object under
   `pas.lease.certificate.v0` against the `authority` of the position
   (section 3.3).
4. In the certificate, `journal`, `seq` and `prev` are equal to those of the
   position, and `epoch` is greater than the `epoch` of the position.
5. The entry verifies as a signed object under `pas.journal.entry.v0`
   against the `writer` of the certificate. Its body names the same writer
   and epoch as the certificate, and its `journal`, `seq`, `prev` and
   `epoch` are those of the certificate.

The payload of an entry is read before its signature is verified only to
find whether it carries a certificate, which names the key to verify it
against; nothing else is taken from it before verification. Every other
signed object is accepted by the rules above.

The position after the entry has `seq` increased by one and `prev` equal to
the hash of the signed bytes of the entry. If the entry is a lease transfer,
`writer` and `epoch` become the values in its body; otherwise they are
unchanged.

It follows that a journal has one writer at a time: after a lease transfer,
no entry signed by the previous writer continues the journal, whatever epoch
it claims, unless the lease authority certifies it as the next writer.

### 5.3 Verifying a journal

A stored journal is valid if its entries, taken in the order of storage, are
accepted one after another starting from the genesis position. This rejects
a journal in which an entry was modified, replaced, removed from the start
or the middle, repeated, or moved.

Removing entries from the end leaves a valid shorter journal. A verifier
detects this, and a journal that was rolled back and continued differently,
only against a position it knows from somewhere other than the stored
journal, such as a lease or its own record of the last run:

- if the journal ends before the `seq` of the known position, it is
  rejected as truncated;
- if the position the journal reaches at that `seq` is not equal to the
  known position, it is rejected as diverged.

A verifier that has no such position MUST NOT treat the end of a stored
journal as the end of the agent's history.

### 5.4 Intents and results

At every position a journal has a set of **open intents**. An action intent
is open from the entry that records it until either

- an action result answers it, or
- a later action intent under the same idempotency key replaces it.

A retry of an effect is a new intent under the same idempotency key. It
replaces the earlier intent: only the latest attempt under a key can be
answered. This is the rule of PAS-0001 section 6, "the latest of them is the
attempt that counts", stated for the journal. (That the intents under one
key carry the same call is a rule of PAS-0001; the journal does not
interpret the call.)

For a result at sequence number `r` that names the intent `i` with hash `h`
and idempotency key `k`, a verifier MUST check that `i` is open at `r` and
that its hash is `h` and its key is `k`; the result then closes it. A
journal that contains a result failing this check MUST be rejected, even
though each of its entries is validly signed and linked. Such a result names
an entry that is not an intent or has another key, an intent that already
has a result, or an intent that a retry has replaced.

At no position may more than **128** intents be open. A journal in which an
intent would make 129 intents open MUST be rejected, and a writer MUST
refuse to append such an intent. The bound lets every implementation keep
the open intents in a fixed table, and verify a journal in time linear in
its length. A runtime that reaches it reconciles open intents, by recording
their results, before it starts new effects.

An intent without a result is valid: it is an effect whose outcome is not
known, which is what a migration can leave behind. The open intents are a
function of the journal alone, so two implementations derive the same set
from the same journal; it is the set of keys whose latest intent has no
result, which PAS-0001 section 6 requires the state to list.

The set is built from accepted entries only. A verifier does not need to
read an entry from storage twice, and storage cannot hide an earlier result
by returning other bytes on a later read.

### 5.5 Writing

- Only the holder of the private key of the current `writer` appends, except
  that the writer named by a certificate appends the certified transfer. An
  implementation MUST refuse to append with any other key. When to append,
  and when to stop, is decided by the lease ([`ownership.md`](ownership.md)).
- An entry is appended only if it would be accepted at the current position
  and, for an action intent or an action result, only if it satisfies
  section 5.4.
- An action intent MUST be durably appended before the action is taken.

### 5.6 Storage

Storage holds the signed bytes of each entry by sequence number and returns
them unchanged. It MUST refuse to store an entry at any sequence number
other than the number of entries it holds, so that no entry is overwritten
and no gap is left. Storage is not trusted: whatever it returns is verified
as above.

Storage returns an entry whole or not at all. Asked to read an entry into a
buffer that is too small for it, storage MUST fail with an error and MUST
NOT return part of the entry. A buffer of 65536 bytes holds any valid entry.

Storage may keep fields derived from an entry (its kind, epoch, idempotency
key and hash) for lookup. They carry no authority. The logical content of a
journal is the sequence of its signed bytes, and two storage engines that
hold the same journal hold the same bytes.

## 6. Test vectors and readable export

Test vectors are in [`vectors/journal`](vectors/journal/README.md): a valid
journal with one entry of every kind and a lease transfer, and entries that
must be rejected, each with the rule it breaks.

A journal can be exported as JSON Lines for reading and debugging, one
object per entry. The export is not normative. It is never signed or hashed,
and an implementation MUST NOT accept it in place of the signed bytes.

## 7. Open points

- The bound of 128 open intents is a first choice, not a measured one. In
  the reference implementation the table takes about 7 KB. Verifying the
  worst journal the bound allows took about 23 µs per entry, linear in the
  length of the journal (release build, one run on one machine, Apple M4;
  the measurement is `core/journal/tests/scale.rs`). Before the bound, a
  journal of 4000 entries with 2000 intents open at once took 2.1 s to
  verify, growing with the square of its length.
- A certified transfer that does not follow a handover cuts off whatever
  the previous writer appended after the entry it follows. That this can
  only lose what [`ownership.md`](ownership.md) section 6.4 allows depends
  on the authority, not on the journal.
- The test vectors cover single entries. Journals that are invalid as a
  whole (a result without its intent, a second result) are covered by the
  tests of the reference implementation and are not published as vectors
  yet.
- Verification from a checkpoint instead of from genesis is not specified
  yet.
- Ed25519 implementations differ on some edge cases that only the holder of
  the signing key can produce, such as a non-canonical encoding of the point
  `R`. Section 3.3 does not yet fix the behaviour for all of them. They will
  be settled, with test vectors, before two independent implementations are
  compared.
- The test vectors were generated by the reference implementation and have
  not been checked by a second implementation.
- Adding a second signature or hash algorithm would change the protected
  header and requires a new version of this profile.
