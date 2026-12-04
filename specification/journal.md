# PAS journal: encoding and signature envelope

Status: draft. This document grows with the reference implementation in
`core/journal` and is not stable. It currently covers the encoding of signed
objects and the signature envelope. The structure of journal entries, the
hash chain and the entry types will be added as they are implemented.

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

## 4. Open points

- Ed25519 implementations differ on some edge cases that only the holder of
  the signing key can produce, such as a non-canonical encoding of the point
  `R`. Section 3.3 does not yet fix the behaviour for all of them. They will
  be settled, with test vectors, before two independent implementations are
  compared.
- Test vectors for sections 2 and 3 are not published yet.
- Adding a second signature or hash algorithm would change the protected
  header and requires a new version of this profile.
