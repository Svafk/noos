# Decisions

Design decisions that the specification and the reference implementation
depend on. Each entry records what was decided, why, what it costs, and what
it leaves open. An entry is changed only by a later entry that supersedes it.

## K2. Encoding of the signed core

- Status: decided
- Date: 2026-12-04
- Applies to: journal entries, lease transfers, the package manifest, and any
  other object that is hashed or signed

### Decision

The signed core is encoded as deterministic CBOR and carried in a signature
envelope.

1. The encoding follows the core deterministic encoding requirements of
   [RFC 8949, section 4.2](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2).
   Where that section leaves a choice to the application, the PAS
   specification states the rule itself, and does not depend on a
   deterministic-encoding profile that is still an Internet-Draft. At a
   minimum the specification fixes the treatment of floating-point values,
   the ordering of map keys, and the rejection of duplicate keys and of
   non-deterministic input.
2. Signatures and hashes are computed over the exact encoded bytes. Those
   bytes are stored and forwarded as they were signed; an implementation
   never re-serialises an object in order to verify it.
3. The additional rules are published together with test vectors, so that an
   independent implementation can check that it produces the same bytes.
4. A JSON Lines export of the journal is provided for reading and debugging.
   It is not normative, is never signed, and is never accepted as input in
   place of the signed bytes.

### Alternative considered

JSON canonicalised with the JSON Canonicalization Scheme
([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)) and a JWS-style
signature, with no separate binary core.

### Rationale

- The signed objects consist largely of hashes, signatures and keys. CBOR
  carries them as byte strings; JSON requires a text encoding such as base64,
  which enlarges them and adds a decoding step to every implementation.
- The core must build without `std` and should be verifiable on constrained
  devices. CBOR can be encoded and decoded without a heap. RFC 8785 requires
  sorting object keys by UTF-16 code units and formatting numbers as
  ECMAScript does, which in practice means holding the whole value in memory.
- Two independent runtimes must produce identical bytes. The number
  formatting and key ordering rules of RFC 8785 are places where
  implementations can differ without an error being raised; the CBOR rule set
  is shorter and can be pinned with test vectors.

These are design arguments. Neither option has been measured.

### Costs accepted

- Entries cannot be read without a tool. The JSON Lines export and a dump
  tool are therefore part of the journal work, not an extra.
- The specification has to write down and maintain its own additional
  determinism rules, and keep test vectors for them.
- A second runtime needs a CBOR library with deterministic encoding, or has
  to implement the rules itself.

### Left open

- The signature envelope: COSE
  ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)) or a smaller
  envelope defined by PAS. This is settled in the journal design.
- The hash and signature algorithms.
- The schema language for the closed, versioned schema of the state model.
