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

## K3. The second runtime

- Status: decided
- Date: 2026-12-07
- Applies to: the second, independent implementation that reads and writes
  journals and packages, holds a lease and migrates an agent to and from the
  reference runtime

### Decision

The second runtime is a thin runtime in Python, written from the
specification alone.

1. Its sources are `journal.md`, `PAS-0001.md`, `PAS-0002.md`,
   `PAS-0003.md`, `ownership.md`, the CDDL and the test vectors. It does not
   depend on any crate under `core/` or `adapters/`, and those sources are
   not opened while it is written.
2. It uses libraries for CBOR, signatures and HPKE other than the ones the
   reference implementation uses.
3. It keeps its journal on Stoolap, through the Python driver.
4. It is run by the migration suite of `conformance/migration` in place of
   the reference runtime's program, and each runtime accepts a package the
   other wrote.
5. Wherever writing it needs something the specification does not say, the
   specification is changed. The second runtime does not take the answer
   from the reference code.

### Alternatives considered

- A second runtime in Rust that does not depend on the crates under
  `core/`, as `conformance/package-verifier` does for the package.
- An adapter that puts PAS on an existing agent framework, in Python or
  TypeScript.
- A thin runtime in Go or TypeScript, written from the specification alone.

### Rationale

- The second runtime exists to show that the specification is enough
  without the reference code. Another language with other libraries tests
  the places where two implementations can differ without an error: the
  deterministic encoding, the labels of the signature envelope and the HPKE
  profile. A second runtime in Rust would be likely to share those
  libraries, and with them their assumptions.
- A Stoolap driver for Python is published (`stoolap-python` 0.5.2, read
  from the package index on 2026-12-07). A driver for Go was not looked
  for.
- An adapter on an existing framework adds the mapping of that framework's
  state to PAS-0001 and a dependency on its releases. It is a later step,
  not a test of the specification.

These are design arguments. The Python driver for Stoolap and the Python
libraries for CBOR, COSE and HPKE have not been tried against the profiles
of the specification.

### Costs accepted

- A second toolchain: the check and CI run Python beside Rust.
- The encoding rules, the signature envelope and the HPKE profile are
  built a second time.
- The command line and the test world's frames that the migration suite
  speaks are described only beside the reference runtime today. They have
  to be written down before a second program can be written without
  reading the reference runtime's code.

### Limit

The second runtime is written by the authors of the reference
implementation, who have read its code. Its independence is that of its
language, its libraries and its sources, as listed above, and not that of
a separate team. Results obtained with it are reported with this limit.

### Left open

- Which Python libraries are used, and the lowest Python version.
- The comparison with other ways of moving an agent, and the change of
  model during a migration. Both belong to the same work item and are not
  part of this decision.
