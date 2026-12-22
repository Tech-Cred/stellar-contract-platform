# Fingerprinting

Fingerprints provide stable identity for artifacts and interfaces.

## What each fingerprint covers

| Fingerprint | Covers | Does not cover |
| ----------- | ------ | -------------- |
| Artifact SHA-256 | The exact WASM bytes | Interface meaning, source |
| Interface SHA-256 | The canonical interface (functions, types, events) | Implementation, metadata |

## Artifact fingerprint

`fingerprint --ignore-custom-section NAME` may be repeated for at most 64
distinct, nonempty raw UTF-8 section names, each at most 256 bytes. All occurrences
of matching custom sections are excluded. This uses a separate digest framing:
SHA-256 over `observatory:artifact:sections:v1` followed by a NUL byte, the
eight-byte core WASM header, then each included section in module order as its
one-byte ID, eight-byte little-endian payload length, and raw payload. The
section's original LEB128 size prefix is not included. The interface digest is
computed from the original module and is unaffected by this flag. Without this
flag the existing whole-file SHA-256 is retained.

`fingerprint <wasm>` prints the SHA-256 of the artifact bytes. This is the same
value used by `verify artifact`.

The CLI streams the file through a bounded buffer
(`observatory_wasm::artifact_fingerprint_file`) instead of loading it whole, so
peak memory stays constant regardless of artifact size. The digest is identical
to hashing the full contents at once. The interface fingerprint still needs the
artifact in memory; when an artifact exceeds the load bound it is omitted while
the artifact fingerprint is still reported.

## Interface fingerprint

When a `contractspecv0` section is present, the canonical interface is serialized
to deterministic JSON and hashed. Canonicalization sorts name-keyed collections
and preserves sequence-keyed collections, so:

- reordering function declarations does **not** change the fingerprint,
- reordering function parameters **does** change the fingerprint,
- changing a type does change the fingerprint.

### Documentation-insensitive fingerprints

Documentation strings are part of the canonical interface by default, so a
doc-only edit changes the interface fingerprint. Consumers that treat
documentation as cosmetic can opt out with `CanonicalizeOptions`:

```rust
use observatory_interface::{CanonicalizeOptions, ContractInterface};

let interface = ContractInterface::from_wasm(&wasm)?;
let fingerprint = interface.fingerprint_with(CanonicalizeOptions::ignoring_docs())?;
```

`CanonicalizeOptions::ignoring_docs()` clears `doc` strings from functions,
parameters, structs, fields, unions, cases, enums, error enums, and events
before serializing or hashing. `canonicalize_with` mutates the interface the
same way; `canonical_json_with` and `fingerprint_with` work on a copy. The
default (`CanonicalizeOptions::standard()`, and the existing `canonicalize`,
`canonical_json`, and `fingerprint` methods) keeps documentation included and
produces the same digests as before.

Trade-off: an ignoring-docs fingerprint deliberately does not cover public
documentation. A change that only edits documentation will not be detected by
the digest, which is the intent for consumers that ignore docs, but it also
means the fingerprint cannot be used to audit documentation changes.

Known-value test vectors pin the digest of representative interfaces to detect
accidental format changes. The vectors in
`crates/observatory-interface/src/lib.rs` cover primitives, composite types,
user-defined types, events, and a large interface.

The vectors pin the **canonical serialization format, not interface semantics**.
They exist to catch an accidental change to the canonical JSON encoding (field
names, field order, type tags). Changing a digest therefore requires a
deliberate decision that the wire format has changed; it must never be updated
merely to make a test pass.

## Warning

```
same interface  !=  same implementation
```

Two contracts can expose an identical interface and behave differently. The
interface fingerprint captures the interface, not the behavior.
