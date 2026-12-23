# Fingerprinting

Fingerprints provide stable identity for artifacts and interfaces.

## What each fingerprint covers

| Fingerprint | Covers | Does not cover |
| ----------- | ------ | -------------- |
| Artifact SHA-256 | The exact WASM bytes | Interface meaning, source |
| Interface SHA-256 | The canonical interface (functions, types, events) | Implementation, metadata |
| Source-only SHA-256 | Raw contract spec bytes and canonical interface JSON | Compiled code |

## Fingerprint metadata

Fingerprint reports include the metadata needed to interpret the digest:

- `algorithm` identifies the hash algorithm and is currently `sha256`.
- `version` identifies the input definition for the selected mode. Existing
  artifact and interface fingerprints remain at version `1`; source-only mode
  has its own versioned framing, also currently `1`.

Both fields are emitted by the CLI JSON report, the REST API response, and the
library responses (`observatory_wasm::FingerprintAlgorithm` and
`observatory_wasm::FINGERPRINT_VERSION` expose the default mode's values).
Source-only reports add an explicit `mode: "source_only"` and use
`observatory_wasm::SOURCE_ONLY_FINGERPRINT_VERSION`. The metadata does not
change existing digest calculations: default SHA-256 digests remain
byte-identical. Bump a mode's version only when its hashed input definition
changes, and identify a new hash algorithm by its `algorithm` value rather than
reusing the SHA-256 identifier.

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

## Explain mode (`--explain`)

`fingerprint <wasm> --explain` prints the same default fingerprint values as a
normal run (`artifact_sha256` and, when available, `interface_sha256`) plus a
stable component list. JSON output adds a `components` array; text output adds a
`components:` block. Each component carries a `name`, a `size_bytes`, and a
lowercase hex `sha256` (or `null` when the component is absent or unavailable).

The component list is always ordered as follows:

| Component | Covers | Status |
| --------- | ------ | ------ |
| `artifact` | The exact WASM bytes (same digest as `artifact_sha256`) | Authoritative artifact identity |
| `contract_spec` | The raw `contractspecv0` custom-section payload | Informational only |
| `canonical_interface` | The canonical interface JSON (same digest as `interface_sha256`) | Interface identity |

The `contract_spec` and `canonical_interface` component digests are
**informational**. They are intended to explain which part of an artifact
changed and are **not part of the compatibility contract**; compatibility
decisions are made by the interface diff and compatibility policy, not by
comparing these component digests. In particular, reordering declarations can
change the raw `contract_spec` digest without changing the canonical interface
digest.

Explain mode reads the artifact with the same bounded, read-only path as the
default command. When an artifact exceeds the in-memory load bound, the
`artifact` component is still reported from the streaming hash while the
in-memory components are `null`.

## Warning

```
same interface  !=  same implementation
```

Two contracts can expose an identical interface and behave differently. The
interface fingerprint captures the interface, not the behavior.

## Source-only fingerprint (`--source-only`)

`fingerprint <wasm> --source-only` computes `source_only_sha256` from exactly
two inputs: the raw `contractspecv0` custom-section payload and the canonical
interface JSON produced with the standard canonicalization options. The mode
requires a contract specification section; missing or invalid specifications
are reported as errors.

The hash input is framed to separate modes, components, and concatenation
boundaries. For source-only version `v`, the SHA-256 preimage is:

```text
ASCII("stellar-contract-platform\0source-only\0")
|| u32be(v)
|| u64be(len("contractspecv0")) || ASCII("contractspecv0")
|| u64be(len(spec_bytes)) || spec_bytes
|| u64be(len("canonical-interface-json")) || ASCII("canonical-interface-json")
|| u64be(len(canonical_json)) || canonical_json
```

Lengths are unsigned 64-bit big-endian byte counts. The framed component order
is fixed. The output identifies this mode and version explicitly; it does not
include an artifact fingerprint. `--source-only --explain` also reports each
input component's size and independent SHA-256 digest. As a result, changes to
compiled code alone do not change this fingerprint, while changes to the raw
specification or canonical interface do.

The canonical interface must be extracted from the WASM, so source-only mode
uses the same in-memory load bound as interface fingerprinting and fails
explicitly when an artifact exceeds that bound.
