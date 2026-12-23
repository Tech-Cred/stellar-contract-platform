# Interface diff

`diff` enumerates the differences between two canonical interfaces and assigns
each change a default severity. It never claims compatibility; that is
`compat`'s job.

## Change kinds

Functions: `function_added`, `function_removed`, `function_changed`, `function_renamed`.
Types: `type_added`, `type_removed`, `type_changed`, `type_renamed`,
`enum_case_added`, `enum_case_value_changed`, `union_case_added`.
Events: `event_added`, `event_removed`, `event_changed`, `event_renamed`.

## Default severity rules

| Change | Severity |
| ------ | -------- |
| Function added | non-breaking |
| Function removed | breaking |
| Function signature changed | breaking |
| Function documentation only | informational |
| Type added | non-breaking |
| Type removed | breaking |
| Type renamed (identical shape) | breaking |
| Type definition changed | breaking |
| Struct field added | breaking |
| Enum case added | breaking |
| Enum case discriminant value changed | breaking |
| Union case added | breaking |
| Type documentation only | informational |
| Event added | non-breaking |
| Event removed | breaking |
| Event renamed (identical shape) | breaking |
| Event definition changed | breaking |
| Event documentation only | informational |

## Enum case additions and value changes

An enum or error enum change is reported as `enum_case_added` only when the
change is purely additive: every existing case keeps its name and value in the
same relative order, and one or more new cases are present. The change detail
names the added cases and carries the old and new renderings. A changed case
value is reported as `enum_case_value_changed` when the set of case names is
unchanged and at least one discriminant value differs. The change detail names
each affected case and its old and new value, and carries the old and new
renderings. A removed case, reordered cases without a value change, or a change
that switches between enum and error enum remains `type_changed` with breaking
severity.

## Union case additions

A union change is reported as `union_case_added` only when the change is purely
additive: every existing case keeps its name, payload types, and relative order,
and one or more new cases are present. The change detail names the added cases
and carries the old and new renderings. A union case addition is breaking by
default because decoders that handle a closed set of cases may reject values
carrying the new case. A changed payload, removed case, reordered cases, or a
change that switches between union and another type kind remains `type_changed`.
`compat` can relax `union_case_added` on its own without relaxing other type
changes; see [compatibility.md](compatibility.md).

## Determinism

Changes are sorted by kind rank, then path, then detail. Running `diff` twice on
the same inputs yields byte-identical output.

## Output

Human mode prints one line per change with a marker (`!` breaking, `+`
non-breaking, `~` informational). JSON mode emits the full `InterfaceDiff`,
including `old`/`new` renderings for signature, type, and event changes. Event
renderings include prefix topics, parameters, and data format so changes to any
of those fields are visible.

`diff --markdown` renders a deterministic Markdown report grouped by severity,
suitable for pull requests and reports. Identical inputs produce identical
Markdown.

`diff --breaking-only` filters human and Markdown output to breaking changes.
The summary header still shows the full diff counts. In Markdown mode only the
`## Breaking` section is emitted. With `--json` (which takes precedence over
`--markdown`), the full `summary` is preserved while `changes` contains only
breaking entries, so CI can gate on breaking changes without losing the full
counts.

The positional inputs may be WASM artifacts or canonical interface JSON files.
Files with a `.json` extension are validated against the `ContractInterface`
schema before diffing, so stored interfaces can be compared with a WASM artifact
or with each other. Malformed and oversized JSON inputs are rejected.

## Machine summary

JSON output carries a `summary` object suitable for CI gates:

```json
{
  "total": 3,
  "breaking": 2,
  "non_breaking": 1,
  "informational": 0,
  "by_kind": {
    "function_removed": 1,
    "function_changed": 1,
    "event_added": 1
  }
}
```

For an unfiltered diff, `total` equals `changes.len()`, and the severity counts
always add up to `total`. With `--breaking-only` in JSON mode, `changes` is
filtered to breaking entries while `summary` still describes the full diff, so
`summary.total` can exceed `changes.len()`. `by_kind` is keyed in the stable `ChangeKind` declaration order
(functions, types, events; each in the enum's order) and lists only kinds that
occurred; an absent key means zero. The object is emitted by serde and is
byte-stable for identical inputs. The schema is
[`docs/schemas/diff.schema.json`](schemas/diff.schema.json).

For example, a gate that fails on breaking changes:

```sh
observatory diff old.json new.json --format json | jq -e '.data.summary.breaking == 0'
```

## Allowlist for acknowledged changes

`diff --allowlist <FILE>` accepts a versioned allowlist (`.json`, `.yml`/`.yaml`,
or `.toml`) of changes that are already acknowledged. Matched changes are
removed from the new-change counts and listed separately under
`acknowledged_changes`; `summary.acknowledged` reports how many were excluded.
Unlisted changes remain in `changes`, the severity counts, and the Markdown and
human reports. `has_breaking_changes()` only considers unlisted changes.

The file is validated (including schema version, unknown fields, selectors,
reasons, and expiry dates against the current UTC date) before any WASM is
loaded. Malformed or expired files fail as invalid input. An entry can match by
exact fingerprint, change kind, entity path pattern (`*` matches any sequence of
characters), or a combination of those selectors; at least one selector and a
non-empty `reason` are required. `expires` is an inclusive `YYYY-MM-DD` date.

```json
{
  "schema_version": "1.0",
  "entries": [
    {
      "fingerprint": "5f2c...",
      "reason": "known additive change tracked in APP-123",
      "expires": "2027-01-01"
    },
    {
      "kind": "function_added",
      "path": "function::*",
      "reason": "approved additive functions"
    },
    {
      "path": "type::Legacy*",
      "reason": "transitional compatibility shim"
    }
  ]
}
```

Each change carries a stable `fingerprint`: a lowercase hex SHA-256 digest of
an explicit, length-prefixed encoding of the change kind, the entity kind and
canonical path (the `path` split at its first `::`), and the old/new renderings
as distinct present-or-absent values. Display-only text (`detail`) and severity
are excluded, so rephrasing a human summary does not change a change's identity
while changing its kind, entity kind, path, or semantic values does. The
fingerprint is included on every entry in JSON `changes` and
`acknowledged_changes`, and is independent of the overall interface
fingerprint. `kind` uses the same snake_case names as the change kinds above.
JSON reports include `summary.acknowledged` and `acknowledged_changes`; human
output prints an `acknowledged:` count and marks those lines with `=`, and
Markdown adds an `## Acknowledged` section.

## Canonical interface from spec JSON

`ContractInterface::from_spec_json` builds the same canonical interface (and
fingerprint) as XDR/WASM extraction without encoding XDR first. The input is a
versioned JSON document whose `schema_version` is `"1.0"` and whose remaining
fields match the canonical interface schema in
[`docs/schemas/interface.schema.json`](schemas/interface.schema.json) (the
normalized `ContractSpec` model: `functions`, `structs`, `unions`, `enums`,
`error_enums`, `events`). All six arrays and `schema_version` are required.

Unknown or missing fields are rejected with their JSON path (for example
`$.functions[0].name` or `$.structs[0].fields[2].bogus`). Input bytes are bounded
by `MAX_SPEC_SECTION_BYTES` and total entries by `MAX_SPEC_ENTRIES`. The result
passes through the same canonicalization and validation as WASM extraction,
including the 32-byte `SCSymbol` limit on function, type, parameter, field,
case, event, topic, and event-parameter names. Oversized names fail with a
typed spec error naming the entity path and byte length without echoing the
name.

## Rename detection

A rename is reported as a single `function_renamed` change only when it is
unambiguous: exactly one removed function and one added function share an
identical signature (parameter names and types, and return type), and the
signature has at least one parameter. Signatures without parameters are too
generic to anchor a rename and are never paired. If the pairing is ambiguous (for
example, two removed functions with the same signature and one addition), the
diff does **not** guess; it reports the removals and addition separately. A
rename is breaking by default because callers use names.

This is a confidence rule, not proof of intent. The matching signature is what
raises confidence; the change detail marks the pairing as heuristic so readers
can check the old and new renderings. A removal and addition with different
signatures always stay separate.

## Type renames

A user-defined type (struct, union, enum, or error enum) rename is reported as
`type_renamed` only when exactly one removed type and one added type share the
same canonical shape and the pairing is unambiguous. The canonical shape is the
type kind plus its ordered fields, cases, and payload types (and enum values);
the type name and documentation are excluded. A struct is never paired with a
union, and an enum is never paired with an error enum even when their cases
match. Different shapes, or ambiguous pairings (for example, two removed structs
with one added struct of the same shape), are reported as separate removals and
additions. A type rename is breaking by default because consumers refer to types
by name.

## Event renames

An event rename is reported as `event_renamed` only when exactly one removed
event and one added event share the same shape and the pairing is unambiguous.
The shape covers the prefix topics, the ordered parameters (names, types, and
topic/data locations), and the data format; the event name and documentation
are excluded. Ambiguous or differing shapes are never paired. An event rename is
breaking by default because indexers and consumers filter by event name.

## What it does not do

- It does not decide compatibility. Use `compat`.
- It does not detect function renames with changed signatures; those appear as a
  removal plus an addition.
- It does not prove intent. Rename pairing is a heuristic based on structural
  identity, not a semantic guarantee.
- It does not follow renames into references. A renamed type still referenced by
  its old name in a function signature shows up as a signature change.
