# JSON report schema versioning and deprecation

This policy covers the JSON report envelope and the report schemas under
[`docs/schemas/`](schemas/README.md). The canonical `ContractInterface`
document has its own version constant and rules in
[`interface-schema-versioning.md`](interface-schema-versioning.md).

## Version fields

Every report envelope carries `schema_version`, `kind`, `tool`, and `version`.
Error reports carry `schema_version`, `kind`, `code`, and `message`, plus
optional `tool` and `version` producer metadata and optional RPC fields. Each
value has a separate job:

- `schema_version` identifies the report envelope and payload schema. It comes
  from `observatory_core::SCHEMA_VERSION` and is currently `1.1`. Schema
  documents under `docs/schemas/` repeat it as a `const` in their
  `schema_version` property. The tests in `crates/observatory-output` assert
  that every schema's `const` matches `SCHEMA_VERSION` and that each report kind
  has a representative instance.
- `kind` identifies the report shape (`inspect`, `diff`, `compat`, `error`,
  and so on). Unknown kinds are errors for consumers.
- `version` is the producing tool/package version (`Cargo.toml` SemVer). It is
  informational and does not select the JSON shape.
- `api_version` is independent; it selects the HTTP route surface. See
  [API versioning and deprecation](API.md#api-versioning-and-deprecation).

`schema_version` is `MAJOR.MINOR`. The tool emits exactly one current
`schema_version` per release. The schemas in `docs/schemas/` describe that
version; older schema documents are not shipped alongside it.

## Additive changes (minor version)

An additive change keeps existing reports valid for consumers that read the
fields they already know. It requires a minor `schema_version` bump (for
example `1.0` to `1.1`) and an update to the affected schema documents and
their representative samples. Examples of allowed additive changes:

- Adding a new optional field to a report payload, for example an optional
  `suppressed` count on a report. The field must be omitted when absent or have
  a documented default, and existing fields keep their names, types, and
  meaning.
- Adding a new report `kind` or a new schema document for a new command or
  endpoint.
- Adding a new `ChangeKind` or other informational value that existing consumers
  can ignore without changing the interpretation of existing reports.
- Adding documentation-only descriptions or examples to a schema file.

Adding an optional field still changes the emitted output for that report, so
update the golden report files with `UPDATE_GOLDEN=1 cargo test -p
observatory-cli --test golden` and review the diff. Because the published
schemas use `"additionalProperties": false`, the new field must be listed in
the schema's `properties` before it is emitted.

## Breaking changes (major version)

A breaking change requires a major `schema_version` bump (for example `1.0` to
`2.0`), a `CHANGELOG.md` entry, and updated schema files and golden reports.
Examples of disallowed changes within a major version:

- Renaming or removing a field, or changing a field's type or nullability.
- Changing the meaning, units, or encoding of an existing field without
  changing its name (for example redefining a hash format or turning a count
  into a boolean).
- Changing the envelope fields, the stable `kind` values, or the error report
  shape.
- Removing a report kind or changing an enum value's meaning.
- Making a previously optional field required, or a previously open object
  closed in a way that rejects inputs consumers previously accepted.

When in doubt, treat the change as breaking. A rename is done as an additive
change first: add the new field, mark the old one deprecated, and remove the old
field only in the next major version.

## Deprecating and removing fields

A field, report kind, or enum value is deprecated before it is removed:

1. Announce the deprecation in `CHANGELOG.md` under `Unreleased`, naming the
   deprecated item, its replacement (if any), and the first major version that
   may remove it. Mark it in the schema `description` and in the relevant
   `docs/` page.
2. Keep emitting and accepting the deprecated item for at least one subsequent
   minor or major tool release, with no semantic change to it. Deprecation does
   not change `schema_version` by itself.
3. Remove the item only in the next major `schema_version` release. Removal is
   a breaking change and follows the major-version rules above.

No calendar dates are promised. Semantic changes to an existing field are never
handled as deprecations; they are breaking changes and need the new major
version immediately.

## Supported versions

| `schema_version` | Status | Notes |
| ---------------- | ------ | ----- |
| `1.0` | Current | Initial report envelope and schemas under `docs/schemas/`. |

The current major line is supported. Consumers that want additive changes
without code changes should accept the current major version and tolerate
newer minor versions by ignoring unknown fields. Consumers with strict parsing
should pin the exact `schema_version` (and `api_version` for the REST API) and
fail closed on a version they do not understand. Pin the tool release or schema
file used in CI and validate reports against the matching
`docs/schemas/<kind>.schema.json`.

## Test and review checklist

A pull request that changes a report shape must include:

- The updated schema file(s) under `docs/schemas/` and, for a new report kind, a
  representative instance in `crates/observatory-output/src/lib.rs`.
- `SCHEMA_VERSION` and the schema `const` values updated together; the tests in
  `observatory-output` fail when they drift or when a schema has no sample.
- Updated golden reports when serialized output changes, reviewed as part of
  the diff.
- A `CHANGELOG.md` entry stating the old and new version, whether the change is
  additive or breaking, and what consumers must do.
- For canonical interface changes, the additional requirements in
  [`interface-schema-versioning.md`](interface-schema-versioning.md).

The current tests enforce schema/version sync, schema validity, representative
validation, and golden output stability. They do not yet enforce that a minor
versus major bump matches the kind of schema diff; reviewers must check that
against this policy.
