# Compatibility

## Explicit temporary waivers

`compat matrix OLD NEW --format json` compares strict and lenient policies.
Rows contain each change kind present, its count, and each policy's blocking
verdict. Rows use stable change-kind order; documentation-only changes never
block. Text mode prints a tab-separated table. Exit code 6 follows the overall
strict verdict; compatible and unknown verdicts exit 0.

`compat OLD NEW --waiver-file waivers.json` accepts a versioned JSON document:

```json
{
  "version": 1,
  "waivers": [
    {
      "kind": "function_removed",
      "path": "function::remove",
      "reason": "Approved migration to the replacement entry point",
      "expires": "2026-12-23"
    }
  ]
}
```

The kind and entity path match exactly. Reasons are mandatory and expiry dates
must be real calendar dates. The last day is inclusive in UTC. Expired entries
fail validation, including entries that do not match the current diff. Reports
retain every underlying change and list matched and unmatched waiver entries.
With no waiver file, the original assessment and output are preserved.

`compat` applies an explicit policy to the interface diff and returns a verdict
with reasons. It is intentionally not a boolean.

## Statuses

- `compatible` — no breaking change under the active policy.
- `incompatible` — at least one breaking change under the active policy.
- `unknown` — there is not enough information to decide. In particular, when the
  baseline interface is empty there is no public surface to compare, so the
  result is `unknown` rather than `compatible`.

## Policy rules

| Rule | Strict (default) | Lenient | Additive |
| ---- | ---------------- | ------- | -------- |
| Removing a function | incompatible | note | incompatible |
| Changing a function signature | incompatible | note | incompatible |
| Removing a type | incompatible | note | incompatible |
| Renaming a type (identical shape) | incompatible | note | incompatible |
| Changing a type definition | incompatible | note | incompatible |
| Adding a field to a struct | incompatible | note | incompatible |
| Adding a case to an enum or error enum | incompatible | note | compatible |
| Changing an enum case discriminant value | incompatible | incompatible | incompatible |
| Adding a case to a union | incompatible | note | compatible |
| Removing an event | incompatible | note | incompatible |
| Renaming an event (identical shape) | incompatible | note | incompatible |
| Changing an event | incompatible | note | incompatible |
| Adding a function, type, or event | compatible | compatible | compatible |
| Documentation-only change | compatible | compatible | compatible |

The `additive` preset (`--policy additive`) expresses additive-only evolution:
new functions, types, events, and enum or union cases are compatible, while any
removal or modification of existing public surface is breaking. It is a distinct,
documented policy name for projects whose contract is explicitly "additions
allowed, changes forbidden".

Adding an enum case is breaking under `strict` (the default) because consumers
that match enums exhaustively, or that decode a closed set of cases, can break
when a new case appears. It has its own `enum_case_added` rule so that projects
whose consumers tolerate new cases can relax that rule alone without relaxing
other type changes. The diff classifies a change as `enum_case_added` only when
existing cases keep their names, values, and relative order and one or more new
cases are appended or inserted. A case discriminant value change has its own
`enum_case_value_changed` rule and is breaking under every preset by default,
including `lenient`; an explicit policy rule can override it. The diff uses
that kind when case names are unchanged and at least one value differs.

Adding a union case is likewise breaking under `strict` (the default): decoders
that exhaustively handle a closed set of union cases may reject values carrying
the new case. It has its own `union_case_added` rule, classified separately from
`type_changed` only when the change is purely additive (existing cases keep
their names, payload types, and relative order). Projects whose consumers
tolerate new union cases can relax `union_case_added` alone without relaxing
other type changes.

Relaxing a rule does **not** hide the change: it is reported as a non-breaking
note with its path and explanation.

## Explain a change kind

Use `compat explain <CHANGE_KIND>` to query one rule without comparing WASM
artifacts:

```console
observatory compat explain function_removed --policy strict
observatory compat explain enum_case_added --policy lenient
observatory compat explain event_changed --policy-file compat.yml
```

`CHANGE_KIND` is the stable snake_case name used in JSON and policy documents,
such as `function_added`, `function_removed`, or `enum_case_added`. The CLI
validates names against the diff crate's complete change-kind set and reports
the valid names for an unknown value. `--policy strict|lenient|additive` and
`--policy-file <FILE>` use the same presets, configuration fallback, and strict
policy-file validation as `compat <OLD> <NEW>`. The result states whether the
kind is breaking and identifies the resolved policy source.

## Policy document

`--policy-file <FILE>` loads the rules from a document instead of a preset. The
format follows the configuration conventions and is inferred from the extension:
`.yml`, `.yaml`, `.toml`, or `.json`.

The canonical document maps every change kind to `breaking` or `note` under a
single `rules` key. Every change kind is required, and unknown kinds or actions
are rejected:

```yaml
rules:
  function_added: note
  function_removed: breaking
  function_changed: breaking
  function_renamed: breaking
  type_added: note
  type_removed: breaking
  type_renamed: breaking
  type_changed: breaking
  enum_case_added: breaking
  enum_case_value_changed: breaking
  union_case_added: breaking
  event_added: note
  event_removed: breaking
  event_renamed: breaking
  event_changed: breaking
```

The same document in TOML:

```toml
[rules]
function_added = "note"
function_removed = "breaking"
function_changed = "breaking"
function_renamed = "breaking"
type_added = "note"
type_removed = "breaking"
type_renamed = "breaking"
type_changed = "breaking"
enum_case_added = "breaking"
enum_case_value_changed = "breaking"
union_case_added = "breaking"
event_added = "note"
event_removed = "breaking"
event_renamed = "breaking"
event_changed = "breaking"
```

The strict preset is the document above; the additive preset is the same map
except `enum_case_added` and `union_case_added` are `note` (additions are
`note`, removals and modifications are `breaking`). The lenient preset sets
every kind to `note` except `enum_case_value_changed`, which remains `breaking`.
The presets are built from the same rule map, and `--policy` and `--policy-file`
cannot be used together.

### Backward compatibility with legacy documents

Older policy documents used six booleans. They are still accepted and mapped
onto the per-kind rules, so existing `--policy-file` inputs keep working:

```yaml
function_removal_is_breaking: true
signature_change_is_breaking: true
type_removal_is_breaking: true
type_change_is_breaking: true
event_removal_is_breaking: true
event_change_is_breaking: true
```

| Legacy boolean | Change kinds it controls |
| -------------- | ------------------------ |
| `function_removal_is_breaking` | `function_removed` |
| `signature_change_is_breaking` | `function_changed`, `function_renamed` |
| `type_removal_is_breaking` | `type_removed`, `type_renamed` |
| `type_change_is_breaking` | `type_changed`, `enum_case_added` (unless overridden), `enum_case_value_changed`, `union_case_added` (unless overridden) |
| `event_removal_is_breaking` | `event_removed`, `event_renamed` |
| `event_change_is_breaking` | `event_changed` |

All six legacy fields are still required, unknown fields are rejected, and
additions are `note` in the legacy form (matching the old behavior), except
`enum_case_added` and `union_case_added`, which follow `type_change_is_breaking`
unless the optional `enum_case_addition_is_breaking` or
`union_case_addition_is_breaking` boolean is present. The
`enum_case_value_changed` kind also follows `type_change_is_breaking`. A
document cannot mix `rules` with legacy boolean fields.

Serialization always uses the canonical `rules` map. The `strict` preset uses
`breaking` for every removal, rename, modification, and enum or union case
addition, while the `additive` preset allows enum and union case additions as
`note`; `lenient` sets every kind to `note` except `enum_case_value_changed`.
`--policy` and `--policy-file` cannot be used together.

An unknown field, kind, or action, a missing rule, or a non-boolean legacy value
is an invalid-policy error (exit code `2`) whose message names the offending
field or kind. The JSON report echoes the resolved policy in its canonical
`rules` form so a reviewer can see exactly what was applied.

## Policy source

Compatibility reports also record `policy_source`, a non-secret description of
where the resolved policy came from:

- `default` when the built-in default policy was used (no config file, profile
  override, or preset flag);
- the selected profile name when a profile's `policy` override was applied;
- the policy file path when `--policy-file` was used;
- the config file path when the base `analysis.compatibility.policy` was loaded
  from a project config file;
- `preset:<name>` when `--policy` selected a preset directly.

Only the provenance value is recorded; configuration contents, policy document
contents, and secrets are never copied into the report. The
`verify interface` report includes the same `policy_source` field inside its
embedded `compatibility` object (`default` because that comparison always uses
the built-in strict policy).

Library callers that construct a `CompatibilityPolicy` directly and call
`assess` get `policy_source` omitted, so existing serialized fixtures stay
unchanged. Use `CompatibilityAssessment::with_policy_source` to set it when
needed.

## Why a policy

Compatibility depends on consumers. A removed event may break an indexer while
being irrelevant to a caller that only invokes functions. The policy makes the
assumption explicit and reviewable rather than baking it into the tool.

## JSON output

```json
{
  "status": "incompatible",
  "policy": {
    "rules": {
      "function_added": "note",
      "function_removed": "breaking",
      "function_changed": "breaking",
      "function_renamed": "breaking",
      "type_added": "note",
      "type_removed": "breaking",
      "type_renamed": "breaking",
      "type_changed": "breaking",
      "enum_case_added": "breaking",
      "enum_case_value_changed": "breaking",
      "union_case_added": "breaking",
      "event_added": "note",
      "event_removed": "breaking",
      "event_renamed": "breaking",
      "event_changed": "breaking"
    }
  },
  "policy_source": "default",
  "reasons": [
    { "breaking": true, "path": "function::transfer", "message": "..." }
  ],
  "diff": { "changes": [], "summary": { } }
}
```

The `rules` keys are emitted in the stable change-kind declaration order shown
above (`function_*`, `type_*`, `enum_case_*`, `event_*`), so the serialized policy is
deterministic and suitable for review diffs.

## Exit codes

`compat` exits `6` on `incompatible` and `0` otherwise, so CI can gate merges.
