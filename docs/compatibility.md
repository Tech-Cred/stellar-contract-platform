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
| Removing an event | incompatible | note | incompatible |
| Renaming an event (identical shape) | incompatible | note | incompatible |
| Changing an event | incompatible | note | incompatible |
| Adding a function, type, or event | compatible | compatible | compatible |
| Documentation-only change | compatible | compatible | compatible |

The `additive` preset (`--policy additive`) expresses additive-only evolution:
new functions, types, and events are compatible, while any removal or
modification of existing public surface is breaking. Its rule values match
`strict` today, but it is a distinct, documented policy name for projects whose
contract is explicitly "additions allowed, changes forbidden".

Relaxing a rule does **not** hide the change: it is reported as a non-breaking
note with its path and explanation.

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
event_added = "note"
event_removed = "breaking"
event_renamed = "breaking"
event_changed = "breaking"
```

The strict preset is the document above; the additive preset uses the same rule
map (additions are `note`, removals and modifications are `breaking`), and the
lenient preset sets every kind to `note`. The presets are built from the same
rule map, and `--policy` and `--policy-file` cannot be used together.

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
| `type_change_is_breaking` | `type_changed` |
| `event_removal_is_breaking` | `event_removed`, `event_renamed` |
| `event_change_is_breaking` | `event_changed` |

All six legacy fields are still required, unknown fields are rejected, and
additions are always `note` in the legacy form (matching the old behavior). A
document cannot mix `rules` with legacy boolean fields.

Serialization always uses the canonical `rules` map. The `strict` and
`additive` presets currently share the same rule values: additions are `note`
and every removal, rename, or modification is `breaking`. `additive` is kept as
a distinct named preset to document the additive-only evolution contract.
`--policy` and `--policy-file` cannot be used together.

An unknown field, kind, or action, a missing rule, or a non-boolean legacy value
is an invalid-policy error (exit code `2`) whose message names the offending
field or kind. The JSON report echoes the resolved policy in its canonical
`rules` form so a reviewer can see exactly what was applied.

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
      "event_added": "note",
      "event_removed": "breaking",
      "event_renamed": "breaking",
      "event_changed": "breaking"
    }
  },
  "reasons": [
    { "breaking": true, "path": "function::transfer", "message": "..." }
  ],
  "diff": { "changes": [], "summary": { } }
}
```

The `rules` keys are emitted in the stable change-kind declaration order shown
above (`function_*`, `type_*`, `event_*`), so the serialized policy is
deterministic and suitable for review diffs.

## Exit codes

`compat` exits `6` on `incompatible` and `0` otherwise, so CI can gate merges.
