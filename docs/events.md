# Events

`events` decodes a fixture of concrete emitted events and filters it. This is
different from the *declared* events in the contract specification.

Each normalized event retains both representations of every topic and its data:
`topics` and `data` contain stable rendered JSON, while `raw_topics` and
`raw_data` contain the original base64 `ScVal` XDR for independent decoding and
verification. Raw fixture and RPC values are preserved verbatim after trimming;
values extracted from a raw `ContractEvent` are canonically re-encoded. A single
raw topic or data value is limited to 1 MiB.

## Fixture format

```json
{
  "events": [
    {
      "contractId": "C...",
      "ledger": 123,
      "transactionIndex": 0,
      "operationIndex": 1,
      "id": "0000000000000000001-0000000000",
      "txHash": "abcd",
      "type": "contract",
      "topics": ["<base64 ScVal>", "<base64 ScVal>"],
      "data": "<base64 ScVal>"
    }
  ]
}
```

A bare array is also accepted. `topics` and `data` are optional; `type` defaults
to `contract`. RPC position metadata (`transactionIndex`, `operationIndex`, and
the event index encoded in `id`) is optional. Topics and data are decoded as
Stellar `ScVal` XDR and rendered to JSON.

## Event types

Stellar has three event types, and `events` normalizes all of them to the same
`EventRecord` shape. `event_type` is always lowercase, whether it came from a
fixture (`type` is trimmed and lowercased) or from raw XDR (the enum name is
lowercased). Normalization is deterministic: the same input always yields the
same record.

| Type | Emitted by | `contract_id` | Typical topics |
| ---- | ---------- | ------------- | -------------- |
| `system` | The host, for protocol-level events. | Usually absent. | Protocol-defined symbols. |
| `contract` | A contract, through `contractevents`. | Present for the emitting contract. | Application events such as `transfer`. |
| `diagnostic` | The host, when diagnostics are enabled. | Present when the event is tied to a contract, otherwise absent. | Diagnostic kind, for example `fn_call`, `log`, or `error`. |

Diagnostic events are not application events: they describe host execution (call
traces, logs, errors) and may appear without a contract id. Their topics, data,
and rendered JSON are decoded and emitted exactly like the other types, so
consumers can rely on one record shape. A diagnostic event is distinguished only
by `event_type: "diagnostic"`; no fields are reinterpreted or dropped.


## Raw `ContractEvent` XDR

A base64 `ContractEvent` blob can be passed directly instead of a fixture
document. It can also appear as an `xdr` field on a fixture entry (`eventXdr` is
accepted as an alias):

```json
{
  "events": [
    {
      "xdr": "<base64 ContractEvent>",
      "ledger": 123,
      "txHash": "abcd"
    }
  ]
}
```

The contract id, event type, topics, and data are normalized exactly like a
fixture entry. Positional metadata and `txHash` can be provided alongside the
blob; a bare blob leaves them absent. Malformed base64 or XDR returns a
structured decode error.

## Filtering

Filters are applied in this order: contract, then type, then ledger range, then
topic, then limit. An omitted filter is a no-op.

| Flag | Behavior |
| ---- | -------- |
| `--contract <ID>` | Exact contract id match. Events without a contract id, including diagnostic events emitted outside a contract, never match. |
| `--topic <FILTER>` | Topic filter. Plain text is a substring match against extracted topic text (symbols/strings) or rendered topics. Structured forms: `name=<text>` matches any extracted topic symbol/string exactly; `index<N>=<text>` matches the topic at 0-based position `N` exactly. Malformed structured filters (for example `name=`, `index=transfer`, or `foo=bar`) are rejected with an invalid-input error. |
| `--type <TYPE>` | Case-insensitive event type match. `--type diagnostic` selects diagnostic events regardless of their contract id. |
| `--exclude-diagnostic` | Exclude diagnostic events while keeping system and contract events. Composes with the other filters; unset by default. |
| `--from-ledger <LEDGER>` | Inclusive lower bound on ledger sequence. Events without a ledger are excluded when either bound is set. |
| `--to-ledger <LEDGER>` | Inclusive upper bound on ledger sequence. Events without a ledger are excluded when either bound is set. |
| `--limit <N>` | Applied last. |

Structured topic filters are evaluated deterministically against the topic
positions: for an event with topics `[transfer, from]`, `--topic name=transfer`
and `--topic index0=transfer` select it, while `--topic index1=transfer` does
not. `name=` is an exact match (unlike the substring form), so `name=transf`
does not match `transfer`.

`--from-ledger` must be less than or equal to `--to-ledger`; an inverted range
is rejected with an invalid-input error (exit code `2`). Both bounds are
inclusive, so `--from-ledger 10 --to-ledger 10` keeps only ledger 10.

Diagnostic events are filtered by the same rules as system and contract events,
unless `--exclude-diagnostic` is set.
The contract filter matches `contract_id` exactly, so a diagnostic event with
no contract id is kept only when no contract filter is supplied. Type and topic
filters use the normalized fields.

Use `--summary` to count the filtered results by contract id and event type.
Groups are sorted by contract id (missing ids first), then event type. The total
is the number of records after every filter, including `--limit`; empty results
produce a zero total and an empty group list. JSON uses the named
`events.summary` report envelope.

## CSV output

`events --format csv` emits the columns `ledger`, `tx_hash`, `contract_id`,
`event_type`, `topics`, and `data`, in that order. Scalar and topic values are
JSON-encoded in their cells; the `data` cell contains its rendered JSON value.
Fields containing commas, quotes, or line breaks use RFC 4180 quoting with
embedded quotes doubled. Empty results emit only the header row. CSV is an
events-only format and cannot be combined with `--summary`.

## Ordering

CLI output is sorted before filters and `--limit` are applied: first by ledger,
transaction index, operation index, and the event index suffix from the RPC
`id`. Missing position values sort before present values. Events tied on those
fields use a stable content key (contract id, transaction hash, event type,
rendered topics and data, then raw XDR fields), so shuffled fixture/RPC input
produces the same order. Identical event records are retained.

## Limitations

- Declared events (specification) and emitted events (fixture) are distinct.
  Declared events describe *shape*; fixtures contain *instances*.
- Topics that are not symbols or strings cannot be text-filtered, but are still
  matched against their rendered JSON.
- Historical event retrieval is opt-in and offline-only in the default test
  suite. The `events --rpc-fixture` path reads a mock `getEvents` response,
  normalizes `contractId`/`ledger`/`transactionIndex`/`operationIndex`/`id`/
  `txHash`/`type`/`topic`/`value`, and paginates
  using the returned cursor. A CLI built with `--features live` can fetch the
  same pages from `--rpc-url`, configured `rpc.endpoint`, or the resolved
  network default; endpoint validation and the SSRF policy apply before any
  request. Default builds remain fixture-only.
