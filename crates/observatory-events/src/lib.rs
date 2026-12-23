//! Soroban contract event normalization, filtering, and JSON representation.
//!
//! Events are supplied as a fixture document. Each event carries base64 XDR
//! `ScVal` topics and data, which are decoded with the real Stellar XDR types
//! and rendered to stable JSON.
//!
//! # Fixture format
//!
//! ```json
//! {
//!   "events": [
//!     {
//!       "contractId": "C...",
//!       "ledger": 123,
//!       "transactionIndex": 0,
//!       "operationIndex": 1,
//!       "id": "0000000000000000001-0000000000",
//!       "txHash": "abcd",
//!       "type": "contract",
//!       "topics": ["<base64 ScVal>", "<base64 ScVal>"],
//!       "data": "<base64 ScVal>"
//!     }
//!   ]
//! }
//! ```
//!
//! A bare array of event objects is also accepted. `topics` and `data` are
//! optional. `type` defaults to `contract`.
//!
//! # Event types
//!
//! A normalized event always reports one of the three Stellar event types in
//! lowercase: `system`, `contract`, or `diagnostic`. Fixture input is
//! canonicalized to lowercase, and raw XDR uses the enum's own type name, so
//! the same event always normalizes to the same `event_type` string.
//!
//! `diagnostic` events share the [`EventRecord`] shape with the other types:
//! their topics and data are decoded and rendered identically. A diagnostic
//! event's `contract_id` is `None` when the host emitted it outside a contract
//! context, and its topics conventionally name the diagnostic kind (for
//! example `fn_call`, `log`, or `error`).
//!
//! Raw `ContractEvent` XDR is accepted too. Pass a base64 blob directly, or a
//! fixture entry with an `xdr` field (the `eventXdr` spelling is also accepted):
//!
//! ```json
//! { "events": [{ "xdr": "<base64 ContractEvent>" }] }
//! ```
//!
//! A raw event has no ledger or transaction metadata, so those fields are
//! absent unless supplied alongside the XDR. Its contract id, type, topics, and
//! data are normalized exactly like a fixture entry.
//!
//! # Limitation
//!
//! Declared events in the contract specification (`contractspecv0`) and
//! historical event data are different things: the specification declares the
//! shape of events, while a fixture contains concrete emitted events. This crate
//! handles the latter.

use std::collections::BTreeMap;

use observatory_core::limits::{MAX_EVENTS, MAX_EVENT_FILE_BYTES, MAX_EVENT_XDR_BYTES};
use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use stellar_xdr::{ContractEvent, ContractEventBody, Limits, ReadXdr, ScVal, WriteXdr};

/// A normalized contract event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Contract id (C... strkey), when known.
    pub contract_id: Option<String>,
    /// Ledger sequence, when known.
    pub ledger: Option<u32>,
    /// Transaction index within the ledger, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_index: Option<u32>,
    /// Operation index within the transaction, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_index: Option<u32>,
    /// Event index encoded by the RPC event id, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_index: Option<u64>,
    /// Transaction hash, when known.
    pub tx_hash: Option<String>,
    /// Event type: `system`, `contract`, or `diagnostic` (lowercase).
    pub event_type: String,
    /// Topics rendered as JSON strings, in order.
    pub topics: Vec<String>,
    /// Original base64-encoded `ScVal` XDR topics, in order.
    #[serde(default)]
    pub raw_topics: Vec<String>,
    /// Symbol/string text extracted from topics, for filtering.
    pub topic_symbols: Vec<String>,
    /// Data rendered as JSON.
    pub data: String,
    /// Original base64-encoded `ScVal` XDR data.
    #[serde(default)]
    pub raw_data: String,
}

/// A deterministic event count grouped by contract and event type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventGroupSummary {
    /// Contract id, or `None` when the event has no contract context.
    pub contract_id: Option<String>,
    /// Normalized lowercase event type.
    pub event_type: String,
    /// Number of matching events in this group.
    pub count: usize,
}

struct RawScValXdr {
    topics: Vec<String>,
    data: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct EventPosition {
    ledger: Option<u32>,
    transaction_index: Option<u32>,
    operation_index: Option<u32>,
    event_index: Option<u64>,
}

/// A parsed topic filter expression.
///
/// Supported forms:
/// - `name=<text>` matches a topic whose extracted symbol/string text equals
///   `<text>` at any position,
/// - `index<N>=<text>` matches the topic at 0-based position `N` exactly,
/// - any other text is a case-sensitive substring match against extracted topic
///   text or rendered topics (the original behavior).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopicFilter {
    /// Substring match against extracted topic text or rendered topics.
    Substring(String),
    /// Exact match against any extracted symbol/string topic.
    Name(String),
    /// Exact match against the topic at a specific index.
    Index {
        /// 0-based topic position.
        index: usize,
        /// Expected topic text.
        value: String,
    },
}

impl TopicFilter {
    /// Parse a topic filter expression, rejecting malformed structured filters.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error when the expression is empty, uses a
    /// structured prefix without a valid value, or contains an `=` that does not
    /// match a supported `name=` or `index<N>=` form.
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty() {
            return Err(ObservatoryError::invalid("topic filter must not be empty"));
        }
        let expected = "expected `name=<text>`, `index<N>=<text>`, or plain text";
        if let Some(value) = input.strip_prefix("name=") {
            if value.is_empty() || value.contains('=') {
                return Err(ObservatoryError::invalid(format!(
                    "malformed topic filter `{input}`: `name=` requires a single value; {expected}"
                )));
            }
            return Ok(TopicFilter::Name(value.to_string()));
        }
        if let Some(rest) = input.strip_prefix("index") {
            let Some((digits, value)) = rest.split_once('=') else {
                return Err(ObservatoryError::invalid(format!(
                    "malformed topic filter `{input}`: {expected}"
                )));
            };
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ObservatoryError::invalid(format!(
                    "malformed topic filter `{input}`: `index` must be followed by a non-negative integer; {expected}"
                )));
            }
            let index = digits.parse::<usize>().map_err(|_| {
                ObservatoryError::invalid(format!(
                    "malformed topic filter `{input}`: topic index is out of range"
                ))
            })?;
            if value.is_empty() || value.contains('=') {
                return Err(ObservatoryError::invalid(format!(
                    "malformed topic filter `{input}`: `index{index}=` requires a single value; {expected}"
                )));
            }
            return Ok(TopicFilter::Index {
                index,
                value: value.to_string(),
            });
        }
        if input.contains('=') {
            return Err(ObservatoryError::invalid(format!(
                "malformed topic filter `{input}`: {expected}"
            )));
        }
        Ok(TopicFilter::Substring(input.to_string()))
    }

    fn matches(&self, event: &EventRecord) -> bool {
        match self {
            TopicFilter::Substring(topic) => {
                event
                    .topic_symbols
                    .iter()
                    .any(|symbol| symbol.contains(topic.as_str()))
                    || event
                        .topics
                        .iter()
                        .any(|rendered| rendered.contains(topic.as_str()))
            }
            TopicFilter::Name(name) => event.topic_symbols.iter().any(|symbol| symbol == name),
            TopicFilter::Index { index, value } => {
                topic_text_at(event, *index).is_some_and(|text| text == *value)
            }
        }
    }
}

/// Extract the symbol/string text at a topic position, when it is one.
///
/// `raw_topics` preserves the original positions, so indexed filters are not
/// skewed by earlier non-symbol topics. Manually constructed records without
/// `raw_topics` fall back to the extracted `topic_symbols` vector.
fn topic_text_at(event: &EventRecord, index: usize) -> Option<String> {
    if let Some(raw) = event.raw_topics.get(index) {
        return ScVal::from_xdr_base64(raw, Limits::none())
            .ok()
            .and_then(|value| scval_text(&value));
    }
    event.topic_symbols.get(index).cloned()
}

/// A filter over a set of events.
///
/// Diagnostic exclusion is applied first, followed by contract, type, ledger
/// range, topic, and limit. Each optional filter that is `None` is a no-op.
///
/// The ledger range is inclusive on both ends. Events without a ledger
/// sequence (raw `ContractEvent` inputs) are excluded when either bound is
/// set. Call [`EventFilter::validate`] before filtering when both bounds may
/// be supplied by a caller; an inverted range returns an invalid-input error.
///
/// Diagnostic events are filtered like any other event, with one consequence
/// worth knowing: the contract filter requires an exact `contract_id` match, so
/// events without a contract id (including diagnostic events emitted outside a
/// contract) never match it. The type filter is case-insensitive, so
/// `type = diagnostic` selects diagnostic events regardless of contract.
/// Set [`EventFilter::exclude_diagnostic`] to omit diagnostic events entirely.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EventFilter {
    /// Only keep events for this contract id.
    pub contract: Option<String>,
    /// Parsed topic filter (see [`TopicFilter`]).
    pub topic: Option<TopicFilter>,
    /// Only keep events of this type.
    pub event_type: Option<String>,
    /// Exclude diagnostic events.
    pub exclude_diagnostic: bool,
    /// Inclusive lower bound on ledger sequence.
    pub from_ledger: Option<u32>,
    /// Inclusive upper bound on ledger sequence.
    pub to_ledger: Option<u32>,
    /// Keep at most this many events (applied last).
    pub limit: Option<usize>,
}

impl EventFilter {
    /// Validate the filter bounds.
    ///
    /// Returns an invalid-input error when `from_ledger` is greater than
    /// `to_ledger`.
    pub fn validate(&self) -> Result<()> {
        if let (Some(from), Some(to)) = (self.from_ledger, self.to_ledger) {
            if from > to {
                return Err(ObservatoryError::invalid(format!(
                    "from-ledger {from} must be less than or equal to to-ledger {to}"
                )));
            }
        }
        Ok(())
    }
}

/// Parse an event fixture from a JSON string.
pub fn parse_events_str(input: &str) -> Result<Vec<EventRecord>> {
    if input.len() > MAX_EVENT_FILE_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "event fixture is {} bytes, exceeding the {} byte limit",
            input.len(),
            MAX_EVENT_FILE_BYTES
        )));
    }
    match serde_json::from_str(input) {
        Ok(value) => parse_events(&value),
        Err(json_error) => {
            // Accept newline-delimited event objects and retain the offending
            // record's 1-based line number. This path is deliberately tried
            // only after normal JSON parsing, so pretty-printed documents keep
            // their normal JSON error semantics.
            let lines = input
                .lines()
                .enumerate()
                .filter(|(_, line)| !line.trim().is_empty());
            let mut parsed = Vec::new();
            let mut saw_multiple = false;
            for (line_number, line) in lines {
                saw_multiple = saw_multiple || !parsed.is_empty();
                let value = match serde_json::from_str::<Value>(line) {
                    Ok(value) => value,
                    Err(error) if !parsed.is_empty() => {
                        return Err(ObservatoryError::decode(format!(
                            "event fixture line {}: invalid JSON: {error}",
                            line_number + 1
                        )));
                    }
                    Err(_) => break,
                };
                match parse_event(&value) {
                    Ok(event) => parsed.push(event),
                    Err(error) => {
                        return Err(ObservatoryError::decode(format!(
                            "event fixture line {}: {error}",
                            line_number + 1
                        )));
                    }
                }
            }
            if saw_multiple && !parsed.is_empty() {
                return Ok(parsed);
            }
            let trimmed = input.trim();
            // A bare base64 `ContractEvent` is not JSON. Try it only when the
            // input does not look like a JSON document, so malformed fixtures
            // keep their JSON-specific error.
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                return Err(ObservatoryError::decode(format!(
                    "invalid event JSON: {json_error}"
                )));
            }
            parse_contract_event_xdr(trimmed).map(|event| vec![event])
        }
    }
}

/// Parse an event fixture from a JSON value.
pub fn parse_events(value: &Value) -> Result<Vec<EventRecord>> {
    if let Some(encoded) = value.as_str() {
        return parse_contract_event_xdr(encoded).map(|event| vec![event]);
    }
    let array = if let Some(events) = value.get("events").and_then(Value::as_array) {
        events
    } else if let Some(events) = value.as_array() {
        events
    } else if is_raw_event_entry(value) {
        return parse_event(value).map(|event| vec![event]);
    } else {
        return Err(ObservatoryError::decode(
            "event fixture must be an array, an object with an `events` array, or a base64 ContractEvent",
        ));
    };
    if array.len() > MAX_EVENTS {
        return Err(ObservatoryError::invalid(format!(
            "event fixture has {} events, exceeding the {MAX_EVENTS} limit",
            array.len()
        )));
    }
    array.iter().map(parse_event).collect()
}

/// Parse one event object from a `getEvents` RPC result.
///
/// RPC events encode `topic` and `value` as base64 `ScVal`s. The normalizer maps
/// `contractId`, positional metadata, `txHash`, and `type`, and reuses the same
/// rendering as fixture events. The older fixture-style `topics`/`data` keys
/// are accepted too.
pub fn parse_rpc_event(value: &Value) -> Result<EventRecord> {
    let object = value
        .as_object()
        .ok_or_else(|| ObservatoryError::decode("RPC event must be a JSON object"))?;
    let position = parse_event_position(object)?;
    let contract_id = object
        .get("contractId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let tx_hash = object
        .get("txHash")
        .and_then(Value::as_str)
        .map(str::to_string);
    let event_type = object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("contract")
        .to_ascii_lowercase();
    let topics = object
        .get("topic")
        .or_else(|| object.get("topics"))
        .and_then(Value::as_array)
        .ok_or_else(|| ObservatoryError::decode("RPC event is missing a topic array"))?;
    let mut decoded_topics = Vec::with_capacity(topics.len());
    let mut raw_topics = Vec::with_capacity(topics.len());
    for topic in topics {
        let (decoded, raw) = decode_rpc_scval(topic)?;
        decoded_topics.push(decoded);
        raw_topics.push(raw);
    }
    let data = object
        .get("value")
        .or_else(|| object.get("data"))
        .ok_or_else(|| ObservatoryError::decode("RPC event is missing a value"))?;
    let (data, raw_data) = decode_rpc_scval(data)?;
    record_from_parts(
        contract_id,
        position,
        tx_hash,
        event_type,
        &decoded_topics,
        &data,
        RawScValXdr {
            topics: raw_topics,
            data: raw_data,
        },
    )
}

/// Parse every event in a `getEvents` result object.
pub fn parse_rpc_events(result: &Value) -> Result<Vec<EventRecord>> {
    let events = result
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| ObservatoryError::decode("getEvents result must contain an events array"))?;
    if events.len() > MAX_EVENTS {
        return Err(ObservatoryError::invalid(format!(
            "getEvents result has {} events, exceeding the {MAX_EVENTS} limit",
            events.len()
        )));
    }
    events.iter().map(parse_rpc_event).collect()
}

/// Return a new event vector in deterministic ledger-position order.
///
/// Known positions sort by ledger, transaction index, operation index, then
/// event index. `None` sorts before `Some` at each position. Records tied or
/// missing position data are ordered by contract id, transaction hash, event
/// type, rendered topics, data, and then their raw XDR fields. Identical records
/// remain duplicated in the returned vector.
#[must_use]
pub fn sort_events(events: &[EventRecord]) -> Vec<EventRecord> {
    let mut ordered = events.to_vec();
    ordered.sort_by(|left, right| {
        left.ledger
            .cmp(&right.ledger)
            .then_with(|| left.transaction_index.cmp(&right.transaction_index))
            .then_with(|| left.operation_index.cmp(&right.operation_index))
            .then_with(|| left.event_index.cmp(&right.event_index))
            .then_with(|| {
                (
                    &left.contract_id,
                    &left.tx_hash,
                    &left.event_type,
                    &left.topics,
                    &left.data,
                    &left.raw_topics,
                    &left.raw_data,
                    &left.topic_symbols,
                )
                    .cmp(&(
                        &right.contract_id,
                        &right.tx_hash,
                        &right.event_type,
                        &right.topics,
                        &right.data,
                        &right.raw_topics,
                        &right.raw_data,
                        &right.topic_symbols,
                    ))
            })
    });
    ordered
}

/// Count events by contract id and normalized event type in stable order.
#[must_use]
pub fn summarize(events: &[EventRecord]) -> Vec<EventGroupSummary> {
    let mut counts = BTreeMap::<(Option<String>, String), usize>::new();
    for event in events {
        *counts
            .entry((event.contract_id.clone(), event.event_type.clone()))
            .or_default() += 1;
    }
    counts
        .into_iter()
        .map(|((contract_id, event_type), count)| EventGroupSummary {
            contract_id,
            event_type,
            count,
        })
        .collect()
}

fn decode_rpc_scval(value: &Value) -> Result<(ScVal, String)> {
    let encoded = value
        .as_str()
        .ok_or_else(|| ObservatoryError::decode("RPC event ScVal must be a base64 string"))?;
    decode_bounded_scval(encoded, "RPC event ScVal")
}

/// Apply a filter to a set of events.
#[must_use]
pub fn filter(events: &[EventRecord], filter: &EventFilter) -> Vec<EventRecord> {
    let mut out: Vec<EventRecord> = events
        .iter()
        .filter(|event| !filter.exclude_diagnostic || event.event_type != "diagnostic")
        .filter(|event| {
            filter
                .contract
                .as_ref()
                .is_none_or(|contract| event.contract_id.as_deref() == Some(contract.as_str()))
        })
        .filter(|event| {
            filter
                .event_type
                .as_ref()
                .is_none_or(|kind| event.event_type.eq_ignore_ascii_case(kind))
        })
        .filter(|event| {
            filter
                .topic
                .as_ref()
                .is_none_or(|topic| topic.matches(event))
        })
        .filter(|event| {
            filter
                .from_ledger
                .is_none_or(|from| event.ledger.is_some_and(|ledger| ledger >= from))
        })
        .filter(|event| {
            filter
                .to_ledger
                .is_none_or(|to| event.ledger.is_some_and(|ledger| ledger <= to))
        })
        .cloned()
        .collect();
    if let Some(limit) = filter.limit {
        out.truncate(limit);
    }
    out
}

/// Decode a base64 `ContractEvent` XDR blob into the normalized event shape.
///
/// Raw events do not carry ledger or transaction position metadata, so those
/// [`EventRecord`] fields and [`EventRecord::tx_hash`] are `None`. The contract
/// id, event type, topics, and data are mapped exactly as they are for fixture
/// `ScVal` entries.
pub fn parse_contract_event_xdr(encoded: &str) -> Result<EventRecord> {
    let encoded = encoded.trim();
    if encoded.is_empty() {
        return Err(ObservatoryError::decode(
            "ContractEvent XDR input must not be empty",
        ));
    }
    if encoded.len() > MAX_EVENT_FILE_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "ContractEvent XDR is {} bytes, exceeding the {} byte limit",
            encoded.len(),
            MAX_EVENT_FILE_BYTES
        )));
    }
    let event = ContractEvent::from_xdr_base64(encoded, Limits::none())
        .map_err(|error| ObservatoryError::decode(format!("invalid ContractEvent XDR: {error}")))?;
    record_from_contract_event(&event)
}

fn record_from_contract_event(event: &ContractEvent) -> Result<EventRecord> {
    let ContractEventBody::V0(body) = &event.body;
    let raw_topics = body
        .topics
        .iter()
        .map(|topic| encode_bounded_scval(topic, "contract event topic"))
        .collect::<Result<Vec<_>>>()?;
    let raw_data = encode_bounded_scval(&body.data, "contract event data")?;
    record_from_parts(
        event
            .contract_id
            .as_ref()
            .map(|contract_id| format!("{}", stellar_strkey::Contract(contract_id.0 .0))),
        EventPosition::default(),
        None,
        event.type_.name().to_ascii_lowercase(),
        body.topics.as_slice(),
        &body.data,
        RawScValXdr {
            topics: raw_topics,
            data: raw_data,
        },
    )
}

fn parse_event_position(object: &serde_json::Map<String, Value>) -> Result<EventPosition> {
    Ok(EventPosition {
        ledger: parse_ledger(object.get("ledger"))?,
        transaction_index: parse_optional_index(
            object.get("transactionIndex"),
            "transactionIndex",
        )?,
        operation_index: parse_optional_index(object.get("operationIndex"), "operationIndex")?,
        event_index: parse_event_index(object.get("id"))?,
    })
}

fn parse_ledger(value: Option<&Value>) -> Result<Option<u32>> {
    let Some(raw) = value.and_then(Value::as_u64) else {
        return Ok(None);
    };
    u32::try_from(raw).map(Some).map_err(|_| {
        ObservatoryError::decode(format!("event `ledger` value {raw} exceeds u32::MAX"))
    })
}

fn parse_optional_index(value: Option<&Value>, field: &str) -> Result<Option<u32>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let raw = value.as_u64().ok_or_else(|| {
        ObservatoryError::decode(format!("event `{field}` must be a non-negative integer"))
    })?;
    u32::try_from(raw).map(Some).map_err(|_| {
        ObservatoryError::decode(format!("event `{field}` value {raw} exceeds u32::MAX"))
    })
}

fn parse_event_index(value: Option<&Value>) -> Result<Option<u64>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let id = value
        .as_str()
        .ok_or_else(|| ObservatoryError::decode("event `id` must be a TOID-event-index string"))?;
    let Some((toid, index)) = id.split_once('-') else {
        return Err(ObservatoryError::decode(
            "event `id` must be a TOID-event-index string",
        ));
    };
    if toid.len() != 19
        || !toid.bytes().all(|byte| byte.is_ascii_digit())
        || index.len() != 10
        || !index.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ObservatoryError::decode(
            "event `id` must contain a 19-digit TOID and 10-digit event index",
        ));
    }
    index
        .parse::<u64>()
        .map(Some)
        .map_err(|_| ObservatoryError::decode("event id index is out of range"))
}

fn record_from_parts(
    contract_id: Option<String>,
    position: EventPosition,
    tx_hash: Option<String>,
    event_type: String,
    topics: &[ScVal],
    data: &ScVal,
    raw: RawScValXdr,
) -> Result<EventRecord> {
    let mut rendered_topics = Vec::with_capacity(topics.len());
    let mut topic_symbols = Vec::new();
    for topic in topics {
        rendered_topics.push(render_scval(topic)?);
        if let Some(text) = scval_text(topic) {
            topic_symbols.push(text);
        }
    }

    Ok(EventRecord {
        contract_id,
        ledger: position.ledger,
        transaction_index: position.transaction_index,
        operation_index: position.operation_index,
        event_index: position.event_index,
        tx_hash,
        event_type,
        topics: rendered_topics,
        raw_topics: raw.topics,
        topic_symbols,
        data: render_scval(data)?,
        raw_data: raw.data,
    })
}

fn is_raw_event_entry(value: &Value) -> bool {
    value.as_object().is_some_and(|object| {
        matches!(object.get("xdr"), Some(Value::String(_)))
            || matches!(object.get("eventXdr"), Some(Value::String(_)))
    })
}

fn parse_event(value: &Value) -> Result<EventRecord> {
    let object = value
        .as_object()
        .ok_or_else(|| ObservatoryError::decode("event entry must be a JSON object"))?;
    if let Some(raw) = object.get("xdr").or_else(|| object.get("eventXdr")) {
        let encoded = raw
            .as_str()
            .ok_or_else(|| ObservatoryError::decode("`xdr` must be a base64 string"))?;
        let mut record = parse_contract_event_xdr(encoded)?;
        let position = parse_event_position(object)?;
        // Preserve fixture-only metadata supplied next to the raw event.
        if record.contract_id.is_none() {
            record.contract_id = object
                .get("contractId")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if record.ledger.is_none() {
            record.ledger = position.ledger;
        }
        if record.transaction_index.is_none() {
            record.transaction_index = position.transaction_index;
        }
        if record.operation_index.is_none() {
            record.operation_index = position.operation_index;
        }
        if record.event_index.is_none() {
            record.event_index = position.event_index;
        }
        if record.tx_hash.is_none() {
            record.tx_hash = object
                .get("txHash")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        return Ok(record);
    }
    let topics_value = object.get("topics");
    let (topics, raw_topics) = match topics_value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                let encoded = item.as_str().ok_or_else(|| {
                    ObservatoryError::decode("event topic must be a base64 string")
                })?;
                decode_bounded_scval(encoded, "event topic")
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip(),
        Some(_) => return Err(ObservatoryError::decode("`topics` must be an array")),
        None => (Vec::new(), Vec::new()),
    };
    let (data, raw_data) = match object.get("data") {
        Some(Value::String(encoded)) => decode_bounded_scval(encoded, "event data")?,
        Some(Value::Null) | None => {
            let data = ScVal::Void;
            let raw = encode_scval(&data)?;
            (data, raw)
        }
        Some(_) => return Err(ObservatoryError::decode("`data` must be a base64 string")),
    };
    let position = parse_event_position(object)?;
    record_from_parts(
        object
            .get("contractId")
            .and_then(Value::as_str)
            .map(str::to_string),
        position,
        object
            .get("txHash")
            .and_then(Value::as_str)
            .map(str::to_string),
        object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("contract")
            .trim()
            .to_ascii_lowercase(),
        &topics,
        &data,
        RawScValXdr {
            topics: raw_topics,
            data: raw_data,
        },
    )
}

fn decode_bounded_scval(encoded: &str, description: &str) -> Result<(ScVal, String)> {
    let encoded = encoded.trim();
    if encoded.len() > MAX_EVENT_XDR_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "{description} is {} bytes, exceeding the {} byte limit",
            encoded.len(),
            MAX_EVENT_XDR_BYTES
        )));
    }
    let decoded = ScVal::from_xdr_base64(encoded, Limits::none())
        .map_err(|error| ObservatoryError::decode(format!("invalid {description} XDR: {error}")))?;
    Ok((decoded, encoded.to_string()))
}

fn encode_scval(value: &ScVal) -> Result<String> {
    value
        .to_xdr_base64(Limits::none())
        .map_err(|error| ObservatoryError::internal(format!("failed to encode ScVal XDR: {error}")))
}

fn encode_bounded_scval(value: &ScVal, description: &str) -> Result<String> {
    let encoded = encode_scval(value)?;
    if encoded.len() > MAX_EVENT_XDR_BYTES {
        return Err(ObservatoryError::invalid(format!(
            "{description} is {} bytes, exceeding the {} byte limit",
            encoded.len(),
            MAX_EVENT_XDR_BYTES
        )));
    }
    Ok(encoded)
}

fn render_scval(value: &ScVal) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|error| ObservatoryError::internal(format!("failed to render ScVal: {error}")))
}

fn scval_text(value: &ScVal) -> Option<String> {
    match value {
        ScVal::Symbol(symbol) => Some(symbol.0.to_string()),
        ScVal::String(text) => Some(text.0.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use stellar_xdr::{
        ContractEventType, ContractEventV0, ContractId, ExtensionPoint, Hash, ScSymbol, StringM,
        WriteXdr,
    };

    fn symbol_base64(text: &str) -> String {
        ScVal::Symbol(ScSymbol(StringM::try_from(text).unwrap()))
            .to_xdr_base64(Limits::none())
            .unwrap()
    }

    fn contract_event(contract_id: Option<[u8; 32]>) -> ContractEvent {
        let topics = vec![
            ScVal::Symbol(ScSymbol(StringM::try_from("transfer").unwrap())),
            ScVal::Symbol(ScSymbol(StringM::try_from("from").unwrap())),
        ];
        ContractEvent {
            ext: ExtensionPoint::V0,
            contract_id: contract_id.map(|bytes| ContractId(Hash(bytes))),
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: topics.try_into().unwrap(),
                data: ScVal::Symbol(ScSymbol(StringM::try_from("amount").unwrap())),
            }),
        }
    }

    fn contract_event_base64(contract_id: Option<[u8; 32]>) -> String {
        contract_event(contract_id)
            .to_xdr_base64(Limits::none())
            .unwrap()
    }

    fn fixture() -> Value {
        json!({
            "events": [
                {
                    "contractId": "CAAA",
                    "ledger": 10,
                    "type": "contract",
                    "topics": [symbol_base64("transfer"), symbol_base64("from")],
                    "data": symbol_base64("amount")
                },
                {
                    "contractId": "CBBB",
                    "ledger": 11,
                    "type": "system",
                    "topics": [symbol_base64("mint")],
                    "data": null
                }
            ]
        })
    }

    #[test]
    fn parses_fixture() {
        let events = parse_events(&fixture()).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].topic_symbols, vec!["transfer", "from"]);
        assert!(events[0].topics[0].contains("transfer"));
        assert_eq!(events[0].raw_topics[0], symbol_base64("transfer"));
        assert_eq!(events[0].raw_topics[1], symbol_base64("from"));
        assert_eq!(events[0].raw_data, symbol_base64("amount"));
        assert_eq!(events[1].event_type, "system");
    }

    #[test]
    fn summarizes_event_counts_deterministically() {
        let value = json!([
            { "contractId": "CBBB", "type": "contract", "topics": [], "data": null },
            { "contractId": "CAAA", "type": "contract", "topics": [], "data": null },
            { "type": "diagnostic", "topics": [], "data": null },
            { "contractId": "CAAA", "type": "diagnostic", "topics": [], "data": null },
            { "contractId": "CAAA", "type": "contract", "topics": [], "data": null }
        ]);
        let events = parse_events(&value).unwrap();
        let summary = summarize(&events);
        assert_eq!(
            summary,
            vec![
                EventGroupSummary {
                    contract_id: None,
                    event_type: "diagnostic".to_string(),
                    count: 1,
                },
                EventGroupSummary {
                    contract_id: Some("CAAA".to_string()),
                    event_type: "contract".to_string(),
                    count: 2,
                },
                EventGroupSummary {
                    contract_id: Some("CAAA".to_string()),
                    event_type: "diagnostic".to_string(),
                    count: 1,
                },
                EventGroupSummary {
                    contract_id: Some("CBBB".to_string()),
                    event_type: "contract".to_string(),
                    count: 1,
                },
            ]
        );
        let reversed = events.iter().cloned().rev().collect::<Vec<_>>();
        assert_eq!(summarize(&reversed), summary);
        assert_eq!(
            summary.iter().map(|group| group.count).sum::<usize>(),
            events.len()
        );
        assert!(summarize(&[]).is_empty());
    }

    #[test]
    fn accepts_bare_array() {
        let value = json!([{ "type": "contract", "topics": [], "data": null }]);
        assert_eq!(parse_events(&value).unwrap().len(), 1);
    }

    #[test]
    fn canonicalizes_event_types_to_lowercase() {
        let events = parse_events(&json!([
            { "type": "SYSTEM", "topics": [], "data": null },
            { "type": "Contract", "topics": [], "data": null },
            { "type": " Diagnostic ", "topics": [], "data": null }
        ]))
        .unwrap();
        assert_eq!(
            events
                .iter()
                .map(|event| event.event_type.as_str())
                .collect::<Vec<_>>(),
            vec!["system", "contract", "diagnostic"]
        );
    }

    fn mixed_event_fixture() -> Value {
        json!({
            "events": [
                {
                    "contractId": "CAAA",
                    "type": "contract",
                    "topics": [symbol_base64("transfer")],
                    "data": null
                },
                {
                    "type": "system",
                    "topics": [symbol_base64("mint")],
                    "data": null
                },
                {
                    "type": "diagnostic",
                    "topics": [symbol_base64("log")],
                    "data": symbol_base64("boom")
                },
                {
                    "contractId": "CAAA",
                    "type": "diagnostic",
                    "topics": [symbol_base64("fn_call")],
                    "data": null
                }
            ]
        })
    }

    #[test]
    fn filters_diagnostic_events_predictably() {
        let events = parse_events(&mixed_event_fixture()).unwrap();

        let without_diagnostics = filter(
            &events,
            &EventFilter {
                exclude_diagnostic: true,
                ..Default::default()
            },
        );
        assert_eq!(
            without_diagnostics
                .iter()
                .map(|event| event.event_type.as_str())
                .collect::<Vec<_>>(),
            vec!["contract", "system"]
        );

        let diagnostics = filter(
            &events,
            &EventFilter {
                event_type: Some("DIAGNOSTIC".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(diagnostics.len(), 2);
        assert!(diagnostics
            .iter()
            .all(|event| event.event_type == "diagnostic"));

        let topic = filter(
            &events,
            &EventFilter {
                topic: Some(TopicFilter::Substring("log".to_string())),
                ..Default::default()
            },
        );
        assert_eq!(topic.len(), 1);
        assert_eq!(topic[0].event_type, "diagnostic");
        assert_eq!(topic[0].contract_id, None);

        // An event without a contract id never matches a contract filter.
        let by_contract = filter(
            &events,
            &EventFilter {
                contract: Some("CAAA".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(by_contract.len(), 2);
        assert!(by_contract
            .iter()
            .all(|event| { event.contract_id.as_deref() == Some("CAAA") }));

        let combined = filter(
            &events,
            &EventFilter {
                contract: Some("CAAA".to_string()),
                event_type: Some("diagnostic".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(combined.len(), 1);
        assert_eq!(combined[0].topic_symbols, vec!["fn_call"]);

        let composed = filter(
            &events,
            &EventFilter {
                contract: Some("CAAA".to_string()),
                event_type: Some("diagnostic".to_string()),
                exclude_diagnostic: true,
                ..Default::default()
            },
        );
        assert!(composed.is_empty());
    }

    #[test]
    fn event_filter_deserialization_defaults_new_and_omitted_fields() {
        let filter: EventFilter = serde_json::from_value(json!({
            "event_type": "contract"
        }))
        .unwrap();
        assert_eq!(filter.event_type.as_deref(), Some("contract"));
        assert!(!filter.exclude_diagnostic);
        assert_eq!(
            filter,
            EventFilter {
                event_type: Some("contract".to_string()),
                ..Default::default()
            }
        );
    }

    #[test]
    fn decodes_raw_diagnostic_event_distinctly() {
        let event = ContractEvent {
            ext: ExtensionPoint::V0,
            contract_id: None,
            type_: ContractEventType::Diagnostic,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![ScVal::Symbol(ScSymbol(StringM::try_from("log").unwrap()))]
                    .try_into()
                    .unwrap(),
                data: ScVal::Symbol(ScSymbol(StringM::try_from("boom").unwrap())),
            }),
        };
        let encoded = event.to_xdr_base64(Limits::none()).unwrap();
        let record = parse_contract_event_xdr(&encoded).unwrap();
        assert_eq!(record.event_type, "diagnostic");
        assert_eq!(record.contract_id, None);
        assert_eq!(record.topic_symbols, vec!["log"]);

        let kept = filter(
            &[record],
            &EventFilter {
                event_type: Some("diagnostic".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn filters_by_contract_topic_and_type() {
        let events = parse_events(&fixture()).unwrap();

        let by_contract = filter(
            &events,
            &EventFilter {
                contract: Some("CAAA".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(by_contract.len(), 1);

        let by_topic = filter(
            &events,
            &EventFilter {
                topic: Some(TopicFilter::Substring("mint".to_string())),
                ..Default::default()
            },
        );
        assert_eq!(by_topic.len(), 1);
        assert_eq!(by_topic[0].contract_id.as_deref(), Some("CBBB"));

        let by_type = filter(
            &events,
            &EventFilter {
                event_type: Some("SYSTEM".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(by_type.len(), 1);
    }

    #[test]
    fn parses_structured_topic_filters() {
        assert_eq!(
            TopicFilter::parse("name=transfer").unwrap(),
            TopicFilter::Name("transfer".to_string())
        );
        assert_eq!(
            TopicFilter::parse("index0=transfer").unwrap(),
            TopicFilter::Index {
                index: 0,
                value: "transfer".to_string()
            }
        );
        assert_eq!(
            TopicFilter::parse("index12=mint").unwrap(),
            TopicFilter::Index {
                index: 12,
                value: "mint".to_string()
            }
        );
        assert_eq!(
            TopicFilter::parse("transfer").unwrap(),
            TopicFilter::Substring("transfer".to_string())
        );
    }

    #[test]
    fn rejects_malformed_topic_filters() {
        for input in [
            "",
            "name=",
            "index=transfer",
            "indexabc=transfer",
            "index-1=transfer",
            "index0=",
            "foo=bar",
            "name=transfer=extra",
        ] {
            assert!(
                TopicFilter::parse(input).is_err(),
                "`{input}` should be rejected"
            );
        }
    }

    #[test]
    fn structured_topic_filters_select_positions_deterministically() {
        let events = parse_events(&fixture()).unwrap();
        let selected = |filter: TopicFilter| {
            filter_events(&events, Some(filter))
                .into_iter()
                .map(|event| event.contract_id)
                .collect::<Vec<_>>()
        };

        // First event topics: [transfer, from]; second: [mint].
        assert_eq!(
            selected(TopicFilter::Name("transfer".to_string())),
            vec![Some("CAAA".to_string())]
        );
        assert_eq!(
            selected(TopicFilter::Name("from".to_string())),
            vec![Some("CAAA".to_string())]
        );
        assert_eq!(
            selected(TopicFilter::Name("mint".to_string())),
            vec![Some("CBBB".to_string())]
        );
        // `name=` is exact, unlike the substring form.
        assert!(selected(TopicFilter::Name("transf".to_string())).is_empty());
        assert_eq!(
            selected(TopicFilter::Index {
                index: 0,
                value: "transfer".to_string()
            }),
            vec![Some("CAAA".to_string())]
        );
        assert_eq!(
            selected(TopicFilter::Index {
                index: 1,
                value: "from".to_string()
            }),
            vec![Some("CAAA".to_string())]
        );
        assert_eq!(
            selected(TopicFilter::Index {
                index: 0,
                value: "mint".to_string()
            }),
            vec![Some("CBBB".to_string())]
        );
        assert!(selected(TopicFilter::Index {
            index: 1,
            value: "transfer".to_string()
        })
        .is_empty());
        assert!(selected(TopicFilter::Index {
            index: 2,
            value: "from".to_string()
        })
        .is_empty());
    }

    fn filter_events(events: &[EventRecord], topic: Option<TopicFilter>) -> Vec<EventRecord> {
        filter(
            events,
            &EventFilter {
                topic,
                ..Default::default()
            },
        )
    }

    #[test]
    fn applies_limit_last() {
        let events = parse_events(&fixture()).unwrap();
        let limited = filter(
            &events,
            &EventFilter {
                contract: Some("CAAA".to_string()),
                limit: Some(0),
                ..Default::default()
            },
        );
        assert!(limited.is_empty());
    }

    fn ledger_fixture() -> Value {
        json!({
            "events": [
                { "ledger": 9, "topics": [], "data": null },
                { "ledger": 10, "topics": [], "data": null },
                { "ledger": 11, "topics": [], "data": null },
                { "ledger": 12, "topics": [], "data": null },
                { "topics": [], "data": null }
            ]
        })
    }

    #[test]
    fn filters_ledger_range_inclusively() {
        let events = parse_events(&ledger_fixture()).unwrap();
        let filtered = filter(
            &events,
            &EventFilter {
                from_ledger: Some(10),
                to_ledger: Some(11),
                ..Default::default()
            },
        );
        assert_eq!(
            filtered
                .iter()
                .map(|event| event.ledger)
                .collect::<Vec<_>>(),
            vec![Some(10), Some(11)]
        );

        let point = filter(
            &events,
            &EventFilter {
                from_ledger: Some(11),
                to_ledger: Some(11),
                ..Default::default()
            },
        );
        assert_eq!(
            point.iter().map(|event| event.ledger).collect::<Vec<_>>(),
            vec![Some(11)]
        );

        let lower_only = filter(
            &events,
            &EventFilter {
                from_ledger: Some(11),
                ..Default::default()
            },
        );
        assert_eq!(
            lower_only
                .iter()
                .map(|event| event.ledger)
                .collect::<Vec<_>>(),
            vec![Some(11), Some(12)]
        );

        let upper_only = filter(
            &events,
            &EventFilter {
                to_ledger: Some(10),
                ..Default::default()
            },
        );
        assert_eq!(
            upper_only
                .iter()
                .map(|event| event.ledger)
                .collect::<Vec<_>>(),
            vec![Some(9), Some(10)]
        );
    }

    #[test]
    fn validates_ledger_range_ordering() {
        assert!(EventFilter {
            from_ledger: Some(10),
            to_ledger: Some(10),
            ..Default::default()
        }
        .validate()
        .is_ok());
        let error = EventFilter {
            from_ledger: Some(12),
            to_ledger: Some(11),
            ..Default::default()
        }
        .validate()
        .unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::InvalidInput);
        assert!(error.to_string().contains("from-ledger 12"));
    }

    #[test]
    fn rejects_malformed_base64() {
        let value = json!([{ "topics": ["not base64!!!"], "data": null }]);
        assert!(parse_events(&value).is_err());
    }

    #[test]
    fn rejects_wrong_shape() {
        assert!(parse_events(&json!({ "foo": 1 })).is_err());
        assert!(parse_events(&json!([1, 2, 3])).is_err());
    }

    #[test]
    fn empty_events_are_allowed() {
        assert!(parse_events(&json!({ "events": [] })).unwrap().is_empty());
    }

    #[test]
    fn decodes_raw_contract_event_xdr() {
        let contract_id = [9u8; 32];
        let expected_id = format!("{}", stellar_strkey::Contract(contract_id));
        let encoded = contract_event_base64(Some(contract_id));

        let raw = parse_contract_event_xdr(&encoded).unwrap();
        assert_eq!(raw.contract_id.as_deref(), Some(expected_id.as_str()));
        assert_eq!(raw.event_type, "contract");
        assert_eq!(raw.topic_symbols, vec!["transfer", "from"]);
        assert_eq!(raw.topics.len(), 2);
        assert_eq!(raw.raw_topics[0], symbol_base64("transfer"));
        assert_eq!(raw.raw_topics[1], symbol_base64("from"));
        assert!(raw.data.contains("amount"));
        assert_eq!(raw.raw_data, symbol_base64("amount"));
        assert_eq!(raw.ledger, None);
        assert_eq!(raw.tx_hash, None);

        let fixture = json!([{
            "contractId": expected_id,
            "type": "contract",
            "topics": [symbol_base64("transfer"), symbol_base64("from")],
            "data": symbol_base64("amount")
        }]);
        assert_eq!(parse_events(&fixture).unwrap()[0], raw);
    }

    #[test]
    fn decodes_raw_event_inside_a_fixture_entry() {
        let encoded = contract_event_base64(None);
        let events = parse_events(&json!({
            "events": [{ "xdr": encoded, "ledger": 77, "txHash": "abc" }]
        }))
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].contract_id, None);
        assert_eq!(events[0].ledger, Some(77));
        assert_eq!(events[0].tx_hash.as_deref(), Some("abc"));
    }

    #[test]
    fn accepts_a_bare_raw_event_blob() {
        let encoded = contract_event_base64(Some([3u8; 32]));
        let events = parse_events_str(&encoded).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "contract");
    }

    #[test]
    fn rejects_malformed_contract_event_xdr() {
        let error = parse_contract_event_xdr("not base64!!!").unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Decode);
        assert!(error.to_string().contains("ContractEvent"));
        assert!(parse_events_str("not base64!!!").is_err());
    }

    #[test]
    fn parses_a_get_events_rpc_page() {
        let result = json!({
            "events": [{
                "contractId": "CAAA",
                "ledger": 12,
                "txHash": "deadbeef",
                "type": "contract",
                "topic": [symbol_base64("transfer"), symbol_base64("from")],
                "value": symbol_base64("amount")
            }],
            "cursor": "next"
        });
        let events = parse_rpc_events(&result).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].contract_id.as_deref(), Some("CAAA"));
        assert_eq!(events[0].ledger, Some(12));
        assert_eq!(events[0].transaction_index, None);
        assert_eq!(events[0].operation_index, None);
        assert_eq!(events[0].event_index, None);
        assert_eq!(events[0].tx_hash.as_deref(), Some("deadbeef"));
        assert_eq!(events[0].topic_symbols, vec!["transfer", "from"]);
        assert_eq!(events[0].raw_topics[0], symbol_base64("transfer"));
        assert_eq!(events[0].raw_topics[1], symbol_base64("from"));
        assert!(events[0].data.contains("amount"));
        assert_eq!(events[0].raw_data, symbol_base64("amount"));
    }

    #[test]
    fn parses_rpc_event_position_metadata() {
        let result = json!({
            "contractId": "CAAA",
            "ledger": 12,
            "transactionIndex": 3,
            "operationIndex": 2,
            "id": "0000000000000000012-0000000042",
            "topic": [],
            "value": symbol_base64("amount")
        });
        let event = parse_rpc_event(&result).unwrap();
        assert_eq!(event.ledger, Some(12));
        assert_eq!(event.transaction_index, Some(3));
        assert_eq!(event.operation_index, Some(2));
        assert_eq!(event.event_index, Some(42));
    }

    #[test]
    fn sorts_events_by_complete_position() {
        let result = json!({
            "events": [
                {
                    "contractId": "CAAA",
                    "ledger": 12,
                    "transactionIndex": 1,
                    "operationIndex": 0,
                    "id": "0000000000000000012-0000000002",
                    "topic": [],
                    "value": symbol_base64("amount")
                },
                {
                    "contractId": "CBBB",
                    "ledger": 12,
                    "transactionIndex": 0,
                    "operationIndex": 0,
                    "id": "0000000000000000012-0000000001",
                    "topic": [],
                    "value": symbol_base64("amount")
                },
                {
                    "contractId": "CAAA",
                    "ledger": 11,
                    "transactionIndex": 9,
                    "operationIndex": 9,
                    "id": "0000000000000000011-0000000009",
                    "topic": [],
                    "value": symbol_base64("amount")
                },
                {
                    "contractId": "CAAA",
                    "ledger": 12,
                    "transactionIndex": 1,
                    "operationIndex": 0,
                    "id": "0000000000000000012-0000000001",
                    "topic": [],
                    "value": symbol_base64("amount")
                },
                {
                    "contractId": "CAAA",
                    "ledger": 12,
                    "transactionIndex": 1,
                    "operationIndex": 1,
                    "id": "0000000000000000012-0000000000",
                    "topic": [],
                    "value": symbol_base64("amount")
                }
            ]
        });
        let events = parse_rpc_events(&result).unwrap();
        let ordered = sort_events(&events);
        assert_eq!(
            ordered
                .iter()
                .map(|event| (
                    event.ledger,
                    event.transaction_index,
                    event.operation_index,
                    event.event_index,
                ))
                .collect::<Vec<_>>(),
            vec![
                (Some(11), Some(9), Some(9), Some(9)),
                (Some(12), Some(0), Some(0), Some(1)),
                (Some(12), Some(1), Some(0), Some(1)),
                (Some(12), Some(1), Some(0), Some(2)),
                (Some(12), Some(1), Some(1), Some(0))
            ]
        );
    }

    #[test]
    fn sorts_positionless_events_stably_and_keeps_duplicates() {
        let events = parse_events(&json!([
            { "contractId": "CBBB", "topics": [], "data": null },
            { "contractId": "CAAA", "topics": [], "data": null },
            { "contractId": "CBBB", "topics": [], "data": null }
        ]))
        .unwrap();
        let ordered = sort_events(&events);
        assert_eq!(ordered.len(), 3);
        assert_eq!(
            ordered
                .iter()
                .map(|event| event.contract_id.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("CAAA"), Some("CBBB"), Some("CBBB")]
        );
    }

    #[test]
    fn rejects_malformed_event_position_metadata() {
        let invalid_index = json!({
            "transactionIndex": -1,
            "topic": [],
            "value": "AAAAAA=="
        });
        assert!(parse_rpc_event(&invalid_index)
            .unwrap_err()
            .to_string()
            .contains("transactionIndex"));

        let invalid_id = json!({
            "id": "bad-id",
            "topic": [],
            "value": "AAAAAA=="
        });
        assert!(parse_rpc_event(&invalid_id)
            .unwrap_err()
            .to_string()
            .contains("event `id`"));
    }

    #[test]
    fn rejects_oversized_raw_scval() {
        let oversized = "A".repeat(MAX_EVENT_XDR_BYTES + 1);
        let error = decode_bounded_scval(&oversized, "event data").unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::InvalidInput);
        assert!(error.to_string().contains("exceeding"));

        let at_limit = "A".repeat(MAX_EVENT_XDR_BYTES);
        let error = decode_bounded_scval(&at_limit, "event data").unwrap_err();
        assert_eq!(
            error.code(),
            observatory_core::ErrorCode::Decode,
            "the size check is inclusive at the limit"
        );

        let below_limit = "A".repeat(MAX_EVENT_XDR_BYTES - 1);
        let error = decode_bounded_scval(&below_limit, "event data").unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Decode);
    }

    #[test]
    fn fuzz_seed_corpus_parses_and_filters() {
        for encoded in [
            include_str!("../../../fuzz/corpus/event_parse/contract_event.b64"),
            include_str!("../../../fuzz/corpus/event_parse/diagnostic_event.b64"),
        ] {
            let record = parse_contract_event_xdr(encoded).unwrap();
            let records = [record];
            let kept = filter(
                &records,
                &EventFilter {
                    contract: Some(
                        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into(),
                    ),
                    topic: Some(TopicFilter::parse("transfer").unwrap()),
                    event_type: Some("contract".into()),
                    exclude_diagnostic: false,
                    from_ledger: None,
                    to_ledger: None,
                    limit: Some(10),
                },
            );
            assert!(kept.len() <= 1);
        }
        assert!(parse_contract_event_xdr("not base64!!!").is_err());
    }

    #[test]
    fn raw_contract_event_scval_limit_is_enforced() {
        fn event_xdr(bytes: Vec<u8>) -> String {
            let event = ContractEvent {
                ext: ExtensionPoint::V0,
                contract_id: None,
                type_: ContractEventType::Contract,
                body: ContractEventBody::V0(ContractEventV0 {
                    topics: Vec::new().try_into().unwrap(),
                    data: ScVal::Bytes(bytes.try_into().unwrap()),
                }),
            };
            event.to_xdr_base64(Limits::none()).unwrap()
        }

        // Find the smallest ScVal::Bytes payload whose base64 XDR crosses the limit.
        let mut payload_len = MAX_EVENT_XDR_BYTES * 3 / 4 - 8;
        loop {
            let encoded = event_xdr(vec![0u8; payload_len]);
            let record = parse_contract_event_xdr(&encoded);
            if let Err(error) = record {
                assert_eq!(error.code(), observatory_core::ErrorCode::InvalidInput);
                assert!(error.to_string().contains("exceeding"));
                let below = event_xdr(vec![0u8; payload_len - 1]);
                assert!(parse_contract_event_xdr(&below).is_ok());
                break;
            }
            payload_len += 1;
        }
    }

    #[test]
    fn rejects_ledger_values_that_overflow_u32() {
        let overflow = u64::from(u32::MAX) + 1;
        let rpc = json!({
            "ledger": overflow,
            "topic": [symbol_base64("transfer")],
            "value": symbol_base64("amount")
        });
        let error = parse_rpc_event(&rpc).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Decode);
        assert!(error.to_string().contains("ledger"), "{error}");

        let fixture = json!([{ "ledger": overflow, "topics": [], "data": null }]);
        let error = parse_events(&fixture).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Decode);
        assert!(error.to_string().contains("ledger"), "{error}");

        let raw = json!({
            "events": [{ "xdr": contract_event_base64(None), "ledger": overflow }]
        });
        let error = parse_events(&raw).unwrap_err();
        assert_eq!(error.code(), observatory_core::ErrorCode::Decode);
        assert!(error.to_string().contains("ledger"), "{error}");
    }

    #[test]
    fn accepts_u32_max_ledger_and_missing_ledger() {
        let max = u64::from(u32::MAX);
        let rpc = json!({
            "ledger": max,
            "topic": [symbol_base64("transfer")],
            "value": symbol_base64("amount")
        });
        assert_eq!(parse_rpc_event(&rpc).unwrap().ledger, Some(u32::MAX));

        let fixture = json!([
            { "ledger": max, "topics": [], "data": null },
            { "topics": [], "data": null }
        ]);
        let events = parse_events(&fixture).unwrap();
        assert_eq!(events[0].ledger, Some(u32::MAX));
        assert_eq!(events[1].ledger, None);

        let raw = json!({
            "events": [{ "xdr": contract_event_base64(None), "ledger": max }]
        });
        assert_eq!(parse_events(&raw).unwrap()[0].ledger, Some(u32::MAX));
    }

    #[test]
    fn rejects_an_rpc_event_without_topics_or_value() {
        let missing_topics = json!({ "value": symbol_base64("amount") });
        assert!(parse_rpc_event(&missing_topics).is_err());
        let missing_value = json!({ "topic": [symbol_base64("transfer")] });
        assert!(parse_rpc_event(&missing_value).is_err());
    }
}
