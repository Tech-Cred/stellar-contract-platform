//! Deterministic diffing of two contract interfaces.
//!
//! The diff enumerates *what changed* and assigns each change a default
//! severity. It does not claim a compatibility verdict; that is the job of
//! `observatory-compat`, which applies an explicit policy on top of these
//! changes.
//!
//! # Default severity rules
//!
//! | Change | Default severity |
//! | ------ | ---------------- |
//! | Function added | non-breaking |
//! | Function removed | breaking |
//! | Function renamed (identical signature) | breaking |
//! | Function signature changed | breaking |
//! | Function documentation only | informational |
//! | Type added | non-breaking |
//! | Type removed | breaking |
//! | Type renamed (identical shape) | breaking |
//! | Type definition changed | breaking |
//! | Struct field added | breaking |
//! | Enum case added | breaking |
//! | Union case added | breaking |
//! | Type documentation only | informational |
//! | Event added | non-breaking |
//! | Event removed | breaking |
//! | Event renamed (identical shape) | breaking |
//! | Event definition changed | breaking |
//! | Event documentation only | informational |

use observatory_core::hash::sha256_hex;
use observatory_core::{ObservatoryError, Result};
use observatory_interface::ContractInterface;
use observatory_spec::{SpecEvent, SpecFunction, SpecStruct, SpecType, SpecUnion};
use serde::{Deserialize, Serialize};

/// Default severity assigned to a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Purely informational; no interface impact.
    Informational,
    /// Additive or otherwise safe.
    NonBreaking,
    /// Potentially or definitely breaks consumers.
    Breaking,
}

/// The kind of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A function was added.
    FunctionAdded,
    /// A function was removed.
    FunctionRemoved,
    /// A function changed.
    FunctionChanged,
    /// A function was renamed (a removal and an addition with an identical
    /// signature).
    FunctionRenamed,
    /// A type was added.
    TypeAdded,
    /// A type was removed.
    TypeRemoved,
    /// A type was renamed (a removal and an addition with an identical shape).
    TypeRenamed,
    /// A type changed.
    TypeChanged,
    /// A field was appended to an existing struct.
    StructFieldAdded,
    /// One or more cases were added to an existing enum or error enum.
    #[serde(alias = "type_enum_case_added")]
    EnumCaseAdded,
    /// One or more existing enum case discriminant values changed.
    EnumCaseValueChanged,
    /// One or more cases were added to an existing union without changing
    /// its previous cases. Decoders that handle a closed set of cases may
    /// reject the new values.
    UnionCaseAdded,
    /// An event was added.
    EventAdded,
    /// An event was removed.
    EventRemoved,
    /// An event was renamed (a removal and an addition with an identical
    /// shape).
    EventRenamed,
    /// An event changed.
    EventChanged,
}

impl ChangeKind {
    /// Every change kind, in stable declaration order.
    pub const ALL: [ChangeKind; 16] = [
        ChangeKind::FunctionAdded,
        ChangeKind::FunctionRemoved,
        ChangeKind::FunctionChanged,
        ChangeKind::FunctionRenamed,
        ChangeKind::TypeAdded,
        ChangeKind::TypeRemoved,
        ChangeKind::TypeRenamed,
        ChangeKind::TypeChanged,
        ChangeKind::StructFieldAdded,
        ChangeKind::EnumCaseAdded,
        ChangeKind::EnumCaseValueChanged,
        ChangeKind::UnionCaseAdded,
        ChangeKind::EventAdded,
        ChangeKind::EventRemoved,
        ChangeKind::EventRenamed,
        ChangeKind::EventChanged,
    ];

    /// The stable snake_case name used in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::FunctionAdded => "function_added",
            ChangeKind::FunctionRemoved => "function_removed",
            ChangeKind::FunctionChanged => "function_changed",
            ChangeKind::FunctionRenamed => "function_renamed",
            ChangeKind::TypeAdded => "type_added",
            ChangeKind::TypeRemoved => "type_removed",
            ChangeKind::TypeRenamed => "type_renamed",
            ChangeKind::TypeChanged => "type_changed",
            ChangeKind::StructFieldAdded => "struct_field_added",
            ChangeKind::EnumCaseAdded => "enum_case_added",
            ChangeKind::EnumCaseValueChanged => "enum_case_value_changed",
            ChangeKind::UnionCaseAdded => "union_case_added",
            ChangeKind::EventAdded => "event_added",
            ChangeKind::EventRemoved => "event_removed",
            ChangeKind::EventRenamed => "event_renamed",
            ChangeKind::EventChanged => "event_changed",
        }
    }

    fn rank(self) -> u8 {
        match self {
            ChangeKind::FunctionRemoved => 0,
            ChangeKind::FunctionRenamed => 1,
            ChangeKind::FunctionChanged => 2,
            ChangeKind::FunctionAdded => 3,
            ChangeKind::TypeRemoved => 4,
            ChangeKind::TypeRenamed => 5,
            ChangeKind::TypeChanged => 6,
            ChangeKind::StructFieldAdded => 7,
            ChangeKind::TypeAdded => 8,
            ChangeKind::EnumCaseAdded => 9,
            ChangeKind::EnumCaseValueChanged => 10,
            ChangeKind::UnionCaseAdded => 11,
            ChangeKind::EventRemoved => 12,
            ChangeKind::EventRenamed => 13,
            ChangeKind::EventChanged => 14,
            ChangeKind::EventAdded => 15,
        }
    }
}

/// A single interface change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// The kind of change.
    pub kind: ChangeKind,
    /// Default severity.
    pub severity: Severity,
    /// A stable path, for example `function::transfer`.
    pub path: String,
    /// Human-readable detail.
    pub detail: String,
    /// Previous rendering, when applicable.
    pub old: Option<String>,
    /// New rendering, when applicable.
    pub new: Option<String>,
    /// Deterministic SHA-256 fingerprint (lowercase hex); see
    /// [`Change::fingerprint`].
    #[serde(default)]
    pub fingerprint: String,
}

impl Change {
    /// Deterministic SHA-256 fingerprint of this change.
    ///
    /// The input is an explicit, length-prefixed encoding of only the semantic
    /// fields: the change kind, the entity kind and canonical path (split at
    /// the first `::` in [`Change::path`]), and the old/new renderings as
    /// distinct present-or-absent values. Display-only text such as
    /// [`Change::detail`] and [`Change::severity`] is excluded, so rephrasing a
    /// human summary does not change the identity of a change. Changing the
    /// kind, entity kind, path, or either semantic value produces a different
    /// fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let (entity_kind, canonical_path) = match self.path.split_once("::") {
            Some((entity_kind, path)) => (entity_kind, path),
            None => ("", self.path.as_str()),
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(b"observatory-change-fingerprint-v1\n");
        for field in [self.kind.as_str(), entity_kind, canonical_path] {
            payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
            payload.extend_from_slice(field.as_bytes());
        }
        for value in [&self.old, &self.new] {
            match value {
                Some(text) => {
                    payload.push(1);
                    payload.extend_from_slice(&(text.len() as u64).to_be_bytes());
                    payload.extend_from_slice(text.as_bytes());
                }
                None => payload.push(0),
            }
        }
        sha256_hex(&payload)
    }
}

/// Version of the versioned diff allowlist file format.
pub const ALLOWLIST_SCHEMA_VERSION: &str = "1.0";

/// A versioned allowlist of acknowledged interface changes.
///
/// Modeled on the audit suppression file: an array of entries, each stating a
/// reason and an optional inclusive expiry date (`YYYY-MM-DD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistFile {
    /// Allowlist format version.
    #[serde(default = "default_allowlist_schema_version")]
    pub schema_version: String,
    /// Acknowledged change selectors, in file order.
    #[serde(
        default,
        alias = "allow",
        alias = "allowlist",
        alias = "changes",
        alias = "allowlists"
    )]
    pub entries: Vec<AllowlistEntry>,
}

fn default_allowlist_schema_version() -> String {
    ALLOWLIST_SCHEMA_VERSION.to_string()
}

impl Default for AllowlistFile {
    fn default() -> Self {
        Self {
            schema_version: default_allowlist_schema_version(),
            entries: Vec::new(),
        }
    }
}

/// One acknowledged change selector.
///
/// An entry matches a change when every selector it states matches: a
/// fingerprint (exact), a change kind, or a path pattern (`*` matches any
/// sequence of characters). At least one selector is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    /// Exact change fingerprint (see [`Change::fingerprint`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Change kind to acknowledge, for example `function_added`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ChangeKind>,
    /// Entity path or `*`-wildcard pattern, for example `function::*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Why the change is accepted. Required and non-empty.
    pub reason: String,
    /// Last day the entry applies (`YYYY-MM-DD`, inclusive).
    #[serde(default, alias = "expiry", skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

impl AllowlistFile {
    /// Parse a JSON allowlist document, rejecting malformed JSON.
    pub fn parse_json(text: &str) -> Result<Self> {
        serde_json::from_str(text)
            .map_err(|error| ObservatoryError::invalid(format!("invalid allowlist file: {error}")))
    }

    /// Validate schema version, selectors, reasons, and expiry dates.
    ///
    /// `today` is an ISO `YYYY-MM-DD` UTC date. Expired entries are errors that
    /// report the expiry date and the stated reason.
    pub fn validate(&self, today: &str) -> Result<()> {
        validate_date(today)?;
        if self.schema_version != ALLOWLIST_SCHEMA_VERSION {
            return Err(ObservatoryError::invalid(format!(
                "unsupported allowlist schema_version `{}`; expected `{ALLOWLIST_SCHEMA_VERSION}`",
                self.schema_version
            )));
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.reason.trim().is_empty() {
                return Err(ObservatoryError::invalid(format!(
                    "allowlist entry {index} must state a reason"
                )));
            }
            if entry.fingerprint.is_none() && entry.kind.is_none() && entry.path.is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "allowlist entry {index} must specify a fingerprint, kind, or path"
                )));
            }
            if entry
                .fingerprint
                .as_deref()
                .is_some_and(|fingerprint| fingerprint.trim().is_empty())
            {
                return Err(ObservatoryError::invalid(format!(
                    "allowlist entry {index} has an empty fingerprint"
                )));
            }
            if entry
                .path
                .as_deref()
                .is_some_and(|path| path.trim().is_empty())
            {
                return Err(ObservatoryError::invalid(format!(
                    "allowlist entry {index} has an empty path"
                )));
            }
            if let Some(expires) = &entry.expires {
                validate_date(expires).map_err(|error| {
                    ObservatoryError::invalid(format!(
                        "allowlist entry {index} has invalid expiry `{expires}`: {error}"
                    ))
                })?;
                if expires.as_str() < today {
                    return Err(ObservatoryError::invalid(format!(
                        "allowlist entry {index} expired on {expires} (reason: {})",
                        entry.reason
                    )));
                }
            }
        }
        Ok(())
    }

    fn matches(&self, change: &Change) -> bool {
        let fingerprint = change.fingerprint();
        self.entries.iter().any(|entry| {
            entry
                .fingerprint
                .as_deref()
                .is_none_or(|expected| expected == fingerprint)
                && entry.kind.is_none_or(|kind| kind == change.kind)
                && entry
                    .path
                    .as_deref()
                    .is_none_or(|pattern| wildcard_match(pattern, &change.path))
        })
    }
}

fn validate_date(value: &str) -> Result<()> {
    let invalid =
        || ObservatoryError::invalid(format!("invalid date `{value}`; expected YYYY-MM-DD"));
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(invalid());
    }
    let year: i64 = value[0..4].parse().map_err(|_| invalid())?;
    let month: u32 = value[5..7].parse().map_err(|_| invalid())?;
    let day: u32 = value[8..10].parse().map_err(|_| invalid())?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let maximum_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if !(1..=maximum_day).contains(&day) {
        return Err(invalid());
    }
    Ok(())
}

/// Today's UTC date as `YYYY-MM-DD`, without a calendar dependency.
#[must_use]
pub fn current_utc_date() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut retry = 0usize;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            retry = t;
        } else if let Some(star_index) = star {
            p = star_index + 1;
            retry += 1;
            t = retry;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Aggregate counts of a diff.
///
/// [`Self::by_kind`] only contains kinds that occurred, keyed in the stable
/// [`ChangeKind`] declaration order. An absent key means zero, which keeps the
/// summary compact for CI gates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    /// Total number of new (non-acknowledged) changes.
    pub total: usize,
    /// Breaking change count.
    pub breaking: usize,
    /// Non-breaking change count.
    pub non_breaking: usize,
    /// Informational change count.
    pub informational: usize,
    /// Change count per kind.
    pub by_kind: std::collections::BTreeMap<ChangeKind, usize>,
    /// Changes excluded by an allowlist, counted separately.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub acknowledged: usize,
}

/// The result of diffing two interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDiff {
    /// All new changes, deterministically ordered.
    pub changes: Vec<Change>,
    /// Aggregate counts of new changes.
    pub summary: DiffSummary,
    /// Changes acknowledged by an allowlist, deterministically ordered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged_changes: Vec<Change>,
}

impl InterfaceDiff {
    /// Whether any new change is breaking.
    #[must_use]
    pub fn has_breaking_changes(&self) -> bool {
        self.summary.breaking > 0
    }

    /// The highest severity among new changes, or `None` when there are none.
    ///
    /// Severity ordering is [`Severity::Informational`] <
    /// [`Severity::NonBreaking`] < [`Severity::Breaking`].
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.changes.iter().map(|change| change.severity).max()
    }

    /// Remove allowlisted changes from the new-change list and summary while
    /// keeping them in [`Self::acknowledged_changes`] and counting them in
    /// [`DiffSummary::acknowledged`].
    pub fn apply_allowlist(&mut self, allowlist: &AllowlistFile, today: &str) -> Result<()> {
        allowlist.validate(today)?;
        let mut changes = Vec::with_capacity(self.changes.len());
        let mut acknowledged = std::mem::take(&mut self.acknowledged_changes);
        for change in self.changes.drain(..) {
            if allowlist.matches(&change) {
                acknowledged.push(change);
            } else {
                changes.push(change);
            }
        }
        self.changes = changes;
        let acknowledged_count = acknowledged.len();
        self.acknowledged_changes = acknowledged;
        self.summary = summarize(&self.changes, acknowledged_count);
        Ok(())
    }

    /// Return a view containing only breaking changes.
    ///
    /// The [`summary`](Self::summary) is preserved verbatim from the full diff so
    /// counts still describe the complete change set.
    #[must_use]
    pub fn breaking_only(&self) -> Self {
        InterfaceDiff {
            changes: self
                .changes
                .iter()
                .filter(|change| change.severity == Severity::Breaking)
                .cloned()
                .collect(),
            summary: self.summary.clone(),
            acknowledged_changes: self.acknowledged_changes.clone(),
        }
    }

    /// Compact grouped counts by severity and change kind for `diff --stat`.
    ///
    /// Counts are recomputed from this diff's unacknowledged [`Self::changes`]
    /// so they always match the entries present; acknowledged changes remain
    /// counted in [`DiffSummary::acknowledged`]. Per-kind counts omit absent
    /// kinds and follow the stable [`ChangeKind`] declaration order.
    #[must_use]
    pub fn stat(&self) -> DiffSummary {
        summarize(&self.changes, self.summary.acknowledged)
    }
}

fn summarize(changes: &[Change], acknowledged: usize) -> DiffSummary {
    let mut summary = DiffSummary {
        acknowledged,
        ..DiffSummary::default()
    };
    for change in changes {
        summary.total += 1;
        match change.severity {
            Severity::Breaking => summary.breaking += 1,
            Severity::NonBreaking => summary.non_breaking += 1,
            Severity::Informational => summary.informational += 1,
        }
        *summary.by_kind.entry(change.kind).or_insert(0) += 1;
    }
    summary
}

/// Diff two canonical interfaces. The result is deterministic.
#[must_use]
pub fn diff(old: &ContractInterface, new: &ContractInterface) -> InterfaceDiff {
    let mut changes = Vec::new();
    diff_functions(old, new, &mut changes);
    diff_types(old, new, &mut changes);
    diff_events(old, new, &mut changes);

    changes.sort_by(|a, b| {
        a.kind
            .rank()
            .cmp(&b.kind.rank())
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    for change in &mut changes {
        change.fingerprint = change.fingerprint();
    }

    let summary = summarize(&changes, 0);
    InterfaceDiff {
        changes,
        summary,
        acknowledged_changes: Vec::new(),
    }
}

/// Render a diff as deterministic Markdown, grouped by severity.
#[must_use]
pub fn render_markdown(result: &InterfaceDiff) -> String {
    render_markdown_inner(result, false)
}

/// Render a diff as deterministic Markdown showing only breaking changes.
///
/// The summary header still reports the full diff counts; only the
/// non-breaking and informational sections are omitted.
#[must_use]
pub fn render_markdown_breaking_only(result: &InterfaceDiff) -> String {
    render_markdown_inner(result, true)
}

fn render_markdown_inner(result: &InterfaceDiff, breaking_only: bool) -> String {
    let mut out = String::from("# Interface diff\n\n");
    out.push_str(&format!(
        "- Breaking: {}\n- Non-breaking: {}\n- Informational: {}\n",
        result.summary.breaking, result.summary.non_breaking, result.summary.informational
    ));
    if result.summary.acknowledged > 0 {
        out.push_str(&format!(
            "- Acknowledged: {}\n",
            result.summary.acknowledged
        ));
    }
    let sections: &[(Severity, &str)] = if breaking_only {
        &[(Severity::Breaking, "Breaking")]
    } else {
        &[
            (Severity::Breaking, "Breaking"),
            (Severity::NonBreaking, "Non-breaking"),
            (Severity::Informational, "Informational"),
        ]
    };
    for &(severity, title) in sections {
        out.push_str(&format!("\n## {title}\n\n"));
        let mut any = false;
        for change in result
            .changes
            .iter()
            .filter(|change| change.severity == severity)
        {
            out.push_str(&format!("- `{}`: {}\n", change.path, change.detail));
            any = true;
        }
        if !any {
            out.push_str("_None._\n");
        }
    }
    if !result.acknowledged_changes.is_empty() {
        out.push_str("\n## Acknowledged\n\n");
        for change in &result.acknowledged_changes {
            out.push_str(&format!("- `{}`: {}\n", change.path, change.detail));
        }
    }
    out
}

fn diff_functions(old: &ContractInterface, new: &ContractInterface, out: &mut Vec<Change>) {
    // Same-name changes.
    for function in &old.functions {
        let Some(replacement) = new.function(&function.name) else {
            continue;
        };
        if function == replacement {
            continue;
        }
        if same_signature(function, replacement) {
            out.push(Change {
                fingerprint: String::new(),
                kind: ChangeKind::FunctionChanged,
                severity: Severity::Informational,
                path: format!("function::{}", function.name),
                detail: format!("documentation of `{}` changed", function.name),
                old: None,
                new: None,
            });
        } else {
            out.push(Change {
                fingerprint: String::new(),
                kind: ChangeKind::FunctionChanged,
                severity: Severity::Breaking,
                path: format!("function::{}", function.name),
                detail: describe_function_change(function, replacement),
                old: Some(render_function(function)),
                new: Some(render_function(replacement)),
            });
        }
    }

    let removed: Vec<&SpecFunction> = old
        .functions
        .iter()
        .filter(|function| new.function(&function.name).is_none())
        .collect();
    let added: Vec<&SpecFunction> = new
        .functions
        .iter()
        .filter(|function| old.function(&function.name).is_none())
        .collect();

    // Pair a removal with an addition only when their signature is identical
    // and the pairing is unambiguous (exactly one removal and one addition for
    // that signature). A signature with no parameters is too generic to anchor
    // a rename, so it is never paired. Otherwise, do not guess.
    let removed_by_signature = group_by_signature(&removed);
    let added_by_signature = group_by_signature(&added);
    let mut renamed: Vec<(&SpecFunction, &SpecFunction)> = Vec::new();
    for (signature, removals) in &removed_by_signature {
        if removals.iter().all(|function| function.inputs.is_empty()) {
            continue;
        }
        if let Some(additions) = added_by_signature.get(signature) {
            if removals.len() == 1 && additions.len() == 1 {
                renamed.push((removals[0], additions[0]));
            }
        }
    }
    renamed.sort_by(|a, b| {
        a.0.name
            .cmp(&b.0.name)
            .then_with(|| a.1.name.cmp(&b.1.name))
    });

    let paired_removed: std::collections::BTreeSet<&str> =
        renamed.iter().map(|(old, _)| old.name.as_str()).collect();
    let paired_added: std::collections::BTreeSet<&str> =
        renamed.iter().map(|(_, new)| new.name.as_str()).collect();

    for (old_function, new_function) in &renamed {
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::FunctionRenamed,
            severity: Severity::Breaking,
            path: format!("function::{}", old_function.name),
            detail: format!(
                "function `{}` was renamed to `{}` (identical signature; heuristic pairing)",
                old_function.name, new_function.name
            ),
            old: Some(render_function(old_function)),
            new: Some(render_function(new_function)),
        });
    }
    for function in removed {
        if paired_removed.contains(function.name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::FunctionRemoved,
            severity: Severity::Breaking,
            path: format!("function::{}", function.name),
            detail: format!("function `{}` was removed", function.name),
            old: Some(render_function(function)),
            new: None,
        });
    }
    for function in added {
        if paired_added.contains(function.name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::FunctionAdded,
            severity: Severity::NonBreaking,
            path: format!("function::{}", function.name),
            detail: format!("function `{}` was added", function.name),
            old: None,
            new: Some(render_function(function)),
        });
    }
}

fn group_by_signature<'a>(
    functions: &[&'a SpecFunction],
) -> std::collections::BTreeMap<String, Vec<&'a SpecFunction>> {
    let mut groups: std::collections::BTreeMap<String, Vec<&SpecFunction>> =
        std::collections::BTreeMap::new();
    for function in functions {
        groups
            .entry(signature_key(function))
            .or_default()
            .push(function);
    }
    groups
}

fn signature_key(function: &SpecFunction) -> String {
    let params = function
        .inputs
        .iter()
        .map(|input| format!("{}:{}", input.name, input.ty))
        .collect::<Vec<_>>()
        .join(",");
    format!("({params})->{}", render_outputs(&function.outputs))
}

fn diff_types(old: &ContractInterface, new: &ContractInterface, out: &mut Vec<Change>) {
    let old_types = type_map(old);
    let new_types = type_map(new);

    for (name, old_entry) in &old_types {
        if let Some(new_entry) = new_types.get(name) {
            if old_entry.render != new_entry.render {
                let (kind, detail) =
                    if let Some(changed) = enum_case_value_changes(old_entry, new_entry) {
                        (
                            ChangeKind::EnumCaseValueChanged,
                            format!(
                                "{} `{name}` changed case value(s): {}",
                                old_entry.class.label(),
                                render_changed_case_values(&changed)
                            ),
                        )
                    } else if let Some(added) = enum_case_additions(old_entry, new_entry) {
                        (
                            ChangeKind::EnumCaseAdded,
                            format!(
                                "{} `{name}` added {}",
                                old_entry.class.label(),
                                render_added_cases(&added)
                            ),
                        )
                    } else if let Some(added) = union_case_additions(old_entry, new_entry) {
                        (
                            ChangeKind::UnionCaseAdded,
                            format!(
                                "union `{name}` added {}; decoders that handle a closed set of cases may reject new values",
                                render_added_case_names(&added)
                            ),
                        )
                    } else {
                        match struct_field_additions(old_entry, new_entry) {
                            Some(added) => (
                                ChangeKind::StructFieldAdded,
                                format!(
                                    "struct `{name}` added field(s): {}",
                                    added
                                        .iter()
                                        .map(|(field, _)| field.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ),
                            ),
                            None => (ChangeKind::TypeChanged, format!("type `{name}` changed")),
                        }
                    };
                out.push(Change {
                    fingerprint: String::new(),
                    kind,
                    severity: Severity::Breaking,
                    path: format!("type::{name}"),
                    detail,
                    old: Some(old_entry.render.clone()),
                    new: Some(new_entry.render.clone()),
                });
            } else if old_entry.docs != new_entry.docs {
                out.push(Change {
                    fingerprint: String::new(),
                    kind: ChangeKind::TypeChanged,
                    severity: Severity::Informational,
                    path: format!("type::{name}"),
                    detail: format!("documentation of type `{name}` changed"),
                    old: None,
                    new: None,
                });
            }
        }
    }

    let removed: Vec<(&String, &TypeEntry)> = old_types
        .iter()
        .filter(|(name, _)| !new_types.contains_key(*name))
        .collect();
    let added: Vec<(&String, &TypeEntry)> = new_types
        .iter()
        .filter(|(name, _)| !old_types.contains_key(*name))
        .collect();

    // Pair a removal with an addition only when their canonical shape is
    // identical and the pairing is unambiguous (exactly one removal and one
    // addition for that shape). Otherwise, do not guess.
    let removed_by_shape = group_types_by_shape(&removed);
    let added_by_shape = group_types_by_shape(&added);
    let mut renamed: Vec<(&String, &TypeEntry, &String, &TypeEntry)> = Vec::new();
    for (shape, removals) in &removed_by_shape {
        if let Some(additions) = added_by_shape.get(shape) {
            if removals.len() == 1 && additions.len() == 1 {
                renamed.push((removals[0].0, removals[0].1, additions[0].0, additions[0].1));
            }
        }
    }
    renamed.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.2.cmp(b.2)));

    let paired_removed: std::collections::BTreeSet<&str> = renamed
        .iter()
        .map(|(old_name, _, _, _)| old_name.as_str())
        .collect();
    let paired_added: std::collections::BTreeSet<&str> = renamed
        .iter()
        .map(|(_, _, new_name, _)| new_name.as_str())
        .collect();

    for (old_name, old_entry, new_name, new_entry) in &renamed {
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::TypeRenamed,
            severity: Severity::Breaking,
            path: format!("type::{old_name}"),
            detail: format!(
                "type `{old_name}` was renamed to `{new_name}` (identical shape; heuristic pairing)"
            ),
            old: Some(old_entry.render.clone()),
            new: Some(new_entry.render.clone()),
        });
    }
    for (name, entry) in &removed {
        if paired_removed.contains(name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::TypeRemoved,
            severity: Severity::Breaking,
            path: format!("type::{name}"),
            detail: format!("type `{name}` was removed"),
            old: Some(entry.render.clone()),
            new: None,
        });
    }
    for (name, entry) in &added {
        if paired_added.contains(name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::TypeAdded,
            severity: Severity::NonBreaking,
            path: format!("type::{name}"),
            detail: format!("type `{name}` was added"),
            old: None,
            new: Some(entry.render.clone()),
        });
    }
}

fn diff_events(old: &ContractInterface, new: &ContractInterface, out: &mut Vec<Change>) {
    for event in &old.events {
        if let Some(replacement) = new
            .events
            .iter()
            .find(|candidate| candidate.name == event.name)
        {
            if event != replacement {
                if event_without_doc(event) == event_without_doc(replacement) {
                    out.push(Change {
                        fingerprint: String::new(),
                        kind: ChangeKind::EventChanged,
                        severity: Severity::Informational,
                        path: format!("event::{}", event.name),
                        detail: format!("documentation of event `{}` changed", event.name),
                        old: None,
                        new: None,
                    });
                } else {
                    out.push(Change {
                        fingerprint: String::new(),
                        kind: ChangeKind::EventChanged,
                        severity: Severity::Breaking,
                        path: format!("event::{}", event.name),
                        detail: format!("event `{}` changed", event.name),
                        old: Some(render_event(event)),
                        new: Some(render_event(replacement)),
                    });
                }
            }
        }
    }

    let removed: Vec<&SpecEvent> = old
        .events
        .iter()
        .filter(|event| {
            !new.events
                .iter()
                .any(|candidate| candidate.name == event.name)
        })
        .collect();
    let added: Vec<&SpecEvent> = new
        .events
        .iter()
        .filter(|event| {
            !old.events
                .iter()
                .any(|candidate| candidate.name == event.name)
        })
        .collect();

    // Pair a removal with an addition only when the prefix topics, parameters,
    // and data format match exactly and the pairing is unambiguous (exactly one
    // removal and one addition for that shape). Otherwise, do not guess.
    let removed_by_shape = group_events_by_shape(&removed);
    let added_by_shape = group_events_by_shape(&added);
    let mut renamed: Vec<(&SpecEvent, &SpecEvent)> = Vec::new();
    for (shape, removals) in &removed_by_shape {
        if let Some(additions) = added_by_shape.get(shape) {
            if removals.len() == 1 && additions.len() == 1 {
                renamed.push((removals[0], additions[0]));
            }
        }
    }
    renamed.sort_by(|a, b| {
        a.0.name
            .cmp(&b.0.name)
            .then_with(|| a.1.name.cmp(&b.1.name))
    });

    let paired_removed: std::collections::BTreeSet<&str> = renamed
        .iter()
        .map(|(event, _)| event.name.as_str())
        .collect();
    let paired_added: std::collections::BTreeSet<&str> = renamed
        .iter()
        .map(|(_, event)| event.name.as_str())
        .collect();

    for (old_event, new_event) in &renamed {
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::EventRenamed,
            severity: Severity::Breaking,
            path: format!("event::{}", old_event.name),
            detail: format!(
                "event `{}` was renamed to `{}` (identical shape; heuristic pairing)",
                old_event.name, new_event.name
            ),
            old: Some(render_event(old_event)),
            new: Some(render_event(new_event)),
        });
    }
    for event in &removed {
        if paired_removed.contains(event.name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::EventRemoved,
            severity: Severity::Breaking,
            path: format!("event::{}", event.name),
            detail: format!("event `{}` was removed", event.name),
            old: Some(render_event(event)),
            new: None,
        });
    }
    for event in &added {
        if paired_added.contains(event.name.as_str()) {
            continue;
        }
        out.push(Change {
            fingerprint: String::new(),
            kind: ChangeKind::EventAdded,
            severity: Severity::NonBreaking,
            path: format!("event::{}", event.name),
            detail: format!("event `{}` was added", event.name),
            old: None,
            new: Some(render_event(event)),
        });
    }
}

fn group_events_by_shape<'a>(
    events: &[&'a SpecEvent],
) -> std::collections::BTreeMap<String, Vec<&'a SpecEvent>> {
    let mut groups: std::collections::BTreeMap<String, Vec<&SpecEvent>> =
        std::collections::BTreeMap::new();
    for event in events {
        groups
            .entry(event_shape_key(event))
            .or_default()
            .push(event);
    }
    groups
}

fn event_shape_key(event: &SpecEvent) -> String {
    let prefix_topics = event.prefix_topics.join("\u{1f}");
    let params = event
        .params
        .iter()
        .map(|param| format!("{}:{}@{}", param.name, param.ty, param.location))
        .collect::<Vec<_>>()
        .join(",");
    format!("event[{prefix_topics}]({params}){}", event.data_format)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeClass {
    Struct,
    Union,
    Enum,
    ErrorEnum,
}

impl TypeClass {
    fn label(self) -> &'static str {
        match self {
            TypeClass::Struct => "struct",
            TypeClass::Union => "union",
            TypeClass::Enum => "enum",
            TypeClass::ErrorEnum => "error enum",
        }
    }
}

struct TypeEntry {
    render: String,
    shape: String,
    docs: String,
    class: TypeClass,
    enum_cases: Vec<(String, u32)>,
    union_cases: Vec<(String, Vec<SpecType>)>,
    struct_fields: Vec<(String, String)>,
}

fn type_map(interface: &ContractInterface) -> std::collections::BTreeMap<String, TypeEntry> {
    let mut map = std::collections::BTreeMap::new();
    for item in &interface.structs {
        map.insert(
            item.name.clone(),
            TypeEntry {
                render: render_struct(item),
                shape: struct_shape_key(item),
                docs: struct_docs_key(item),
                class: TypeClass::Struct,
                enum_cases: Vec::new(),
                union_cases: Vec::new(),
                struct_fields: item
                    .fields
                    .iter()
                    .map(|field| (field.name.clone(), field.ty.to_string()))
                    .collect(),
            },
        );
    }
    for item in &interface.unions {
        map.insert(
            item.name.clone(),
            TypeEntry {
                render: render_union(item),
                shape: union_shape_key(item),
                docs: union_docs_key(item),
                class: TypeClass::Union,
                enum_cases: Vec::new(),
                union_cases: item
                    .cases
                    .iter()
                    .map(|case| (case.name.clone(), case.types.clone()))
                    .collect(),
                struct_fields: Vec::new(),
            },
        );
    }
    for item in &interface.enums {
        map.insert(
            item.name.clone(),
            TypeEntry {
                render: render_enum(&item.name, &item.cases),
                shape: enum_shape_key("enum", &item.cases),
                docs: enum_docs_key(&item.doc, &item.cases),
                class: TypeClass::Enum,
                enum_cases: enum_case_pairs(&item.cases),
                union_cases: Vec::new(),
                struct_fields: Vec::new(),
            },
        );
    }
    for item in &interface.error_enums {
        map.insert(
            item.name.clone(),
            TypeEntry {
                render: render_enum(&item.name, &item.cases),
                shape: enum_shape_key("error_enum", &item.cases),
                docs: enum_docs_key(&item.doc, &item.cases),
                class: TypeClass::ErrorEnum,
                enum_cases: enum_case_pairs(&item.cases),
                union_cases: Vec::new(),
                struct_fields: Vec::new(),
            },
        );
    }
    map
}

fn enum_case_pairs(cases: &[observatory_spec::SpecEnumCase]) -> Vec<(String, u32)> {
    cases
        .iter()
        .map(|case| (case.name.clone(), case.value))
        .collect()
}

fn enum_case_value_changes(old: &TypeEntry, new: &TypeEntry) -> Option<Vec<(String, u32, u32)>> {
    if old.class != new.class
        || !matches!(old.class, TypeClass::Enum | TypeClass::ErrorEnum)
        || old.enum_cases.len() != new.enum_cases.len()
    {
        return None;
    }

    let mut changes = Vec::new();
    for (old_name, old_value) in &old.enum_cases {
        let (_, new_value) = new
            .enum_cases
            .iter()
            .find(|(new_name, _)| new_name == old_name)?;
        if old_value != new_value {
            changes.push((old_name.clone(), *old_value, *new_value));
        }
    }
    (!changes.is_empty()).then_some(changes)
}

/// Return the cases added to an enum, or `None` when the change is not purely
/// additive to an enum (a removal, value change, reordering, or kind change).
fn enum_case_additions(old: &TypeEntry, new: &TypeEntry) -> Option<Vec<(String, u32)>> {
    if old.class != new.class
        || !matches!(old.class, TypeClass::Enum | TypeClass::ErrorEnum)
        || new.enum_cases.len() <= old.enum_cases.len()
    {
        return None;
    }
    let mut new_iter = new.enum_cases.iter();
    for old_case in &old.enum_cases {
        new_iter.by_ref().find(|candidate| *candidate == old_case)?;
    }
    let added = new
        .enum_cases
        .iter()
        .filter(|case| !old.enum_cases.contains(case))
        .cloned()
        .collect::<Vec<_>>();
    if added.is_empty() {
        None
    } else {
        Some(added)
    }
}

fn struct_field_additions(old: &TypeEntry, new: &TypeEntry) -> Option<Vec<(String, String)>> {
    if old.class != TypeClass::Struct
        || new.class != TypeClass::Struct
        || new.struct_fields.len() <= old.struct_fields.len()
        || !new.struct_fields.starts_with(&old.struct_fields)
    {
        return None;
    }
    Some(new.struct_fields[old.struct_fields.len()..].to_vec())
}

fn render_added_cases(cases: &[(String, u32)]) -> String {
    let rendered = cases
        .iter()
        .map(|(name, value)| format!("`{name} = {value}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if cases.len() == 1 {
        format!("case {rendered}")
    } else {
        format!("cases {rendered}")
    }
}

fn render_changed_case_values(changes: &[(String, u32, u32)]) -> String {
    changes
        .iter()
        .map(|(name, old, new)| format!("`{name}` from {old} to {new}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Return the cases added to a union, or `None` when the change is not purely
/// additive to a union (a removal, payload change, reordering, or kind change).
fn union_case_additions(old: &TypeEntry, new: &TypeEntry) -> Option<Vec<String>> {
    if old.class != new.class
        || old.class != TypeClass::Union
        || new.union_cases.len() <= old.union_cases.len()
    {
        return None;
    }
    let mut new_iter = new.union_cases.iter();
    for old_case in &old.union_cases {
        new_iter.by_ref().find(|candidate| *candidate == old_case)?;
    }
    let added = new
        .union_cases
        .iter()
        .filter(|case| !old.union_cases.contains(case))
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    if added.is_empty() {
        None
    } else {
        Some(added)
    }
}

fn render_added_case_names(names: &[String]) -> String {
    let rendered = names
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() == 1 {
        format!("case {rendered}")
    } else {
        format!("cases {rendered}")
    }
}

fn docs_key(doc: &str, parts: &[String]) -> String {
    let mut key = String::from(doc);
    for part in parts {
        key.push('\u{1f}');
        key.push_str(part);
    }
    key
}

fn struct_docs_key(item: &SpecStruct) -> String {
    docs_key(
        &item.doc,
        &item
            .fields
            .iter()
            .map(|field| field.doc.clone())
            .collect::<Vec<_>>(),
    )
}

fn union_docs_key(item: &SpecUnion) -> String {
    docs_key(
        &item.doc,
        &item
            .cases
            .iter()
            .map(|case| case.doc.clone())
            .collect::<Vec<_>>(),
    )
}

fn enum_docs_key(doc: &str, cases: &[observatory_spec::SpecEnumCase]) -> String {
    docs_key(
        doc,
        &cases
            .iter()
            .map(|case| case.doc.clone())
            .collect::<Vec<_>>(),
    )
}

fn group_types_by_shape<'a>(
    types: &[(&'a String, &'a TypeEntry)],
) -> std::collections::BTreeMap<String, Vec<(&'a String, &'a TypeEntry)>> {
    let mut groups: std::collections::BTreeMap<String, Vec<(&String, &TypeEntry)>> =
        std::collections::BTreeMap::new();
    for &(name, entry) in types {
        groups
            .entry(entry.shape.clone())
            .or_default()
            .push((name, entry));
    }
    groups
}

fn struct_shape_key(item: &SpecStruct) -> String {
    let fields = item
        .fields
        .iter()
        .map(|field| format!("{}:{}", field.name, field.ty))
        .collect::<Vec<_>>()
        .join(",");
    format!("struct({fields})")
}

fn union_shape_key(item: &SpecUnion) -> String {
    let cases = item
        .cases
        .iter()
        .map(|case| {
            let types = case
                .types
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            format!("{}({types})", case.name)
        })
        .collect::<Vec<_>>()
        .join("|");
    format!("union{{{cases}}}")
}

fn enum_shape_key(kind: &str, cases: &[observatory_spec::SpecEnumCase]) -> String {
    let cases = cases
        .iter()
        .map(|case| format!("{}={}", case.name, case.value))
        .collect::<Vec<_>>()
        .join(",");
    format!("{kind}{{{cases}}}")
}

fn same_signature(a: &SpecFunction, b: &SpecFunction) -> bool {
    a.inputs == b.inputs && a.outputs == b.outputs
}

fn describe_function_change(old: &SpecFunction, new: &SpecFunction) -> String {
    let mut parts = Vec::new();
    let max = old.inputs.len().max(new.inputs.len());
    for index in 0..max {
        match (old.inputs.get(index), new.inputs.get(index)) {
            (Some(left), Some(right)) if left.name == right.name && left.ty == right.ty => {}
            (Some(left), Some(right)) => parts.push(format!(
                "parameter {} changed from `{}: {}` to `{}: {}`",
                index + 1,
                left.name,
                left.ty,
                right.name,
                right.ty
            )),
            (Some(left), None) => parts.push(format!(
                "parameter {} `{}: {}` removed",
                index + 1,
                left.name,
                left.ty
            )),
            (None, Some(right)) => parts.push(format!(
                "parameter {} `{}: {}` added",
                index + 1,
                right.name,
                right.ty
            )),
            (None, None) => {}
        }
    }
    if old.outputs != new.outputs {
        parts.push(format!(
            "return type changed from `{}` to `{}`",
            render_outputs(&old.outputs),
            render_outputs(&new.outputs)
        ));
    }
    if parts.is_empty() {
        "documentation changed".to_string()
    } else {
        parts.join("; ")
    }
}

fn render_outputs(outputs: &[SpecType]) -> String {
    match outputs.first() {
        Some(ty) => ty.to_string(),
        None => "()".to_string(),
    }
}

fn render_function(function: &SpecFunction) -> String {
    let params = function
        .inputs
        .iter()
        .map(|input| format!("{}: {}", input.name, input.ty))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{}({}) -> {}",
        function.name,
        params,
        render_outputs(&function.outputs)
    )
}

fn render_struct(item: &SpecStruct) -> String {
    let fields = item
        .fields
        .iter()
        .map(|field| format!("{}: {}", field.name, field.ty))
        .collect::<Vec<_>>()
        .join(", ");
    format!("struct {}({})", item.name, fields)
}

fn render_union(item: &SpecUnion) -> String {
    let cases = item
        .cases
        .iter()
        .map(|case| {
            if case.types.is_empty() {
                case.name.clone()
            } else {
                let types = case
                    .types
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{}({types})", case.name)
            }
        })
        .collect::<Vec<_>>()
        .join(" | ");
    format!("union {} {{ {cases} }}", item.name)
}

fn render_enum(name: &str, cases: &[observatory_spec::SpecEnumCase]) -> String {
    let cases = cases
        .iter()
        .map(|case| format!("{} = {}", case.name, case.value))
        .collect::<Vec<_>>()
        .join(", ");
    format!("enum {name} {{ {cases} }}")
}

fn event_without_doc(event: &SpecEvent) -> SpecEvent {
    let mut event = event.clone();
    event.doc.clear();
    event
}

fn render_event(event: &SpecEvent) -> String {
    let params = event
        .params
        .iter()
        .map(|param| format!("{}: {} ({})", param.name, param.ty, param.location))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "event {}(prefix_topics=[{}], params=[{}], data_format={})",
        event.name,
        event.prefix_topics.join(", "),
        params,
        event.data_format
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_spec::normalize;
    use observatory_testutil::spec::{
        spec_enum, spec_enum_with_doc, spec_error_enum, spec_error_enum_with_doc, spec_event,
        spec_event_with_doc, spec_function, spec_function_with_doc, spec_struct,
        spec_struct_with_doc, spec_union, spec_union_with_doc,
    };
    use stellar_xdr::{
        ScSpecEntry, ScSpecEventDataFormat, ScSpecEventParamLocationV0, ScSpecTypeDef,
    };

    fn interface(entries: Vec<ScSpecEntry>) -> ContractInterface {
        ContractInterface::from_spec(normalize(entries)).expect("valid spec")
    }

    /// Assert that diffing `old` against `new` yields exactly one change with the
    /// expected kind, severity, and path.
    fn assert_single_change(
        old: Vec<ScSpecEntry>,
        new: Vec<ScSpecEntry>,
        kind: ChangeKind,
        severity: Severity,
        path: &str,
    ) {
        let result = diff(&interface(old), &interface(new));
        assert_eq!(
            result.changes.len(),
            1,
            "expected exactly one change, got {:?}",
            result.changes
        );
        let change = &result.changes[0];
        assert_eq!(change.kind, kind);
        assert_eq!(change.severity, severity);
        assert_eq!(change.path, path);
    }

    #[test]
    fn detects_added_and_removed_functions() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("gone", &[], None),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function("fresh", &[], None),
        ]);
        let result = diff(&old, &new);
        assert!(result
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::FunctionRemoved
                && c.path == "function::gone"
                && c.severity == Severity::Breaking));
        assert!(result
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::FunctionAdded
                && c.path == "function::fresh"
                && c.severity == Severity::NonBreaking));
        assert_eq!(result.summary.breaking, 1);
        assert_eq!(result.summary.non_breaking, 1);
        assert!(result.has_breaking_changes());
    }

    #[test]
    fn breaking_only_filters_changes_and_preserves_full_summary() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("gone", &[], None),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function("fresh", &[], None),
        ]);
        let result = diff(&old, &new);
        let filtered = result.breaking_only();
        assert_eq!(filtered.changes.len(), 1);
        assert_eq!(filtered.changes[0].path, "function::gone");
        assert_eq!(filtered.changes[0].severity, Severity::Breaking);
        assert_eq!(filtered.summary, result.summary);
        assert_eq!(filtered.summary.total, 2);
        assert_eq!(filtered.summary.breaking, 1);
        assert_eq!(filtered.summary.non_breaking, 1);
    }

    #[test]
    fn breaking_only_markdown_omits_non_breaking_sections_and_keeps_counts() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("gone", &[], None),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function("fresh", &[], None),
        ]);
        let result = diff(&old, &new);
        let markdown = render_markdown_breaking_only(&result);
        assert!(markdown.contains("- Breaking: 1"));
        assert!(markdown.contains("- Non-breaking: 1"));
        assert!(markdown.contains("## Breaking"));
        assert!(markdown.contains("function::gone"));
        assert!(!markdown.contains("function::fresh"));
        assert!(!markdown.contains("## Non-breaking"));
        assert!(!markdown.contains("## Informational"));
    }

    #[test]
    fn detects_parameter_and_return_changes() {
        let old = interface(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let new = interface(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U64)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let result = diff(&old, &new);
        let change = result
            .changes
            .iter()
            .find(|c| c.kind == ChangeKind::FunctionChanged)
            .unwrap();
        assert_eq!(change.severity, Severity::Breaking);
        assert!(change.detail.contains("parameter 1 changed"));
    }

    #[test]
    fn documentation_only_change_is_informational() {
        let function = spec_function("f", &[("x", ScSpecTypeDef::U32)], None);
        let mut with_doc = spec_function("f", &[("x", ScSpecTypeDef::U32)], None);
        if let ScSpecEntry::FunctionV0(function) = &mut with_doc {
            function.doc = stellar_xdr::StringM::try_from("hello").unwrap();
        }
        let result = diff(&interface(vec![function]), &interface(vec![with_doc]));
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].severity, Severity::Informational);
    }

    #[test]
    fn detects_type_and_event_changes() {
        let old = interface(vec![
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_enum("E", &[("A", 0)]),
            spec_event("evt", &[], &[]),
        ]);
        let new = interface(vec![
            spec_struct("S", &[("a", ScSpecTypeDef::U64)]),
            spec_event("evt", &[], &[]),
        ]);
        let result = diff(&old, &new);
        assert!(result
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::TypeChanged));
        assert!(result
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::TypeRemoved));
        assert!(!result
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::EventRemoved || c.kind == ChangeKind::EventChanged));
    }

    #[test]
    fn identical_interfaces_have_no_changes() {
        let entries = vec![spec_function("a", &[], None), spec_struct("S", &[])];
        let result = diff(&interface(entries.clone()), &interface(entries));
        assert!(result.changes.is_empty());
        assert_eq!(result.summary.total, 0);
        assert!(result.summary.by_kind.is_empty());
    }

    #[test]
    fn highest_severity_tracks_the_strongest_change() {
        let base = interface(vec![spec_function("a", &[], None)]);
        let additive = interface(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]);
        assert_eq!(
            diff(&base, &additive).highest_severity(),
            Some(Severity::NonBreaking)
        );
        let docs = interface(vec![spec_function_with_doc("a", "docs", &[], None)]);
        assert_eq!(
            diff(&base, &docs).highest_severity(),
            Some(Severity::Informational)
        );
        let breaking = interface(vec![]);
        assert_eq!(
            diff(&base, &breaking).highest_severity(),
            Some(Severity::Breaking)
        );
        assert_eq!(diff(&base, &base).highest_severity(), None);
    }

    #[test]
    fn summary_counts_match_the_change_list() {
        let old = interface(vec![
            spec_function("gone", &[("x", ScSpecTypeDef::U32)], None),
            spec_function("kept", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("Old", &[("a", ScSpecTypeDef::U32)]),
            spec_event("evt", &["transfer"], &[]),
        ]);
        let new = interface(vec![
            spec_function("kept", &[("x", ScSpecTypeDef::U64)], None),
            spec_function("fresh", &[], None),
            spec_struct("New", &[("a", ScSpecTypeDef::U32)]),
            spec_event("evt", &["transfer"], &[]),
        ]);
        let result = diff(&old, &new);

        assert_eq!(result.summary.total, result.changes.len());
        assert_eq!(
            result.summary.breaking,
            result
                .changes
                .iter()
                .filter(|change| change.severity == Severity::Breaking)
                .count()
        );
        assert_eq!(
            result.summary.non_breaking,
            result
                .changes
                .iter()
                .filter(|change| change.severity == Severity::NonBreaking)
                .count()
        );
        assert_eq!(
            result.summary.informational,
            result
                .changes
                .iter()
                .filter(|change| change.severity == Severity::Informational)
                .count()
        );
        for kind in result.summary.by_kind.values() {
            assert!(*kind > 0);
        }
        assert_eq!(
            result.summary.by_kind.values().sum::<usize>(),
            result.changes.len()
        );
        for change in &result.changes {
            assert!(
                result
                    .summary
                    .by_kind
                    .get(&change.kind)
                    .copied()
                    .unwrap_or(0)
                    > 0,
                "kind {:?} is missing from the summary",
                change.kind
            );
        }

        let first = serde_json::to_string(&result).unwrap();
        let second = serde_json::to_string(&diff(&old, &new)).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn diff_is_deterministic() {
        let old = interface(vec![
            spec_function("b", &[], None),
            spec_function("a", &[], None),
        ]);
        let new = interface(vec![spec_function("c", &[], None)]);
        let first = diff(&old, &new);
        let second = diff(&old, &new);
        assert_eq!(first, second);
    }

    #[test]
    fn detects_unambiguous_renames() {
        let old = interface(vec![spec_function(
            "transfer",
            &[("to", ScSpecTypeDef::Address)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let new = interface(vec![spec_function(
            "send",
            &[("to", ScSpecTypeDef::Address)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::FunctionRenamed);
        assert_eq!(result.changes[0].severity, Severity::Breaking);
        assert!(result.changes[0].detail.contains("renamed"));
        assert!(result.changes[0].detail.contains("heuristic"));
    }

    #[test]
    fn identical_multi_parameter_signature_is_a_rename() {
        let old = interface(vec![spec_function(
            "swap",
            &[("a", ScSpecTypeDef::I128), ("b", ScSpecTypeDef::Address)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let new = interface(vec![spec_function(
            "exchange",
            &[("a", ScSpecTypeDef::I128), ("b", ScSpecTypeDef::Address)],
            Some(ScSpecTypeDef::Bool),
        )]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::FunctionRenamed);
    }

    #[test]
    fn zero_argument_pairs_are_not_guessed_as_renames() {
        let old = interface(vec![spec_function("before", &[], None)]);
        let new = interface(vec![spec_function("after", &[], None)]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::FunctionRenamed));
        assert_eq!(result.summary.breaking, 1);
        assert_eq!(result.summary.non_breaking, 1);
    }

    #[test]
    fn different_signature_is_not_a_rename() {
        let old = interface(vec![spec_function("a", &[("x", ScSpecTypeDef::U32)], None)]);
        let new = interface(vec![spec_function("b", &[("x", ScSpecTypeDef::U64)], None)]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::FunctionRenamed));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::FunctionRemoved));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::FunctionAdded));
    }

    #[test]
    fn ambiguous_signature_is_not_guessed() {
        let old = interface(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]);
        let new = interface(vec![spec_function("c", &[], None)]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::FunctionRenamed));
        assert_eq!(result.summary.breaking, 2);
        assert_eq!(result.summary.non_breaking, 1);
    }

    #[test]
    fn detects_unambiguous_struct_rename() {
        let old = interface(vec![spec_struct("OldName", &[("a", ScSpecTypeDef::U32)])]);
        let new = interface(vec![spec_struct("NewName", &[("a", ScSpecTypeDef::U32)])]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::TypeRenamed);
        assert_eq!(result.changes[0].severity, Severity::Breaking);
        assert_eq!(result.changes[0].path, "type::OldName");
        assert!(result.changes[0].detail.contains("renamed to `NewName`"));
        assert!(result.changes[0].detail.contains("heuristic"));
    }

    #[test]
    fn detects_unambiguous_enum_and_union_renames() {
        let old = interface(vec![
            spec_enum("OldEnum", &[("A", 0), ("B", 1)]),
            spec_union(
                "OldUnion",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
        ]);
        let new = interface(vec![
            spec_enum("NewEnum", &[("A", 0), ("B", 1)]),
            spec_union(
                "NewUnion",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
        ]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 2);
        assert!(result
            .changes
            .iter()
            .all(|change| change.kind == ChangeKind::TypeRenamed));
        assert!(result
            .changes
            .iter()
            .any(|change| change.path == "type::OldEnum" && change.detail.contains("NewEnum")));
        assert!(result
            .changes
            .iter()
            .any(|change| change.path == "type::OldUnion" && change.detail.contains("NewUnion")));
    }

    #[test]
    fn detects_unambiguous_error_enum_rename() {
        let old = interface(vec![spec_error_enum("OldError", &[("NotFound", 1)])]);
        let new = interface(vec![spec_error_enum("NewError", &[("NotFound", 1)])]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::TypeRenamed);
    }

    #[test]
    fn different_type_shape_is_not_a_rename() {
        let old = interface(vec![spec_struct("OldName", &[("a", ScSpecTypeDef::U32)])]);
        let new = interface(vec![spec_struct("NewName", &[("a", ScSpecTypeDef::U64)])]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::TypeRenamed));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::TypeRemoved));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::TypeAdded));
    }

    #[test]
    fn enum_and_error_enum_are_not_paired() {
        let old = interface(vec![spec_enum("OldName", &[("A", 0)])]);
        let new = interface(vec![spec_error_enum("NewName", &[("A", 0)])]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::TypeRenamed));
    }

    #[test]
    fn ambiguous_type_shape_is_not_guessed() {
        let old = interface(vec![
            spec_struct("First", &[("a", ScSpecTypeDef::U32)]),
            spec_struct("Second", &[("a", ScSpecTypeDef::U32)]),
        ]);
        let new = interface(vec![spec_struct("Third", &[("a", ScSpecTypeDef::U32)])]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::TypeRenamed));
        assert_eq!(
            result
                .changes
                .iter()
                .filter(|change| change.kind == ChangeKind::TypeRemoved)
                .count(),
            2
        );
        assert_eq!(
            result
                .changes
                .iter()
                .filter(|change| change.kind == ChangeKind::TypeAdded)
                .count(),
            1
        );
    }

    #[test]
    fn detects_unambiguous_event_rename() {
        let old = interface(vec![spec_event(
            "old_event",
            &["transfer", "v1"],
            &[(
                "amount",
                ScSpecTypeDef::I128,
                ScSpecEventParamLocationV0::Data,
            )],
        )]);
        let new = interface(vec![spec_event(
            "new_event",
            &["transfer", "v1"],
            &[(
                "amount",
                ScSpecTypeDef::I128,
                ScSpecEventParamLocationV0::Data,
            )],
        )]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::EventRenamed);
        assert_eq!(result.changes[0].severity, Severity::Breaking);
        assert_eq!(result.changes[0].path, "event::old_event");
        assert!(result.changes[0].detail.contains("renamed to `new_event`"));
        assert!(result.changes[0].detail.contains("heuristic"));
    }

    #[test]
    fn different_event_shape_is_not_a_rename() {
        let old = interface(vec![spec_event(
            "old_event",
            &["transfer"],
            &[(
                "amount",
                ScSpecTypeDef::I128,
                ScSpecEventParamLocationV0::Data,
            )],
        )]);
        let new = interface(vec![spec_event(
            "new_event",
            &["mint"],
            &[(
                "amount",
                ScSpecTypeDef::I128,
                ScSpecEventParamLocationV0::Data,
            )],
        )]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EventRenamed));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EventRemoved));
        assert!(result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EventAdded));
    }

    #[test]
    fn ambiguous_event_shape_is_not_guessed() {
        let old = interface(vec![
            spec_event("first", &["transfer"], &[]),
            spec_event("second", &["transfer"], &[]),
        ]);
        let new = interface(vec![spec_event("third", &["transfer"], &[])]);
        let result = diff(&old, &new);
        assert!(!result
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::EventRenamed));
        assert_eq!(
            result
                .changes
                .iter()
                .filter(|change| change.kind == ChangeKind::EventRemoved)
                .count(),
            2
        );
        assert_eq!(
            result
                .changes
                .iter()
                .filter(|change| change.kind == ChangeKind::EventAdded)
                .count(),
            1
        );
    }

    #[test]
    fn renders_deterministic_markdown() {
        let old = interface(vec![
            spec_function("a", &[("x", ScSpecTypeDef::U32)], None),
            spec_function("b", &[], None),
        ]);
        let new = interface(vec![spec_function("a", &[("x", ScSpecTypeDef::U32)], None)]);
        let result = diff(&old, &new);
        let markdown = render_markdown(&result);
        assert!(markdown.starts_with("# Interface diff"));
        assert!(markdown.contains("## Breaking"));
        assert!(markdown.contains("`function::b`"));
        assert_eq!(markdown, render_markdown(&result));
    }

    #[test]
    fn change_kind_function_added() {
        assert_single_change(
            vec![],
            vec![spec_function("added", &[("x", ScSpecTypeDef::U32)], None)],
            ChangeKind::FunctionAdded,
            Severity::NonBreaking,
            "function::added",
        );
    }

    #[test]
    fn change_kind_function_removed() {
        assert_single_change(
            vec![spec_function("removed", &[("x", ScSpecTypeDef::U32)], None)],
            vec![],
            ChangeKind::FunctionRemoved,
            Severity::Breaking,
            "function::removed",
        );
    }

    #[test]
    fn change_kind_function_changed() {
        assert_single_change(
            vec![spec_function("changed", &[("x", ScSpecTypeDef::U32)], None)],
            vec![spec_function("changed", &[("x", ScSpecTypeDef::U64)], None)],
            ChangeKind::FunctionChanged,
            Severity::Breaking,
            "function::changed",
        );
    }

    #[test]
    fn change_kind_function_renamed() {
        assert_single_change(
            vec![spec_function(
                "old_fn",
                &[("to", ScSpecTypeDef::Address)],
                Some(ScSpecTypeDef::Bool),
            )],
            vec![spec_function(
                "new_fn",
                &[("to", ScSpecTypeDef::Address)],
                Some(ScSpecTypeDef::Bool),
            )],
            ChangeKind::FunctionRenamed,
            Severity::Breaking,
            "function::old_fn",
        );
    }

    #[test]
    fn change_kind_type_added() {
        assert_single_change(
            vec![],
            vec![spec_struct("Added", &[("a", ScSpecTypeDef::U32)])],
            ChangeKind::TypeAdded,
            Severity::NonBreaking,
            "type::Added",
        );
    }

    #[test]
    fn change_kind_type_removed() {
        assert_single_change(
            vec![spec_struct("Removed", &[("a", ScSpecTypeDef::U32)])],
            vec![],
            ChangeKind::TypeRemoved,
            Severity::Breaking,
            "type::Removed",
        );
    }

    #[test]
    fn change_kind_type_changed() {
        assert_single_change(
            vec![spec_struct("Changed", &[("a", ScSpecTypeDef::U32)])],
            vec![spec_struct("Changed", &[("a", ScSpecTypeDef::U64)])],
            ChangeKind::TypeChanged,
            Severity::Breaking,
            "type::Changed",
        );
    }

    #[test]
    fn change_kind_enum_case_added() {
        let old = interface(vec![spec_enum("Status", &[("Active", 0)])]);
        let new = interface(vec![spec_enum("Status", &[("Active", 0), ("Paused", 2)])]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::EnumCaseAdded);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.path, "type::Status");
        assert!(change.detail.contains("Paused = 2"), "{}", change.detail);
        assert!(change.old.is_some());
        assert!(change.new.is_some());
    }

    #[test]
    fn error_enum_case_added_is_classified_separately() {
        let old = interface(vec![spec_error_enum("Error", &[("NotFound", 1)])]);
        let new = interface(vec![spec_error_enum(
            "Error",
            &[("NotFound", 1), ("Unauthorized", 2)],
        )]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::EnumCaseAdded);
        assert_eq!(result.changes[0].severity, Severity::Breaking);
        assert_eq!(result.changes[0].path, "type::Error");
        assert!(result.changes[0].detail.contains("error enum"));
    }

    #[test]
    fn enum_value_change_has_a_dedicated_change_kind() {
        let old = interface(vec![spec_enum("Status", &[("Active", 0)])]);
        let new = interface(vec![spec_enum("Status", &[("Active", 1)])]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::EnumCaseValueChanged);
        assert_eq!(change.kind.as_str(), "enum_case_value_changed");
        assert_eq!(
            serde_json::to_value(change.kind).unwrap(),
            "enum_case_value_changed"
        );
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.path, "type::Status");
        assert!(change.detail.contains("`Active` from 0 to 1"));
    }

    #[test]
    fn error_enum_value_change_has_a_dedicated_change_kind() {
        let old = interface(vec![spec_error_enum("Failure", &[("Denied", 1)])]);
        let new = interface(vec![spec_error_enum("Failure", &[("Denied", 2)])]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::EnumCaseValueChanged);
        assert_eq!(result.changes[0].severity, Severity::Breaking);
        assert_eq!(result.changes[0].path, "type::Failure");
    }

    #[test]
    fn enum_reorder_or_removal_is_not_an_enum_case_addition() {
        let old = interface(vec![spec_enum("Status", &[("Active", 0), ("Paused", 1)])]);
        let reordered = interface(vec![spec_enum(
            "Status",
            &[("Paused", 1), ("Active", 0), ("Closed", 2)],
        )]);
        let result = diff(&old, &reordered);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::TypeChanged);

        let removed = interface(vec![spec_enum("Status", &[("Active", 0), ("Closed", 2)])]);
        let result = diff(&old, &removed);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::TypeChanged);
    }

    #[test]
    fn union_case_addition_is_classified_as_union_case_added() {
        let old = interface(vec![spec_union("Value", &[("None", None)])]);
        let new = interface(vec![spec_union(
            "Value",
            &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
        )]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::UnionCaseAdded);
        assert_eq!(change.severity, Severity::Breaking);
        assert_eq!(change.path, "type::Value");
        assert!(change.detail.contains("`Some`"), "{}", change.detail);
        assert!(change.old.is_some());
        assert!(change.new.is_some());
    }

    #[test]
    fn non_additive_union_changes_stay_type_changed() {
        let old = interface(vec![spec_union(
            "Value",
            &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
        )]);
        for cases in [
            vec![("None", None), ("Some", Some(vec![ScSpecTypeDef::U64]))],
            vec![("Some", Some(vec![ScSpecTypeDef::U32]))],
            vec![
                ("Some", Some(vec![ScSpecTypeDef::U32])),
                ("None", None),
                ("Extra", None),
            ],
        ] {
            let new = interface(vec![spec_union("Value", &cases)]);
            let result = diff(&old, &new);
            assert_eq!(result.changes.len(), 1);
            assert_eq!(result.changes[0].kind, ChangeKind::TypeChanged);
        }
    }

    #[test]
    fn change_kind_type_renamed() {
        assert_single_change(
            vec![spec_struct("OldName", &[("a", ScSpecTypeDef::U32)])],
            vec![spec_struct("NewName", &[("a", ScSpecTypeDef::U32)])],
            ChangeKind::TypeRenamed,
            Severity::Breaking,
            "type::OldName",
        );
    }

    #[test]
    fn change_kind_event_added() {
        assert_single_change(
            vec![],
            vec![spec_event("added", &["added"], &[])],
            ChangeKind::EventAdded,
            Severity::NonBreaking,
            "event::added",
        );
    }

    #[test]
    fn change_kind_event_removed() {
        assert_single_change(
            vec![spec_event("removed", &["removed"], &[])],
            vec![],
            ChangeKind::EventRemoved,
            Severity::Breaking,
            "event::removed",
        );
    }

    #[test]
    fn change_kind_event_changed() {
        assert_single_change(
            vec![spec_event("changed", &["one"], &[])],
            vec![spec_event("changed", &["two"], &[])],
            ChangeKind::EventChanged,
            Severity::Breaking,
            "event::changed",
        );
    }

    #[test]
    fn change_kind_event_renamed() {
        assert_single_change(
            vec![spec_event(
                "old_event",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            )],
            vec![spec_event(
                "new_event",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            )],
            ChangeKind::EventRenamed,
            Severity::Breaking,
            "event::old_event",
        );
    }

    #[test]
    fn change_kind_function_documentation_is_informational() {
        assert_single_change(
            vec![spec_function(
                "documented",
                &[("x", ScSpecTypeDef::U32)],
                None,
            )],
            vec![spec_function_with_doc(
                "documented",
                "docs",
                &[("x", ScSpecTypeDef::U32)],
                None,
            )],
            ChangeKind::FunctionChanged,
            Severity::Informational,
            "function::documented",
        );
    }

    #[test]
    fn documentation_only_event_change_is_informational() {
        let params = &[(
            "amount",
            ScSpecTypeDef::I128,
            ScSpecEventParamLocationV0::Data,
        )];
        let result = diff(
            &interface(vec![spec_event("evt", &["transfer"], params)]),
            &interface(vec![spec_event_with_doc(
                "evt",
                "updated docs",
                &["transfer"],
                params,
                ScSpecEventDataFormat::SingleValue,
            )]),
        );
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::EventChanged);
        assert_eq!(result.changes[0].severity, Severity::Informational);
        assert!(result.changes[0].detail.contains("documentation"));
    }

    #[test]
    fn documentation_only_type_changes_are_informational() {
        let cases = [
            (
                spec_struct("DocStruct", &[("a", ScSpecTypeDef::U32)]),
                spec_struct_with_doc(
                    "DocStruct",
                    "docs",
                    &[("a", "field docs", ScSpecTypeDef::U32)],
                ),
                "DocStruct",
            ),
            (
                spec_union("DocUnion", &[("None", None)]),
                spec_union_with_doc("DocUnion", "docs", &[("None", "case docs", None)]),
                "DocUnion",
            ),
            (
                spec_enum("DocEnum", &[("A", 0)]),
                spec_enum_with_doc("DocEnum", "docs", &[("A", "case docs", 0)]),
                "DocEnum",
            ),
            (
                spec_error_enum("DocError", &[("E", 1)]),
                spec_error_enum_with_doc("DocError", "docs", &[("E", "case docs", 1)]),
                "DocError",
            ),
        ];
        for (old, new, name) in cases {
            let result = diff(&interface(vec![old]), &interface(vec![new]));
            assert_eq!(
                result.changes.len(),
                1,
                "unexpected changes: {:?}",
                result.changes
            );
            assert_eq!(result.changes[0].kind, ChangeKind::TypeChanged);
            assert_eq!(result.changes[0].severity, Severity::Informational);
            assert_eq!(result.changes[0].path, format!("type::{name}"));
            assert!(result.changes[0].detail.contains("documentation"));
        }
    }

    #[test]
    fn event_render_includes_prefix_topics_and_data_format() {
        let params = &[(
            "amount",
            ScSpecTypeDef::I128,
            ScSpecEventParamLocationV0::Data,
        )];
        let old = interface(vec![spec_event_with_doc(
            "evt",
            "",
            &["transfer"],
            params,
            ScSpecEventDataFormat::SingleValue,
        )]);
        let new_data_format = interface(vec![spec_event_with_doc(
            "evt",
            "",
            &["transfer"],
            params,
            ScSpecEventDataFormat::Vec,
        )]);
        let change = diff(&old, &new_data_format)
            .changes
            .into_iter()
            .find(|change| change.kind == ChangeKind::EventChanged)
            .expect("data format change");
        let old_render = change.old.expect("old render");
        let new_render = change.new.expect("new render");
        assert_ne!(old_render, new_render);
        assert!(old_render.contains("data_format="));
        assert!(new_render.contains("data_format="));

        let new_prefix = interface(vec![spec_event_with_doc(
            "evt",
            "",
            &["mint"],
            params,
            ScSpecEventDataFormat::SingleValue,
        )]);
        let change = diff(&old, &new_prefix)
            .changes
            .into_iter()
            .find(|change| change.kind == ChangeKind::EventChanged)
            .expect("prefix topic change");
        let new_render = change.new.expect("new render");
        assert!(new_render.contains("prefix_topics=[mint]"));
    }

    #[test]
    fn allowlist_matches_by_fingerprint_kind_and_path_pattern() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("old", &[], None),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function("added", &[], None),
        ]);
        let base = diff(&old, &new);
        assert_eq!(base.changes.len(), 2);
        let removed = base
            .changes
            .iter()
            .find(|change| change.kind == ChangeKind::FunctionRemoved)
            .unwrap()
            .clone();

        let allowlist = AllowlistFile {
            schema_version: ALLOWLIST_SCHEMA_VERSION.to_string(),
            entries: vec![
                AllowlistEntry {
                    fingerprint: Some(removed.fingerprint()),
                    kind: None,
                    path: None,
                    reason: "known removal".to_string(),
                    expires: None,
                },
                AllowlistEntry {
                    fingerprint: None,
                    kind: Some(ChangeKind::FunctionAdded),
                    path: Some("function::*".to_string()),
                    reason: "intentional additions".to_string(),
                    expires: Some("2999-01-01".to_string()),
                },
            ],
        };

        let mut result = base.clone();
        result.apply_allowlist(&allowlist, "2026-06-01").unwrap();
        assert!(result.changes.is_empty());
        assert_eq!(result.acknowledged_changes.len(), 2);
        assert_eq!(result.summary.total, 0);
        assert_eq!(result.summary.breaking, 0);
        assert_eq!(result.summary.non_breaking, 0);
        assert_eq!(result.summary.acknowledged, 2);
        assert!(result.summary.by_kind.is_empty());

        // Only the kind/path entry: the unlisted removal stays visible.
        let partial = AllowlistFile {
            schema_version: ALLOWLIST_SCHEMA_VERSION.to_string(),
            entries: vec![allowlist.entries[1].clone()],
        };
        let mut result = base;
        result.apply_allowlist(&partial, "2026-06-01").unwrap();
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::FunctionRemoved);
        assert_eq!(result.acknowledged_changes.len(), 1);
        assert_eq!(result.summary.total, 1);
        assert_eq!(result.summary.breaking, 1);
        assert_eq!(result.summary.acknowledged, 1);

        let markdown = render_markdown(&result);
        assert!(markdown.contains("## Acknowledged"), "{markdown}");
        assert!(
            markdown.contains("known") || markdown.contains("old"),
            "{markdown}"
        );
    }

    #[test]
    fn allowlist_wildcard_matching() {
        assert!(wildcard_match("function::*", "function::transfer"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("type::S*", "type::Struct"));
        assert!(!wildcard_match("function::add*", "function::transfer"));
        assert!(!wildcard_match("function::transfer", "function::transfer2"));
    }

    #[test]
    fn allowlist_rejects_expired_and_malformed_entries() {
        let parse = |json: &str| AllowlistFile::parse_json(json);
        let expired = parse(
            r#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"temporary","expires":"2026-05-31"}]}"#,
        )
        .unwrap();
        let error = expired.validate("2026-06-01").unwrap_err().to_string();
        assert!(error.contains("2026-05-31"), "{error}");
        assert!(error.contains("temporary"), "{error}");
        assert!(error.contains("expired"), "{error}");

        let inclusive = parse(
            r#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"today","expires":"2026-06-01"}]}"#,
        )
        .unwrap();
        assert!(inclusive.validate("2026-06-01").is_ok());
        assert!(inclusive.validate("2026-06-02").is_err());

        let invalid_date = parse(
            r#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"bad","expires":"2026-02-30"}]}"#,
        )
        .unwrap();
        assert!(invalid_date.validate("2026-01-01").is_err());

        let unknown_field = parse(
            r#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"x","bogus":1}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(unknown_field.contains("unknown field"), "{unknown_field}");

        let wrong_version = parse(r#"{"schema_version":"2.0","entries":[]}"#).unwrap();
        assert!(wrong_version.validate("2026-06-01").is_err());

        let no_selector = parse(r#"{"schema_version":"1.0","entries":[{"reason":"x"}]}"#).unwrap();
        assert!(no_selector.validate("2026-06-01").is_err());

        let no_reason = parse(
            r#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"  "}]}"#,
        )
        .unwrap();
        assert!(no_reason.validate("2026-06-01").is_err());

        assert!(parse("{").is_err());
    }

    fn sample_change() -> Change {
        Change {
            kind: ChangeKind::FunctionChanged,
            severity: Severity::Breaking,
            path: "function::transfer".to_string(),
            detail: "parameter 1 changed".to_string(),
            old: Some("transfer(a: u32) -> ()".to_string()),
            new: Some("transfer(a: u64) -> ()".to_string()),
            fingerprint: String::new(),
        }
    }

    #[test]
    fn change_fingerprint_is_deterministic_hex_and_ignores_detail() {
        let change = sample_change();
        let fingerprint = change.fingerprint();
        assert_eq!(fingerprint.len(), 64);
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(change.fingerprint(), fingerprint);
        assert_eq!(change.clone().fingerprint(), fingerprint);

        let mut reworded = change.clone();
        reworded.detail = "a completely different human summary".to_string();
        reworded.severity = Severity::Informational;
        assert_eq!(reworded.fingerprint(), fingerprint);
    }

    #[test]
    fn change_fingerprint_differs_for_each_semantic_field() {
        let base = sample_change();
        let fingerprint = base.fingerprint();

        let mut other_path = base.clone();
        other_path.path = "function::approve".to_string();
        assert_ne!(other_path.fingerprint(), fingerprint);

        let mut other_kind = base.clone();
        other_kind.kind = ChangeKind::FunctionAdded;
        assert_ne!(other_kind.fingerprint(), fingerprint);

        let mut other_entity = base.clone();
        other_entity.path = "type::transfer".to_string();
        assert_ne!(other_entity.fingerprint(), fingerprint);

        let mut no_old = base.clone();
        no_old.old = None;
        assert_ne!(no_old.fingerprint(), fingerprint);

        let mut other_new = base.clone();
        other_new.new = Some("transfer(a: i128) -> ()".to_string());
        assert_ne!(other_new.fingerprint(), fingerprint);

        let mut empty_old = base.clone();
        empty_old.old = Some(String::new());
        assert_ne!(empty_old.fingerprint(), fingerprint);
    }

    #[test]
    fn diff_populates_fingerprints_and_serializes_them() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("gone", &[], None),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function(
                "added",
                &[("value", ScSpecTypeDef::U32)],
                Some(ScSpecTypeDef::Bool),
            ),
        ]);
        let result = diff(&old, &new);
        assert_eq!(result.changes.len(), 2);
        for change in &result.changes {
            assert_eq!(change.fingerprint, change.fingerprint());
            assert_eq!(change.fingerprint.len(), 64);
        }
        let value = serde_json::to_value(&result).expect("serialize diff");
        for (index, change) in result.changes.iter().enumerate() {
            assert_eq!(value["changes"][index]["fingerprint"], change.fingerprint());
        }
    }

    #[test]
    fn change_fingerprints_are_stable_across_permuted_inputs() {
        let old_entries = vec![
            spec_function("alpha", &[], None),
            spec_function("beta", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("Record", &[("value", ScSpecTypeDef::U32)]),
            spec_event("moved", &[], &[]),
        ];
        let new_entries = vec![
            spec_function("alpha", &[], None),
            spec_function("beta", &[("x", ScSpecTypeDef::U64)], None),
            spec_struct("Record", &[("value", ScSpecTypeDef::U64)]),
            spec_function("gamma", &[], None),
        ];

        let first = diff(
            &interface(old_entries.clone()),
            &interface(new_entries.clone()),
        );
        let mut reversed_old = old_entries;
        reversed_old.reverse();
        let mut reversed_new = new_entries.clone();
        reversed_new.reverse();
        let second = diff(&interface(reversed_old), &interface(reversed_new));
        let third = diff(&interface(old_entries_again()), &interface(new_entries));

        let keyed = |result: &InterfaceDiff| {
            result
                .changes
                .iter()
                .map(|change| (change.path.clone(), change.kind, change.fingerprint.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(keyed(&first), keyed(&second));
        assert_eq!(keyed(&first), keyed(&third));
        assert!(first.changes.len() >= 4, "{:?}", first.changes);
    }

    fn old_entries_again() -> Vec<ScSpecEntry> {
        vec![
            spec_struct("Record", &[("value", ScSpecTypeDef::U32)]),
            spec_event("moved", &[], &[]),
            spec_function("beta", &[("x", ScSpecTypeDef::U32)], None),
            spec_function("alpha", &[], None),
        ]
    }

    #[test]
    fn stat_groups_counts_by_severity_and_kind_in_stable_order() {
        let old = interface(vec![
            spec_function("keep", &[], None),
            spec_function("gone", &[], None),
            spec_struct("Record", &[("value", ScSpecTypeDef::U32)]),
        ]);
        let new = interface(vec![
            spec_function("keep", &[], None),
            spec_function("fresh", &[], None),
            spec_struct("Record", &[("value", ScSpecTypeDef::U64)]),
        ]);
        let result = diff(&old, &new);
        let stat = result.stat();
        assert_eq!(stat, result.summary);
        assert_eq!(stat.total, 3);
        assert_eq!(stat.breaking, 2);
        assert_eq!(stat.non_breaking, 1);
        assert_eq!(stat.informational, 0);
        let keys: Vec<_> = stat.by_kind.keys().copied().collect();
        let mut expected = keys.clone();
        expected.sort();
        assert_eq!(keys, expected);
        assert_eq!(stat.by_kind[&ChangeKind::FunctionAdded], 1);
        assert_eq!(stat.by_kind[&ChangeKind::FunctionRemoved], 1);
        assert_eq!(stat.by_kind[&ChangeKind::TypeChanged], 1);

        let empty = diff(&old, &old);
        assert_eq!(empty.stat().total, 0);
        assert!(empty.stat().by_kind.is_empty());
    }
}
