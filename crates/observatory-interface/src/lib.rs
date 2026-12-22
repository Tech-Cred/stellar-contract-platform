//! Canonical contract interface model and deterministic fingerprinting.
//!
//! The interface is derived from the parsed [`observatory_spec::ContractSpec`]
//! and canonicalized so that two semantically identical interfaces produce the
//! same fingerprint regardless of declaration order.
//!
//! # Ordering semantics
//!
//! * Functions, structs, unions, enums, error enums, and events are **sorted by
//!   name**; their declaration order is not semantic.
//! * Function parameters, struct fields, union cases, and enum cases **retain
//!   their declared order**, which is semantic for XDR encoding and call ABI.
//!
//! A fingerprint covers the *interface only*. Two contracts with the same
//! interface can have different implementations, so interface equality does not
//! imply implementation equality.
//!
//! Documentation strings are preserved in the canonical interface and its JSON,
//! but they are excluded from fingerprints by default so doc-only edits do not
//! change the digest. Pass [`CanonicalizeOptions::including_docs`] (or
//! [`CanonicalizeOptions::hashing_docs`]) to [`ContractInterface::fingerprint_with`]
//! to opt in to hashing documentation, or
//! [`CanonicalizeOptions::ignoring_docs`] to
//! [`ContractInterface::canonicalize_with`] to clear doc strings from an
//! interface.

use observatory_core::hash::sha256_hex;
use observatory_core::{ObservatoryError, Result};
use observatory_spec::{
    ContractSpec, SpecEnum, SpecErrorEnum, SpecEvent, SpecFunction, SpecStruct, SpecType, SpecUnion,
};
use serde::{Deserialize, Serialize};

/// Version of the canonical interface representation.
pub const INTERFACE_SCHEMA_VERSION: &str = "1.0";

/// Options controlling how an interface is canonicalized and fingerprinted.
///
/// The default ignores documentation strings for fingerprint stability, while
/// still leaving them on the in-memory [`ContractInterface`] and its JSON.
/// Enabling [`CanonicalizeOptions::including_docs`] opts in to hashing docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalizeOptions {
    /// Clear documentation strings from every entity before serialization.
    ///
    /// Enabling this makes documentation-only edits invisible to the canonical
    /// JSON and fingerprint. The trade-off is that public documentation is no
    /// longer covered by the digest, so doc changes alone cannot be detected
    /// through it.
    pub ignore_docs: bool,
}

impl Default for CanonicalizeOptions {
    fn default() -> Self {
        Self::ignoring_docs()
    }
}

impl CanonicalizeOptions {
    /// Default fingerprinting options: documentation strings are ignored.
    #[must_use]
    pub const fn standard() -> Self {
        Self::ignoring_docs()
    }

    /// Clear documentation strings before serialization.
    #[must_use]
    pub const fn ignoring_docs() -> Self {
        Self { ignore_docs: true }
    }

    /// Include documentation strings when serializing or fingerprinting.
    ///
    /// This opts in to hashing documentation, so a doc-only edit changes the
    /// canonical JSON and fingerprint.
    #[must_use]
    pub const fn including_docs() -> Self {
        Self { ignore_docs: false }
    }

    /// Alias for [`CanonicalizeOptions::including_docs`].
    #[must_use]
    pub const fn hashing_docs() -> Self {
        Self::including_docs()
    }
}

/// A canonical, order-independent view of a contract's public interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractInterface {
    /// Schema version of this representation.
    pub schema_version: String,
    /// Functions, sorted by name.
    pub functions: Vec<SpecFunction>,
    /// Structs, sorted by name.
    pub structs: Vec<SpecStruct>,
    /// Unions, sorted by name.
    pub unions: Vec<SpecUnion>,
    /// Enums, sorted by name.
    pub enums: Vec<SpecEnum>,
    /// Error enums, sorted by name.
    pub error_enums: Vec<SpecErrorEnum>,
    /// Events, sorted by name.
    pub events: Vec<SpecEvent>,
}

impl ContractInterface {
    /// Build a canonical interface from a normalized specification.
    #[must_use]
    pub fn from_spec(spec: ContractSpec) -> Self {
        let mut interface = ContractInterface {
            schema_version: INTERFACE_SCHEMA_VERSION.to_string(),
            functions: spec.functions,
            structs: spec.structs,
            unions: spec.unions,
            enums: spec.enums,
            error_enums: spec.error_enums,
            events: spec.events,
        };
        interface.canonicalize();
        interface
    }

    /// Parse a contract specification directly from WASM bytes.
    pub fn from_wasm(wasm: &[u8]) -> Result<Self> {
        Ok(ContractInterface::from_spec(observatory_spec::parse_wasm(
            wasm,
        )?))
    }

    /// Parse a contract interface from a raw specification section.
    pub fn from_spec_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(ContractInterface::from_spec(observatory_spec::parse(
            bytes,
        )?))
    }

    /// Sort all name-keyed collections. Field/parameter/case order is preserved.
    ///
    /// Documentation strings are preserved on the interface.
    pub fn canonicalize(&mut self) {
        self.sort_entities();
    }

    /// Canonicalize with explicit options, optionally clearing documentation.
    pub fn canonicalize_with(&mut self, options: CanonicalizeOptions) {
        self.sort_entities();
        if options.ignore_docs {
            self.clear_docs();
        }
    }

    fn sort_entities(&mut self) {
        self.functions.sort_by(|a, b| a.name.cmp(&b.name));
        self.structs.sort_by(|a, b| a.name.cmp(&b.name));
        self.unions.sort_by(|a, b| a.name.cmp(&b.name));
        self.enums.sort_by(|a, b| a.name.cmp(&b.name));
        self.error_enums.sort_by(|a, b| a.name.cmp(&b.name));
        self.events.sort_by(|a, b| a.name.cmp(&b.name));
    }

    fn clear_docs(&mut self) {
        for function in &mut self.functions {
            function.doc.clear();
            for input in &mut function.inputs {
                input.doc.clear();
            }
        }
        for item in &mut self.structs {
            item.doc.clear();
            for field in &mut item.fields {
                field.doc.clear();
            }
        }
        for item in &mut self.unions {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for item in &mut self.enums {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for item in &mut self.error_enums {
            item.doc.clear();
            for case in &mut item.cases {
                case.doc.clear();
            }
        }
        for event in &mut self.events {
            event.doc.clear();
            for param in &mut event.params {
                param.doc.clear();
            }
        }
    }

    /// Whether the interface declares nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
            && self.structs.is_empty()
            && self.unions.is_empty()
            && self.enums.is_empty()
            && self.error_enums.is_empty()
            && self.events.is_empty()
    }

    /// Whether every entity in `self` structurally exists, identically, in
    /// `other`.
    ///
    /// A function/type/event is considered identical when its **canonical
    /// shape** matches: the same name, the same ordered parameters/fields/cases,
    /// the same type references, and the same event prefix topics, parameter
    /// locations, and data format. Documentation strings are not part of the
    /// shape and are ignored.
    ///
    /// This is a **structural** relation, not a behavioral one. It says nothing
    /// about implementation, gas cost, or runtime semantics: two contracts can
    /// expose the same structural interface and behave differently. It is also
    /// not a compatibility verdict; see `observatory-compat` for that.
    ///
    /// The check is deterministic and does not depend on declaration order.
    #[must_use]
    pub fn is_subset_of(&self, other: &ContractInterface) -> bool {
        self.functions.iter().all(|item| {
            other
                .function(&item.name)
                .is_some_and(|candidate| function_shape(item) == function_shape(candidate))
        }) && self.structs.iter().all(|item| {
            other
                .structs
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| struct_shape(item) == struct_shape(candidate))
        }) && self.unions.iter().all(|item| {
            other
                .unions
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| union_shape(item) == union_shape(candidate))
        }) && self.enums.iter().all(|item| {
            other
                .enums
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| enum_shape(item) == enum_shape(candidate))
        }) && self.error_enums.iter().all(|item| {
            other
                .error_enums
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| error_enum_shape(item) == error_enum_shape(candidate))
        }) && self.events.iter().all(|item| {
            other
                .events
                .iter()
                .find(|candidate| candidate.name == item.name)
                .is_some_and(|candidate| event_shape(item) == event_shape(candidate))
        })
    }

    /// Find a function by name.
    #[must_use]
    pub fn function(&self, name: &str) -> Option<&SpecFunction> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Find a user-defined type by name across all type kinds.
    #[must_use]
    pub fn has_type(&self, name: &str) -> bool {
        self.structs.iter().any(|item| item.name == name)
            || self.unions.iter().any(|item| item.name == name)
            || self.enums.iter().any(|item| item.name == name)
            || self.error_enums.iter().any(|item| item.name == name)
    }

    /// All type names, sorted.
    #[must_use]
    pub fn type_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .structs
            .iter()
            .map(|item| item.name.clone())
            .chain(self.unions.iter().map(|item| item.name.clone()))
            .chain(self.enums.iter().map(|item| item.name.clone()))
            .chain(self.error_enums.iter().map(|item| item.name.clone()))
            .collect();
        names.sort();
        names
    }

    /// Total number of interface entities.
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.functions.len()
            + self.structs.len()
            + self.unions.len()
            + self.enums.len()
            + self.error_enums.len()
            + self.events.len()
    }

    /// The canonical JSON encoding used for fingerprinting.
    ///
    /// `serde_json` orders object keys deterministically, so this encoding is
    /// stable for a given interface.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| {
            ObservatoryError::internal(format!("interface serialization: {error}"))
        })
    }

    /// The canonical JSON encoding with explicit canonicalization options.
    ///
    /// With [`CanonicalizeOptions::ignoring_docs`] the docs are cleared on a
    /// copy, so `self` is unchanged.
    pub fn canonical_json_with(&self, options: CanonicalizeOptions) -> Result<Vec<u8>> {
        if !options.ignore_docs {
            return self.canonical_json();
        }
        let mut normalized = self.clone();
        normalized.clear_docs();
        normalized.canonical_json()
    }

    /// The deterministic SHA-256 fingerprint of the canonical interface.
    ///
    /// Documentation strings are ignored by default so doc-only edits do not
    /// change the fingerprint. Use [`ContractInterface::fingerprint_with`] with
    /// [`CanonicalizeOptions::including_docs`] to hash documentation too.
    pub fn fingerprint(&self) -> Result<String> {
        self.fingerprint_with(CanonicalizeOptions::default())
    }

    /// The deterministic SHA-256 fingerprint with explicit canonicalization
    /// options.
    pub fn fingerprint_with(&self, options: CanonicalizeOptions) -> Result<String> {
        Ok(sha256_hex(&self.canonical_json_with(options)?))
    }

    /// Reconstruct a normalized specification for validation or summarization.
    #[must_use]
    pub fn to_spec(&self) -> ContractSpec {
        ContractSpec {
            functions: self.functions.clone(),
            structs: self.structs.clone(),
            unions: self.unions.clone(),
            enums: self.enums.clone(),
            error_enums: self.error_enums.clone(),
            events: self.events.clone(),
        }
    }
}

fn function_shape(function: &SpecFunction) -> SpecFunction {
    let mut shape = function.clone();
    shape.doc.clear();
    for input in &mut shape.inputs {
        input.doc.clear();
    }
    shape
}

fn struct_shape(item: &SpecStruct) -> SpecStruct {
    let mut shape = item.clone();
    shape.doc.clear();
    for field in &mut shape.fields {
        field.doc.clear();
    }
    shape
}

fn union_shape(item: &SpecUnion) -> SpecUnion {
    let mut shape = item.clone();
    shape.doc.clear();
    for case in &mut shape.cases {
        case.doc.clear();
    }
    shape
}

fn enum_shape(item: &SpecEnum) -> SpecEnum {
    let mut shape = item.clone();
    shape.doc.clear();
    for case in &mut shape.cases {
        case.doc.clear();
    }
    shape
}

fn error_enum_shape(item: &SpecErrorEnum) -> SpecErrorEnum {
    let mut shape = item.clone();
    shape.doc.clear();
    for case in &mut shape.cases {
        case.doc.clear();
    }
    shape
}

fn event_shape(item: &SpecEvent) -> SpecEvent {
    let mut shape = item.clone();
    shape.doc.clear();
    for param in &mut shape.params {
        param.doc.clear();
    }
    shape
}

/// Whether `ty` references a named user-defined type.
#[must_use]
pub fn type_references_udt(ty: &SpecType) -> bool {
    match ty {
        SpecType::Udt { .. } => true,
        SpecType::Option(inner) | SpecType::Vec(inner) => type_references_udt(inner),
        SpecType::Result { ok, error } => type_references_udt(ok) || type_references_udt(error),
        SpecType::Map { key, value } => type_references_udt(key) || type_references_udt(value),
        SpecType::Tuple(types) => types.iter().any(type_references_udt),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observatory_spec::normalize;
    use observatory_testutil::spec::{spec_enum, spec_function, spec_struct, ty_udt};
    use stellar_xdr::{ScSpecEntry, ScSpecTypeDef};

    fn spec(entries: Vec<ScSpecEntry>) -> ContractSpec {
        normalize(entries)
    }

    #[test]
    fn canonicalizes_by_name() {
        let a = ContractInterface::from_spec(spec(vec![
            spec_function("b", &[], None),
            spec_function("a", &[], None),
        ]));
        let b = ContractInterface::from_spec(spec(vec![
            spec_function("a", &[], None),
            spec_function("b", &[], None),
        ]));
        let names: Vec<_> = a.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn fingerprint_changes_with_interface() {
        let a = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let b = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::I64)],
            None,
        )]));
        assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn parameter_order_is_semantic() {
        let a = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32), ("y", ScSpecTypeDef::U32)],
            None,
        )]));
        let b = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("y", ScSpecTypeDef::U32), ("x", ScSpecTypeDef::U32)],
            None,
        )]));
        assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
    }

    #[test]
    fn type_lookup_and_counts() {
        let interface = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("s", ty_udt("S"))], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_enum("E", &[("A", 0)]),
        ]));
        assert!(interface.has_type("S"));
        assert!(interface.has_type("E"));
        assert!(!interface.has_type("Missing"));
        assert_eq!(interface.entity_count(), 3);
        assert_eq!(
            interface.type_names(),
            vec!["E".to_string(), "S".to_string()]
        );
    }

    #[test]
    fn subset_requires_every_entity_to_match() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let subset = ContractInterface::from_spec(spec(vec![
            spec_function(
                "ping",
                &[("n", ScSpecTypeDef::U32)],
                Some(ScSpecTypeDef::Bool),
            ),
            spec_struct("Config", &[("owner", ScSpecTypeDef::Address)]),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));
        let superset = ContractInterface::from_spec(spec(vec![
            spec_function(
                "ping",
                &[("n", ScSpecTypeDef::U32)],
                Some(ScSpecTypeDef::Bool),
            ),
            spec_function("extra", &[], None),
            spec_struct("Config", &[("owner", ScSpecTypeDef::Address)]),
            spec_struct("Extra", &[("value", ScSpecTypeDef::U64)]),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ScSpecTypeDef::U32]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        assert!(subset.is_subset_of(&superset));
        assert!(!superset.is_subset_of(&subset));
        assert!(subset.is_subset_of(&subset));
    }

    #[test]
    fn subset_rejects_shape_changes_and_missing_entities() {
        use observatory_testutil::spec::spec_event;
        use stellar_xdr::ScSpecEventParamLocationV0;

        let base = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
        ]));

        let changed_parameter = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U64)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
        ]));
        let changed_field = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::Bool)]),
        ]));
        let missing_entity = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let different_event = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], None),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_event(
                "evt",
                &["one"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        assert!(!base.is_subset_of(&changed_parameter));
        assert!(!base.is_subset_of(&changed_field));
        assert!(!base.is_subset_of(&missing_entity));
        assert!(!different_event.is_subset_of(&base));
    }

    #[test]
    fn subset_ignores_documentation() {
        let plain = ContractInterface::from_spec(spec(vec![spec_function(
            "f",
            &[("x", ScSpecTypeDef::U32)],
            None,
        )]));
        let documented = {
            use stellar_xdr::StringM;
            let mut entry = spec_function("f", &[("x", ScSpecTypeDef::U32)], None);
            if let ScSpecEntry::FunctionV0(function) = &mut entry {
                function.doc = StringM::try_from("docs").unwrap();
            }
            ContractInterface::from_spec(spec(vec![entry]))
        };
        assert!(plain.is_subset_of(&documented));
        assert!(documented.is_subset_of(&plain));
    }

    #[test]
    fn doc_only_edits_are_ignored_by_default_and_can_be_hashed_explicitly() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let plain = ContractInterface::from_spec(spec(vec![
            spec_function("f", &[("x", ScSpecTypeDef::U32)], Some(ScSpecTypeDef::Bool)),
            spec_struct("S", &[("a", ScSpecTypeDef::U32)]),
            spec_union("U", &[("A", Some(vec![ScSpecTypeDef::U32]))]),
            spec_enum("E", &[("A", 0)]),
            spec_error_enum("Err", &[("Bad", 1)]),
            spec_event(
                "evt",
                &["evt"],
                &[(
                    "amount",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        let mut documented = plain.clone();
        documented.functions[0].doc = "function docs".to_string();
        documented.functions[0].inputs[0].doc = "parameter docs".to_string();
        documented.structs[0].doc = "struct docs".to_string();
        documented.structs[0].fields[0].doc = "field docs".to_string();
        documented.unions[0].doc = "union docs".to_string();
        documented.unions[0].cases[0].doc = "case docs".to_string();
        documented.enums[0].doc = "enum docs".to_string();
        documented.enums[0].cases[0].doc = "enum case docs".to_string();
        documented.error_enums[0].doc = "error docs".to_string();
        documented.error_enums[0].cases[0].doc = "error case docs".to_string();
        documented.events[0].doc = "event docs".to_string();
        documented.events[0].params[0].doc = "event parameter docs".to_string();

        // The default ignores documentation, so doc-only edits keep the digest.
        assert_eq!(
            plain.fingerprint().unwrap(),
            documented.fingerprint().unwrap()
        );
        assert_eq!(
            plain
                .fingerprint_with(CanonicalizeOptions::default())
                .unwrap(),
            plain.fingerprint().unwrap()
        );

        let ignoring = CanonicalizeOptions::ignoring_docs();
        assert_eq!(
            plain.fingerprint_with(ignoring).unwrap(),
            documented.fingerprint_with(ignoring).unwrap()
        );
        assert_eq!(
            plain.canonical_json_with(ignoring).unwrap(),
            documented.canonical_json_with(ignoring).unwrap()
        );

        // Documentation hashing is opt-in.
        let hashing = CanonicalizeOptions::including_docs();
        assert_eq!(hashing, CanonicalizeOptions::hashing_docs());
        assert_ne!(
            plain.fingerprint_with(hashing).unwrap(),
            documented.fingerprint_with(hashing).unwrap()
        );
        assert_ne!(
            plain.canonical_json_with(hashing).unwrap(),
            documented.canonical_json_with(hashing).unwrap()
        );

        // Serializing with the option does not mutate the interface.
        assert_eq!(documented.functions[0].doc, "function docs");

        let mut cleared = documented.clone();
        cleared.canonicalize_with(ignoring);
        assert_eq!(cleared.fingerprint().unwrap(), plain.fingerprint().unwrap());
        assert!(cleared.functions[0].doc.is_empty());
        assert!(cleared.functions[0].inputs[0].doc.is_empty());
        assert!(cleared.structs[0].doc.is_empty());
        assert!(cleared.structs[0].fields[0].doc.is_empty());
        assert!(cleared.unions[0].doc.is_empty());
        assert!(cleared.unions[0].cases[0].doc.is_empty());
        assert!(cleared.enums[0].doc.is_empty());
        assert!(cleared.enums[0].cases[0].doc.is_empty());
        assert!(cleared.error_enums[0].doc.is_empty());
        assert!(cleared.error_enums[0].cases[0].doc.is_empty());
        assert!(cleared.events[0].doc.is_empty());
        assert!(cleared.events[0].params[0].doc.is_empty());
    }

    #[test]
    fn canonicalize_preserves_documentation_and_normalization_carries_docs() {
        use observatory_testutil::spec::{spec_event_with_docs, spec_function_with_doc};
        use stellar_xdr::{ScSpecEventDataFormat, ScSpecEventParamLocationV0};

        let interface = ContractInterface::from_spec(spec(vec![
            spec_function_with_doc("f", "Function docs.", &[], None),
            spec_event_with_docs(
                "evt",
                "Event docs.",
                &["evt"],
                &[(
                    "amount",
                    "Event parameter docs.",
                    ScSpecTypeDef::I128,
                    ScSpecEventParamLocationV0::Data,
                )],
                ScSpecEventDataFormat::SingleValue,
            ),
        ]));
        assert_eq!(interface.functions[0].doc, "Function docs.");
        assert_eq!(interface.events[0].doc, "Event docs.");
        assert_eq!(interface.events[0].params[0].doc, "Event parameter docs.");

        let mut canonical = interface.clone();
        canonical.canonicalize();
        assert_eq!(canonical, interface);
    }

    #[test]
    fn empty_interface_is_empty() {
        let interface = ContractInterface::from_spec(ContractSpec::default());
        assert!(interface.is_empty());
        assert_eq!(interface.entity_count(), 0);
    }

    #[test]
    fn udt_reference_detection() {
        assert!(type_references_udt(&SpecType::Udt { name: "S".into() }));
        assert!(type_references_udt(&SpecType::Vec(Box::new(
            SpecType::Udt { name: "S".into() }
        ))));
        assert!(!type_references_udt(&SpecType::U32));
    }

    #[test]
    fn json_round_trip_preserves_udts_and_events() {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::ScSpecEventParamLocationV0;

        let interface = ContractInterface::from_spec(spec(vec![
            spec_struct(
                "Config",
                &[
                    ("owner", ScSpecTypeDef::Address),
                    ("limit", ScSpecTypeDef::U32),
                ],
            ),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ty_udt("Config")]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1), ("Denied", 2)]),
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[
                    (
                        "from",
                        ScSpecTypeDef::Address,
                        ScSpecEventParamLocationV0::TopicList,
                    ),
                    (
                        "amount",
                        ScSpecTypeDef::I128,
                        ScSpecEventParamLocationV0::Data,
                    ),
                ],
            ),
            spec_function(
                "store",
                &[("config", ty_udt("Config"))],
                Some(ty_udt("Status")),
            ),
        ]));

        let encoded = interface.canonical_json().expect("serialize interface");
        let decoded: ContractInterface =
            serde_json::from_slice(&encoded).expect("deserialize interface");

        assert_eq!(decoded, interface);
        assert_eq!(
            decoded.fingerprint().unwrap(),
            interface.fingerprint().unwrap()
        );
        assert_eq!(decoded.structs.len(), 1);
        assert_eq!(decoded.error_enums.len(), 1);
        assert_eq!(decoded.events.len(), 1);
    }

    #[test]
    fn known_fingerprint_vector() {
        let interface = ContractInterface::from_spec(spec(vec![spec_function(
            "ping",
            &[("n", ScSpecTypeDef::U32)],
            Some(ScSpecTypeDef::Bool),
        )]));
        assert_eq!(
            interface.fingerprint().unwrap(),
            "55b4750964574865fa8ecb0a1b6c772fd9b666cf5e6f556832011ad1f3a0f1d4"
        );
    }

    /// Deterministic interfaces covering the shapes that the canonical
    /// serialization must handle: primitives, composites, user-defined types,
    /// events, and a large interface.
    fn known_vectors() -> Vec<(&'static str, ContractInterface)> {
        use observatory_testutil::spec::{spec_error_enum, spec_event, spec_union};
        use stellar_xdr::{
            ScSpecEventParamLocationV0, ScSpecTypeBytesN, ScSpecTypeMap, ScSpecTypeOption,
            ScSpecTypeResult, ScSpecTypeTuple, ScSpecTypeVec, VecM,
        };

        let primitives = ContractInterface::from_spec(spec(vec![spec_function(
            "primitives",
            &[
                ("bool", ScSpecTypeDef::Bool),
                ("u32", ScSpecTypeDef::U32),
                ("i32", ScSpecTypeDef::I32),
                ("u64", ScSpecTypeDef::U64),
                ("i64", ScSpecTypeDef::I64),
                ("u128", ScSpecTypeDef::U128),
                ("i128", ScSpecTypeDef::I128),
                ("symbol", ScSpecTypeDef::Symbol),
                ("string", ScSpecTypeDef::String),
                ("bytes", ScSpecTypeDef::Bytes),
                ("address", ScSpecTypeDef::Address),
            ],
            Some(ScSpecTypeDef::Void),
        )]));

        let composites = ContractInterface::from_spec(spec(vec![spec_function(
            "composites",
            &[
                (
                    "opt",
                    ScSpecTypeDef::Option(Box::new(ScSpecTypeOption {
                        value_type: Box::new(ScSpecTypeDef::U32),
                    })),
                ),
                (
                    "vec",
                    ScSpecTypeDef::Vec(Box::new(ScSpecTypeVec {
                        element_type: Box::new(ScSpecTypeDef::I128),
                    })),
                ),
                (
                    "map",
                    ScSpecTypeDef::Map(Box::new(ScSpecTypeMap {
                        key_type: Box::new(ScSpecTypeDef::Symbol),
                        value_type: Box::new(ScSpecTypeDef::U64),
                    })),
                ),
                (
                    "res",
                    ScSpecTypeDef::Result(Box::new(ScSpecTypeResult {
                        ok_type: Box::new(ScSpecTypeDef::U32),
                        error_type: Box::new(ty_udt("Error")),
                    })),
                ),
                (
                    "tup",
                    ScSpecTypeDef::Tuple(Box::new(ScSpecTypeTuple {
                        value_types: VecM::try_from(vec![ScSpecTypeDef::U32, ScSpecTypeDef::Bool])
                            .expect("within limit"),
                    })),
                ),
                ("bytesn", ScSpecTypeDef::BytesN(ScSpecTypeBytesN { n: 32 })),
            ],
            None,
        )]));

        let udts = ContractInterface::from_spec(spec(vec![
            spec_struct(
                "Config",
                &[
                    ("owner", ScSpecTypeDef::Address),
                    ("limit", ScSpecTypeDef::U32),
                ],
            ),
            spec_enum("Status", &[("Active", 0), ("Paused", 1)]),
            spec_union(
                "Payload",
                &[("None", None), ("Some", Some(vec![ty_udt("Config")]))],
            ),
            spec_error_enum("Error", &[("NotFound", 1), ("Denied", 2)]),
            spec_function(
                "store",
                &[("config", ty_udt("Config"))],
                Some(ty_udt("Status")),
            ),
        ]));

        let events = ContractInterface::from_spec(spec(vec![
            spec_event(
                "transfer",
                &["transfer", "v1"],
                &[
                    (
                        "from",
                        ScSpecTypeDef::Address,
                        ScSpecEventParamLocationV0::TopicList,
                    ),
                    (
                        "amount",
                        ScSpecTypeDef::I128,
                        ScSpecEventParamLocationV0::Data,
                    ),
                ],
            ),
            spec_event(
                "mint",
                &["mint"],
                &[(
                    "to",
                    ScSpecTypeDef::Address,
                    ScSpecEventParamLocationV0::Data,
                )],
            ),
        ]));

        let mut large_entries = Vec::new();
        for index in 0..20 {
            large_entries.push(spec_function(
                &format!("fn_{index:02}"),
                &[("value", ScSpecTypeDef::U64)],
                Some(ScSpecTypeDef::Bool),
            ));
            large_entries.push(spec_struct(
                &format!("Type{index:02}"),
                &[("field", ScSpecTypeDef::U32)],
            ));
        }
        let large = ContractInterface::from_spec(spec(large_entries));

        vec![
            ("primitives", primitives),
            ("composites", composites),
            ("udts", udts),
            ("events", events),
            ("large", large),
        ]
    }

    #[test]
    fn canonical_interfaces_validate_against_the_published_schema() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/schemas/interface.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read interface schema"))
                .expect("parse interface schema");
        assert_eq!(
            schema["properties"]["schema_version"]["const"], INTERFACE_SCHEMA_VERSION,
            "docs/schemas/interface.schema.json is out of sync with INTERFACE_SCHEMA_VERSION"
        );

        let validator = jsonschema::validator_for(&schema).expect("compiled schema");
        for (name, interface) in known_vectors() {
            let value = serde_json::from_slice::<serde_json::Value>(
                &interface.canonical_json().expect("canonical JSON"),
            )
            .expect("parse canonical JSON");
            if let Err(error) = validator.validate(&value) {
                panic!("`{name}` does not validate against interface.schema.json: {error}");
            }
        }
    }

    #[test]
    fn a_mismatched_schema_version_fails_validation() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/schemas/interface.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read interface schema"))
                .expect("parse interface schema");
        let validator = jsonschema::validator_for(&schema).expect("compiled schema");

        let mut value = serde_json::to_value(&known_vectors()[0].1).expect("serialize");
        value["schema_version"] = serde_json::json!("999");
        assert!(!validator.is_valid(&value));
    }

    #[test]
    fn known_fingerprint_vectors_are_stable() {
        // Each vector pins the canonical JSON serialization *format*, not
        // interface semantics. A serialization change that alters the bytes for
        // any of these interfaces must update these digests deliberately.
        let expected = [
            (
                "primitives",
                "a36fd01c938664e61ca7ba28b3f699cdab1e8eba8eae92758a4cad8ba278dd70",
            ),
            (
                "composites",
                "c22fb5358b7caf19b2ebc0255ea51db50edd29e9ea24408d3f4f050f70ef37ab",
            ),
            (
                "udts",
                "fc7c9ae5bc2773533bf3ae7ffd6ba8afd124284e92daa574205edcd81f108bf3",
            ),
            (
                "events",
                "bfa29909a24d3e6b9c35dda8c65db6c8f1bd8a0aeac47e53a8e82c6f8660e5fb",
            ),
            (
                "large",
                "0e2c381f2903816551f613f07556660759a97e1836c5574dac2d2dd747ff3d09",
            ),
        ];

        let vectors = known_vectors();
        assert_eq!(vectors.len(), expected.len());
        for ((name, interface), (expected_name, digest)) in vectors.iter().zip(expected.iter()) {
            assert_eq!(name, expected_name);
            assert_eq!(
                interface.fingerprint().unwrap(),
                *digest,
                "fingerprint vector `{name}` changed; update the digest only for a deliberate serialization change"
            );
        }
    }
}
