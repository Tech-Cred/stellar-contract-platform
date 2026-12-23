//! Validation of duplicate entity names and references to named user-defined types.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use stellar_xdr::ScSpecEntry;

use crate::model::{ContractSpec, SpecType};

/// A typed validation failure for a contract specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpecValidationError {
    /// A named user-defined type is referenced but not defined in the spec.
    UnknownType {
        /// Name of the referenced type that is missing from the spec.
        name: String,
        /// Location of the reference, including the referencing entity and any
        /// nested generic container path.
        path: String,
    },
    /// Two declarations in the same entity namespace have the same name.
    DuplicateEntityName {
        /// Entity namespace: `function`, `type`, or `event`.
        entity_kind: String,
        /// Name shared by the duplicate declarations.
        name: String,
        /// Paths to the first and duplicate declarations.
        path: String,
    },
}

impl SpecValidationError {
    /// The unresolved type name or duplicated entity name.
    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            SpecValidationError::UnknownType { name, .. }
            | SpecValidationError::DuplicateEntityName { name, .. } => name,
        }
    }

    /// The reference location or duplicate declaration locations.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            SpecValidationError::UnknownType { path, .. }
            | SpecValidationError::DuplicateEntityName { path, .. } => path,
        }
    }
}

impl fmt::Display for SpecValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpecValidationError::UnknownType { name, path } => {
                write!(f, "reference to unknown type `{name}` at {path}")
            }
            SpecValidationError::DuplicateEntityName {
                entity_kind,
                name,
                path,
            } => {
                write!(f, "duplicate {entity_kind} name `{name}` at {path}")
            }
        }
    }
}

impl std::error::Error for SpecValidationError {}

/// Return every duplicate declaration in `spec`, keeping function, type, and
/// event names in separate namespaces. Structs, unions, enums, and error enums
/// share the `type` namespace.
#[must_use]
pub fn duplicate_entity_names(spec: &ContractSpec) -> Vec<SpecValidationError> {
    let mut entries = Vec::new();
    entries.extend(
        spec.functions
            .iter()
            .enumerate()
            .map(|(index, item)| ("function", item.name.clone(), format!("functions[{index}]"))),
    );
    entries.extend(
        spec.structs
            .iter()
            .enumerate()
            .map(|(index, item)| ("type", item.name.clone(), format!("structs[{index}]"))),
    );
    entries.extend(
        spec.unions
            .iter()
            .enumerate()
            .map(|(index, item)| ("type", item.name.clone(), format!("unions[{index}]"))),
    );
    entries.extend(
        spec.enums
            .iter()
            .enumerate()
            .map(|(index, item)| ("type", item.name.clone(), format!("enums[{index}]"))),
    );
    entries.extend(
        spec.error_enums
            .iter()
            .enumerate()
            .map(|(index, item)| ("type", item.name.clone(), format!("error_enums[{index}]"))),
    );
    entries.extend(
        spec.events
            .iter()
            .enumerate()
            .map(|(index, item)| ("event", item.name.clone(), format!("events[{index}]"))),
    );
    find_duplicate_names(entries)
}

/// Return duplicate declarations from decoded XDR entries before normalization.
#[must_use]
pub fn duplicate_entity_names_in_entries(entries: &[ScSpecEntry]) -> Vec<SpecValidationError> {
    let names = entries.iter().enumerate().map(|(index, entry)| {
        let (kind, name) = match entry {
            ScSpecEntry::FunctionV0(item) => ("function", item.name.0.to_string()),
            ScSpecEntry::UdtStructV0(item) => ("type", item.name.to_string()),
            ScSpecEntry::UdtUnionV0(item) => ("type", item.name.to_string()),
            ScSpecEntry::UdtEnumV0(item) => ("type", item.name.to_string()),
            ScSpecEntry::UdtErrorEnumV0(item) => ("type", item.name.to_string()),
            ScSpecEntry::EventV0(item) => ("event", item.name.0.to_string()),
        };
        (kind, name, format!("spec entries[{index}]"))
    });
    find_duplicate_names(names)
}

/// Reject duplicate function, type, or event names in a normalized spec.
///
/// Functions, user-defined types, and events have separate name namespaces, so
/// the same name may appear once in each. All user-defined type declarations
/// share one namespace.
pub fn validate_unique_entity_names(
    spec: &ContractSpec,
) -> std::result::Result<(), SpecValidationError> {
    duplicate_entity_names(spec)
        .into_iter()
        .next()
        .map_or(Ok(()), Err)
}

/// Reject duplicate names in decoded entries before they are normalized.
pub fn validate_unique_entity_names_in_entries(
    entries: &[ScSpecEntry],
) -> std::result::Result<(), SpecValidationError> {
    duplicate_entity_names_in_entries(entries)
        .into_iter()
        .next()
        .map_or(Ok(()), Err)
}

fn find_duplicate_names(
    entries: impl IntoIterator<Item = (&'static str, String, String)>,
) -> Vec<SpecValidationError> {
    let mut seen: BTreeMap<&'static str, BTreeMap<String, String>> = BTreeMap::new();
    let mut errors = Vec::new();
    for (kind, name, path) in entries {
        let names = seen.entry(kind).or_default();
        if let Some(first_path) = names.get(&name) {
            errors.push(SpecValidationError::DuplicateEntityName {
                entity_kind: kind.to_string(),
                name,
                path: format!("{first_path} and {path}"),
            });
        } else {
            names.insert(name, path);
        }
    }
    errors
}

/// Validate that every user-defined type reference resolves to a type declared
/// by `spec`.
///
/// Returns the first unresolved reference in deterministic traversal order:
/// function inputs and outputs, struct fields, union cases, then event
/// parameters. Enum and error enum cases carry no type references.
///
/// Recursive, forward, and mutually cyclic references between defined types are
/// valid; only references to names absent from the spec fail.
pub fn validate_udt_references(
    spec: &ContractSpec,
) -> std::result::Result<(), SpecValidationError> {
    let names = spec.udt_names();
    let known: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if let Some(error) = first_invalid_reference(spec, &known) {
        return Err(error);
    }
    Ok(())
}

/// Find the first unresolved user-defined type reference, if any.
#[must_use]
pub fn first_unknown_type_reference(spec: &ContractSpec) -> Option<SpecValidationError> {
    let names = spec.udt_names();
    let known: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    first_invalid_reference(spec, &known)
}

fn first_invalid_reference(
    spec: &ContractSpec,
    known: &BTreeSet<&str>,
) -> Option<SpecValidationError> {
    for function in &spec.functions {
        for input in &function.inputs {
            let path = format!("function `{}` parameter `{}`", function.name, input.name);
            if let Some(error) = check_type(&input.ty, known, &path, "") {
                return Some(error);
            }
        }
        for (index, output) in function.outputs.iter().enumerate() {
            let path = if function.outputs.len() == 1 {
                format!("function `{}` output", function.name)
            } else {
                format!("function `{}` output[{index}]", function.name)
            };
            if let Some(error) = check_type(output, known, &path, "") {
                return Some(error);
            }
        }
    }
    for item in &spec.structs {
        for field in &item.fields {
            let path = format!("struct `{}` field `{}`", item.name, field.name);
            if let Some(error) = check_type(&field.ty, known, &path, "") {
                return Some(error);
            }
        }
    }
    for item in &spec.unions {
        for case in &item.cases {
            for (index, ty) in case.types.iter().enumerate() {
                let path = format!(
                    "union `{}` case `{}` payload[{index}]",
                    item.name, case.name
                );
                if let Some(error) = check_type(ty, known, &path, "") {
                    return Some(error);
                }
            }
        }
    }
    for event in &spec.events {
        for param in &event.params {
            let path = format!("event `{}` parameter `{}`", event.name, param.name);
            if let Some(error) = check_type(&param.ty, known, &path, "") {
                return Some(error);
            }
        }
    }
    None
}

fn check_type(
    ty: &SpecType,
    known: &BTreeSet<&str>,
    path: &str,
    container: &str,
) -> Option<SpecValidationError> {
    match ty {
        SpecType::Option(inner) => check_type(inner, known, path, &nest(container, "option")),
        SpecType::Result { ok, error } => {
            check_type(ok, known, path, &nest(container, "result.ok"))
                .or_else(|| check_type(error, known, path, &nest(container, "result.error")))
        }
        SpecType::Vec(inner) => check_type(inner, known, path, &nest(container, "vec")),
        SpecType::Map { key, value } => check_type(key, known, path, &nest(container, "map.key"))
            .or_else(|| check_type(value, known, path, &nest(container, "map.value"))),
        SpecType::Tuple(types) => {
            for (index, ty) in types.iter().enumerate() {
                let nested = nest(container, &format!("tuple[{index}]"));
                if let Some(error) = check_type(ty, known, path, &nested) {
                    return Some(error);
                }
            }
            None
        }
        SpecType::Udt { name } => {
            if known.contains(name.as_str()) {
                return None;
            }
            let location = if container.is_empty() {
                path.to_string()
            } else {
                format!("{path} ({container})")
            };
            Some(SpecValidationError::UnknownType {
                name: name.clone(),
                path: location,
            })
        }
        _ => None,
    }
}

fn nest(container: &str, segment: &str) -> String {
    if container.is_empty() {
        segment.to_string()
    } else {
        format!("{container}.{segment}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        SpecEnum, SpecEnumCase, SpecErrorEnum, SpecEvent, SpecEventParam, SpecField, SpecFunction,
        SpecParam, SpecStruct, SpecUnion, SpecUnionCase,
    };

    fn udt(name: &str) -> SpecType {
        SpecType::Udt {
            name: name.to_string(),
        }
    }

    fn empty_spec() -> ContractSpec {
        ContractSpec::default()
    }

    fn function_with_input(name: &str, ty: SpecType) -> ContractSpec {
        ContractSpec {
            functions: vec![SpecFunction {
                name: name.to_string(),
                doc: String::new(),
                inputs: vec![SpecParam {
                    name: "value".to_string(),
                    doc: String::new(),
                    ty,
                }],
                outputs: Vec::new(),
            }],
            ..empty_spec()
        }
    }

    #[test]
    fn duplicate_names_are_reported_with_kind_name_and_locations() {
        let spec = ContractSpec {
            functions: vec![
                SpecFunction {
                    name: "shared".to_string(),
                    doc: String::new(),
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                },
                SpecFunction {
                    name: "shared".to_string(),
                    doc: String::new(),
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                },
            ],
            structs: vec![SpecStruct {
                name: "Type".to_string(),
                doc: String::new(),
                fields: Vec::new(),
            }],
            enums: vec![SpecEnum {
                name: "Type".to_string(),
                doc: String::new(),
                cases: Vec::new(),
            }],
            events: vec![
                SpecEvent {
                    name: "shared".to_string(),
                    doc: String::new(),
                    prefix_topics: Vec::new(),
                    params: Vec::new(),
                    data_format: "single_value".to_string(),
                },
                SpecEvent {
                    name: "shared".to_string(),
                    doc: String::new(),
                    prefix_topics: Vec::new(),
                    params: Vec::new(),
                    data_format: "single_value".to_string(),
                },
            ],
            ..empty_spec()
        };
        let errors = duplicate_entity_names(&spec);
        assert_eq!(errors.len(), 3);
        assert_eq!(
            errors[0].to_string(),
            "duplicate function name `shared` at functions[0] and functions[1]"
        );
        assert_eq!(
            errors[1].to_string(),
            "duplicate type name `Type` at structs[0] and enums[0]"
        );
        assert_eq!(
            errors[2].to_string(),
            "duplicate event name `shared` at events[0] and events[1]"
        );
        assert_eq!(errors[1].type_name(), "Type");
        assert_eq!(errors[1].path(), "structs[0] and enums[0]");
    }

    #[test]
    fn function_type_and_event_namespaces_may_share_a_name() {
        let spec = ContractSpec {
            functions: vec![SpecFunction {
                name: "Shared".to_string(),
                doc: String::new(),
                inputs: Vec::new(),
                outputs: Vec::new(),
            }],
            structs: vec![SpecStruct {
                name: "Shared".to_string(),
                doc: String::new(),
                fields: Vec::new(),
            }],
            events: vec![SpecEvent {
                name: "Shared".to_string(),
                doc: String::new(),
                prefix_topics: Vec::new(),
                params: Vec::new(),
                data_format: "single_value".to_string(),
            }],
            ..empty_spec()
        };
        assert!(duplicate_entity_names(&spec).is_empty());
        assert!(validate_unique_entity_names(&spec).is_ok());
    }

    #[test]
    fn missing_reference_reports_name_and_path() {
        let spec = function_with_input("transfer", udt("Missing"));
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "Missing");
        assert_eq!(error.path(), "function `transfer` parameter `value`");
        let message = error.to_string();
        assert!(message.contains("Missing"), "{message}");
        assert!(
            message.contains("function `transfer` parameter `value`"),
            "{message}"
        );
    }

    #[test]
    fn reports_the_first_unresolved_reference() {
        let spec = ContractSpec {
            functions: vec![
                SpecFunction {
                    name: "first".to_string(),
                    doc: String::new(),
                    inputs: vec![SpecParam {
                        name: "a".to_string(),
                        doc: String::new(),
                        ty: udt("FirstMissing"),
                    }],
                    outputs: Vec::new(),
                },
                SpecFunction {
                    name: "second".to_string(),
                    doc: String::new(),
                    inputs: vec![SpecParam {
                        name: "b".to_string(),
                        doc: String::new(),
                        ty: udt("SecondMissing"),
                    }],
                    outputs: Vec::new(),
                },
            ],
            ..empty_spec()
        };
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "FirstMissing");
    }

    #[test]
    fn nested_generic_containers_report_full_path() {
        let nested = SpecType::Option(Box::new(SpecType::Result {
            ok: Box::new(SpecType::Vec(Box::new(SpecType::Map {
                key: Box::new(SpecType::Tuple(vec![
                    SpecType::U32,
                    SpecType::Udt {
                        name: "Missing".to_string(),
                    },
                ])),
                value: Box::new(SpecType::Bool),
            }))),
            error: Box::new(SpecType::Error),
        }));
        let spec = function_with_input("search", nested);
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "Missing");
        assert_eq!(
            error.path(),
            "function `search` parameter `value` (option.result.ok.vec.map.key.tuple[1])"
        );
    }

    #[test]
    fn forward_references_validate_successfully() {
        let spec = ContractSpec {
            functions: vec![SpecFunction {
                name: "store".to_string(),
                doc: String::new(),
                inputs: vec![SpecParam {
                    name: "config".to_string(),
                    doc: String::new(),
                    ty: udt("Config"),
                }],
                outputs: vec![udt("Later")],
            }],
            structs: vec![
                SpecStruct {
                    name: "Config".to_string(),
                    doc: String::new(),
                    fields: vec![SpecField {
                        name: "later".to_string(),
                        doc: String::new(),
                        ty: udt("Later"),
                    }],
                },
                SpecStruct {
                    name: "Later".to_string(),
                    doc: String::new(),
                    fields: vec![SpecField {
                        name: "value".to_string(),
                        doc: String::new(),
                        ty: SpecType::U32,
                    }],
                },
            ],
            events: vec![SpecEvent {
                name: "stored".to_string(),
                doc: String::new(),
                prefix_topics: vec!["stored".to_string()],
                params: vec![SpecEventParam {
                    name: "config".to_string(),
                    ty: udt("Config"),
                    location: "data".to_string(),
                }],
                data_format: "single_value".to_string(),
            }],
            ..empty_spec()
        };
        assert_eq!(validate_udt_references(&spec), Ok(()));
    }

    #[test]
    fn recursive_and_cyclic_types_validate_without_infinite_recursion() {
        let spec = ContractSpec {
            structs: vec![
                SpecStruct {
                    name: "Node".to_string(),
                    doc: String::new(),
                    fields: vec![SpecField {
                        name: "next".to_string(),
                        doc: String::new(),
                        ty: SpecType::Option(Box::new(udt("Node"))),
                    }],
                },
                SpecStruct {
                    name: "A".to_string(),
                    doc: String::new(),
                    fields: vec![SpecField {
                        name: "b".to_string(),
                        doc: String::new(),
                        ty: udt("B"),
                    }],
                },
                SpecStruct {
                    name: "B".to_string(),
                    doc: String::new(),
                    fields: vec![SpecField {
                        name: "a".to_string(),
                        doc: String::new(),
                        ty: SpecType::Vec(Box::new(udt("A"))),
                    }],
                },
            ],
            unions: vec![SpecUnion {
                name: "Tree".to_string(),
                doc: String::new(),
                cases: vec![SpecUnionCase {
                    name: "Branch".to_string(),
                    doc: String::new(),
                    types: vec![udt("Tree"), udt("Node")],
                }],
            }],
            enums: vec![SpecEnum {
                name: "Status".to_string(),
                doc: String::new(),
                cases: vec![SpecEnumCase {
                    name: "Active".to_string(),
                    doc: String::new(),
                    value: 0,
                }],
            }],
            error_enums: vec![SpecErrorEnum {
                name: "Failure".to_string(),
                doc: String::new(),
                cases: Vec::new(),
            }],
            ..empty_spec()
        };
        assert_eq!(validate_udt_references(&spec), Ok(()));
    }

    #[test]
    fn walks_every_entity_kind_for_missing_types() {
        let mut spec = function_with_input("f", SpecType::U32);
        spec.functions[0].outputs = vec![udt("MissingOutput")];
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "MissingOutput");
        assert!(error.path().contains("function `f` output"));

        let spec = ContractSpec {
            structs: vec![SpecStruct {
                name: "S".to_string(),
                doc: String::new(),
                fields: vec![SpecField {
                    name: "field".to_string(),
                    doc: String::new(),
                    ty: udt("MissingField"),
                }],
            }],
            ..empty_spec()
        };
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "MissingField");
        assert_eq!(error.path(), "struct `S` field `field`");

        let spec = ContractSpec {
            unions: vec![SpecUnion {
                name: "U".to_string(),
                doc: String::new(),
                cases: vec![SpecUnionCase {
                    name: "Case".to_string(),
                    doc: String::new(),
                    types: vec![udt("MissingCase")],
                }],
            }],
            ..empty_spec()
        };
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "MissingCase");
        assert!(error.path().contains("union `U` case `Case`"));

        let spec = ContractSpec {
            events: vec![SpecEvent {
                name: "E".to_string(),
                doc: String::new(),
                prefix_topics: vec!["E".to_string()],
                params: vec![SpecEventParam {
                    name: "param".to_string(),
                    ty: udt("MissingEvent"),
                    location: "data".to_string(),
                }],
                data_format: "single_value".to_string(),
            }],
            ..empty_spec()
        };
        let error = validate_udt_references(&spec).unwrap_err();
        assert_eq!(error.type_name(), "MissingEvent");
        assert_eq!(error.path(), "event `E` parameter `param`");
    }
}
