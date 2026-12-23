//! Compatibility policy documents.
//!
//! A policy document spells out the rules that the `strict`, `lenient`, and
//! `additive` presets encode. It uses the same file formats and strict validation as the
//! project configuration: unknown fields are rejected so a typo cannot silently
//! relax a rule.

use std::path::Path;

use observatory_compat::CompatibilityPolicy;
use observatory_core::{ObservatoryError, Result};

use crate::ConfigFormat;

/// Parse a compatibility policy document from text.
pub fn parse_policy(input: &str, format: ConfigFormat) -> Result<CompatibilityPolicy> {
    let parsed = match format {
        ConfigFormat::Yaml => serde_yaml_ng::from_str(input).map_err(|error| error.to_string()),
        ConfigFormat::Toml => toml::from_str(input).map_err(|error| error.to_string()),
        ConfigFormat::Json => serde_json::from_str(input).map_err(|error| error.to_string()),
    };
    parsed.map_err(|error| {
        ObservatoryError::invalid(format!("invalid compatibility policy: {error}"))
    })
}

/// Load a compatibility policy document, inferring the format from the path.
pub fn load_policy(path: &Path) -> Result<CompatibilityPolicy> {
    let format = ConfigFormat::from_path(path)?;
    let text = std::fs::read_to_string(path).map_err(|error| {
        ObservatoryError::invalid(format!("cannot read `{}`: {error}", path.display()))
    })?;
    parse_policy(&text, format)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRICT_YAML: &str = "\
function_removal_is_breaking: true
signature_change_is_breaking: true
type_removal_is_breaking: true
type_change_is_breaking: true
event_removal_is_breaking: true
event_change_is_breaking: true
";

    const LENIENT_YAML: &str = "\
function_removal_is_breaking: false
signature_change_is_breaking: false
type_removal_is_breaking: false
type_change_is_breaking: false
event_removal_is_breaking: false
event_change_is_breaking: false
";

    #[test]
    fn parses_a_valid_policy() {
        let policy = parse_policy(STRICT_YAML, ConfigFormat::Yaml).unwrap();
        assert!(policy.is_breaking(observatory_compat::ChangeKind::FunctionRemoved));
        assert!(policy.is_breaking(observatory_compat::ChangeKind::EventChanged));
    }

    #[test]
    fn parses_canonical_rules_map_document() {
        let yaml = "\
rules:
  function_added: breaking
  function_removed: breaking
  function_changed: note
  function_renamed: note
  type_added: note
  type_removed: note
  type_renamed: note
  type_changed: note
  enum_case_added: note
  enum_case_value_changed: note
  union_case_added: note
  event_added: note
  event_removed: note
  event_renamed: note
  event_changed: note
";
        let policy = parse_policy(yaml, ConfigFormat::Yaml).unwrap();
        assert!(policy.is_breaking(observatory_compat::ChangeKind::FunctionAdded));
        assert!(!policy.is_breaking(observatory_compat::ChangeKind::FunctionChanged));
        assert!(!policy.is_breaking(observatory_compat::ChangeKind::EnumCaseValueChanged));
    }

    #[test]
    fn rejects_unknown_and_missing_rule_kinds() {
        let unknown = "rules:\n  not_a_kind: breaking\n";
        let error = parse_policy(unknown, ConfigFormat::Yaml).unwrap_err();
        assert!(error.to_string().contains("not_a_kind"), "{error}");

        let missing = "rules:\n  function_removed: breaking\n";
        let error = parse_policy(missing, ConfigFormat::Yaml).unwrap_err();
        assert!(error.to_string().contains("function_added"), "{error}");
    }

    #[test]
    fn rejects_unknown_fields_by_name() {
        let input = format!("{STRICT_YAML}event_addition_is_breaking: true\n");
        let error = parse_policy(&input, ConfigFormat::Yaml).unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        let message = error.to_string();
        assert!(message.contains("event_addition_is_breaking"), "{message}");
        assert!(message.contains("unknown field"), "{message}");
    }

    #[test]
    fn rejects_invalid_values_by_field() {
        let input = STRICT_YAML.replace(
            "function_removal_is_breaking: true",
            "function_removal_is_breaking: sometimes",
        );
        let error = parse_policy(&input, ConfigFormat::Yaml).unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        let message = error.to_string();
        assert!(
            message.contains("function_removal_is_breaking"),
            "{message}"
        );
        assert!(message.contains("boolean"), "{message}");
    }

    #[test]
    fn presets_are_expressible_as_documents() {
        assert_eq!(
            parse_policy(STRICT_YAML, ConfigFormat::Yaml).unwrap(),
            CompatibilityPolicy::strict()
        );
        assert_eq!(
            parse_policy(LENIENT_YAML, ConfigFormat::Yaml).unwrap(),
            CompatibilityPolicy::lenient().with_action(
                observatory_compat::ChangeKind::EnumCaseValueChanged,
                observatory_compat::ChangeAction::Note,
            )
        );
        let json = r#"{
                "function_removal_is_breaking": false,
                "signature_change_is_breaking": false,
                "type_removal_is_breaking": false,
                "type_change_is_breaking": false,
                "event_removal_is_breaking": false,
                "event_change_is_breaking": false
            }"#;
        assert_eq!(
            parse_policy(json, ConfigFormat::Json).unwrap(),
            CompatibilityPolicy::lenient().with_action(
                observatory_compat::ChangeKind::EnumCaseValueChanged,
                observatory_compat::ChangeAction::Note,
            )
        );
    }
}
