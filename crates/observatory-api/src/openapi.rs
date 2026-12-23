//! OpenAPI document generation and synchronization checks.
//!
//! The document is generated from the single source of truth for routes
//! ([`crate::api::ROUTES`]) so it cannot drift from the implementation. A test
//! asserts the two stay in sync.

use std::fmt;

use serde_json::{json, Value};

use crate::api::{API_PREFIX, ERRORS_PATH, METRICS_PATH, ROUTES};
use crate::pagination::{DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE};

/// The OpenAPI version implemented by this document.
pub const OPENAPI_VERSION: &str = "3.0.3";

/// The paginated list endpoints: their GET operations accept `limit` and
/// `cursor` query parameters and return a `Page` payload.
const PAGINATED_PATHS: [&str; 4] = [
    "/api/v1/jobs",
    "/api/v1/keys",
    "/api/v1/webhooks",
    "/api/v1/audit/events",
];

/// Build the OpenAPI document for the v1 API.
#[must_use]
pub fn document() -> Value {
    let mut paths = serde_json::Map::new();
    for (method, path) in ROUTES {
        let operation = operation_for(method, path);
        let entry = paths
            .entry((*path).to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Value::Object(map) = entry {
            map.insert(method.to_ascii_lowercase(), operation);
        }
    }

    json!({
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "Stellar Contract Observatory API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Contract intelligence, inspection, compatibility, and verification for Stellar/Soroban contracts."
        },
        "servers": [{ "url": "/", "description": "Same-origin" }],
        "components": {
            "securitySchemes": {
                "ApiKey": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key"
                },
                "Bearer": {
                    "type": "http",
                    "scheme": "bearer"
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["schema_version", "kind", "code", "message"],
                    "properties": {
                        "schema_version": { "type": "string" },
                        "kind": { "type": "string", "enum": ["error"] },
                        "tool": { "type": "string" },
                        "version": { "type": "string" },
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    }
                },
                "Report": {
                    "type": "object",
                    "required": ["schema_version", "kind", "tool", "version", "data"],
                    "properties": {
                        "schema_version": { "type": "string" },
                        "kind": { "type": "string" },
                        "tool": { "type": "string" },
                        "version": { "type": "string" },
                        "data": { "type": "object" }
                    }
                },
                "Page": {
                    "type": "object",
                    "required": ["items", "count", "has_more", "next_cursor"],
                    "properties": {
                        "items": { "type": "array" },
                        "count": { "type": "integer", "minimum": 0 },
                        "has_more": { "type": "boolean" },
                        "next_cursor": { "type": ["string", "null"] }
                    }
                },
                "Principal": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key_id", "label", "role", "scopes", "granted_permissions"],
                    "properties": {
                        "key_id": { "type": "string" },
                        "label": { "type": ["string", "null"] },
                        "role": {
                            "type": "string",
                            "enum": ["viewer", "developer", "maintainer", "admin"]
                        },
                        "scopes": {
                            "type": ["array", "null"],
                            "items": {
                                "type": "string",
                                "enum": [
                                    "read_health",
                                    "read_version",
                                    "run_analysis",
                                    "manage_webhooks",
                                    "manage_keys"
                                ]
                            }
                        },
                        "granted_permissions": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": [
                                    "read_health",
                                    "read_version",
                                    "run_analysis",
                                    "manage_webhooks",
                                    "manage_keys"
                                ]
                            }
                        }
                    }
                },
                "InspectRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["wasm_base64"],
                    "properties": {
                        "wasm_base64": { "type": "string" },
                        "security": { "type": "boolean", "default": false }
                    }
                },
                "WasmRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["wasm_base64"],
                    "properties": { "wasm_base64": { "type": "string" } }
                },
                "DiffRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["old_wasm_base64", "new_wasm_base64"],
                    "properties": {
                        "old_wasm_base64": { "type": "string" },
                        "new_wasm_base64": { "type": "string" }
                    }
                },
                "CompatibilityRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["old_wasm_base64", "new_wasm_base64"],
                    "properties": {
                        "old_wasm_base64": { "type": "string" },
                        "new_wasm_base64": { "type": "string" },
                        "policy": {
                            "type": "string",
                            "enum": ["strict", "lenient", "additive"],
                            "default": "strict"
                        }
                    }
                },
                "EventsRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["fixture"],
                    "properties": {
                        "fixture": {
                            "oneOf": [{ "type": "array" }, { "type": "object" }, { "type": "string" }]
                        },
                        "contract": { "type": ["string", "null"] },
                        "topic": { "type": ["string", "null"] },
                        "type": { "type": ["string", "null"] },
                        "exclude_diagnostic": { "type": "boolean", "default": false },
                        "limit": {
                            "type": ["integer", "null"],
                            "minimum": 1,
                            "maximum": 1000
                        }
                    }
                },
                "VerifyRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["wasm_base64", "contract_id", "network", "endpoint"],
                    "properties": {
                        "wasm_base64": { "type": "string" },
                        "contract_id": { "type": "string" },
                        "network": {
                            "type": "string",
                            "enum": ["public", "mainnet", "testnet", "futurenet"]
                        },
                        "endpoint": { "type": "string" },
                        "rpc_fixture": {
                            "type": ["object", "null"],
                            "description": "Offline RPC fixture (MockTransport JSON shape). Required in this build; no live requests are made."
                        }
                    }
                },
                "CreateJobRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind"],
                    "properties": {
                        "kind": { "type": "string", "maxLength": 64 },
                        "idempotency_key": { "type": ["string", "null"] },
                        "max_attempts": {
                            "type": ["integer", "null"],
                            "minimum": 1,
                            "maximum": 10
                        }
                    }
                },
                "CancelJobRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id"],
                    "properties": { "id": { "type": "string" } }
                },
                "CreateKeyRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["role", "label"],
                    "properties": {
                        "role": {
                            "type": "string",
                            "enum": ["viewer", "developer", "maintainer", "admin"]
                        },
                        "label": { "type": "string", "minLength": 1 },
                        "expires_at": {
                            "type": ["integer", "null"],
                            "minimum": 1,
                            "description": "Optional expiry timestamp in epoch seconds; must be in the future."
                        },
                        "scopes": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": [
                                    "read_health",
                                    "read_version",
                                    "run_analysis",
                                    "manage_webhooks",
                                    "manage_keys"
                                ]
                            }
                        }
                    }
                },
                "RotateKeyRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": [],
                    "properties": {
                        "grace_secs": {
                            "type": ["integer", "null"],
                            "minimum": 0,
                            "description": "Seconds the old key remains valid after rotation; absent or zero revokes it immediately."
                        }
                    }
                },
                "CreateWebhookRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["url", "events"],
                    "properties": {
                        "url": { "type": "string" },
                        "events": {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string" }
                        }
                    }
                },
                "UpdateWebhookRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "url": { "type": ["string", "null"] },
                        "events": {
                            "type": ["array", "null"],
                            "minItems": 1,
                            "items": { "type": "string" }
                        },
                        "active": { "type": ["boolean", "null"] }
                    }
                }
            },
            "responses": {
                "Unauthorized": { "$ref": "#/components/responses/ErrorResponse" },
                "Forbidden": { "$ref": "#/components/responses/ErrorResponse" },
                "TooManyRequests": { "$ref": "#/components/responses/ErrorResponse" }
            }
        },
        "paths": Value::Object(paths)
    })
}

/// Whether the API path is public (no authentication required).
#[must_use]
pub fn is_public(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/health" | "/api/v1/readiness" | "/api/v1/version" | METRICS_PATH | ERRORS_PATH
    )
}

fn operation_for(method: &str, path: &str) -> Value {
    let public = is_public(path);
    let mut operation = json!({
        "operationId": operation_id(method, path),
        "summary": summary_for(path),
        "responses": {
            "200": {
                "description": "Success",
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Report" } } }
            },
            "400": { "description": "Bad request", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Error" } } } },
            "429": { "description": "Rate limited", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Error" } } } }
        }
    });
    if !public {
        operation["security"] = json!([{ "ApiKey": [] }, { "Bearer": [] }]);
    }
    if path == "/api/v1/me" {
        operation["description"] = json!(
            "Metadata for the authenticated API key, including its role, optional scopes, \
             and effective granted permissions. Never returns hashes or key material."
        );
        operation["responses"]["200"]["content"]["application/json"]["schema"] =
            json!({ "$ref": "#/components/schemas/Principal" });
    }
    if path == METRICS_PATH {
        operation["description"] = json!(
            "Aggregate request counters grouped by normalized route and status. \
             Returns Prometheus text exposition by default and the same counters \
             as JSON with `?format=json`; no secrets or resource identifiers are exposed."
        );
        operation["parameters"] = json!([{
            "name": "format",
            "in": "query",
            "required": false,
            "description": "Response format; defaults to Prometheus text exposition.",
            "schema": { "type": "string", "enum": ["prometheus", "json"], "default": "prometheus" }
        }]);
        operation["responses"]["200"]["content"] = json!({
            "text/plain": { "schema": { "type": "string" } },
            "application/json": { "schema": { "$ref": "#/components/schemas/Report" } }
        });
    }
    if path.contains("{id}") {
        operation["parameters"] = json!([{
            "name": "id",
            "in": "path",
            "required": true,
            "schema": { "type": "string" }
        }]);
    }
    if method == "GET" && PAGINATED_PATHS.contains(&path) {
        operation["parameters"] = json!([
            {
                "name": "limit",
                "in": "query",
                "required": false,
                "description":
                    "Maximum number of items to return (1..=1000); defaults to 100.",
                "schema": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_PAGE_SIZE,
                    "default": DEFAULT_PAGE_SIZE
                }
            },
            {
                "name": "cursor",
                "in": "query",
                "required": false,
                "description":
                    "Opaque cursor from a previous page's `next_cursor`; omit for the first page.",
                "schema": { "type": "string" }
            }
        ]);
        operation["responses"]["200"]["content"]["application/json"]["schema"] =
            json!({ "$ref": "#/components/schemas/Page" });
    }
    if method == "POST" || method == "PATCH" {
        let schema = match request_schema_for(path) {
            Some(name) => json!({ "$ref": format!("#/components/schemas/{name}") }),
            None => json!({ "type": "object", "additionalProperties": true }),
        };
        operation["requestBody"] = json!({
            "required": true,
            "content": { "application/json": { "schema": schema } }
        });
    }
    operation
}

fn request_schema_for(path: &str) -> Option<&'static str> {
    match path {
        "/api/v1/contracts/inspect" => Some("InspectRequest"),
        "/api/v1/contracts/spec" => Some("WasmRequest"),
        "/api/v1/contracts/fingerprint" => Some("WasmRequest"),
        "/api/v1/contracts/security" => Some("WasmRequest"),
        "/api/v1/contracts/diff" => Some("DiffRequest"),
        "/api/v1/contracts/compatibility" => Some("CompatibilityRequest"),
        "/api/v1/contracts/events" => Some("EventsRequest"),
        "/api/v1/contracts/verify" => Some("VerifyRequest"),
        "/api/v1/jobs" => Some("CreateJobRequest"),
        "/api/v1/jobs/cancel" => Some("CancelJobRequest"),
        "/api/v1/keys" => Some("CreateKeyRequest"),
        "/api/v1/keys/{id}/rotate" => Some("RotateKeyRequest"),
        "/api/v1/webhooks" => Some("CreateWebhookRequest"),
        "/api/v1/webhooks/{id}" => Some("UpdateWebhookRequest"),
        _ => None,
    }
}

fn operation_id(method: &str, path: &str) -> String {
    let suffix: String = path
        .trim_start_matches("/api/v1/")
        .split('/')
        .map(|segment| {
            let segment = segment.trim_matches(|c| c == '{' || c == '}');
            let mut chars = segment.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect();
    format!("{}{}", method.to_ascii_lowercase(), suffix)
}

fn summary_for(path: &str) -> &'static str {
    match path {
        "/api/v1/health" => "Liveness probe",
        "/api/v1/readiness" => "Readiness probe",
        "/api/v1/version" => "Version information",
        "/api/v1/me" => "Current authenticated principal",
        METRICS_PATH => "Aggregate request metrics",
        ERRORS_PATH => "Machine-readable error catalog",
        "/api/v1/contracts/inspect" => "Inspect a WASM artifact",
        "/api/v1/contracts/spec" => "Read the contract specification",
        "/api/v1/contracts/diff" => "Diff two interfaces",
        "/api/v1/contracts/compatibility" => "Assess interface compatibility",
        "/api/v1/contracts/fingerprint" => "Compute fingerprints",
        "/api/v1/contracts/security" => "Run security heuristics",
        "/api/v1/contracts/events" => "Query contract events from a fixture",
        "/api/v1/contracts/verify" => "Verify a local artifact against a deployment",
        "/api/v1/jobs" => "List, create, or read background jobs",
        "/api/v1/jobs/cancel" => "Cancel a queued or running job",
        "/api/v1/audit/events" => "Read the structured audit log",
        "/api/v1/keys" => "Create or list API keys",
        "/api/v1/keys/{id}" => "Revoke an API key",
        "/api/v1/keys/{id}/rotate" => "Rotate an API key",
        "/api/v1/webhooks" => "List or create webhook subscriptions",
        "/api/v1/webhooks/{id}" => "Read, update, or delete a webhook subscription",
        _ => "Operation",
    }
}

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Normalize a route or OpenAPI path for comparison.
///
/// Ensures a leading slash, applies the canonical `/api/v1` prefix, strips a
/// trailing slash, and canonicalizes path parameter placeholders (`{id}`,
/// `:id`, and `<id>` all become `{id}`).
#[must_use]
pub fn normalize_api_path(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let canonical =
        if with_leading == API_PREFIX || with_leading.starts_with(&format!("{API_PREFIX}/")) {
            with_leading
        } else if with_leading == "/" {
            API_PREFIX.to_string()
        } else {
            format!("{API_PREFIX}{with_leading}")
        };
    canonical
        .split('/')
        .map(normalize_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_segment(segment: &str) -> String {
    if let Some(name) = segment
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
    {
        return format!("{{{}}}", name.trim());
    }
    if let Some(name) = segment.strip_prefix(':') {
        if !name.is_empty() {
            return format!("{{{name}}}");
        }
    }
    if let Some(name) = segment
        .strip_prefix('<')
        .and_then(|inner| inner.strip_suffix('>'))
    {
        if !name.is_empty() {
            return format!("{{{name}}}");
        }
    }
    segment.to_string()
}

/// Extract path parameter names from a route or OpenAPI path template, in order.
#[must_use]
pub fn path_param_names(path: &str) -> Vec<String> {
    normalize_api_path(path)
        .split('/')
        .filter_map(|segment| {
            let name = segment.strip_prefix('{')?.strip_suffix('}')?;
            (!name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

/// The path shape with parameter names erased, used to detect renamed params.
fn path_shape(path: &str) -> String {
    normalize_api_path(path)
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn format_param_list(params: &[String]) -> String {
    params
        .iter()
        .map(|name| format!("{{{name}}}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Concrete drift entries found between a route table and an OpenAPI document.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OpenApiDrift {
    issues: Vec<String>,
}

impl OpenApiDrift {
    /// Whether the route table and document agree.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    /// The human-readable drift entries.
    #[must_use]
    pub fn issues(&self) -> &[String] {
        &self.issues
    }
}

impl fmt::Display for OpenApiDrift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, issue) in self.issues.iter().enumerate() {
            if index > 0 {
                writeln!(f)?;
            }
            write!(f, "- {issue}")?;
        }
        Ok(())
    }
}

struct DocumentedOperation {
    method: String,
    raw_path: String,
    normalized: String,
    template_params: Vec<String>,
    matched: bool,
}

fn declared_path_params(parameters: Option<&Value>) -> Vec<String> {
    parameters
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|parameter| {
                    let object = parameter.as_object()?;
                    if object.get("in").and_then(Value::as_str) != Some("path") {
                        return None;
                    }
                    object
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Compare a route table against an OpenAPI document, returning concrete drift.
///
/// Paths are normalized with [`normalize_api_path`], and path parameter names
/// are compared both between route/document templates and against each
/// operation's `in: path` parameter declarations.
#[must_use]
pub fn openapi_drift(routes: &[(&str, &str)], document: &Value) -> OpenApiDrift {
    let mut issues = Vec::new();
    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return OpenApiDrift {
            issues: vec!["OpenAPI document is missing its `paths` object".to_string()],
        };
    };

    let mut documented: Vec<DocumentedOperation> = Vec::new();
    for (raw_path, item) in paths {
        let Some(item_map) = item.as_object() else {
            issues.push(format!("OpenAPI path item `{raw_path}` is not an object"));
            continue;
        };
        let path_level_params = declared_path_params(item_map.get("parameters"));
        let normalized = normalize_api_path(raw_path);
        let template_params = path_param_names(raw_path);
        for method in HTTP_METHODS {
            let Some(operation) = item_map.get(method) else {
                continue;
            };
            let mut declared = path_level_params.clone();
            if let Some(operation_map) = operation.as_object() {
                declared.extend(declared_path_params(operation_map.get("parameters")));
            }
            let method_upper = method.to_ascii_uppercase();
            for name in &template_params {
                if !declared.contains(name) {
                    issues.push(format!(
                        "OpenAPI operation {method_upper} {raw_path} declares path template parameter {{{name}}} but has no matching `in: path` parameter"
                    ));
                }
            }
            for name in &declared {
                if !template_params.contains(name) {
                    issues.push(format!(
                        "OpenAPI operation {method_upper} {raw_path} declares path parameter `{name}` that is not present in the path template"
                    ));
                }
            }
            documented.push(DocumentedOperation {
                method: method_upper,
                raw_path: raw_path.clone(),
                normalized: normalized.clone(),
                template_params: template_params.clone(),
                matched: false,
            });
        }
    }

    for (method, raw_path) in routes {
        let method_upper = method.to_ascii_uppercase();
        let normalized = normalize_api_path(raw_path);
        let expected_params = path_param_names(raw_path);
        let shape = path_shape(raw_path);

        if let Some(operation) = documented
            .iter_mut()
            .find(|op| !op.matched && op.method == method_upper && op.normalized == normalized)
        {
            operation.matched = true;
            continue;
        }

        if documented.iter().any(|op| op.normalized == normalized) {
            let methods = documented
                .iter()
                .filter(|op| op.normalized == normalized)
                .map(|op| op.method.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            issues.push(format!(
                "missing OpenAPI operation for route {method_upper} {raw_path} (normalized {normalized}); documented method(s) for this path: {methods}"
            ));
            continue;
        }

        if let Some(operation) = documented.iter_mut().find(|op| {
            !op.matched && op.method == method_upper && path_shape(&op.normalized) == shape
        }) {
            operation.matched = true;
            issues.push(format!(
                "path parameter name mismatch for {method_upper}: route {raw_path} has template parameter(s) [{}], documented path {} has [{}]",
                format_param_list(&expected_params),
                operation.raw_path,
                format_param_list(&operation.template_params),
            ));
            continue;
        }

        issues.push(format!(
            "missing OpenAPI operation for route {method_upper} {raw_path} (normalized {normalized})"
        ));
    }

    for operation in documented.iter().filter(|op| !op.matched) {
        issues.push(format!(
            "extra OpenAPI operation documented but absent from ROUTES: {} {}",
            operation.method, operation.normalized
        ));
    }

    OpenApiDrift { issues }
}

/// Assert that a route table and OpenAPI document have no drift.
///
/// # Panics
///
/// Panics with every concrete drift entry when the route table and document
/// disagree.
pub fn assert_openapi_matches_routes(routes: &[(&str, &str)], document: &Value) {
    let drift = openapi_drift(routes, document);
    assert!(
        drift.is_empty(),
        "OpenAPI drift detected between ROUTES and the generated document:\n{drift}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_is_documented_and_vice_versa() {
        let document = document();
        assert_openapi_matches_routes(ROUTES, &document);
    }

    #[test]
    fn analysis_routes_require_security() {
        let document = document();
        let inspect = &document["paths"]["/api/v1/contracts/inspect"]["post"];
        assert!(inspect.get("security").is_some());
        let health = &document["paths"]["/api/v1/health"]["get"];
        assert!(health.get("security").is_none());
    }

    #[test]
    fn post_routes_publish_concrete_request_schemas() {
        let document = document();
        for (method, path) in ROUTES {
            if *method != "POST" {
                continue;
            }
            let schema = &document["paths"][*path]["post"]["requestBody"]["content"]
                ["application/json"]["schema"];
            let reference = schema["$ref"]
                .as_str()
                .unwrap_or_else(|| panic!("{path} has no concrete request schema: {schema}"));
            let name = reference
                .strip_prefix("#/components/schemas/")
                .expect("request schema reference");
            let component = &document["components"]["schemas"][name];
            assert_eq!(
                component["additionalProperties"],
                json!(false),
                "{name} must be closed to unknown fields"
            );
            assert!(
                component["required"].is_array(),
                "{name} must declare a required field list"
            );
        }
    }

    #[test]
    fn request_schemas_require_their_inputs() {
        let document = document();
        let inspect = &document["components"]["schemas"]["InspectRequest"];
        let required: Vec<&str> = inspect["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(required, vec!["wasm_base64"]);
        let compatibility = &document["components"]["schemas"]["CompatibilityRequest"];
        assert_eq!(
            compatibility["properties"]["policy"]["enum"],
            json!(["strict", "lenient", "additive"])
        );
    }

    #[test]
    fn me_endpoint_is_authenticated_and_returns_principal_schema() {
        let document = document();
        let me = &document["paths"]["/api/v1/me"]["get"];
        assert!(me.get("security").is_some());
        let schema = &me["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["$ref"], json!("#/components/schemas/Principal"));
        let component = &document["components"]["schemas"]["Principal"];
        assert_eq!(component["additionalProperties"], json!(false));
        for field in ["key_id", "role", "scopes", "granted_permissions"] {
            assert!(component["properties"].get(field).is_some());
        }
        assert!(component["properties"].get("hash").is_none());
        assert!(component["properties"].get("plaintext").is_none());
    }

    #[test]
    fn metrics_endpoint_is_public_and_offers_both_formats() {
        let document = document();
        let metrics = &document["paths"][METRICS_PATH]["get"];
        assert!(metrics.get("security").is_none());
        let content = &metrics["responses"]["200"]["content"];
        assert!(content.get("text/plain").is_some());
        assert!(content.get("application/json").is_some());
    }
}
