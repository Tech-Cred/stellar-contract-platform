//! Typed, blocking Rust client for the Stellar Contract Observatory REST API.
//!
//! The client reuses the published report and model types from the engine
//! crates, so callers get the same strongly typed results as the CLI. It
//! depends on the HTTP contract only, never on the server implementation.
//!
//! ```no_run
//! use observatory_client::Client;
//!
//! # fn main() -> Result<(), observatory_client::ClientError> {
//! let client = Client::builder("http://127.0.0.1:8080")
//!     .api_key("sco_...")
//!     .build()?;
//! let wasm = std::fs::read("contract.wasm").expect("read artifact");
//! let report = client.inspect(&wasm, false)?;
//! println!("{}", report.wasm.artifact_sha256);
//! # Ok(())
//! # }
//! ```
//!
//! Requests are bounded: artifacts larger than the engine limit are rejected
//! before encoding, and response bodies are capped. Redirects are not followed.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use observatory_audit::AuditReport;
use observatory_compat::CompatibilityAssessment;
use observatory_core::limits::MAX_WASM_BYTES;
use observatory_diff::InterfaceDiff;
use observatory_interface::ContractInterface;
use observatory_output::Report;
use observatory_spec::{ContractSpec, SpecReport};
use observatory_wasm::{FingerprintAlgorithm, WasmReport, FINGERPRINT_VERSION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum response body size (8 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum number of attempts for a retried request.
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u32 = 3;

/// Default delay before the first retry.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(200);

/// Default cap on the delay between retries.
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(2);

/// Statuses retried by default: request timeout, rate limit, and server errors.
pub const DEFAULT_RETRYABLE_STATUSES: &[u16] = &[408, 429, 500, 502, 503, 504];

/// A blocking clock, injectable so retry tests never wait.
pub trait RetryClock: Send + Sync {
    /// Sleep for `duration`.
    fn sleep(&self, duration: Duration);
}

/// The wall clock used for retry delays outside tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRetryClock;

impl RetryClock for SystemRetryClock {
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[derive(Clone)]
struct ClockHandle(Arc<dyn RetryClock>);

impl std::fmt::Debug for ClockHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RetryClock")
    }
}

/// A bounded retry policy for transient API failures.
///
/// Retries are opt-in: a client built without [`ClientBuilder::retry`] makes
/// exactly one attempt per request. Delays grow exponentially from
/// [`RetryPolicy::base_delay`] and are capped at [`RetryPolicy::max_delay`]. A
/// numeric `Retry-After` header on a retryable response overrides the backoff
/// delay but is also capped at `max_delay`.
///
/// Only idempotent requests (reads and side-effect-free analysis calls) are
/// retried by default. Mutating calls such as key creation, job creation, and
/// webhook changes need [`RetryPolicy::retry_non_idempotent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    max_attempts: u32,
    base_delay: Duration,
    max_delay: Duration,
    retryable_statuses: Vec<u16>,
    retry_non_idempotent: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
            retryable_statuses: DEFAULT_RETRYABLE_STATUSES.to_vec(),
            retry_non_idempotent: false,
        }
    }
}

impl RetryPolicy {
    /// Build a policy, rejecting zero attempts, zero base delay, or a cap
    /// below the base delay.
    pub fn new(
        max_attempts: u32,
        base_delay: Duration,
        max_delay: Duration,
    ) -> Result<Self, ClientError> {
        if max_attempts == 0 {
            return Err(ClientError::Config(
                "retry attempts must be greater than zero".to_string(),
            ));
        }
        if base_delay.is_zero() {
            return Err(ClientError::Config(
                "retry base delay must be greater than zero".to_string(),
            ));
        }
        if max_delay < base_delay {
            return Err(ClientError::Config(
                "retry maximum delay must not be smaller than the base delay".to_string(),
            ));
        }
        Ok(RetryPolicy {
            max_attempts,
            base_delay,
            max_delay,
            ..RetryPolicy::default()
        })
    }

    /// Replace the retryable HTTP statuses.
    ///
    /// Statuses outside 400..=599 are ignored because successful statuses are
    /// never errors. An empty list disables status retries while transport
    /// failures remain retryable.
    #[must_use]
    pub fn retryable_statuses(mut self, statuses: impl IntoIterator<Item = u16>) -> Self {
        self.retryable_statuses = statuses
            .into_iter()
            .filter(|status| (400..=599).contains(status))
            .collect();
        self.retryable_statuses.sort_unstable();
        self.retryable_statuses.dedup();
        self
    }

    /// Allow retrying requests with side effects.
    #[must_use]
    pub fn retry_non_idempotent(mut self, allow: bool) -> Self {
        self.retry_non_idempotent = allow;
        self
    }

    /// The maximum number of attempts, including the first.
    #[must_use]
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// The delay before the first retry.
    #[must_use]
    pub fn base_delay(&self) -> Duration {
        self.base_delay
    }

    /// The delay cap.
    #[must_use]
    pub fn max_delay(&self) -> Duration {
        self.max_delay
    }

    /// The retryable HTTP statuses.
    #[must_use]
    pub fn statuses(&self) -> &[u16] {
        &self.retryable_statuses
    }

    /// Whether mutating requests may be retried.
    #[must_use]
    pub fn retries_non_idempotent(&self) -> bool {
        self.retry_non_idempotent
    }

    /// Whether `status` is retryable under this policy.
    #[must_use]
    pub fn is_retryable_status(&self, status: u16) -> bool {
        self.retryable_statuses.contains(&status)
    }

    /// The delay after failed attempt `attempt` (1-based): `base * 2^(n-1)`,
    /// capped at [`RetryPolicy::max_delay`].
    #[must_use]
    pub fn delay_for(&self, attempt: u32) -> Duration {
        let factor = 1u32 << attempt.saturating_sub(1).min(31);
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }

    /// Whether `error` is transient under this policy.
    #[must_use]
    pub fn retries(&self, error: &ClientError) -> bool {
        match error {
            ClientError::Transport(_) => true,
            ClientError::Api { status, .. } => self.is_retryable_status(*status),
            _ => false,
        }
    }
}

struct AttemptFailure {
    error: ClientError,
    retry_after: Option<Duration>,
}

impl AttemptFailure {
    fn new(error: ClientError, retry_after: Option<Duration>) -> Self {
        AttemptFailure { error, retry_after }
    }
}

/// A typed error returned by the client.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The API returned a non-success status with a stable error code.
    #[error("API returned HTTP {status} ({code}): {message}")]
    Api {
        /// HTTP status.
        status: u16,
        /// Stable API error code.
        code: ApiErrorCode,
        /// Human-readable message.
        message: String,
        /// JSON-RPC failure kind, when the upstream error came from RPC.
        rpc_kind: Option<String>,
        /// Raw JSON-RPC code, when present.
        rpc_code: Option<i64>,
    },
    /// The request exceeded the configured timeout.
    #[error("request timed out")]
    Timeout,
    /// The response exceeded the configured body limit.
    #[error("response exceeded the {0} byte limit")]
    ResponseTooLarge(usize),
    /// The artifact exceeded the engine limit.
    #[error("artifact is {size} bytes, exceeding the {limit} byte limit")]
    RequestTooLarge {
        /// Artifact size.
        size: usize,
        /// Maximum accepted size.
        limit: usize,
    },
    /// The transport failed (DNS, TLS, connection, protocol).
    #[error("transport error: {0}")]
    Transport(String),
    /// The response body was not the expected JSON shape.
    #[error("could not decode response: {0}")]
    Decode(String),
    /// The client configuration is invalid.
    #[error("invalid client configuration: {0}")]
    Config(String),
}

/// Stable API and engine error codes returned by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiErrorCode {
    /// Request validation failed.
    BadRequest,
    /// Missing or invalid API key.
    Unauthorized,
    /// The API key has expired.
    KeyExpired,
    /// The key lacks the required permission.
    Forbidden,
    /// Unknown route.
    NotFound,
    /// Known route with the wrong method.
    MethodNotAllowed,
    /// Non-JSON content type.
    UnsupportedMediaType,
    /// The Accept header does not allow a supported response media type.
    NotAcceptable,
    /// Rate limit exceeded.
    RateLimited,
    /// The origin is not allowed by the CORS policy.
    CorsOriginDenied,
    /// An idempotency key was reused for a different request.
    IdempotencyConflict,
    /// Server-side failure.
    Internal,
    /// Engine: invalid input.
    InvalidInput,
    /// Engine: decode failure.
    Decode,
    /// Engine: malformed WASM.
    Wasm,
    /// Engine: malformed contract specification.
    Spec,
    /// Engine: unsupported feature.
    Unsupported,
    /// Engine: upstream RPC failure.
    Rpc,
    /// Engine: verification failure.
    Verification,
    /// Engine: I/O failure.
    Io,
    /// A code this client version does not know.
    Other(String),
}

impl ApiErrorCode {
    /// Map a wire code to a typed value.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "bad_request" => ApiErrorCode::BadRequest,
            "unauthorized" => ApiErrorCode::Unauthorized,
            "key_expired" => ApiErrorCode::KeyExpired,
            "forbidden" => ApiErrorCode::Forbidden,
            "not_found" => ApiErrorCode::NotFound,
            "method_not_allowed" => ApiErrorCode::MethodNotAllowed,
            "unsupported_media_type" => ApiErrorCode::UnsupportedMediaType,
            "not_acceptable" => ApiErrorCode::NotAcceptable,
            "rate_limited" => ApiErrorCode::RateLimited,
            "cors_origin_denied" => ApiErrorCode::CorsOriginDenied,
            "idempotency_conflict" => ApiErrorCode::IdempotencyConflict,
            "key_expired" => ApiErrorCode::KeyExpired,
            "internal" => ApiErrorCode::Internal,
            "invalid_input" => ApiErrorCode::InvalidInput,
            "decode" => ApiErrorCode::Decode,
            "wasm" => ApiErrorCode::Wasm,
            "spec" => ApiErrorCode::Spec,
            "unsupported" => ApiErrorCode::Unsupported,
            "rpc" => ApiErrorCode::Rpc,
            "verification" => ApiErrorCode::Verification,
            "io" => ApiErrorCode::Io,
            other => ApiErrorCode::Other(other.to_string()),
        }
    }

    /// The wire code for this value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            ApiErrorCode::BadRequest => "bad_request",
            ApiErrorCode::Unauthorized => "unauthorized",
            ApiErrorCode::KeyExpired => "key_expired",
            ApiErrorCode::Forbidden => "forbidden",
            ApiErrorCode::NotFound => "not_found",
            ApiErrorCode::MethodNotAllowed => "method_not_allowed",
            ApiErrorCode::UnsupportedMediaType => "unsupported_media_type",
            ApiErrorCode::NotAcceptable => "not_acceptable",
            ApiErrorCode::RateLimited => "rate_limited",
            ApiErrorCode::CorsOriginDenied => "cors_origin_denied",
            ApiErrorCode::IdempotencyConflict => "idempotency_conflict",
            ApiErrorCode::KeyExpired => "key_expired",
            ApiErrorCode::Internal => "internal",
            ApiErrorCode::InvalidInput => "invalid_input",
            ApiErrorCode::Decode => "decode",
            ApiErrorCode::Wasm => "wasm",
            ApiErrorCode::Spec => "spec",
            ApiErrorCode::Unsupported => "unsupported",
            ApiErrorCode::Rpc => "rpc",
            ApiErrorCode::Verification => "verification",
            ApiErrorCode::Io => "io",
            ApiErrorCode::Other(code) => code,
        }
    }
}

impl std::fmt::Display for ApiErrorCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Compatibility policy accepted by the compatibility endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Strict policy.
    Strict,
    /// Lenient policy.
    Lenient,
    /// Additive-only policy: additions compatible, removals/modifications breaking.
    Additive,
}

impl Policy {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Policy::Strict => "strict",
            Policy::Lenient => "lenient",
            Policy::Additive => "additive",
        }
    }
}

/// Health response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Health {
    /// Status, always `ok`.
    pub status: String,
}

/// Readiness probe response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Readiness {
    /// Status, always `ready`.
    pub status: String,
    /// Whether analysis endpoints require an API key.
    pub auth_required: bool,
}

/// Version response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VersionInfo {
    /// Tool name.
    pub tool: String,
    /// Tool version.
    pub version: String,
    /// Report schema version.
    pub schema_version: String,
    /// REST API version.
    pub api_version: String,
}

/// Inspection response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InspectResponse {
    /// WASM structure report.
    pub wasm: WasmReport,
    /// Canonical interface, when the artifact has a specification.
    pub interface: Option<ContractInterface>,
    /// Audit findings, when requested.
    pub audit: Option<AuditReport>,
}

/// Specification response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SpecResponse {
    /// Normalized contract specification.
    pub spec: ContractSpec,
    /// Counts and validation issues.
    pub summary: SpecReport,
}

/// Fingerprint response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FingerprintResponse {
    /// Hash algorithm used for the digests.
    #[serde(default)]
    pub algorithm: FingerprintAlgorithm,
    /// Version of the fingerprint input definition.
    #[serde(default = "default_fingerprint_version")]
    pub version: u32,
    /// Artifact SHA-256.
    pub artifact_sha256: String,
    /// Canonical interface SHA-256, when a specification is present.
    pub interface_sha256: Option<String>,
}

fn default_fingerprint_version() -> u32 {
    FINGERPRINT_VERSION
}

/// Role assigned to an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiRole {
    /// Read-only access.
    Viewer,
    /// Viewer plus analysis.
    Developer,
    /// Developer plus webhook management.
    Maintainer,
    /// Full access including key management.
    Admin,
}

impl ApiRole {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ApiRole::Viewer => "viewer",
            ApiRole::Developer => "developer",
            ApiRole::Maintainer => "maintainer",
            ApiRole::Admin => "admin",
        }
    }
}

/// A narrowable API-key permission scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiScope {
    /// Read health information.
    ReadHealth,
    /// Read version information.
    ReadVersion,
    /// Run contract analyses.
    RunAnalysis,
    /// Manage webhook subscriptions.
    ManageWebhooks,
    /// Manage API keys.
    ManageKeys,
}

/// One page of a paginated API response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Page<T> {
    /// Items on this page.
    pub items: Vec<T>,
    /// Number of items on this page.
    pub count: usize,
    /// Whether more items follow.
    pub has_more: bool,
    /// Opaque cursor for the next page, when `has_more` is true.
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// A normalized contract event returned by the events endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EventRecord {
    /// Contract id, when known.
    #[serde(default)]
    pub contract_id: Option<String>,
    /// Ledger sequence, when known.
    #[serde(default)]
    pub ledger: Option<u32>,
    /// Transaction hash, when known.
    #[serde(default)]
    pub tx_hash: Option<String>,
    /// Event type: `system`, `contract`, or `diagnostic`.
    #[serde(default)]
    pub event_type: String,
    /// Rendered topics, in order.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Base64-encoded XDR topics.
    #[serde(default)]
    pub raw_topics: Vec<String>,
    /// Text extracted from topics.
    #[serde(default)]
    pub topic_symbols: Vec<String>,
    /// Rendered event data.
    #[serde(default)]
    pub data: String,
    /// Base64-encoded XDR event data.
    #[serde(default)]
    pub raw_data: String,
}

/// Request body for the fixture-backed events endpoint.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventsRequest {
    /// Event fixture: array, object with an `events` array, event object, or
    /// base64 `ContractEvent`.
    pub fixture: Value,
    /// Only keep events for this contract id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// Only keep events whose topic matches this text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Only keep events of this type.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    /// Maximum number of events to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl EventsRequest {
    /// Build an events request for a fixture with no filters.
    #[must_use]
    pub fn new(fixture: Value) -> Self {
        EventsRequest {
            fixture,
            contract: None,
            topic: None,
            event_type: None,
            limit: None,
        }
    }
}

/// Lifecycle state of a background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting to run.
    Queued,
    /// Currently running.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Failed permanently.
    Failed,
    /// Cancelled while queued or running.
    Cancelled,
}

/// A background job.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Job {
    /// Stable job id.
    pub id: String,
    /// Caller-defined kind.
    pub kind: String,
    /// Current state.
    pub state: JobState,
    /// Attempts started so far.
    pub attempts: u32,
    /// Attempt budget.
    pub max_attempts: u32,
    /// Idempotency key, when supplied.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: u64,
    /// Start of the current or last attempt.
    #[serde(default)]
    pub started_at: Option<u64>,
    /// Completion timestamp.
    #[serde(default)]
    pub finished_at: Option<u64>,
    /// Last recorded error.
    #[serde(default)]
    pub error: Option<String>,
    /// Result payload for a successful job.
    #[serde(default)]
    pub result: Option<String>,
}

/// Request body for enqueuing a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateJobRequest {
    /// Caller-defined job kind.
    pub kind: String,
    /// Optional idempotency key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Attempt budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
}

impl CreateJobRequest {
    /// Build a job request with defaults for optional fields.
    #[must_use]
    pub fn new(kind: impl Into<String>) -> Self {
        CreateJobRequest {
            kind: kind.into(),
            idempotency_key: None,
            max_attempts: None,
        }
    }
}

/// Response from cancelling a job.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct JobCancelled {
    /// Job id.
    pub id: String,
    /// Whether the job was cancelled.
    pub cancelled: bool,
}

/// Request body for creating an API key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateKeyRequest {
    /// Role to grant.
    pub role: ApiRole,
    /// Optional subset of the role's permissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<ApiScope>>,
    /// Human-readable label.
    pub label: String,
    /// Optional expiry timestamp in epoch seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl CreateKeyRequest {
    /// Build a key request with no explicit scopes or expiry.
    #[must_use]
    pub fn new(role: ApiRole, label: impl Into<String>) -> Self {
        CreateKeyRequest {
            role,
            scopes: None,
            label: label.into(),
            expires_at: None,
        }
    }
}

/// Stored API-key metadata without secrets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiKeyRecord {
    /// Public key identifier.
    pub id: String,
    /// Granted role.
    pub role: ApiRole,
    /// Optional permission scopes.
    #[serde(default)]
    pub scopes: Option<Vec<ApiScope>>,
    /// Human label.
    #[serde(default)]
    pub label: String,
    /// Whether the key is revoked.
    #[serde(default)]
    pub revoked: bool,
    /// Last successful authentication timestamp in epoch seconds.
    #[serde(default)]
    pub last_used_at: Option<u64>,
    /// Optional expiry timestamp in epoch seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Response from creating an API key; the plaintext is shown once.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct CreatedApiKey {
    /// Public key identifier.
    pub id: String,
    /// Granted role.
    pub role: ApiRole,
    /// Optional permission scopes.
    #[serde(default)]
    pub scopes: Option<Vec<ApiScope>>,
    /// Human label.
    pub label: String,
    /// Plaintext key, shown only in this response.
    pub plaintext: String,
    /// Reminder note from the server.
    #[serde(default)]
    pub note: String,
    /// Last successful authentication timestamp in epoch seconds.
    #[serde(default)]
    pub last_used_at: Option<u64>,
    /// Optional expiry timestamp in epoch seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for CreatedApiKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedApiKey")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .field("label", &self.label)
            .field("plaintext", &"[REDACTED]")
            .field("note", &self.note)
            .field("last_used_at", &self.last_used_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Response from rotating an API key; the replacement plaintext is shown once.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct RotatedApiKey {
    /// Replacement key id.
    pub id: String,
    /// Granted role inherited from the old key.
    pub role: ApiRole,
    /// Optional permission scopes inherited from the old key.
    #[serde(default)]
    pub scopes: Option<Vec<ApiScope>>,
    /// Human label inherited from the old key.
    #[serde(default)]
    pub label: String,
    /// Plaintext key, shown only in this response.
    pub plaintext: String,
    /// Id of the key that was replaced.
    pub replaces: String,
    /// Grace period in seconds during which the old key stays valid.
    #[serde(default)]
    pub grace_secs: Option<u64>,
    /// Reminder note from the server.
    #[serde(default)]
    pub note: String,
}

impl std::fmt::Debug for RotatedApiKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RotatedApiKey")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .field("label", &self.label)
            .field("plaintext", &"[REDACTED]")
            .field("replaces", &self.replaces)
            .field("grace_secs", &self.grace_secs)
            .field("note", &self.note)
            .finish()
    }
}

/// The authenticated caller's principal metadata.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Principal {
    /// The API-key id.
    pub key_id: String,
    /// Human-readable key label, when the key is still listed.
    #[serde(default)]
    pub label: Option<String>,
    /// Granted role.
    pub role: ApiRole,
    /// Optional permission scopes.
    #[serde(default)]
    pub scopes: Option<Vec<ApiScope>>,
    /// Permissions the principal can actually exercise.
    #[serde(default)]
    pub granted_permissions: Vec<ApiScope>,
}

/// Response from revoking an API key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiKeyRevoked {
    /// Key id.
    pub id: String,
    /// Whether the key was revoked.
    pub revoked: bool,
}

/// A webhook event name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    /// A contract analysis completed successfully.
    AnalysisCompleted,
    /// A contract analysis failed.
    AnalysisFailed,
    /// A deployment was verified.
    DeploymentVerified,
}

/// A stored webhook subscription without its signing secret.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WebhookSubscription {
    /// Subscription id.
    pub id: String,
    /// Delivery endpoint.
    pub url: String,
    /// Selected events.
    #[serde(default)]
    pub events: Vec<WebhookEvent>,
    /// Whether deliveries are active.
    #[serde(default)]
    pub active: bool,
}

/// Request body for creating a webhook subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateWebhookRequest {
    /// HTTPS delivery endpoint.
    pub url: String,
    /// Selected event names.
    pub events: Vec<WebhookEvent>,
}

/// Request body for updating a webhook subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct UpdateWebhookRequest {
    /// Replacement endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Replacement event selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<WebhookEvent>>,
    /// Whether deliveries are active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

/// Response from creating a webhook subscription; the secret is shown once.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct CreatedWebhook {
    /// Subscription id.
    pub id: String,
    /// Delivery endpoint.
    pub url: String,
    /// Selected events.
    #[serde(default)]
    pub events: Vec<WebhookEvent>,
    /// Whether deliveries are active.
    #[serde(default)]
    pub active: bool,
    /// Signing secret, shown only in this response.
    pub secret: String,
}

impl std::fmt::Debug for CreatedWebhook {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedWebhook")
            .field("id", &self.id)
            .field("url", &self.url)
            .field("events", &self.events)
            .field("active", &self.active)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Response from deleting a webhook subscription.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WebhookDeleted {
    /// Subscription id.
    pub id: String,
    /// Whether the subscription was deleted.
    pub deleted: bool,
}

/// A structured audit event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuditEvent {
    /// Schema version.
    #[serde(default)]
    pub schema_version: String,
    /// Unix timestamp in seconds.
    #[serde(default)]
    pub timestamp: u64,
    /// Public API-key id of the actor, when authenticated.
    #[serde(default)]
    pub actor: Option<String>,
    /// Stable action name.
    pub action: String,
    /// Targeted resource.
    pub resource: String,
    /// Outcome: `success`, `failure`, or `denied`.
    pub outcome: String,
    /// Correlated request id, when available.
    #[serde(default)]
    pub request_id: Option<String>,
}

/// A typed Observatory API client.
#[derive(Debug)]
pub struct Client {
    base_url: String,
    api_key: Option<String>,
    agent: ureq::Agent,
    max_response_bytes: usize,
    retry: Option<RetryPolicy>,
    clock: ClockHandle,
}

/// Builder for [`Client`].
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    base_url: String,
    api_key: Option<String>,
    timeout: Duration,
    max_response_bytes: usize,
    retry: Option<RetryPolicy>,
    clock: ClockHandle,
}

impl ClientBuilder {
    /// Authenticate with an API key (`X-API-Key`).
    #[must_use]
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    /// Set the per-request timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the maximum accepted response body size.
    #[must_use]
    pub fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    /// Enable bounded retries with the given policy.
    ///
    /// Retries are disabled unless this is called.
    #[must_use]
    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = Some(policy);
        self
    }

    /// Replace the clock used for retry delays (useful in tests).
    #[must_use]
    pub fn retry_clock(mut self, clock: Arc<dyn RetryClock>) -> Self {
        self.clock = ClockHandle(clock);
        self
    }

    /// Validate the configuration and build the client.
    pub fn build(self) -> Result<Client, ClientError> {
        if self.timeout.is_zero() {
            return Err(ClientError::Config(
                "timeout must be greater than zero".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(ClientError::Config(
                "maximum response size must be greater than zero".to_string(),
            ));
        }
        let base_url = self.base_url.trim_end_matches('/').to_string();
        if base_url.is_empty()
            || !(base_url.starts_with("http://") || base_url.starts_with("https://"))
        {
            return Err(ClientError::Config(
                "base URL must start with http:// or https://".to_string(),
            ));
        }
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .build();
        Ok(Client {
            base_url,
            api_key: self.api_key,
            agent: ureq::Agent::new_with_config(config),
            max_response_bytes: self.max_response_bytes,
            retry: self.retry,
            clock: self.clock,
        })
    }
}

impl Client {
    /// Create a client with the default timeout and response limit.
    pub fn new(base_url: impl Into<String>) -> Result<Client, ClientError> {
        Client::builder(base_url).build()
    }

    /// Start configuring a client.
    #[must_use]
    pub fn builder(base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            base_url: base_url.into(),
            api_key: None,
            timeout: DEFAULT_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            retry: None,
            clock: ClockHandle(Arc::new(SystemRetryClock)),
        }
    }

    /// The configured base URL, without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetch the readiness probe.
    pub fn health(&self) -> Result<Health, ClientError> {
        self.get("health", "/api/v1/health")
    }

    /// Fetch the readiness probe.
    pub fn readiness(&self) -> Result<Readiness, ClientError> {
        self.get("readiness", "/api/v1/readiness")
    }

    /// Fetch tool and API versions.
    pub fn version(&self) -> Result<VersionInfo, ClientError> {
        self.get("version", "/api/v1/version")
    }

    /// Inspect a WASM artifact without executing it.
    pub fn inspect(&self, wasm: &[u8], security: bool) -> Result<InspectResponse, ClientError> {
        let body = serde_json::json!({
            "wasm_base64": encode_wasm(wasm)?,
            "security": security,
        });
        self.send("inspect", "POST", "/api/v1/contracts/inspect", Some(&body))
    }

    /// Read the contract specification.
    pub fn spec(&self, wasm: &[u8]) -> Result<SpecResponse, ClientError> {
        let body = serde_json::json!({ "wasm_base64": encode_wasm(wasm)? });
        self.send("spec", "POST", "/api/v1/contracts/spec", Some(&body))
    }

    /// Diff two contract interfaces.
    pub fn diff(&self, old: &[u8], new: &[u8]) -> Result<InterfaceDiff, ClientError> {
        let body = serde_json::json!({
            "old_wasm_base64": encode_wasm(old)?,
            "new_wasm_base64": encode_wasm(new)?,
        });
        self.send("diff", "POST", "/api/v1/contracts/diff", Some(&body))
    }

    /// Assess compatibility of two contract interfaces.
    pub fn compatibility(
        &self,
        old: &[u8],
        new: &[u8],
        policy: Policy,
    ) -> Result<CompatibilityAssessment, ClientError> {
        let body = serde_json::json!({
            "old_wasm_base64": encode_wasm(old)?,
            "new_wasm_base64": encode_wasm(new)?,
            "policy": policy.as_str(),
        });
        self.send(
            "compat",
            "POST",
            "/api/v1/contracts/compatibility",
            Some(&body),
        )
    }

    /// Compute artifact and interface fingerprints.
    pub fn fingerprint(&self, wasm: &[u8]) -> Result<FingerprintResponse, ClientError> {
        let body = serde_json::json!({ "wasm_base64": encode_wasm(wasm)? });
        self.send(
            "fingerprint",
            "POST",
            "/api/v1/contracts/fingerprint",
            Some(&body),
        )
    }

    /// Run bounded security heuristics.
    pub fn security(&self, wasm: &[u8]) -> Result<AuditReport, ClientError> {
        let body = serde_json::json!({ "wasm_base64": encode_wasm(wasm)? });
        self.send(
            "security",
            "POST",
            "/api/v1/contracts/security",
            Some(&body),
        )
    }

    /// Query fixture-backed contract events.
    ///
    /// Errors map to [`ClientError::Api`], including 401, 403, and 429 (and
    /// other documented API codes), or to transport/decode variants.
    pub fn events(&self, request: &EventsRequest) -> Result<Vec<EventRecord>, ClientError> {
        let body = serde_json::to_value(request).map_err(|error| {
            ClientError::Decode(format!("cannot encode events request: {error}"))
        })?;
        self.send("events", "POST", "/api/v1/contracts/events", Some(&body))
    }

    /// Enqueue a background job.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 429, and validation
    /// failures.
    pub fn create_job(&self, request: &CreateJobRequest) -> Result<Job, ClientError> {
        let body = serde_json::to_value(request)
            .map_err(|error| ClientError::Decode(format!("cannot encode job request: {error}")))?;
        self.send_mutating("job", "POST", "/api/v1/jobs", Some(&body))
    }

    /// List background jobs.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, and 429.
    pub fn list_jobs(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<Job>, ClientError> {
        let path = format!("/api/v1/jobs{}", page_query(limit, cursor));
        self.get("jobs", &path)
    }

    /// Fetch a single background job.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, and 429.
    pub fn get_job(&self, id: &str) -> Result<Job, ClientError> {
        let path = format!("/api/v1/jobs?id={}", encode_segment(id));
        self.get("job", &path)
    }

    /// Cancel a queued or running job.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 429, and validation
    /// failures.
    pub fn cancel_job(&self, id: &str) -> Result<JobCancelled, ClientError> {
        let body = serde_json::json!({ "id": id });
        self.send_mutating("job_cancelled", "POST", "/api/v1/jobs/cancel", Some(&body))
    }

    /// Create an API key. The plaintext key is returned only in this response.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 429, and validation
    /// failures.
    pub fn create_key(&self, request: &CreateKeyRequest) -> Result<CreatedApiKey, ClientError> {
        let body = serde_json::to_value(request)
            .map_err(|error| ClientError::Decode(format!("cannot encode key request: {error}")))?;
        self.send_mutating("api_key", "POST", "/api/v1/keys", Some(&body))
    }

    /// List API-key metadata.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, and 429.
    pub fn list_keys(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<ApiKeyRecord>, ClientError> {
        let path = format!("/api/v1/keys{}", page_query(limit, cursor));
        self.get("api_keys", &path)
    }

    /// Revoke an API key.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, and 429.
    pub fn revoke_key(&self, id: &str) -> Result<ApiKeyRevoked, ClientError> {
        let path = format!("/api/v1/keys/{}", encode_segment(id));
        self.send_mutating("api_key_revoked", "DELETE", &path, None)
    }

    /// Rotate a live API key. The replacement plaintext is returned only in
    /// this response.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, 429, and
    /// validation failures.
    pub fn rotate_key(
        &self,
        id: &str,
        grace_secs: Option<u64>,
    ) -> Result<RotatedApiKey, ClientError> {
        let mut body = serde_json::Map::new();
        if let Some(grace_secs) = grace_secs {
            body.insert("grace_secs".to_string(), serde_json::json!(grace_secs));
        }
        let body = Value::Object(body);
        let path = format!("/api/v1/keys/{}/rotate", encode_segment(id));
        self.send_mutating("api_key", "POST", &path, Some(&body))
    }

    /// Fetch the authenticated caller's principal metadata.
    ///
    /// Errors map to [`ClientError::Api`] for 401 and 429.
    pub fn me(&self) -> Result<Principal, ClientError> {
        self.get("principal", "/api/v1/me")
    }

    /// Register a webhook subscription. The signing secret is returned only in
    /// this response.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 429, and validation
    /// failures.
    pub fn create_webhook(
        &self,
        request: &CreateWebhookRequest,
    ) -> Result<CreatedWebhook, ClientError> {
        let body = serde_json::to_value(request).map_err(|error| {
            ClientError::Decode(format!("cannot encode webhook request: {error}"))
        })?;
        self.send_mutating("webhook", "POST", "/api/v1/webhooks", Some(&body))
    }

    /// List webhook subscriptions.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, and 429.
    pub fn list_webhooks(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<WebhookSubscription>, ClientError> {
        let path = format!("/api/v1/webhooks{}", page_query(limit, cursor));
        self.get("webhooks", &path)
    }

    /// Fetch a single webhook subscription.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, and 429.
    pub fn get_webhook(&self, id: &str) -> Result<WebhookSubscription, ClientError> {
        let path = format!("/api/v1/webhooks/{}", encode_segment(id));
        self.get("webhook", &path)
    }

    /// Update a webhook subscription.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, 429, and
    /// validation failures.
    pub fn update_webhook(
        &self,
        id: &str,
        request: &UpdateWebhookRequest,
    ) -> Result<WebhookSubscription, ClientError> {
        let body = serde_json::to_value(request).map_err(|error| {
            ClientError::Decode(format!("cannot encode webhook update: {error}"))
        })?;
        let path = format!("/api/v1/webhooks/{}", encode_segment(id));
        self.send_mutating("webhook", "PATCH", &path, Some(&body))
    }

    /// Delete a webhook subscription.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, 404, and 429.
    pub fn delete_webhook(&self, id: &str) -> Result<WebhookDeleted, ClientError> {
        let path = format!("/api/v1/webhooks/{}", encode_segment(id));
        self.send_mutating("webhook_deleted", "DELETE", &path, None)
    }

    /// List redacted audit events.
    ///
    /// Errors map to [`ClientError::Api`] for 401, 403, and 429.
    pub fn audit_events(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<AuditEvent>, ClientError> {
        let path = format!("/api/v1/audit/events{}", page_query(limit, cursor));
        self.get("audit", &path)
    }

    fn get<T: DeserializeOwned>(&self, kind: &str, path: &str) -> Result<T, ClientError> {
        self.send(kind, "GET", path, None)
    }

    fn send<T: DeserializeOwned>(
        &self,
        kind: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ClientError> {
        self.send_with_retry(kind, method, path, body, true)
    }

    /// Send a request that mutates server state. It is only retried when the
    /// configured policy explicitly allows non-idempotent retries.
    fn send_mutating<T: DeserializeOwned>(
        &self,
        kind: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ClientError> {
        self.send_with_retry(kind, method, path, body, false)
    }

    fn send_with_retry<T: DeserializeOwned>(
        &self,
        kind: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
        idempotent: bool,
    ) -> Result<T, ClientError> {
        let url = format!("{}{path}", self.base_url);
        let encoded = match body {
            Some(value) => Some(serde_json::to_vec(value).map_err(|error| {
                ClientError::Decode(format!("cannot encode request body: {error}"))
            })?),
            None => None,
        };
        let policy = self
            .retry
            .as_ref()
            .filter(|policy| idempotent || policy.retry_non_idempotent);
        let max_attempts = policy.map_or(1, RetryPolicy::max_attempts);

        let mut attempt = 1;
        loop {
            match self.attempt(kind, method, &url, encoded.as_deref()) {
                Ok(value) => return Ok(value),
                Err(failure) => {
                    if let Some(policy) = policy {
                        if attempt < max_attempts && policy.retries(&failure.error) {
                            let delay = failure.retry_after.map_or_else(
                                || policy.delay_for(attempt),
                                |header| header.min(policy.max_delay),
                            );
                            self.clock.0.sleep(delay);
                            attempt += 1;
                            continue;
                        }
                    }
                    return Err(failure.error);
                }
            }
        }
    }

    fn attempt<T: DeserializeOwned>(
        &self,
        kind: &str,
        method: &str,
        url: &str,
        encoded: Option<&[u8]>,
    ) -> Result<T, AttemptFailure> {
        let response = match method {
            "GET" => self.authorize(self.agent.get(url)).call(),
            "POST" => {
                let body = encoded.unwrap_or(b"null");
                self.authorize(self.agent.post(url))
                    .header("content-type", "application/json")
                    .send(body)
            }
            "PATCH" => {
                let body = encoded.unwrap_or(b"null");
                self.authorize(self.agent.patch(url))
                    .header("content-type", "application/json")
                    .send(body)
            }
            "DELETE" => self.authorize(self.agent.delete(url)).call(),
            other => {
                return Err(AttemptFailure::new(
                    ClientError::Config(format!("unsupported HTTP method `{other}`")),
                    None,
                ))
            }
        }
        .map_err(|error| AttemptFailure::new(self.transport_error(&error), None))?;

        let status = response.status().as_u16();
        // Retry-After is only defined for delta-seconds here; malformed values
        // fall back to the configured exponential backoff.
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let mut response = response;
        let bytes = response
            .body_mut()
            .with_config()
            .limit(self.max_response_bytes as u64)
            .read_to_vec()
            .map_err(|error| AttemptFailure::new(self.transport_error(&error), None))?;

        if !(200..300).contains(&status) {
            return Err(AttemptFailure::new(api_error(status, &bytes), retry_after));
        }

        let envelope: Report<T> = serde_json::from_slice(&bytes).map_err(|error| {
            AttemptFailure::new(
                ClientError::Decode(format!("invalid `{kind}` report envelope: {error}")),
                None,
            )
        })?;
        if envelope.kind != kind {
            return Err(AttemptFailure::new(
                ClientError::Decode(format!("expected kind `{kind}`, got `{}`", envelope.kind)),
                None,
            ));
        }
        Ok(envelope.data)
    }

    fn authorize<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        let request = match &self.api_key {
            Some(key) => request.header("x-api-key", key),
            None => request,
        };
        request.header("accept", "application/json")
    }

    fn transport_error(&self, error: &ureq::Error) -> ClientError {
        match error {
            ureq::Error::Timeout(_) => ClientError::Timeout,
            ureq::Error::BodyExceedsLimit(_) => {
                ClientError::ResponseTooLarge(self.max_response_bytes)
            }
            other => ClientError::Transport(other.to_string()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    code: String,
    message: String,
    #[serde(default)]
    rpc_kind: Option<String>,
    #[serde(default)]
    rpc_code: Option<i64>,
}

fn api_error(status: u16, body: &[u8]) -> ClientError {
    match serde_json::from_slice::<ApiErrorBody>(body) {
        Ok(error) => ClientError::Api {
            status,
            code: ApiErrorCode::from_code(&error.code),
            message: error.message,
            rpc_kind: error.rpc_kind,
            rpc_code: error.rpc_code,
        },
        Err(_) => ClientError::Api {
            status,
            code: ApiErrorCode::Other(String::new()),
            message: String::from_utf8_lossy(body).into_owned(),
            rpc_kind: None,
            rpc_code: None,
        },
    }
}

fn page_query(limit: Option<usize>, cursor: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(limit) = limit {
        parts.push(format!("limit={limit}"));
    }
    if let Some(cursor) = cursor {
        parts.push(format!("cursor={}", encode_segment(cursor)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn encode_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_wasm(wasm: &[u8]) -> Result<String, ClientError> {
    if wasm.len() > MAX_WASM_BYTES {
        return Err(ClientError::RequestTooLarge {
            size: wasm.len(),
            limit: MAX_WASM_BYTES,
        });
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(wasm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_configuration() {
        assert!(matches!(
            Client::builder("ftp://example.invalid").build(),
            Err(ClientError::Config(_))
        ));
        assert!(matches!(
            Client::builder("http://127.0.0.1")
                .timeout(Duration::ZERO)
                .build(),
            Err(ClientError::Config(_))
        ));
        assert!(matches!(
            Client::builder("http://127.0.0.1")
                .max_response_bytes(0)
                .build(),
            Err(ClientError::Config(_))
        ));
    }

    #[test]
    fn maps_wire_error_codes() {
        assert_eq!(
            ApiErrorCode::from_code("rate_limited"),
            ApiErrorCode::RateLimited
        );
        assert_eq!(ApiErrorCode::from_code("wasm").as_str(), "wasm");
        assert_eq!(
            ApiErrorCode::from_code("key_expired"),
            ApiErrorCode::KeyExpired
        );
        assert_eq!(ApiErrorCode::KeyExpired.as_str(), "key_expired");
        assert_eq!(
            ApiErrorCode::from_code("custom"),
            ApiErrorCode::Other("custom".to_string())
        );
    }

    #[test]
    fn base_url_drops_a_trailing_slash() {
        let client = Client::new("http://127.0.0.1:8080/").unwrap();
        assert_eq!(client.base_url(), "http://127.0.0.1:8080");
    }

    #[test]
    fn models_accept_omitted_optional_fields() {
        let event: EventRecord = serde_json::from_value(serde_json::json!({
            "event_type": "contract",
            "topics": [],
            "topic_symbols": [],
            "data": "null"
        }))
        .unwrap();
        assert_eq!(event.contract_id, None);
        assert_eq!(event.ledger, None);
        assert!(event.raw_topics.is_empty());

        let job: Job = serde_json::from_value(serde_json::json!({
            "id": "job-1",
            "kind": "analysis",
            "state": "queued",
            "attempts": 0,
            "max_attempts": 3
        }))
        .unwrap();
        assert_eq!(job.idempotency_key, None);
        assert_eq!(job.started_at, None);

        let key: ApiKeyRecord = serde_json::from_value(serde_json::json!({
            "id": "key-1",
            "role": "developer",
            "label": "ci"
        }))
        .unwrap();
        assert_eq!(key.scopes, None);
        assert!(!key.revoked);

        let subscription: WebhookSubscription = serde_json::from_value(serde_json::json!({
            "id": "wh-1",
            "url": "https://example.com/hook"
        }))
        .unwrap();
        assert!(subscription.events.is_empty());
        assert!(!subscription.active);

        let audit: AuditEvent = serde_json::from_value(serde_json::json!({
            "action": "analysis.run",
            "resource": "/api/v1/contracts/inspect",
            "outcome": "success"
        }))
        .unwrap();
        assert_eq!(audit.actor, None);
        assert_eq!(audit.request_id, None);
    }

    #[test]
    fn retry_policy_validates_bounds_and_delays() {
        assert!(matches!(
            RetryPolicy::new(0, Duration::from_millis(1), Duration::from_millis(1)),
            Err(ClientError::Config(_))
        ));
        assert!(matches!(
            RetryPolicy::new(1, Duration::ZERO, Duration::from_millis(1)),
            Err(ClientError::Config(_))
        ));
        assert!(matches!(
            RetryPolicy::new(1, Duration::from_millis(10), Duration::from_millis(5)),
            Err(ClientError::Config(_))
        ));

        let policy = RetryPolicy::new(4, Duration::from_millis(100), Duration::from_millis(250))
            .unwrap()
            .retryable_statuses([503, 429, 200, 429]);
        assert_eq!(policy.statuses(), &[429, 503]);
        assert_eq!(policy.delay_for(1), Duration::from_millis(100));
        assert_eq!(policy.delay_for(2), Duration::from_millis(200));
        assert_eq!(policy.delay_for(3), Duration::from_millis(250));
        let only_429 = policy.clone().retryable_statuses([429, 200]);
        assert!(!only_429.retries(&ClientError::Api {
            status: 503,
            code: ApiErrorCode::Internal,
            message: "not retryable".to_string(),
            rpc_kind: None,
            rpc_code: None,
        }));
        let policy = policy.retryable_statuses([503, 429]);
        assert!(policy.retries(&ClientError::Api {
            status: 503,
            code: ApiErrorCode::Internal,
            message: "retryable".to_string(),
            rpc_kind: None,
            rpc_code: None,
        }));
        assert!(!policy.retries(&ClientError::Timeout));
    }

    #[test]
    fn created_secrets_are_redacted_from_debug() {
        let key = CreatedApiKey {
            id: "key-1".to_string(),
            role: ApiRole::Admin,
            scopes: None,
            label: "ci".to_string(),
            plaintext: "sco_secret_value".to_string(),
            note: "shown once".to_string(),
            last_used_at: None,
            expires_at: None,
        };
        let debug = format!("{key:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sco_secret_value"));

        let rotated = RotatedApiKey {
            id: "key-2".to_string(),
            role: ApiRole::Admin,
            scopes: None,
            label: "ci".to_string(),
            plaintext: "sco_rotated_value".to_string(),
            replaces: "key-1".to_string(),
            grace_secs: Some(60),
            note: "shown once".to_string(),
        };
        let debug = format!("{rotated:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sco_rotated_value"));

        let webhook = CreatedWebhook {
            id: "wh-1".to_string(),
            url: "https://example.com/hook".to_string(),
            events: vec![WebhookEvent::AnalysisCompleted],
            active: true,
            secret: "whsec_secret_value".to_string(),
        };
        let debug = format!("{webhook:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("whsec_secret_value"));
    }
}
