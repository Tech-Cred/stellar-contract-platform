// Package observatory is a small, standard-library-only client for the
// Stellar Contract Observatory REST API.
package observatory

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTimeout is the default per-request timeout.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxResponseBytes is the default cap on a response body (8 MiB).
	DefaultMaxResponseBytes int64 = 8 * 1024 * 1024
	// DefaultMaxWasmBytes is the default artifact size limit before encoding (64 MiB).
	DefaultMaxWasmBytes int64 = 64 * 1024 * 1024
)

// ErrorCodes is the canonical set of error codes published by GET /api/v1/errors.
var ErrorCodes = []string{
	"invalid_input",
	"io",
	"decode",
	"unsupported",
	"wasm",
	"spec",
	"rpc",
	"verification",
	"internal",
	"unauthorized",
	"key_expired",
	"forbidden",
	"bad_request",
	"not_found",
	"method_not_allowed",
	"unsupported_media_type",
	"not_acceptable",
	"rate_limited",
	"cors_origin_denied",
	"idempotency_conflict",
}

// Policy selects the compatibility rules used by Compatibility.
type Policy string

const (
	// PolicyStrict is the default strict compatibility policy.
	PolicyStrict Policy = "strict"
	// PolicyLenient treats every change as a non-breaking note.
	PolicyLenient Policy = "lenient"
	// PolicyAdditive accepts additions and treats removals/modifications as breaking.
	PolicyAdditive Policy = "additive"
)

// Options configures a Client.
type Options struct {
	// BaseURL is the API root, for example "http://127.0.0.1:8080".
	BaseURL string
	// APIKey is sent as the X-API-Key header when non-empty.
	APIKey string
	// Timeout bounds each request; zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxResponseBytes bounds each response body; zero uses DefaultMaxResponseBytes.
	MaxResponseBytes int64
	// MaxWasmBytes bounds artifacts before base64 encoding; zero uses DefaultMaxWasmBytes.
	MaxWasmBytes int64
}

// Client calls the Observatory REST API.
type Client struct {
	baseURL          string
	apiKey           string
	maxResponseBytes int64
	maxWasmBytes     int64
	httpClient       *http.Client
}

// ConfigError reports an invalid client configuration.
type ConfigError struct {
	Message string
}

func (e *ConfigError) Error() string {
	return e.Message
}

// DecodeError reports a response that was not the expected JSON envelope.
type DecodeError struct {
	Message string
}

func (e *DecodeError) Error() string {
	return e.Message
}

// ResponseTooLargeError reports a response body larger than MaxResponseBytes.
type ResponseTooLargeError struct {
	Limit int64
}

func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("observatory: response exceeds %d byte limit", e.Limit)
}

// RequestTooLargeError reports an artifact larger than MaxWasmBytes.
type RequestTooLargeError struct {
	Size  int64
	Limit int64
}

func (e *RequestTooLargeError) Error() string {
	return fmt.Sprintf("observatory: artifact is %d bytes, exceeding the %d byte limit", e.Size, e.Limit)
}

// APIError is a non-2xx response carrying the API's stable error code.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
	RPCKind    string
	RPCCode    *int64
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("observatory: API error (status %d, code %s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf(
		"observatory: API error (status %d, code %s): %s",
		e.StatusCode,
		e.Code,
		e.Message,
	)
}

// NewClient validates options and returns a Client.
func NewClient(options Options) (*Client, error) {
	baseURL := strings.TrimRight(options.BaseURL, "/")
	if baseURL == "" {
		return nil, &ConfigError{Message: "base URL is required"}
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, &ConfigError{Message: "base URL must start with http:// or https://"}
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return nil, &ConfigError{Message: "timeout must be greater than zero"}
	}
	maxBytes := options.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	if maxBytes < 0 {
		return nil, &ConfigError{Message: "max response bytes must be greater than zero"}
	}
	maxWasm := options.MaxWasmBytes
	if maxWasm == 0 {
		maxWasm = DefaultMaxWasmBytes
	}
	if maxWasm < 0 {
		return nil, &ConfigError{Message: "max wasm bytes must be greater than zero"}
	}
	return &Client{
		baseURL:          baseURL,
		apiKey:           options.APIKey,
		maxResponseBytes: maxBytes,
		maxWasmBytes:     maxWasm,
		httpClient:       &http.Client{Timeout: timeout},
	}, nil
}

// BaseURL returns the configured base URL without a trailing slash.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var result Health
	err := c.request(ctx, http.MethodGet, "/api/v1/health", "health", nil, &result)
	return result, err
}

// Readiness calls GET /api/v1/readiness.
func (c *Client) Readiness(ctx context.Context) (Readiness, error) {
	var result Readiness
	err := c.request(ctx, http.MethodGet, "/api/v1/readiness", "readiness", nil, &result)
	return result, err
}

// Version calls GET /api/v1/version.
func (c *Client) Version(ctx context.Context) (VersionInfo, error) {
	var result VersionInfo
	err := c.request(ctx, http.MethodGet, "/api/v1/version", "version", nil, &result)
	return result, err
}

// Inspect calls POST /api/v1/contracts/inspect.
func (c *Client) Inspect(ctx context.Context, wasm []byte, security bool) (InspectResponse, error) {
	var result InspectResponse
	encoded, err := c.encodeWasm(wasm)
	if err != nil {
		return result, err
	}
	body := inspectRequest{
		WasmBase64: encoded,
		Security:   security,
	}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/inspect", "inspect", body, &result)
	return result, err
}

// Spec calls POST /api/v1/contracts/spec.
func (c *Client) Spec(ctx context.Context, wasm []byte) (SpecResponse, error) {
	var result SpecResponse
	encoded, err := c.encodeWasm(wasm)
	if err != nil {
		return result, err
	}
	body := wasmRequest{WasmBase64: encoded}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/spec", "spec", body, &result)
	return result, err
}

// Diff calls POST /api/v1/contracts/diff.
func (c *Client) Diff(ctx context.Context, oldWasm, newWasm []byte) (InterfaceDiff, error) {
	var result InterfaceDiff
	oldEncoded, err := c.encodeWasm(oldWasm)
	if err != nil {
		return result, err
	}
	newEncoded, err := c.encodeWasm(newWasm)
	if err != nil {
		return result, err
	}
	body := diffRequest{
		OldWasmBase64: oldEncoded,
		NewWasmBase64: newEncoded,
	}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/diff", "diff", body, &result)
	return result, err
}

// Compatibility calls POST /api/v1/contracts/compatibility.
func (c *Client) Compatibility(ctx context.Context, oldWasm, newWasm []byte, policy Policy) (CompatibilityAssessment, error) {
	if policy == "" {
		policy = PolicyStrict
	}
	var result CompatibilityAssessment
	oldEncoded, err := c.encodeWasm(oldWasm)
	if err != nil {
		return result, err
	}
	newEncoded, err := c.encodeWasm(newWasm)
	if err != nil {
		return result, err
	}
	body := compatibilityRequest{
		OldWasmBase64: oldEncoded,
		NewWasmBase64: newEncoded,
		Policy:        string(policy),
	}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/compatibility", "compat", body, &result)
	return result, err
}

// Fingerprint calls POST /api/v1/contracts/fingerprint.
func (c *Client) Fingerprint(ctx context.Context, wasm []byte) (FingerprintResponse, error) {
	var result FingerprintResponse
	encoded, err := c.encodeWasm(wasm)
	if err != nil {
		return result, err
	}
	body := wasmRequest{WasmBase64: encoded}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/fingerprint", "fingerprint", body, &result)
	return result, err
}

// Security calls POST /api/v1/contracts/security.
func (c *Client) Security(ctx context.Context, wasm []byte) (AuditReport, error) {
	var result AuditReport
	encoded, err := c.encodeWasm(wasm)
	if err != nil {
		return result, err
	}
	body := wasmRequest{WasmBase64: encoded}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/security", "security", body, &result)
	return result, err
}

// Events calls POST /api/v1/contracts/events.
func (c *Client) Events(ctx context.Context, request EventsRequest) ([]EventRecord, error) {
	var result []EventRecord
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/events", "events", request, &result)
	return result, err
}

// CreateJob calls POST /api/v1/jobs.
func (c *Client) CreateJob(ctx context.Context, request CreateJobRequest) (Job, error) {
	var result Job
	err := c.request(ctx, http.MethodPost, "/api/v1/jobs", "job", request, &result)
	return result, err
}

// ListJobs calls GET /api/v1/jobs.
func (c *Client) ListJobs(ctx context.Context, query PageQuery) (Page[Job], error) {
	var result Page[Job]
	err := c.request(ctx, http.MethodGet, pagePath("/api/v1/jobs", query), "jobs", nil, &result)
	return result, err
}

// GetJob calls GET /api/v1/jobs?id=.
func (c *Client) GetJob(ctx context.Context, id string) (Job, error) {
	var result Job
	path := "/api/v1/jobs?id=" + url.QueryEscape(id)
	err := c.request(ctx, http.MethodGet, path, "job", nil, &result)
	return result, err
}

// CancelJob calls POST /api/v1/jobs/cancel.
func (c *Client) CancelJob(ctx context.Context, id string) (JobCancelled, error) {
	var result JobCancelled
	body := map[string]string{"id": id}
	err := c.request(ctx, http.MethodPost, "/api/v1/jobs/cancel", "job_cancelled", body, &result)
	return result, err
}

// CreateKey calls POST /api/v1/keys.
func (c *Client) CreateKey(ctx context.Context, request CreateKeyRequest) (ApiKeyCreated, error) {
	var result ApiKeyCreated
	err := c.request(ctx, http.MethodPost, "/api/v1/keys", "api_key", request, &result)
	return result, err
}

// ListKeys calls GET /api/v1/keys.
func (c *Client) ListKeys(ctx context.Context, query PageQuery) (Page[ApiKeyRecord], error) {
	var result Page[ApiKeyRecord]
	err := c.request(ctx, http.MethodGet, pagePath("/api/v1/keys", query), "api_keys", nil, &result)
	return result, err
}

// RevokeKey calls DELETE /api/v1/keys/{id}.
func (c *Client) RevokeKey(ctx context.Context, id string) (ApiKeyRevoked, error) {
	var result ApiKeyRevoked
	path := "/api/v1/keys/" + url.PathEscape(id)
	err := c.request(ctx, http.MethodDelete, path, "api_key_revoked", nil, &result)
	return result, err
}

// RotateKey calls POST /api/v1/keys/{id}/rotate.
func (c *Client) RotateKey(ctx context.Context, id string, graceSecs *uint64) (RotatedApiKey, error) {
	var result RotatedApiKey
	body := rotateKeyRequest{GraceSecs: graceSecs}
	path := "/api/v1/keys/" + url.PathEscape(id) + "/rotate"
	err := c.request(ctx, http.MethodPost, path, "api_key", body, &result)
	return result, err
}

// Me calls GET /api/v1/me.
func (c *Client) Me(ctx context.Context) (Principal, error) {
	var result Principal
	err := c.request(ctx, http.MethodGet, "/api/v1/me", "principal", nil, &result)
	return result, err
}

// CreateWebhook calls POST /api/v1/webhooks.
func (c *Client) CreateWebhook(ctx context.Context, request CreateWebhookRequest) (WebhookCreated, error) {
	var result WebhookCreated
	err := c.request(ctx, http.MethodPost, "/api/v1/webhooks", "webhook", request, &result)
	return result, err
}

// ListWebhooks calls GET /api/v1/webhooks.
func (c *Client) ListWebhooks(ctx context.Context, query PageQuery) (Page[WebhookSubscription], error) {
	var result Page[WebhookSubscription]
	err := c.request(ctx, http.MethodGet, pagePath("/api/v1/webhooks", query), "webhooks", nil, &result)
	return result, err
}

// GetWebhook calls GET /api/v1/webhooks/{id}.
func (c *Client) GetWebhook(ctx context.Context, id string) (WebhookSubscription, error) {
	var result WebhookSubscription
	path := "/api/v1/webhooks/" + url.PathEscape(id)
	err := c.request(ctx, http.MethodGet, path, "webhook", nil, &result)
	return result, err
}

// UpdateWebhook calls PATCH /api/v1/webhooks/{id}.
func (c *Client) UpdateWebhook(ctx context.Context, id string, request UpdateWebhookRequest) (WebhookSubscription, error) {
	var result WebhookSubscription
	path := "/api/v1/webhooks/" + url.PathEscape(id)
	err := c.request(ctx, http.MethodPatch, path, "webhook", request, &result)
	return result, err
}

// DeleteWebhook calls DELETE /api/v1/webhooks/{id}.
func (c *Client) DeleteWebhook(ctx context.Context, id string) (WebhookDeleted, error) {
	var result WebhookDeleted
	path := "/api/v1/webhooks/" + url.PathEscape(id)
	err := c.request(ctx, http.MethodDelete, path, "webhook_deleted", nil, &result)
	return result, err
}

// AuditEvents calls GET /api/v1/audit/events.
func (c *Client) AuditEvents(ctx context.Context, query PageQuery) (Page[AuditEvent], error) {
	var result Page[AuditEvent]
	err := c.request(ctx, http.MethodGet, pagePath("/api/v1/audit/events", query), "audit", nil, &result)
	return result, err
}

// Verify calls POST /api/v1/contracts/verify.
func (c *Client) Verify(ctx context.Context, request VerifyRequest) (VerificationResult, error) {
	var result VerificationResult
	encoded, err := c.encodeWasm(request.Wasm)
	if err != nil {
		return result, err
	}
	body := verifyRequest{
		WasmBase64: encoded,
		ContractID: request.ContractID,
		Network:    request.Network,
		Endpoint:   request.Endpoint,
		RPCFixture: request.RPCFixture,
	}
	err = c.request(ctx, http.MethodPost, "/api/v1/contracts/verify", "verify", body, &result)
	return result, err
}

// ErrorCatalog calls GET /api/v1/errors.
func (c *Client) ErrorCatalog(ctx context.Context) ([]ErrorCatalogEntry, error) {
	var envelope struct {
		Errors []ErrorCatalogEntry `json:"errors"`
	}
	err := c.request(ctx, http.MethodGet, "/api/v1/errors", "errors", nil, &envelope)
	return envelope.Errors, err
}

func (c *Client) request(ctx context.Context, method, path, expectedKind string, body any, target any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return &DecodeError{Message: fmt.Sprintf("encode request: %v", err)}
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("observatory: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("observatory: read response: %w", err)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return &ResponseTooLargeError{Limit: c.maxResponseBytes}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp.StatusCode, resp.Header.Get("X-Request-Id"), raw)
	}

	var envelope struct {
		Kind string          `json:"kind"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return &DecodeError{Message: fmt.Sprintf("invalid JSON response: %v", err)}
	}
	if envelope.Kind != expectedKind {
		return &DecodeError{
			Message: fmt.Sprintf("expected kind %q, got %q", expectedKind, envelope.Kind),
		}
	}
	if len(envelope.Data) == 0 {
		return &DecodeError{Message: "response envelope has no data"}
	}
	if err := json.Unmarshal(envelope.Data, target); err != nil {
		return &DecodeError{Message: fmt.Sprintf("decode response data: %v", err)}
	}
	return nil
}

func decodeAPIError(status int, requestID string, raw []byte) error {
	var report struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		RPCKind string `json:"rpc_kind"`
		RPCCode *int64 `json:"rpc_code"`
	}
	if err := json.Unmarshal(raw, &report); err != nil || report.Code == "" || report.Message == "" {
		return &APIError{StatusCode: status, Code: "unknown", Message: string(raw), RequestID: requestID}
	}
	return &APIError{
		StatusCode: status,
		Code:       report.Code,
		Message:    report.Message,
		RequestID:  requestID,
		RPCKind:    report.RPCKind,
		RPCCode:    report.RPCCode,
	}
}

func (c *Client) encodeWasm(wasm []byte) (string, error) {
	if int64(len(wasm)) > c.maxWasmBytes {
		return "", &RequestTooLargeError{Size: int64(len(wasm)), Limit: c.maxWasmBytes}
	}
	return base64.StdEncoding.EncodeToString(wasm), nil
}

func pagePath(path string, query PageQuery) string {
	parts := make([]string, 0, 2)
	if query.Limit > 0 {
		parts = append(parts, "limit="+strconv.Itoa(query.Limit))
	}
	if query.Cursor != "" {
		parts = append(parts, "cursor="+url.QueryEscape(query.Cursor))
	}
	if len(parts) == 0 {
		return path
	}
	return path + "?" + strings.Join(parts, "&")
}

// IsRequestTooLarge reports whether err is a bounded-request failure.
func IsRequestTooLarge(err error) bool {
	var target *RequestTooLargeError
	return errors.As(err, &target)
}

// IsAPIError reports whether err is a typed API error.
func IsAPIError(err error) bool {
	var target *APIError
	return errors.As(err, &target)
}

// IsResponseTooLarge reports whether err is a bounded-response failure.
func IsResponseTooLarge(err error) bool {
	var target *ResponseTooLargeError
	return errors.As(err, &target)
}

// IsDecodeError reports whether err is a malformed-response failure.
func IsDecodeError(err error) bool {
	var target *DecodeError
	return errors.As(err, &target)
}

type wasmRequest struct {
	WasmBase64 string `json:"wasm_base64"`
}

type inspectRequest struct {
	WasmBase64 string `json:"wasm_base64"`
	Security   bool   `json:"security"`
}

type diffRequest struct {
	OldWasmBase64 string `json:"old_wasm_base64"`
	NewWasmBase64 string `json:"new_wasm_base64"`
}

type compatibilityRequest struct {
	OldWasmBase64 string `json:"old_wasm_base64"`
	NewWasmBase64 string `json:"new_wasm_base64"`
	Policy        string `json:"policy"`
}

// Health is the health probe response.
type Health struct {
	Status string `json:"status"`
}

// Readiness is the readiness probe response.
type Readiness struct {
	Status       string `json:"status"`
	AuthRequired bool   `json:"auth_required"`
}

// VersionInfo is the version response.
type VersionInfo struct {
	Tool          string `json:"tool"`
	Version       string `json:"version"`
	SchemaVersion string `json:"schema_version"`
	APIVersion    string `json:"api_version"`
}

// MemoryInfo describes one declared linear memory.
type MemoryInfo struct {
	InitialPages uint64  `json:"initial_pages"`
	MaximumPages *uint64 `json:"maximum_pages"`
	Shared       bool    `json:"shared"`
	Memory64     bool    `json:"memory64"`
}

// WasmReport is the structured artifact inspection report.
type WasmReport struct {
	SizeBytes         int          `json:"size_bytes"`
	Version           uint32       `json:"version"`
	ArtifactSHA256    string       `json:"artifact_sha256"`
	TypeCount         int          `json:"type_count"`
	FunctionCount     int          `json:"function_count"`
	TableCount        int          `json:"table_count"`
	GlobalCount       int          `json:"global_count"`
	Memories          []MemoryInfo `json:"memories"`
	CodeSectionBytes  int          `json:"code_section_bytes"`
	HasContractSpec   bool         `json:"has_contract_spec"`
	ContractSpecBytes *int         `json:"contract_spec_bytes"`
	Truncated         bool         `json:"truncated"`
}

// Finding is one audit finding.
type Finding struct {
	ID           string  `json:"id"`
	Severity     string  `json:"severity"`
	Message      string  `json:"message"`
	Path         *string `json:"path"`
	Experimental bool    `json:"experimental"`
}

// AuditReport is the security heuristic report.
type AuditReport struct {
	Status     string    `json:"status"`
	Findings   []Finding `json:"findings"`
	Suppressed int       `json:"suppressed,omitempty"`
}

// InspectResponse is the inspection endpoint response.
type InspectResponse struct {
	Wasm      WasmReport      `json:"wasm"`
	Interface json.RawMessage `json:"interface"`
	Audit     *AuditReport    `json:"audit"`
}

// SpecResponse is the specification endpoint response.
type SpecResponse struct {
	Spec    json.RawMessage `json:"spec"`
	Summary json.RawMessage `json:"summary"`
}

// Change is one interface diff entry.
type Change struct {
	Kind     string  `json:"kind"`
	Severity string  `json:"severity"`
	Path     string  `json:"path"`
	Detail   string  `json:"detail"`
	Old      *string `json:"old"`
	New      *string `json:"new"`
}

// DiffSummary counts diff changes.
type DiffSummary struct {
	Total         int            `json:"total"`
	Breaking      int            `json:"breaking"`
	NonBreaking   int            `json:"non_breaking"`
	Informational int            `json:"informational"`
	ByKind        map[string]int `json:"by_kind"`
}

// InterfaceDiff is the diff endpoint response.
type InterfaceDiff struct {
	Changes []Change    `json:"changes"`
	Summary DiffSummary `json:"summary"`
}

// ChangeAction is the action a compatibility policy assigns to a change kind.
type ChangeAction string

const (
	// ChangeActionBreaking marks a change kind as breaking.
	ChangeActionBreaking ChangeAction = "breaking"
	// ChangeActionNote reports a change kind as a non-breaking note.
	ChangeActionNote ChangeAction = "note"
)

// CompatibilityPolicyRules maps each change kind to its action.
type CompatibilityPolicyRules struct {
	FunctionAdded        ChangeAction `json:"function_added"`
	FunctionRemoved      ChangeAction `json:"function_removed"`
	FunctionChanged      ChangeAction `json:"function_changed"`
	FunctionRenamed      ChangeAction `json:"function_renamed"`
	TypeAdded            ChangeAction `json:"type_added"`
	TypeRemoved          ChangeAction `json:"type_removed"`
	TypeRenamed          ChangeAction `json:"type_renamed"`
	TypeChanged          ChangeAction `json:"type_changed"`
	EnumCaseAdded        ChangeAction `json:"enum_case_added"`
	EnumCaseValueChanged ChangeAction `json:"enum_case_value_changed"`
	UnionCaseAdded       ChangeAction `json:"union_case_added"`
	EventAdded           ChangeAction `json:"event_added"`
	EventRemoved         ChangeAction `json:"event_removed"`
	EventRenamed         ChangeAction `json:"event_renamed"`
	EventChanged         ChangeAction `json:"event_changed"`
}

// CompatibilityPolicy is the resolved rule set echoed by the API.
type CompatibilityPolicy struct {
	Rules CompatibilityPolicyRules `json:"rules"`
}

// CompatibilityReason explains one compatibility rule outcome.
type CompatibilityReason struct {
	Breaking bool   `json:"breaking"`
	Path     string `json:"path"`
	Message  string `json:"message"`
}

// CompatibilityAssessment is the compatibility endpoint response.
type CompatibilityAssessment struct {
	Status  string                `json:"status"`
	Policy  CompatibilityPolicy   `json:"policy"`
	Reasons []CompatibilityReason `json:"reasons"`
	Diff    InterfaceDiff         `json:"diff"`
}

// FingerprintResponse is the fingerprint endpoint response.
type FingerprintResponse struct {
	ArtifactSHA256  string  `json:"artifact_sha256"`
	InterfaceSHA256 *string `json:"interface_sha256"`
}

// PageQuery selects a page of a list endpoint. Zero values are omitted.
type PageQuery struct {
	Limit  int
	Cursor string
}

// Page is one paginated API response.
type Page[T any] struct {
	Items      []T     `json:"items"`
	Count      int     `json:"count"`
	HasMore    bool    `json:"has_more"`
	NextCursor *string `json:"next_cursor"`
}

// EventRecord is one normalized contract event.
type EventRecord struct {
	ContractID   *string  `json:"contract_id"`
	Ledger       *uint32  `json:"ledger"`
	TxHash       *string  `json:"tx_hash"`
	EventType    string   `json:"event_type"`
	Topics       []string `json:"topics"`
	RawTopics    []string `json:"raw_topics"`
	TopicSymbols []string `json:"topic_symbols"`
	Data         string   `json:"data"`
	RawData      string   `json:"raw_data"`
}

// EventsRequest filters fixture-backed events.
type EventsRequest struct {
	Fixture  any     `json:"fixture"`
	Contract *string `json:"contract,omitempty"`
	Topic    *string `json:"topic,omitempty"`
	Type     *string `json:"type,omitempty"`
	Limit    *int    `json:"limit,omitempty"`
}

// Job is one background job.
type Job struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"`
	State          string  `json:"state"`
	Attempts       uint32  `json:"attempts"`
	MaxAttempts    uint32  `json:"max_attempts"`
	IdempotencyKey *string `json:"idempotency_key"`
	CreatedAt      uint64  `json:"created_at"`
	StartedAt      *uint64 `json:"started_at"`
	FinishedAt     *uint64 `json:"finished_at"`
	Error          *string `json:"error"`
	Result         *string `json:"result"`
}

// CreateJobRequest enqueues a job.
type CreateJobRequest struct {
	Kind           string  `json:"kind"`
	IdempotencyKey *string `json:"idempotency_key,omitempty"`
	MaxAttempts    *uint32 `json:"max_attempts,omitempty"`
}

// JobCancelled is the job cancellation response.
type JobCancelled struct {
	ID        string `json:"id"`
	Cancelled bool   `json:"cancelled"`
}

// CreateKeyRequest creates an API key.
type CreateKeyRequest struct {
	Role      string   `json:"role"`
	Scopes    []string `json:"scopes,omitempty"`
	Label     string   `json:"label"`
	ExpiresAt *uint64  `json:"expires_at,omitempty"`
}

// ApiKeyRecord is stored key metadata without secrets.
type ApiKeyRecord struct {
	ID         string   `json:"id"`
	Role       string   `json:"role"`
	Scopes     []string `json:"scopes"`
	Label      string   `json:"label"`
	Revoked    bool     `json:"revoked"`
	LastUsedAt *uint64  `json:"last_used_at"`
	ExpiresAt  *uint64  `json:"expires_at"`
}

// ApiKeyCreated is the one-time key creation response.
type ApiKeyCreated struct {
	ID         string   `json:"id"`
	Role       string   `json:"role"`
	Scopes     []string `json:"scopes"`
	Label      string   `json:"label"`
	LastUsedAt *uint64  `json:"last_used_at"`
	ExpiresAt  *uint64  `json:"expires_at"`
	Plaintext  string   `json:"plaintext"`
	Note       string   `json:"note"`
}

// RotatedApiKey is the one-time key rotation response.
type RotatedApiKey struct {
	ID        string   `json:"id"`
	Role      string   `json:"role"`
	Scopes    []string `json:"scopes"`
	Label     string   `json:"label"`
	Plaintext string   `json:"plaintext"`
	Replaces  string   `json:"replaces"`
	GraceSecs *uint64  `json:"grace_secs"`
	Note      string   `json:"note"`
}

// Principal is the authenticated caller's metadata.
type Principal struct {
	KeyID              string   `json:"key_id"`
	Label              *string  `json:"label"`
	Role               string   `json:"role"`
	Scopes             []string `json:"scopes"`
	GrantedPermissions []string `json:"granted_permissions"`
}

// ApiKeyRevoked is the key revocation response.
type ApiKeyRevoked struct {
	ID      string `json:"id"`
	Revoked bool   `json:"revoked"`
}

type rotateKeyRequest struct {
	GraceSecs *uint64 `json:"grace_secs,omitempty"`
}

// WebhookSubscription is a stored webhook without its signing secret.
type WebhookSubscription struct {
	ID     string   `json:"id"`
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Active bool     `json:"active"`
}

// WebhookCreated is the one-time webhook creation response.
type WebhookCreated struct {
	ID     string   `json:"id"`
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Active bool     `json:"active"`
	Secret string   `json:"secret"`
}

// CreateWebhookRequest registers a webhook subscription.
type CreateWebhookRequest struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
}

// UpdateWebhookRequest updates a webhook subscription.
type UpdateWebhookRequest struct {
	URL    *string  `json:"url,omitempty"`
	Events []string `json:"events,omitempty"`
	Active *bool    `json:"active,omitempty"`
}

// WebhookDeleted is the webhook deletion response.
type WebhookDeleted struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
}

// AuditEvent is one structured audit event.
type AuditEvent struct {
	SchemaVersion string  `json:"schema_version"`
	Timestamp     uint64  `json:"timestamp"`
	Actor         *string `json:"actor"`
	Action        string  `json:"action"`
	Resource      string  `json:"resource"`
	Outcome       string  `json:"outcome"`
	RequestID     *string `json:"request_id"`
}

// VerifyRequest verifies a local artifact using an offline RPC fixture.
type VerifyRequest struct {
	Wasm       []byte
	ContractID string
	Network    string
	Endpoint   string
	RPCFixture any
}

type verifyRequest struct {
	WasmBase64 string `json:"wasm_base64"`
	ContractID string `json:"contract_id"`
	Network    string `json:"network"`
	Endpoint   string `json:"endpoint"`
	RPCFixture any    `json:"rpc_fixture,omitempty"`
}

// VerificationResult is the deployment verification response.
type VerificationResult struct {
	Status           string  `json:"status"`
	ContractID       string  `json:"contract_id"`
	Network          string  `json:"network"`
	LocalWasmHash    string  `json:"local_wasm_hash"`
	DeployedWasmHash *string `json:"deployed_wasm_hash"`
	Detail           string  `json:"detail"`
	ArtifactPath     *string `json:"artifact_path,omitempty"`
}

// ErrorCatalogEntry is one published API error code.
type ErrorCatalogEntry struct {
	Code        string `json:"code"`
	Status      int    `json:"status"`
	Description string `json:"description"`
	Retryable   bool   `json:"retryable"`
}
