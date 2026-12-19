//! Platform configuration with strict validation.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use observatory_core::{Network, ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ratelimit::RateLimitConfig;

pub use observatory_audit::AuditConfig;

/// Configuration for the platform/API layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    /// Whether analysis endpoints require authentication.
    #[serde(default = "default_true")]
    pub require_auth: bool,
    /// Default rate limit applied to any route without an override.
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// Optional per-route limits, keyed by exact request path.
    ///
    /// A route not listed here falls back to [PlatformConfig::rate_limit].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_limits: BTreeMap<String, RateLimitConfig>,
    /// Cross-origin resource sharing policy. Denies all origins by default.
    #[serde(default)]
    pub cors: CorsConfig,
    /// Optional file path for persistent webhook subscriptions. Absent keeps
    /// the in-memory store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_store_path: Option<PathBuf>,
    /// Reverse proxies whose forwarding headers are trusted. Empty disables
    /// forwarded-header handling.
    #[serde(default)]
    pub trusted_proxies: TrustedProxyConfig,
    /// Response security headers sent on every API response.
    #[serde(default)]
    pub security_headers: SecurityHeadersConfig,
}

fn default_true() -> bool {
    true
}

impl Default for PlatformConfig {
    fn default() -> Self {
        PlatformConfig {
            require_auth: true,
            rate_limit: RateLimitConfig::default(),
            route_limits: BTreeMap::new(),
            cors: CorsConfig::default(),
            webhook_store_path: None,
            trusted_proxies: TrustedProxyConfig::default(),
            security_headers: SecurityHeadersConfig::default(),
        }
    }
}

/// Default defensive response headers sent on every API response.
pub const DEFAULT_SECURITY_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

/// Header names accepted in [`SecurityHeadersConfig::headers`] and
/// [`SecurityHeadersConfig::disabled`].
pub const ALLOWED_SECURITY_HEADER_NAMES: &[&str] = &[
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Cache-Control",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
];

/// Configuration for defensive API response headers.
///
/// Defaults are enabled. `disabled` omits named default headers, and `headers`
/// adds or overrides headers from the small set of allowed defensive names.
/// Configured values must not contain control characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityHeadersConfig {
    /// Send the default security headers. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Additional or overriding headers, keyed by header name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Default header names to omit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        SecurityHeadersConfig {
            enabled: true,
            headers: BTreeMap::new(),
            disabled: Vec::new(),
        }
    }
}

/// Return the canonical allowed spelling of a configured header name.
#[must_use]
pub fn canonical_security_header_name(name: &str) -> Option<&'static str> {
    ALLOWED_SECURITY_HEADER_NAMES
        .iter()
        .copied()
        .find(|allowed| allowed.eq_ignore_ascii_case(name.trim()))
}

/// Whether a configured header value contains no control characters.
#[must_use]
pub fn is_valid_security_header_value(value: &str) -> bool {
    !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

impl SecurityHeadersConfig {
    /// Reject unknown header names and values containing control characters.
    pub fn validate(&self) -> Result<()> {
        for name in &self.disabled {
            if canonical_security_header_name(name).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` is not in the allowed header set"
                )));
            }
        }
        for (name, value) in &self.headers {
            if canonical_security_header_name(name).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` is not in the allowed header set"
                )));
            }
            if !is_valid_security_header_value(value) {
                return Err(ObservatoryError::invalid(format!(
                    "security header `{name}` value must not contain control characters"
                )));
            }
        }
        Ok(())
    }

    /// The effective headers in emission order, with no duplicate names.
    ///
    /// Returns nothing when disabled. Defaults are applied first, disabled
    /// defaults are skipped, and explicit `headers` override values or add
    /// headers before any duplicates are collapsed.
    #[must_use]
    pub fn effective_headers(&self) -> Vec<(String, String)> {
        if !self.enabled {
            return Vec::new();
        }
        let disabled: Vec<&str> = self
            .disabled
            .iter()
            .filter_map(|name| canonical_security_header_name(name))
            .collect();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut set = |name: &str, value: &str| {
            if let Some(existing) = out
                .iter_mut()
                .find(|(existing, _)| existing.eq_ignore_ascii_case(name))
            {
                existing.1 = value.to_string();
            } else {
                out.push((name.to_string(), value.to_string()));
            }
        };
        for (name, value) in DEFAULT_SECURITY_HEADERS {
            if !disabled.contains(name) {
                set(name, value);
            }
        }
        for (name, value) in &self.headers {
            if let Some(canonical) = canonical_security_header_name(name) {
                if is_valid_security_header_value(value) {
                    set(canonical, value);
                }
            }
        }
        out
    }
}

/// Trusted reverse-proxy addresses for `X-Forwarded-For` handling.
///
/// Empty by default, which makes the API ignore forwarding headers and use the
/// socket peer address. Entries are IP addresses or CIDR ranges; invalid
/// entries are rejected when configuration is loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxyConfig {
    /// Trusted proxy IP addresses or CIDR ranges (IPv4 or IPv6).
    #[serde(default)]
    pub cidrs: Vec<String>,
}

impl TrustedProxyConfig {
    /// Reject any entry that is not a valid IP address or CIDR range.
    pub fn validate(&self) -> Result<()> {
        for cidr in &self.cidrs {
            if IpCidr::parse(cidr).is_none() {
                return Err(ObservatoryError::invalid(format!(
                    "invalid trusted proxy CIDR `{cidr}`; expected an IP address or CIDR range"
                )));
            }
        }
        Ok(())
    }

    /// Parse every configured range. Returns `None` if any entry is invalid,
    /// so callers can fail closed instead of partially trusting the list.
    #[must_use]
    pub fn prefixes(&self) -> Option<Vec<IpCidr>> {
        self.cidrs.iter().map(|cidr| IpCidr::parse(cidr)).collect()
    }

    /// Whether no trusted proxies are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }
}

/// A parsed IPv4 or IPv6 address with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    addr: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Parse a bare IP address (treated as a single-host range) or CIDR range.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };
        let addr: IpAddr = address.parse().ok()?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse::<u8>().ok()?,
            None => max_prefix,
        };
        if prefix > max_prefix {
            return None;
        }
        Some(IpCidr { addr, prefix })
    }

    /// Whether `ip` falls in this range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(network) & mask) == (u32::from(candidate) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(network) & mask) == (u128::from(candidate) & mask)
            }
            _ => false,
        }
    }
}

/// A named configuration profile with per-network overrides.
///
/// Profiles are keyed by a network name (`public`, `testnet`, or `futurenet`)
/// and selected explicitly through `--profile` or the `profile` field. Every
/// override is optional; an omitted field keeps the base configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfile {
    /// Overrides `rpc.endpoint` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Overrides `analysis.compatibility.policy` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

impl NetworkProfile {
    /// Validate the profile's overrides without applying them.
    pub fn validate(&self) -> Result<()> {
        if let Some(endpoint) = &self.endpoint {
            let _ = observatory_rpc::Endpoint::parse(endpoint)?;
        }
        if let Some(policy) = &self.policy {
            match policy.as_str() {
                "strict" | "lenient" => {}
                other => {
                    return Err(ObservatoryError::invalid(format!(
                        "unknown compatibility policy `{other}` in profile; \
                         expected strict or lenient"
                    )))
                }
            }
        }
        Ok(())
    }
}

/// Validate that `name` can be used as a profile key.
///
/// Profile keys are network labels, so a typo is rejected instead of silently
/// creating a profile that never matches a network.
pub fn validate_profile_name(name: &str) -> Result<()> {
    name.parse::<Network>().map(|_| ())
}

/// A secure-by-default CORS policy.
///
/// An empty `allowed_origins` list denies every cross-origin request. Credentials
/// are never enabled, so a wildcard origin can never be combined with cookies or
/// authorization state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Exact origins that may make cross-origin requests.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Methods advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Request headers advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_headers: Vec<String>,
}

impl CorsConfig {
    /// Whether `origin` may make cross-origin requests.
    #[must_use]
    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        self.allowed_origins
            .iter()
            .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(origin))
    }

    /// Whether a wildcard origin is configured.
    #[must_use]
    pub fn allows_any_origin(&self) -> bool {
        self.allowed_origins.iter().any(|origin| origin == "*")
    }

    /// Whether credentialed requests are enabled.
    ///
    /// This implementation never advertises `Access-Control-Allow-Credentials`,
    /// which keeps wildcard origins safe.
    #[must_use]
    pub fn credentials_allowed(&self) -> bool {
        false
    }

    /// The methods advertised during preflight.
    #[must_use]
    pub fn methods(&self) -> Vec<String> {
        if self.allowed_methods.is_empty() {
            ["GET", "POST", "PATCH", "DELETE", "OPTIONS"]
                .iter()
                .map(|method| (*method).to_string())
                .collect()
        } else {
            self.allowed_methods.clone()
        }
    }

    /// The headers advertised during preflight.
    #[must_use]
    pub fn headers(&self) -> Vec<String> {
        if self.allowed_headers.is_empty() {
            ["content-type", "authorization", "x-api-key"]
                .iter()
                .map(|header| (*header).to_string())
                .collect()
        } else {
            self.allowed_headers.clone()
        }
    }
}

impl PlatformConfig {
    /// Parse configuration from a JSON value, rejecting unknown fields.
    pub fn from_json(value: &Value) -> Result<Self> {
        let config: Self = serde_json::from_value(value.clone()).map_err(|error| {
            ObservatoryError::invalid(format!("invalid platform configuration: {error}"))
        })?;
        config.trusted_proxies.validate()?;
        config.security_headers.validate()?;
        Ok(config)
    }

    /// The effective limit for path.
    ///
    /// Exact-path overrides win; otherwise the global default applies.
    #[must_use]
    pub fn rate_limit_for(&self, path: &str) -> RateLimitConfig {
        self.route_limits
            .get(path)
            .copied()
            .unwrap_or(self.rate_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_sane() {
        let config = PlatformConfig::default();
        assert!(config.require_auth);
        assert_eq!(config.rate_limit.limit, 120);
    }

    #[test]
    fn parses_valid_configuration() {
        let config = PlatformConfig::from_json(&json!({
            "require_auth": false,
            "rate_limit": { "limit": 10, "window_secs": 30 }
        }))
        .unwrap();
        assert!(!config.require_auth);
        assert_eq!(config.rate_limit.limit, 10);
    }

    #[test]
    fn rejects_unknown_fields() {
        let error = PlatformConfig::from_json(&json!({ "unknown": true })).unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
    }

    #[test]
    fn cors_denies_by_default() {
        let config = PlatformConfig::default();
        assert!(!config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }

    #[test]
    fn parses_cors_allow_list() {
        let config = PlatformConfig::from_json(&json!({
            "cors": {
                "allowed_origins": ["https://app.example.com"],
                "allowed_methods": ["GET", "POST"],
                "allowed_headers": ["content-type"]
            }
        }))
        .unwrap();
        assert!(config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.is_allowed_origin("https://evil.example.com"));
        assert_eq!(config.cors.methods(), vec!["GET", "POST"]);
        assert_eq!(config.cors.headers(), vec!["content-type"]);
    }

    #[test]
    fn selecting_a_profile_applies_its_overrides() {
        let config = crate::ProjectConfig::parse(
            "analysis:\n  compatibility:\n    policy: strict\n\
             rpc:\n  endpoint: https://base.example.org\n\
             profiles:\n  testnet:\n    endpoint: https://testnet.example.org\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();

        assert!(
            !config
                .compatibility_policy_for(Some("testnet"))
                .unwrap()
                .function_removal_is_breaking
        );
        assert_eq!(
            config.rpc_endpoint_for(Some("testnet")).unwrap(),
            Some("https://testnet.example.org")
        );

        // Without a selection the base configuration still applies.
        assert!(
            config
                .compatibility_policy_for(None)
                .unwrap()
                .function_removal_is_breaking
        );
        assert_eq!(
            config.rpc_endpoint_for(None).unwrap(),
            Some("https://base.example.org")
        );
    }

    #[test]
    fn configured_default_profile_is_selected() {
        let config = crate::ProjectConfig::parse(
            "profile: public\nprofiles:\n  public:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();
        assert!(
            !config
                .compatibility_policy_for(None)
                .unwrap()
                .function_removal_is_breaking
        );
    }

    #[test]
    fn rejects_malformed_profile_names() {
        let error = crate::ProjectConfig::parse(
            "profiles:\n  devnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        assert!(error.to_string().contains("unknown network `devnet`"));
    }

    #[test]
    fn rejects_unknown_selected_profile() {
        let error = crate::ProjectConfig::parse(
            "profile: mainnet\nprofiles:\n  testnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown profile `mainnet`"));

        let config = crate::ProjectConfig::parse("{}", crate::ConfigFormat::Yaml).unwrap();
        let error = config.selected_profile(Some("testnet")).unwrap_err();
        assert!(error.to_string().contains("unknown profile `testnet`"));
    }

    #[test]
    fn rejects_invalid_profile_overrides() {
        for yaml in [
            "profiles:\n  testnet:\n    policy: wild\n",
            "profiles:\n  testnet:\n    endpoint: not-a-url\n",
        ] {
            let error = crate::ProjectConfig::parse(yaml, crate::ConfigFormat::Yaml).unwrap_err();
            assert!(matches!(error, ObservatoryError::InvalidInput(_)), "{yaml}");
        }
    }

    #[test]
    fn parses_and_validates_trusted_proxies() {
        let config = PlatformConfig::from_json(&json!({
            "trusted_proxies": { "cidrs": ["127.0.0.1/32", "10.0.0.0/8", "::1/128"] }
        }))
        .unwrap();
        assert!(!config.trusted_proxies.is_empty());
        let prefixes = config.trusted_proxies.prefixes().unwrap();
        assert!(prefixes
            .iter()
            .any(|cidr| cidr.contains("10.1.2.3".parse().unwrap())));
        assert!(!prefixes
            .iter()
            .any(|cidr| cidr.contains("192.168.1.1".parse().unwrap())));
        assert!(prefixes
            .iter()
            .any(|cidr| cidr.contains("::1".parse().unwrap())));
        assert!(!prefixes
            .iter()
            .any(|cidr| cidr.contains("2001:db8::1".parse().unwrap())));

        for invalid in ["not-an-ip", "10.0.0.0/33", "::1/129", "10.0.0.0/-1"] {
            let error = PlatformConfig::from_json(&json!({
                "trusted_proxies": { "cidrs": [invalid] }
            }))
            .unwrap_err();
            assert!(
                matches!(error, ObservatoryError::InvalidInput(_)),
                "{invalid}"
            );
        }
        assert!(PlatformConfig::default().trusted_proxies.is_empty());
    }

    #[test]
    fn security_headers_default_enable_and_validate() {
        let config = PlatformConfig::default();
        let headers = config.security_headers.effective_headers();
        assert_eq!(
            headers,
            vec![
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
            ]
        );

        let config = PlatformConfig::from_json(&json!({
            "security_headers": {
                "disabled": ["Referrer-Policy"],
                "headers": {
                    "cache-control": "private, max-age=60",
                    "X-Frame-Options": "DENY"
                }
            }
        }))
        .unwrap();
        let headers = config.security_headers.effective_headers();
        assert!(headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "private, max-age=60"));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "X-Frame-Options" && value == "DENY"));
        assert!(!headers.iter().any(|(name, _)| name == "Referrer-Policy"));
        assert_eq!(
            headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Cache-Control"))
                .count(),
            1
        );

        for value in ["bad\r\nInjected: yes", "bad\nvalue", "bad\u{7f}"] {
            let error = PlatformConfig::from_json(&json!({
                "security_headers": { "headers": { "X-Frame-Options": value } }
            }))
            .unwrap_err();
            assert!(
                matches!(error, ObservatoryError::InvalidInput(_)),
                "{value:?}"
            );
        }
        for name in ["Set-Cookie", "X-Custom", "Transfer-Encoding"] {
            let error = PlatformConfig::from_json(&json!({
                "security_headers": { "headers": { name: "value" } }
            }))
            .unwrap_err();
            assert!(matches!(error, ObservatoryError::InvalidInput(_)), "{name}");
        }

        let config = PlatformConfig::from_json(&json!({
            "security_headers": { "enabled": false }
        }))
        .unwrap();
        assert!(config.security_headers.effective_headers().is_empty());
    }

    #[test]
    fn wildcard_origin_never_enables_credentials() {
        let config = PlatformConfig::from_json(&json!({
            "cors": { "allowed_origins": ["*"] }
        }))
        .unwrap();
        assert!(config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }
}
