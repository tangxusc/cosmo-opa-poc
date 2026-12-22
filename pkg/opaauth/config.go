package opaauth

import (
	"fmt"
	"time"
)

const (
	// ModeEmbedded compiles and evaluates Rego policies directly in-process via OPA Go SDK v1.
	ModeEmbedded = "embedded"
	// ModeRemote calls an external OPA HTTP server via /v1/data/<package>/<rule>.
	ModeRemote = "remote"

	// FailClosed denies requests (HTTP 503) when policy evaluation fails or times out.
	FailClosed = "closed"
	// FailOpen allows requests on policy engine outage with high-severity audit warning.
	FailOpen = "open"
)

// Config holds the YAML/mapstructure configuration under modules.opaAuth.
type Config struct {
	// Enabled toggles policy enforcement (useful for progressive rollouts).
	Enabled *bool `mapstructure:"enabled"`

	// Mode is "embedded" (default) or "remote".
	Mode string `mapstructure:"mode"`

	// FailMode is "closed" (default, recommended) or "open".
	FailMode string `mapstructure:"fail_mode"`

	// PolicyPath is a file or directory containing .rego files (embedded mode).
	PolicyPath string `mapstructure:"policy_path"`

	// DataPath is a JSON/YAML data file loaded under data.* (embedded mode).
	DataPath string `mapstructure:"data_path"`

	// Query is the Rego query expression returning a decision object.
	Query string `mapstructure:"query"`

	// RemoteURL is the OPA REST endpoint (e.g., "http://127.0.0.1:8181/v1/data/cosmo/authz/decision").
	RemoteURL string `mapstructure:"remote_url"`

	// EvalTimeout is the per-request policy evaluation timeout (e.g. "100ms").
	EvalTimeout string `mapstructure:"eval_timeout"`

	// ReloadInterval polls local policy/data files for changes in embedded mode (e.g. "2s", "0" disables).
	ReloadInterval string `mapstructure:"reload_interval"`

	// JWTSecret is the HS256 secret used for standalone JWT verification (PoC convenience).
	// In production, prefer Cosmo Router built-in JWKS authentication or RS256/ES256 public keys.
	JWTSecret string `mapstructure:"jwt_secret"`

	// JWTPublicKeyPEM enables RS256 verification when configured (and guards against alg-confusion).
	JWTPublicKeyPEM string `mapstructure:"jwt_public_key_pem"`

	// ExpectedIssuer enforces JWT iss claim when non-empty.
	ExpectedIssuer string `mapstructure:"expected_issuer"`

	// ExpectedAudience enforces JWT aud claim when non-empty.
	ExpectedAudience string `mapstructure:"expected_audience"`

	// HMACSecret signs verified identity headers forwarded to subgraphs (X-OPA-Signature).
	HMACSecret string `mapstructure:"hmac_secret"`

	// TrustProxyMTLS enables trusting X-Client-Cert-Verify / X-Client-Cert-DN headers.
	TrustProxyMTLS bool `mapstructure:"trust_proxy_mtls"`

	// TrustForwardedFor controls whether X-Forwarded-For is inspected for client IP.
	TrustForwardedFor bool `mapstructure:"trust_forwarded_for"`

	// EnforcePreOrigin enables subgraph-level OPA checks in OnOriginRequest.
	EnforcePreOrigin *bool `mapstructure:"enforce_pre_origin"`

	// CacheEnabled toggles the bounded TTL decision cache.
	CacheEnabled bool `mapstructure:"cache_enabled"`

	// CacheTTL is the cache entry TTL (e.g. "15s").
	CacheTTL string `mapstructure:"cache_ttl"`

	// CacheMaxEntries caps memory usage of the decision cache.
	CacheMaxEntries int `mapstructure:"cache_max_entries"`

	// BypassPaths skips authn/authz for infrastructure paths (e.g. health/metrics).
	BypassPaths []string `mapstructure:"bypass_paths"`

	// StripInboundHeaders removes these headers before auth to prevent client spoofing.
	StripInboundHeaders []string `mapstructure:"strip_inbound_headers"`

	// AuditLogDecisions enables structured Zap JSON audit logs for every decision.
	AuditLogDecisions *bool `mapstructure:"audit_log_decisions"`

	// DryRun evaluates policies and logs/records metrics without blocking requests.
	DryRun bool `mapstructure:"dry_run"`

	// EnableFieldPruning rewrites GraphQL queries in RouterOnRequest to prune unauthorized
	// fields (and empty cross-subgraph branches) before Cosmo plans or calls any subgraph.
	EnableFieldPruning bool `mapstructure:"enable_field_pruning"`

	// CircuitBreakerThreshold opens the remote OPA circuit breaker after N consecutive failures.
	CircuitBreakerThreshold int `mapstructure:"circuit_breaker_threshold"`

	// CircuitBreakerCooldown is how long the circuit stays open before half-open probe.
	CircuitBreakerCooldown string `mapstructure:"circuit_breaker_cooldown"`

	// Parsed durations populated during normalizeAndValidate.
	evalTimeout            time.Duration
	reloadInterval         time.Duration
	cacheTTL               time.Duration
	circuitBreakerCooldown time.Duration
	enabled                bool
	enforcePreOrigin       bool
	auditLogDecisions      bool
}

func (c *Config) normalizeAndValidate() error {
	c.enabled = true
	if c.Enabled != nil {
		c.enabled = *c.Enabled
	}
	c.enforcePreOrigin = true
	if c.EnforcePreOrigin != nil {
		c.enforcePreOrigin = *c.EnforcePreOrigin
	}
	c.auditLogDecisions = true
	if c.AuditLogDecisions != nil {
		c.auditLogDecisions = *c.AuditLogDecisions
	}

	if c.Mode == "" {
		c.Mode = ModeEmbedded
	}
	if c.Mode != ModeEmbedded && c.Mode != ModeRemote {
		return fmt.Errorf("invalid mode %q: must be %q or %q", c.Mode, ModeEmbedded, ModeRemote)
	}

	if c.FailMode == "" {
		c.FailMode = FailClosed
	}
	if c.FailMode != FailClosed && c.FailMode != FailOpen {
		return fmt.Errorf("invalid fail_mode %q: must be %q or %q", c.FailMode, FailClosed, FailOpen)
	}

	if c.Query == "" {
		c.Query = "data.cosmo.authz.decision"
	}

	if c.Mode == ModeEmbedded && c.PolicyPath == "" {
		return fmt.Errorf("policy_path is required in embedded mode")
	}
	if c.Mode == ModeRemote && c.RemoteURL == "" {
		return fmt.Errorf("remote_url is required in remote mode")
	}

	if c.EvalTimeout == "" {
		c.evalTimeout = 100 * time.Millisecond
	} else {
		d, err := time.ParseDuration(c.EvalTimeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid eval_timeout %q", c.EvalTimeout)
		}
		c.evalTimeout = d
	}

	if c.ReloadInterval == "" || c.ReloadInterval == "0" {
		c.reloadInterval = 0
	} else {
		d, err := time.ParseDuration(c.ReloadInterval)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid reload_interval %q", c.ReloadInterval)
		}
		c.reloadInterval = d
	}

	if c.CacheTTL == "" {
		c.cacheTTL = 15 * time.Second
	} else {
		d, err := time.ParseDuration(c.CacheTTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid cache_ttl %q", c.CacheTTL)
		}
		c.cacheTTL = d
	}

	if c.CacheMaxEntries <= 0 {
		c.CacheMaxEntries = 4096
	}

	if c.CircuitBreakerThreshold <= 0 {
		c.CircuitBreakerThreshold = 5
	}
	if c.CircuitBreakerCooldown == "" {
		c.circuitBreakerCooldown = 10 * time.Second
	} else {
		d, err := time.ParseDuration(c.CircuitBreakerCooldown)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid circuit_breaker_cooldown %q", c.CircuitBreakerCooldown)
		}
		c.circuitBreakerCooldown = d
	}

	if len(c.BypassPaths) == 0 {
		c.BypassPaths = []string{"/health/live", "/health/ready", "/metrics"}
	}
	if len(c.StripInboundHeaders) == 0 {
		c.StripInboundHeaders = []string{
			"X-Auth-User",
			"X-Auth-Tenant",
			"X-Auth-Roles",
			"X-Auth-Type",
			"X-Auth-Scopes",
			"X-OPA-Decision-ID",
			"X-OPA-Policy-Version",
			"X-OPA-Signature",
			"X-Verified-User",
			"X-Verified-Tenant",
		}
	}

	return nil
}
