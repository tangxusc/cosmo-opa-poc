package opaauth

import (
	"context"
	"time"
)

// PolicyInput is the structured input document sent to OPA (input.*).
type PolicyInput struct {
	Stage     string         `json:"stage"` // "middleware", "pre_origin", or "post_origin"
	Subgraph  string         `json:"subgraph,omitempty"`
	Resource  map[string]any `json:"resource,omitempty"`
	Request   RequestInput   `json:"request"`
	Auth      AuthInput      `json:"auth"`
	Operation OperationInput `json:"operation"`
}

// RequestInput captures sanitized HTTP request metadata.
type RequestInput struct {
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	ClientIP     string            `json:"client_ip"`
	Headers      map[string]string `json:"headers"`
	TimestampSec int64             `json:"timestamp_sec"`
}

// AuthInput captures extracted authentication credentials or failure details.
type AuthInput struct {
	AuthType     string         `json:"auth_type"` // "jwt", "api_key", "mtls", "router_auth", "none"
	AuthError    string         `json:"auth_error"`
	Claims       map[string]any `json:"claims,omitempty"`
	APIKey       string         `json:"api_key,omitempty"`
	MTLSVerified bool           `json:"mtls_verified,omitempty"`
	MTLSDN       string         `json:"mtls_dn,omitempty"`
	ProviderID   string         `json:"provider_id,omitempty"`
}

// OperationInput captures parsed GraphQL operation context, AST fields, arguments, directives, and planner stats.
type OperationInput struct {
	Name                    string                      `json:"name"`
	Type                    string                      `json:"type"`
	Hash                    uint64                      `json:"hash"`
	Sha256Hash              string                      `json:"sha256_hash"`
	IsIntrospection         bool                        `json:"is_introspection"`
	MultiOperationAmbiguous bool                        `json:"multi_operation_ambiguous"`
	RootFields              []string                    `json:"root_fields"`
	Fields                  []string                    `json:"fields"`
	Arguments               map[string]map[string]any   `json:"arguments"`
	Directives              map[string][]string         `json:"directives"`
	RequiredRolesFromSchema map[string]string           `json:"required_roles_from_schema"`
	Complexity              ComplexityInput             `json:"complexity"`
	QueryPlan               QueryPlanInput              `json:"query_plan"`
}

// ComplexityInput mirrors Cosmo Router's query complexity measurements.
type ComplexityInput struct {
	Depth            int `json:"depth"`
	TotalFields      int `json:"total_fields"`
	RootFields       int `json:"root_fields"`
	RootFieldAliases int `json:"root_field_aliases"`
}

// QueryPlanInput mirrors Cosmo Router's query plan fetch statistics.
type QueryPlanInput struct {
	TotalSubgraphFetches int            `json:"total_subgraph_fetches"`
	SubgraphFetches      map[string]int `json:"subgraph_fetches,omitempty"`
}

// Decision represents the structured response evaluated by OPA.
type Decision struct {
	Allow         bool        `json:"allow"`
	HTTPStatus    int         `json:"http_status"`
	Code          string      `json:"code"`
	Reasons       []string    `json:"reasons"`
	MatchedRules  []string    `json:"matched_rules"`
	PolicyVersion string      `json:"policy_version"`
	Principal     Principal   `json:"principal"`
	Obligations   Obligations `json:"obligations"`

	// Runtime metadata added by the Go extension (not cached inside Rego).
	DecisionID string        `json:"-"`
	CacheHit   bool          `json:"-"`
	Duration   time.Duration `json:"-"`
	FailOpen   bool          `json:"-"`
}

// Principal describes the effective identity computed by OPA.
type Principal struct {
	Authenticated bool     `json:"authenticated"`
	AuthType      string   `json:"auth_type"`
	ID            string   `json:"id"`
	TenantID      string   `json:"tenant_id"`
	Roles         []string `json:"roles"`
	Scopes        []string `json:"scopes"`
	Clearance     int      `json:"clearance"`
	MFA           bool     `json:"mfa"`
	EmailVerified bool     `json:"email_verified"`
	JTI           string   `json:"jti"`
	BreakGlass    bool     `json:"break_glass"`
}

// Obligations describes actions the router must enforce after authorization.
type Obligations struct {
	Audit               bool              `json:"audit"`
	AuditLevel          string            `json:"audit_level"`
	Scopes              []string          `json:"scopes"`
	CrossTenantOverride bool              `json:"cross_tenant_override"`
	// RedactFields maps "TypeName.fieldName" -> strategy ("null" or "mask").
	RedactFields        map[string]string `json:"redact_fields,omitempty"`
	// PruneFields lists "TypeName.fieldName" coordinates to strip from the GraphQL AST pre-planning.
	PruneFields         []string          `json:"prune_fields,omitempty"`
}

// PolicyEngine abstracts embedded vs remote OPA policy evaluation.
type PolicyEngine interface {
	Evaluate(ctx context.Context, input *PolicyInput) (*Decision, error)
	PolicyEpoch() uint64
	Close() error
}
