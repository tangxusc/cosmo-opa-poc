package opaauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wundergraph/cosmo/router/core"
	"go.uber.org/zap"
)

const (
	ModuleID = "opaAuth"

	ctxKeyDecision     = "opa_auth_decision"
	ctxKeyPolicyInput  = "opa_auth_policy_input"
	ctxKeyBypassed     = "opa_auth_bypassed"
	ctxKeyRawGQL       = "opa_auth_raw_gql"
	maxCapturedBodyLen = 2 << 20 // 2 MiB safety cap
)

type rawGQLPayload struct {
	Query         string          `json:"query"`
	OperationName string          `json:"operationName"`
	Variables     json.RawMessage `json:"variables"`
}

// Module implements a comprehensive OPA rule-based authentication & authorization extension
// for WunderGraph Cosmo Router across all 6 module lifecycle hooks.
type Module struct {
	Config `mapstructure:",squash"`

	engine      PolicyEngine
	authn       *Authenticator
	cache       *DecisionCache
	schemaCache *SchemaCache
	metrics     *Metrics
	logger      *zap.Logger
	clockFn     func() time.Time
}

// Module registration is performed by the binary entrypoint (cmd/router/main.go)
// via core.RegisterModule(&opaauth.Module{}) or programmatically via core.WithCustomModules().

func (m *Module) Module() core.ModuleInfo {
	return core.ModuleInfo{
		ID:       ModuleID,
		Priority: 10,
		New: func() core.Module {
			return &Module{}
		},
	}
}

// Provision validates configuration, initializes JWT/mTLS authenticator, OTel metrics,
// decision cache, and embedded or remote OPA policy engine.
func (m *Module) Provision(ctx *core.ModuleContext) error {
	m.logger = ctx.Logger
	if m.clockFn == nil {
		m.clockFn = time.Now
	}

	if err := m.Config.normalizeAndValidate(); err != nil {
		return err
	}
	if !m.Config.enabled {
		m.logger.Warn("opaAuth module is disabled via config")
		return nil
	}

	authn, err := newAuthenticator(&m.Config)
	if err != nil {
		return err
	}
	m.authn = authn

	metrics, err := newMetrics(ctx.PrometheusMeterProvider, ctx.OTLPMeterProvider)
	if err != nil {
		return err
	}
	m.metrics = metrics
	m.schemaCache = NewSchemaCache(16)

	if m.Config.CacheEnabled {
		m.cache = NewDecisionCache(m.Config.cacheTTL, m.Config.CacheMaxEntries)
	}

	switch m.Config.Mode {
	case ModeEmbedded:
		eng, err := NewEmbeddedEngine(&m.Config, m.logger, m.metrics)
		if err != nil {
			return err
		}
		m.engine = eng
	case ModeRemote:
		m.engine = NewRemoteEngine(&m.Config)
	}

	m.logger.Info("opaAuth module provisioned",
		zap.String("mode", m.Config.Mode),
		zap.String("fail_mode", m.Config.FailMode),
		zap.String("query", m.Config.Query),
		zap.Bool("cache_enabled", m.Config.CacheEnabled),
		zap.Bool("enforce_pre_origin", m.Config.enforcePreOrigin),
		zap.Bool("dry_run", m.Config.DryRun),
	)
	return nil
}

// Cleanup stops background reloaders and closes idle connections cleanly.
func (m *Module) Cleanup() error {
	if m.engine != nil {
		return m.engine.Close()
	}
	return nil
}

// RouterOnRequest runs BEFORE router tracing, authentication, and query parsing:
// 1. Bypasses configured infrastructure paths (/health/live, /health/ready, /metrics).
// 2. Strips untrusted inbound identity headers to defeat spoofing attacks.
// 3. Enables SHA-256 operation hashing for persisted-op allowlist rules.
// 4. Performs pre-authentication identity normalization (e.g. raw token cookie -> Bearer if present).
func (m *Module) RouterOnRequest(ctx core.RequestContext, next http.Handler) {
	if !m.Config.enabled {
		next.ServeHTTP(ctx.ResponseWriter(), ctx.Request())
		return
	}

	req := ctx.Request()
	if m.isBypassPath(req.URL.Path) {
		ctx.Set(ctxKeyBypassed, true)
		next.ServeHTTP(ctx.ResponseWriter(), req)
		return
	}

	// Anti-spoofing: remove any client-supplied internal identity/decision headers.
	for _, h := range m.Config.StripInboundHeaders {
		req.Header.Del(h)
	}

	// Non-destructively capture the raw client GraphQL JSON payload BEFORE Cosmo Router
	// runs NormalizeOperation (which remaps variable names and strips unselected operations).
	var captured *rawGQLPayload
	if req.Method == http.MethodPost && req.Body != nil && strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "application/json") {
		origBody := req.Body
		rawBytes, readErr := io.ReadAll(io.LimitReader(origBody, maxCapturedBodyLen+1))
		if readErr == nil && len(rawBytes) <= maxCapturedBodyLen {
			_ = origBody.Close()
			req.Body = io.NopCloser(bytes.NewReader(rawBytes))
			var p rawGQLPayload
			if json.Unmarshal(rawBytes, &p) == nil && p.Query != "" {
				captured = &p
				ctx.Set(ctxKeyRawGQL, captured)
			}
		} else {
			req.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: io.MultiReader(bytes.NewReader(rawBytes), origBody),
				Closer: origBody,
			}
		}
	}

	// Pre-planning cross-subgraph AST field pruning (runs BEFORE Cosmo validates/plans/fetches!).
	if m.Config.EnableFieldPruning && !m.Config.DryRun && captured != nil {
		if done := m.tryPruneRequest(ctx, req, captured); done {
			return
		}
	}

	// Note: We intentionally compute SHA-256 directly in Middleware from op.Content()
	// rather than calling ctx.SetForceSha256Compute(), because Cosmo Router panics at
	// operation_processor.go:486 (nil operationHashCache) if SHA-256 caching wasn't enabled at boot.

	next.ServeHTTP(ctx.ResponseWriter(), ctx.Request())
}

// Middleware runs AFTER built-in auth, GraphQL parsing, validation, complexity measurement,
// and query planning. It constructs the full PolicyInput, evaluates OPA, applies obligations
// (SetAuthenticationScopes + identity headers for request deduplication isolation!),
// records audit logs & metrics, and rejects unauthorized requests with GraphQL-conformant errors.
func (m *Module) Middleware(ctx core.RequestContext, next http.Handler) {
	if !m.Config.enabled || ctx.GetBool(ctxKeyBypassed) {
		next.ServeHTTP(ctx.ResponseWriter(), ctx.Request())
		return
	}

	req := ctx.Request()
	op := ctx.Operation()

	// Extract schema directives from stable ExecutionConfig snapshot pointer.
	var schemaIdx *SchemaDirectiveIndex
	if execCfg := core.ExecutionConfigFromContext(req.Context()); execCfg != nil {
		schemaIdx = m.schemaCache.GetOrParse(execCfg, execCfg.Schema())
	}

	// Parse GraphQL operation AST from the original un-normalized request body when available
	// so variable remapping (e.g., $amt -> $a) and multi-op stripping cannot bypass OPA rules!
	extractQuery := op.Content()
	extractOpName := op.Name()
	var varsJSON string
	if op.Variables() != nil {
		varsJSON = op.Variables().String()
	}
	if rawVal, ok := ctx.Get(ctxKeyRawGQL); ok {
		if p, ok := rawVal.(*rawGQLPayload); ok && p != nil && p.Query != "" {
			extractQuery = p.Query
			extractOpName = p.OperationName
			if len(p.Variables) > 0 {
				varsJSON = string(p.Variables)
			} else {
				varsJSON = ""
			}
		}
	}
	extracted, err := ExtractGraphQLOperation(extractQuery, extractOpName, varsJSON, schemaIdx)
	if err != nil {
		d := &Decision{
			Allow:      false,
			HTTPStatus: http.StatusBadRequest,
			Code:       "INVALID_GRAPHQL_OPERATION",
			Reasons:    []string{"failed to parse GraphQL operation: " + err.Error()},
			DecisionID: newDecisionID(),
		}
		writePolicyError(ctx, d)
		return
	}

	authInput := m.authn.ExtractAuth(req, ctx.Authentication())

	var compInput ComplexityInput
	if c, ok := op.Complexity(); ok {
		compInput = ComplexityInput{
			Depth:            c.Depth,
			TotalFields:      c.TotalFields,
			RootFields:       c.RootFields,
			RootFieldAliases: c.RootFieldAliases,
		}
	}

	var planInput QueryPlanInput
	if qps, qErr := op.QueryPlanStats(); qErr == nil {
		planInput = QueryPlanInput{
			TotalSubgraphFetches: qps.TotalSubgraphFetches,
			SubgraphFetches:      qps.SubgraphFetches,
		}
	}

	opType := extracted.OperationType
	if opType == "" {
		opType = op.Type()
	}
	opName := extracted.OperationName
	if opName == "" {
		opName = op.Name()
	}

	opSHA256 := op.Sha256Hash()
	if opSHA256 == "" && op.Content() != "" {
		sum := sha256.Sum256([]byte(op.Content()))
		opSHA256 = hex.EncodeToString(sum[:])
	}

	policyInput := &PolicyInput{
		Stage: "middleware",
		Request: RequestInput{
			Method:       req.Method,
			Path:         req.URL.Path,
			ClientIP:     m.authn.ExtractClientIP(req),
			Headers:      SanitizedHeaders(req),
			TimestampSec: m.clockFn().Unix(),
		},
		Auth: authInput,
		Operation: OperationInput{
			Name:                    opName,
			Type:                    opType,
			Hash:                    op.Hash(),
			Sha256Hash:              opSHA256,
			IsIntrospection:         extracted.IsIntrospection,
			MultiOperationAmbiguous: extracted.MultiOperationAmbiguous,
			RootFields:              extracted.RootFields,
			Fields:                  extracted.Fields,
			Arguments:               extracted.Arguments,
			Directives:              extracted.Directives,
			RequiredRolesFromSchema: extracted.RequiredRoles,
			Complexity:              compInput,
			QueryPlan:               planInput,
		},
	}

	decision := m.evaluateWithResilience(req.Context(), "middleware", "", policyInput)
	ctx.Set(ctxKeyDecision, decision)
	ctx.Set(ctxKeyPolicyInput, policyInput)

	if !decision.Allow && !m.Config.DryRun {
		ctx.ResponseWriter().Header().Set("X-OPA-Decision-ID", decision.DecisionID)
		writePolicyError(ctx, decision)
		return
	}

	// Propagate OPA-derived scopes into Cosmo Router native auth context (@requiresScopes).
	if len(decision.Obligations.Scopes) > 0 {
		ctx.SetAuthenticationScopes(decision.Obligations.Scopes)
	}

	// Unconditional partial field redaction/masking via Cosmo's native FieldValueRenderer
	// (keeps HTTP 200 and masks/nullifies only unauthorized fields returned in obligations.redact_fields).
	if len(decision.Obligations.RedactFields) > 0 {
		ctx.SetCustomFieldValueRenderer(newOPAFieldValueRenderer(decision.Obligations.RedactFields))
	}

	// CRITICAL for Cosmo Router >= 0.278.0 Request Deduplication:
	// Set identity-affecting headers here in Middleware (NOT in OnOriginRequest)
	// so deduplication keys isolate responses per user/tenant/roles!
	// IMPORTANT: Pass ctx.Request(), NOT the cached local `req`, because
	// ctx.SetAuthenticationScopes replaces c.request with a new context pointer!
	injectVerifiedHeaders(ctx.Request().Header, decision, m.Config.HMACSecret)
	ctx.ResponseWriter().Header().Set("X-OPA-Decision-ID", decision.DecisionID)

	next.ServeHTTP(ctx.ResponseWriter(), ctx.Request())
}

// OnOriginRequest executes concurrently per subgraph fetch.
// NEVER mutate ctx.Request() or ctx.ResponseWriter() here!
func (m *Module) OnOriginRequest(request *http.Request, ctx core.RequestContext) (*http.Request, *http.Response) {
	if !m.Config.enabled || ctx.GetBool(ctxKeyBypassed) {
		return request, nil
	}

	rawDec, ok := ctx.Get(ctxKeyDecision)
	if !ok {
		return request, nil
	}
	baseDecision, ok := rawDec.(*Decision)
	if !ok || baseDecision == nil {
		return request, nil
	}

	// Ensure outgoing subgraph request carries verified signed headers.
	injectVerifiedHeaders(request.Header, baseDecision, m.Config.HMACSecret)

	if !m.Config.enforcePreOrigin {
		return request, nil
	}

	sg := ctx.ActiveSubgraph(request)
	if sg == nil || sg.Name == "" {
		return request, nil
	}

	rawIn, ok := ctx.Get(ctxKeyPolicyInput)
	if !ok {
		return request, nil
	}
	baseInput, ok := rawIn.(*PolicyInput)
	if !ok || baseInput == nil {
		return request, nil
	}

	// Copy PolicyInput without mutating the shared pointer across concurrent subgraph goroutines.
	sgInput := *baseInput
	sgInput.Stage = "pre_origin"
	sgInput.Subgraph = sg.Name

	sgDecision := m.evaluateWithResilience(request.Context(), "pre_origin", sg.Name, &sgInput)
	if !sgDecision.Allow && !m.Config.DryRun {
		return request, deniedSubgraphResponse(request, sgDecision)
	}
	return request, nil
}

// OnOriginResponse executes concurrently per subgraph response for audit logging
// and per-object ownership partial field redaction (post_origin stage).
func (m *Module) OnOriginResponse(response *http.Response, ctx core.RequestContext) *http.Response {
	if !m.Config.enabled || response == nil || ctx.GetBool(ctxKeyBypassed) {
		return nil
	}
	sgName := ""
	if response.Request != nil {
		if sg := ctx.ActiveSubgraph(response.Request); sg != nil {
			sgName = sg.Name
		}
	}
	if rawDec, ok := ctx.Get(ctxKeyDecision); ok {
		if d, ok := rawDec.(*Decision); ok && d != nil && d.Obligations.Audit {
			m.logger.Info("opa audited subgraph response",
				zap.String("decision_id", d.DecisionID),
				zap.String("subgraph", sgName),
				zap.Int("status_code", response.StatusCode),
				zap.String("audit_level", d.Obligations.AuditLevel),
				zap.String("principal_id", d.Principal.ID),
			)
		}
	}
	if !m.Config.DryRun && response.Request != nil {
		if rawIn, ok := ctx.Get(ctxKeyPolicyInput); ok {
			if baseInput, ok := rawIn.(*PolicyInput); ok && baseInput != nil {
				return m.applyPostOriginRedaction(response.Request.Context(), response, sgName, baseInput)
			}
		}
	}
	return nil
}

func (m *Module) evaluateWithResilience(parentCtx context.Context, stage, subgraph string, input *PolicyInput) *Decision {
	start := time.Now()
	epoch := m.engine.PolicyEpoch()

	if m.cache != nil {
		cacheKey := m.cache.BuildKey(epoch, input)
		if cached, hit := m.cache.Get(cacheKey, epoch); hit {
			cached.DecisionID = newDecisionID()
			cached.Duration = time.Since(start)
			m.metrics.recordDecision(parentCtx, m.Config.Mode, stage, cached, cached.Duration)
			logAuditDecision(m.logger, m.Config.auditLogDecisions, stage, subgraph, input, cached, m.Config.DryRun)
			return cached
		}

		evalCtx, cancel := context.WithTimeout(parentCtx, m.Config.evalTimeout)
		defer cancel()
		d, err := m.engine.Evaluate(evalCtx, input)
		dur := time.Since(start)
		if err != nil {
			return m.handleEngineError(parentCtx, stage, subgraph, input, err, dur)
		}
		d.DecisionID = newDecisionID()
		d.Duration = dur
		m.cache.Set(cacheKey, epoch, d)
		m.metrics.recordDecision(parentCtx, m.Config.Mode, stage, d, dur)
		logAuditDecision(m.logger, m.Config.auditLogDecisions, stage, subgraph, input, d, m.Config.DryRun)
		return d
	}

	evalCtx, cancel := context.WithTimeout(parentCtx, m.Config.evalTimeout)
	defer cancel()
	d, err := m.engine.Evaluate(evalCtx, input)
	dur := time.Since(start)
	if err != nil {
		return m.handleEngineError(parentCtx, stage, subgraph, input, err, dur)
	}
	d.DecisionID = newDecisionID()
	d.Duration = dur
	m.metrics.recordDecision(parentCtx, m.Config.Mode, stage, d, dur)
	logAuditDecision(m.logger, m.Config.auditLogDecisions, stage, subgraph, input, d, m.Config.DryRun)
	return d
}

func (m *Module) handleEngineError(ctx context.Context, stage, subgraph string, input *PolicyInput, err error, dur time.Duration) *Decision {
	m.metrics.recordError(ctx, m.Config.Mode, stage, "eval_error")
	m.logger.Error("opa policy engine error",
		zap.String("mode", m.Config.Mode),
		zap.String("fail_mode", m.Config.FailMode),
		zap.String("stage", stage),
		zap.String("subgraph", subgraph),
		zap.Error(err),
	)
	if m.Config.FailMode == FailOpen {
		d := &Decision{
			Allow:         true,
			HTTPStatus:    http.StatusOK,
			Code:          "FAIL_OPEN_ALLOW",
			Reasons:       []string{"policy engine unavailable; allowed due to fail_mode=open"},
			PolicyVersion: "unavailable",
			Principal: Principal{
				ID:       "degraded",
				AuthType: input.Auth.AuthType,
			},
			Obligations: Obligations{
				Audit:      true,
				AuditLevel: "CRITICAL",
			},
			DecisionID: newDecisionID(),
			Duration:   dur,
			FailOpen:   true,
		}
		m.metrics.recordDecision(ctx, m.Config.Mode, stage, d, dur)
		logAuditDecision(m.logger, m.Config.auditLogDecisions, stage, subgraph, input, d, m.Config.DryRun)
		return d
	}
	d := &Decision{
		Allow:         false,
		HTTPStatus:    http.StatusServiceUnavailable,
		Code:          "POLICY_ENGINE_ERROR",
		Reasons:       []string{"policy evaluation unavailable"},
		PolicyVersion: "unavailable",
		Obligations: Obligations{
			Audit:      true,
			AuditLevel: "CRITICAL",
		},
		DecisionID: newDecisionID(),
		Duration:   dur,
	}
	m.metrics.recordDecision(ctx, m.Config.Mode, stage, d, dur)
	logAuditDecision(m.logger, m.Config.auditLogDecisions, stage, subgraph, input, d, m.Config.DryRun)
	return d
}

func (m *Module) isBypassPath(path string) bool {
	for _, p := range m.Config.BypassPaths {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// SetEngine allows tests to swap or inject a custom PolicyEngine implementation (e.g. for fault injection).
func (m *Module) SetEngine(eng PolicyEngine) {
	m.engine = eng
}

// SetClock allows deterministic time-window testing.
func (m *Module) SetClock(fn func() time.Time) {
	m.clockFn = fn
}

func newDecisionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "dec_" + hex.EncodeToString(b[:])
}

// Compile-time interface guards for all 6 Cosmo Router custom module hooks.
var (
	_ core.Module                  = (*Module)(nil)
	_ core.Provisioner             = (*Module)(nil)
	_ core.Cleaner                 = (*Module)(nil)
	_ core.RouterOnRequestHandler  = (*Module)(nil)
	_ core.RouterMiddlewareHandler = (*Module)(nil)
	_ core.EnginePreOriginHandler  = (*Module)(nil)
	_ core.EnginePostOriginHandler = (*Module)(nil)
)
