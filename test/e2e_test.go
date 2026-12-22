package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/cosmo-opa-poc/pkg/opaauth"
	"github.com/example/cosmo-opa-poc/pkg/subgraphs"
	"github.com/golang-jwt/jwt/v5"
	"github.com/wundergraph/cosmo/router/core"
	"github.com/wundergraph/cosmo/router/pkg/config"
	"go.uber.org/zap"
)

const (
	testJWTSecret  = "test-hs256-secret-key-2026"
	testHMACSecret = "test-internal-hmac-secret-2026"
	testIssuer     = "cosmo-poc-idp"
	testAudience   = "cosmo-graphql"
)

type testEnv struct {
	cluster *subgraphs.Cluster
	router  *core.Router
	server  core.Server
	baseURL string
	mod     *opaauth.Module
	cleanup func()
}

func startTestEnv(t *testing.T, modCfg map[string]any, clockFn func() time.Time) *testEnv {
	t.Helper()
	cluster := subgraphs.StartCluster()

	mod := &opaauth.Module{}
	if clockFn != nil {
		mod.SetClock(clockFn)
	}

	logger := zap.NewNop()
	headerRules := config.HeaderRules{
		All: &config.GlobalHeaderRule{
			Request: []*config.RequestHeaderRule{
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-Auth-User"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-Auth-Tenant"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-Auth-Roles"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-Auth-Type"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-Auth-Scopes"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-OPA-Decision-ID"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-OPA-Policy-Version"},
				{Operation: config.HeaderRuleOperationPropagate, Named: "X-OPA-Signature"},
			},
		},
	}

	ctx := context.Background()
	r, err := core.NewRouter(
		ctx,
		core.WithLogger(logger),
		core.WithListenerAddr("127.0.0.1:0"),
		core.WithGraphQLPath("/graphql"),
		core.WithPlayground(false),
		core.WithIntrospection(true, config.IntrospectionConfiguration{Enabled: true}),
		core.WithStaticExecutionConfig(cluster.BuildRouterConfig()),
		core.WithCustomModules(mod),
		core.WithModulesConfig(map[string]any{
			opaauth.ModuleID: modCfg,
		}),
		core.WithHeaderRules(headerRules),
		core.WithSecurityConfig(config.SecurityConfiguration{
			ComplexityLimits: &config.ComplexityLimits{
				Mode: config.ComplexityLimitsModeMeasure,
			},
		}),
		core.WithBatching(&core.BatchingConfig{Enabled: false}),
		core.WithEngineExecutionConfig(config.EngineExecutionConfiguration{
			EnableSingleFlight: true,
		}),
		core.WithAuthorizationConfig(&config.AuthorizationConfiguration{
			RejectOperationIfUnauthorized: false,
		}),
	)
	if err != nil {
		cluster.Close()
		t.Fatalf("core.NewRouter: %v", err)
	}

	srv, err := r.NewServer(ctx)
	if err != nil {
		cluster.Close()
		t.Fatalf("router.NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cluster.Close()
		t.Fatalf("net.Listen: %v", err)
	}
	go func() {
		_ = srv.HttpServer().Serve(ln)
	}()

	baseURL := "http://" + ln.Addr().String()
	// Wait briefly for listener readiness.
	waitReady(t, baseURL+"/health/live")

	return &testEnv{
		cluster: cluster,
		router:  r,
		server:  srv,
		baseURL: baseURL,
		mod:     mod,
		cleanup: func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = r.Shutdown(shutCtx)
			cluster.Close()
		},
	}
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("router did not become ready at %s", url)
}

func defaultEmbeddedConfig(t *testing.T) map[string]any {
	t.Helper()
	policyDir, err := filepath.Abs("../policies")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"enabled":            true,
		"mode":               "embedded",
		"fail_mode":          "closed",
		"policy_path":        policyDir,
		"data_path":          filepath.Join(policyDir, "data.json"),
		"query":              "data.cosmo.authz.decision",
		"eval_timeout":       "200ms",
		"reload_interval":    "0",
		"jwt_secret":         testJWTSecret,
		"expected_issuer":    testIssuer,
		"expected_audience":  testAudience,
		"hmac_secret":        testHMACSecret,
		"trust_proxy_mtls":   true,
		"trust_forwarded_for": true,
		"enforce_pre_origin": true,
		"cache_enabled":      false,
		"audit_log_decisions": false,
	}
}

func signJWT(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = testIssuer
	}
	if _, ok := claims["aud"]; !ok {
		claims["aud"] = testAudience
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte(testJWTSecret))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type gqlResponse struct {
	Data   map[string]any   `json:"data"`
	Errors []map[string]any `json:"errors"`
}

func doGraphQL(t *testing.T, url, query, opName string, vars map[string]any, headers map[string]string) (int, http.Header, gqlResponse) {
	t.Helper()
	payload := map[string]any{
		"query": query,
	}
	if opName != "" {
		payload["operationName"] = opName
	}
	if vars != nil {
		payload["variables"] = vars
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, url+"/graphql", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http post /graphql: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var parsed gqlResponse
	_ = json.Unmarshal(raw, &parsed)
	return resp.StatusCode, resp.Header, parsed
}

func assertHasErrorCode(t *testing.T, resp gqlResponse, wantCode string) {
	t.Helper()
	if len(resp.Errors) == 0 {
		t.Fatalf("expected GraphQL error with code %q, got data=%v", wantCode, resp.Data)
	}
	for _, e := range resp.Errors {
		if ext, ok := e["extensions"].(map[string]any); ok {
			if code, _ := ext["code"].(string); code == wantCode {
				return
			}
		}
	}
	t.Fatalf("expected error code %q in %v", wantCode, resp.Errors)
}

func TestE2E_ComprehensiveEmbedded(t *testing.T) {
	// Pin clock to business hours: 2026-12-22T12:00:00Z
	bizTime := func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }
	env := startTestEnv(t, defaultEmbeddedConfig(t), bizTime)
	defer env.cleanup()

	viewerToken := signJWT(t, jwt.MapClaims{
		"sub": "user-viewer", "tenant_id": "tenant-a", "roles": []string{"viewer"},
		"clearance": 1, "mfa": false,
	})
	managerToken := signJWT(t, jwt.MapClaims{
		"sub": "user-mgr", "tenant_id": "tenant-a", "roles": []string{"manager"},
		"clearance": 2, "mfa": false,
	})
	financeMFAToken := signJWT(t, jwt.MapClaims{
		"sub": "user-cfo", "tenant_id": "tenant-a", "roles": []string{"finance_director"},
		"clearance": 3, "mfa": true,
	})
	adminMFAToken := signJWT(t, jwt.MapClaims{
		"sub": "user-admin", "tenant_id": "tenant-a", "roles": []string{"admin"},
		"clearance": 4, "mfa": true,
	})
	superAdminToken := signJWT(t, jwt.MapClaims{
		"sub": "user-root", "tenant_id": "tenant-internal", "roles": []string{"super_admin"},
		"clearance": 5, "mfa": true,
	})
	revokedToken := signJWT(t, jwt.MapClaims{
		"sub": "user-admin", "tenant_id": "tenant-a", "roles": []string{"admin"},
		"clearance": 4, "mfa": true, "jti": "jti-revoked-001",
	})
	suspendedToken := signJWT(t, jwt.MapClaims{
		"sub": "user-suspended-01", "tenant_id": "tenant-a", "roles": []string{"viewer"},
		"clearance": 1, "mfa": false,
	})
	expiredToken := signJWT(t, jwt.MapClaims{
		"sub": "user-old", "tenant_id": "tenant-a", "roles": []string{"viewer"},
		"exp": time.Now().Add(-10 * time.Minute).Unix(),
	})

	t.Run("health endpoints bypass OPA", func(t *testing.T) {
		resp, err := http.Get(env.baseURL + "/health/live")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /health/live, got resp=%v err=%v", resp, err)
		}
		_ = resp.Body.Close()
	})

	t.Run("public query allowed anonymously", func(t *testing.T) {
		status, hdr, body := doGraphQL(t, env.baseURL, `query PublicCatalog { publicCatalog systemVersion }`, "PublicCatalog", nil, nil)
		if status != 200 || len(body.Errors) > 0 || body.Data["publicCatalog"] != "public-items-v1" {
			t.Fatalf("status=%d body=%+v", status, body)
		}
		if hdr.Get("X-OPA-Decision-ID") == "" {
			t.Fatal("expected X-OPA-Decision-ID response header")
		}
	})

	t.Run("unauthenticated protected query returns 401", func(t *testing.T) {
		env.cluster.ResetCaptured()
		status, _, body := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, nil)
		if status != 401 {
			t.Fatalf("expected 401, got %d body=%+v", status, body)
		}
		assertHasErrorCode(t, body, "UNAUTHENTICATED")
		if len(env.cluster.Captured()) != 0 {
			t.Fatal("unauthorized request must never reach subgraphs")
		}
	})

	t.Run("invalid JWT does not downgrade to public operation", func(t *testing.T) {
		status, _, body := doGraphQL(t, env.baseURL, `query PublicCatalog { publicCatalog }`, "PublicCatalog", nil, map[string]string{
			"Authorization": "Bearer not.a.valid.jwt",
		})
		if status != 401 {
			t.Fatalf("expected 401 on invalid JWT even for @public field, got %d body=%+v", status, body)
		}
		assertHasErrorCode(t, body, "UNAUTHENTICATED")
	})

	t.Run("expired revoked and suspended JWT rejected", func(t *testing.T) {
		st1, _, _ := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + expiredToken})
		if st1 != 401 {
			t.Fatalf("expired token expected 401, got %d", st1)
		}
		st2, _, b2 := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + revokedToken})
		if st2 != 401 {
			t.Fatalf("revoked token expected 401, got %d", st2)
		}
		assertHasErrorCode(t, b2, "TOKEN_REVOKED")
		st3, _, _ := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + suspendedToken})
		if st3 != 401 {
			t.Fatalf("suspended user expected 401, got %d", st3)
		}
	})

	t.Run("anti-spoofing and HMAC-signed verified headers forwarded to subgraphs", func(t *testing.T) {
		env.cluster.ResetCaptured()
		status, _, body := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id item user { id name email } } }`, "GetOrder", nil, map[string]string{
			"Authorization":   "Bearer " + viewerToken,
			"X-Auth-User":     "forged-admin",
			"X-Auth-Roles":    "super_admin",
			"X-OPA-Signature": "forged-sig",
		})
		if status != 200 || len(body.Errors) > 0 {
			t.Fatalf("expected 200 with federated join, got status=%d body=%+v", status, body)
		}
		orderReqs := env.cluster.CapturedFor("orders")
		userReqs := env.cluster.CapturedFor("users")
		if len(orderReqs) == 0 || len(userReqs) == 0 {
			t.Fatalf("expected both orders (%d) and users (%d) subgraphs to be fetched", len(orderReqs), len(userReqs))
		}
		for _, r := range append(orderReqs, userReqs...) {
			if got := r.Headers.Get("X-Auth-User"); got != "user-viewer" {
				t.Fatalf("spoofing detected or missing user on %s: got %q", r.Subgraph, got)
			}
			if got := r.Headers.Get("X-Auth-Tenant"); got != "tenant-a" {
				t.Fatalf("wrong tenant on %s: got %q", r.Subgraph, got)
			}
			wantSig := opaauth.SignIdentityHeaders(
				testHMACSecret,
				r.Headers.Get("X-Auth-User"),
				r.Headers.Get("X-Auth-Tenant"),
				r.Headers.Get("X-Auth-Roles"),
				r.Headers.Get("X-OPA-Decision-ID"),
			)
			if r.Headers.Get("X-OPA-Signature") != wantSig {
				t.Fatalf("invalid HMAC signature forwarded to %s", r.Subgraph)
			}
		}
	})

	t.Run("OPA SetAuthenticationScopes feeds Cosmo native @requiresScopes", func(t *testing.T) {
		q := `query GetCard { order(id: "ord-1", tenantId: "tenant-a") { id paymentCardLast4 } }`
		st1, _, _ := doGraphQL(t, env.baseURL, q, "GetCard", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st1 != 403 {
			t.Fatalf("viewer expected 403 on paymentCardLast4, got %d", st1)
		}
		st2, _, b2 := doGraphQL(t, env.baseURL, q, "GetCard", nil, map[string]string{"Authorization": "Bearer " + financeMFAToken})
		if st2 != 200 || len(b2.Errors) > 0 {
			t.Fatalf("finance_director expected 200 on paymentCardLast4, got %d body=%+v", st2, b2)
		}
	})

	t.Run("GraphQL alias and fragment bypasses are blocked", func(t *testing.T) {
		env.cluster.ResetCaptured()
		// Alias bypass attempt
		st1, _, _ := doGraphQL(t, env.baseURL, `query Sneaky { harmless: adminAuditLogs }`, "Sneaky", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st1 != 403 {
			t.Fatalf("alias bypass should be 403, got %d", st1)
		}
		if len(env.cluster.CapturedFor("admin")) != 0 {
			t.Fatal("admin subgraph must not be hit")
		}
		// Named fragment bypass attempt
		fragQuery := `fragment Secret on User { hidden: ssn } query GetUser { user(id: "u-100", tenantId: "tenant-a") { id ...Secret } }`
		st2, _, _ := doGraphQL(t, env.baseURL, fragQuery, "GetUser", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st2 != 403 {
			t.Fatalf("named fragment bypass on User.ssn should be 403, got %d", st2)
		}
		// Inline fragment bypass attempt
		inlineQuery := `query GetUser { user(id: "u-100", tenantId: "tenant-a") { ... on User { ssn } } }`
		st3, _, _ := doGraphQL(t, env.baseURL, inlineQuery, "GetUser", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st3 != 403 {
			t.Fatalf("inline fragment bypass on User.ssn should be 403, got %d", st3)
		}
		// Admin with MFA succeeds
		st4, _, b4 := doGraphQL(t, env.baseURL, fragQuery, "GetUser", nil, map[string]string{"Authorization": "Bearer " + adminMFAToken})
		if st4 != 200 || len(b4.Errors) > 0 {
			t.Fatalf("admin+MFA should read User.ssn, got %d body=%+v", st4, b4)
		}
	})

	t.Run("variable argument ABAC rule for high-value refund", func(t *testing.T) {
		q := `mutation Refund($amt: Float!) { refundOrder(orderId: "ord-1", tenantId: "tenant-a", amount: $amt) }`
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "Refund", map[string]any{"amt": 5000}, map[string]string{"Authorization": "Bearer " + managerToken})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("manager refund 5000 should succeed, got %d body=%+v", st1, b1)
		}
		st2, _, _ := doGraphQL(t, env.baseURL, q, "Refund", map[string]any{"amt": 25000}, map[string]string{"Authorization": "Bearer " + managerToken})
		if st2 != 403 {
			t.Fatalf("manager refund 25000 should be 403, got %d", st2)
		}
		st3, _, b3 := doGraphQL(t, env.baseURL, q, "Refund", map[string]any{"amt": 25000}, map[string]string{"Authorization": "Bearer " + financeMFAToken})
		if st3 != 200 || len(b3.Errors) > 0 {
			t.Fatalf("finance_director+MFA refund 25000 should succeed, got %d body=%+v", st3, b3)
		}
	})

	t.Run("multi-tenant isolation and super_admin override", func(t *testing.T) {
		q := `query GetOrder { order(id: "ord-1", tenantId: "tenant-b") { id } }`
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + managerToken})
		if st1 != 403 {
			t.Fatalf("cross-tenant arg expected 403, got %d", st1)
		}
		assertHasErrorCode(t, b1, "TENANT_ISOLATION_VIOLATION")

		st2, _, b2 := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{
			"Authorization": "Bearer " + managerToken,
			"X-Tenant-Id":   "tenant-b",
		})
		if st2 != 403 {
			t.Fatalf("tenant header mismatch expected 403, got %d", st2)
		}
		assertHasErrorCode(t, b2, "TENANT_ISOLATION_VIOLATION")

		st3, _, b3 := doGraphQL(t, env.baseURL, q, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + superAdminToken})
		if st3 != 200 || len(b3.Errors) > 0 {
			t.Fatalf("super_admin cross-tenant override expected 200, got %d body=%+v", st3, b3)
		}
	})

	t.Run("API key authn, IP restriction, op restriction, expiry and revocation", func(t *testing.T) {
		q := `query GetOrders { orders(tenantId: "tenant-a") { id } }`
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "GetOrders", nil, map[string]string{"X-API-Key": "ak-service-orders-prod"})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("valid api key expected 200, got %d body=%+v", st1, b1)
		}
		st2, _, _ := doGraphQL(t, env.baseURL, q, "GetOrders", nil, map[string]string{
			"X-API-Key":       "ak-service-orders-prod",
			"X-Forwarded-For": "203.0.113.99",
		})
		if st2 != 403 {
			t.Fatalf("disallowed IP api key expected 403, got %d", st2)
		}
		st3, _, _ := doGraphQL(t, env.baseURL, `query ForbiddenOp { adminAuditLogs }`, "ForbiddenOp", nil, map[string]string{"X-API-Key": "ak-service-orders-prod"})
		if st3 != 403 {
			t.Fatalf("disallowed op api key expected 403, got %d", st3)
		}
		st4, _, _ := doGraphQL(t, env.baseURL, q, "GetOrders", nil, map[string]string{"X-API-Key": "ak-expired-key"})
		if st4 != 401 {
			t.Fatalf("expired api key expected 401, got %d", st4)
		}
		st5, _, _ := doGraphQL(t, env.baseURL, q, "GetOrders", nil, map[string]string{"X-API-Key": "ak-revoked-key"})
		if st5 != 401 {
			t.Fatalf("revoked api key expected 401, got %d", st5)
		}
	})

	t.Run("mTLS header authn and admin subgraph isolation", func(t *testing.T) {
		env.cluster.ResetCaptured()
		st1, _, _ := doGraphQL(t, env.baseURL, `query GetAdmin { adminAuditLogs }`, "GetAdmin", nil, map[string]string{
			"X-Client-Cert-Verify": "SUCCESS",
			"X-Client-Cert-DN":     "CN=readonly-cron.internal,O=Acme",
		})
		if st1 != 403 {
			t.Fatalf("readonly mTLS expected 403 on admin, got %d", st1)
		}
		if len(env.cluster.CapturedFor("admin")) != 0 {
			t.Fatal("admin subgraph must not be reached by readonly-cron mTLS")
		}
		st2, _, _ := doGraphQL(t, env.baseURL, `query GetAdmin { adminAuditLogs }`, "GetAdmin", nil, map[string]string{
			"X-Client-Cert-Verify": "FAILED",
			"X-Client-Cert-DN":     "CN=billing-worker.internal,O=Acme",
		})
		if st2 != 401 {
			t.Fatalf("failed mTLS verification expected 401, got %d", st2)
		}
	})

	t.Run("ABAC geo block, risk score MFA, admin CIDR, and schema directives", func(t *testing.T) {
		q := `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`
		st1, _, _ := doGraphQL(t, env.baseURL, q, "GetOrder", nil, map[string]string{
			"Authorization":     "Bearer " + viewerToken,
			"X-Request-Country": "XX",
		})
		if st1 != 403 {
			t.Fatalf("blocked country expected 403, got %d", st1)
		}
		st2, _, _ := doGraphQL(t, env.baseURL, q, "GetOrder", nil, map[string]string{
			"Authorization": "Bearer " + viewerToken,
			"X-Risk-Score":  "90",
		})
		if st2 != 403 {
			t.Fatalf("high risk score without MFA expected 403, got %d", st2)
		}
		st3, _, _ := doGraphQL(t, env.baseURL, q, "GetOrder", nil, map[string]string{
			"Authorization": "Bearer " + adminMFAToken,
			"X-Risk-Score":  "90",
		})
		if st3 != 200 {
			t.Fatalf("high risk score WITH MFA expected 200, got %d", st3)
		}
		st4, _, _ := doGraphQL(t, env.baseURL, `query GetAdmin { adminAuditLogs }`, "GetAdmin", nil, map[string]string{
			"Authorization":   "Bearer " + adminMFAToken,
			"X-Forwarded-For": "203.0.113.5",
		})
		if st4 != 403 {
			t.Fatalf("adminAuditLogs from external IP expected 403, got %d", st4)
		}
		st5, _, b5 := doGraphQL(t, env.baseURL, `query GetAdmin { adminAuditLogs }`, "GetAdmin", nil, map[string]string{
			"Authorization":   "Bearer " + adminMFAToken,
			"X-Forwarded-For": "10.0.0.8",
		})
		if st5 != 200 || len(b5.Errors) > 0 {
			t.Fatalf("adminAuditLogs from internal CIDR expected 200, got %d body=%+v", st5, b5)
		}
		// Schema directive @requiresRole(role: "admin") on updateTenantConfig
		st6, _, _ := doGraphQL(t, env.baseURL, `mutation Cfg { updateTenantConfig(tenantId: "tenant-a", key: "k", value: "v") }`, "Cfg", nil, map[string]string{
			"Authorization": "Bearer " + financeMFAToken,
		})
		if st6 != 403 {
			t.Fatalf("non-admin updateTenantConfig expected 403, got %d", st6)
		}
	})

	t.Run("introspection and multi-operation ambiguity protection", func(t *testing.T) {
		st1, _, _ := doGraphQL(t, env.baseURL, `query Intro { __schema { queryType { name } } }`, "Intro", nil, map[string]string{
			"Authorization": "Bearer " + viewerToken,
		})
		if st1 != 403 {
			t.Fatalf("viewer introspection in prod expected 403, got %d", st1)
		}
		st2, _, b2 := doGraphQL(t, env.baseURL, `query Intro { __schema { queryType { name } } }`, "Intro", nil, map[string]string{
			"Authorization": "Bearer " + adminMFAToken,
		})
		if st2 != 200 || len(b2.Errors) > 0 {
			t.Fatalf("admin introspection expected 200, got %d body=%+v", st2, b2)
		}
		st3, _, _ := doGraphQL(t, env.baseURL, `query A { publicCatalog } query B { adminAuditLogs }`, "", nil, map[string]string{
			"Authorization": "Bearer " + adminMFAToken,
		})
		if st3 != 403 && st3 != 400 {
			t.Fatalf("ambiguous multi-operation expected 400/403, got %d", st3)
		}
	})

	t.Run("complexity limit enforcement via OPA", func(t *testing.T) {
		// Build a query with 11 nested levels? Schema only allows User/Order depth 3, so test >80 total fields via repeated aliases.
		var sb strings.Builder
		sb.WriteString(`query Wide { `)
		for i := 0; i < 85; i++ {
			fmt.Fprintf(&sb, `f%d: systemVersion `, i)
		}
		sb.WriteString(`}`)
		st, _, body := doGraphQL(t, env.baseURL, sb.String(), "Wide", nil, map[string]string{
			"Authorization": "Bearer " + viewerToken,
		})
		if st != 403 {
			t.Fatalf("wide query exceeding max_total_fields expected 403, got %d body=%+v", st, body)
		}
		assertHasErrorCode(t, body, "COMPLEXITY_EXCEEDED")
	})

	t.Run("concurrent multi-tenant request deduplication isolation", func(t *testing.T) {
		tokenA := signJWT(t, jwt.MapClaims{
			"sub": "user-a", "tenant_id": "tenant-a", "roles": []string{"viewer"}, "clearance": 1,
		})
		tokenB := signJWT(t, jwt.MapClaims{
			"sub": "user-b", "tenant_id": "tenant-b", "roles": []string{"viewer"}, "clearance": 1,
		})
		const workers = 10
		var wg sync.WaitGroup
		errs := make(chan error, workers*2)
		for i := 0; i < workers; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				st, _, body := doGraphQL(t, env.baseURL, `query Shared { orders(tenantId: "tenant-a") { item tenantId } }`, "Shared", nil, map[string]string{"Authorization": "Bearer " + tokenA})
				if st != 200 || len(body.Errors) > 0 {
					errs <- fmt.Errorf("tenant-a failed: %d %v", st, body.Errors)
					return
				}
				orders := body.Data["orders"].([]any)
				item := orders[0].(map[string]any)["item"].(string)
				if !strings.Contains(item, "tenant-a") {
					errs <- fmt.Errorf("DEDUP LEAK! tenant-a got %q", item)
				}
			}()
			go func() {
				defer wg.Done()
				st, _, body := doGraphQL(t, env.baseURL, `query Shared { orders(tenantId: "tenant-b") { item tenantId } }`, "Shared", nil, map[string]string{"Authorization": "Bearer " + tokenB})
				if st != 200 || len(body.Errors) > 0 {
					errs <- fmt.Errorf("tenant-b failed: %d %v", st, body.Errors)
					return
				}
				orders := body.Data["orders"].([]any)
				item := orders[0].(map[string]any)["item"].(string)
				if !strings.Contains(item, "tenant-b") {
					errs <- fmt.Errorf("DEDUP LEAK! tenant-b got %q", item)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})
}

func TestE2E_RemoteOPAFailClosedFailOpenAndDryRun(t *testing.T) {
	policyDir, err := filepath.Abs("../policies")
	if err != nil {
		t.Fatal(err)
	}
	embedCfg := &opaauth.Config{
		Mode:           opaauth.ModeEmbedded,
		PolicyPath:     policyDir,
		DataPath:       filepath.Join(policyDir, "data.json"),
		Query:          "data.cosmo.authz.decision",
		ReloadInterval: "0",
	}
	embedded, err := opaauth.NewEmbeddedEngine(embedCfg, zap.NewNop(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer embedded.Close()

	var forceFail atomic.Bool
	opaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forceFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"simulated opa outage"}`))
			return
		}
		var req struct {
			Input opaauth.PolicyInput `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		d, evalErr := embedded.Evaluate(r.Context(), &req.Input)
		if evalErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision_id": "remote-dec-001",
			"result":      d,
		})
	}))
	defer opaSrv.Close()

	viewerToken := signJWT(t, jwt.MapClaims{
		"sub": "user-viewer", "tenant_id": "tenant-a", "roles": []string{"viewer"}, "clearance": 1,
	})

	t.Run("remote mode healthy and fail_closed on outage", func(t *testing.T) {
		forceFail.Store(false)
		cfg := map[string]any{
			"enabled":             true,
			"mode":                "remote",
			"fail_mode":           "closed",
			"remote_url":          opaSrv.URL + "/v1/data/cosmo/authz/decision",
			"eval_timeout":        "200ms",
			"jwt_secret":          testJWTSecret,
			"expected_issuer":     testIssuer,
			"expected_audience":   testAudience,
			"hmac_secret":         testHMACSecret,
			"enforce_pre_origin":  true,
			"audit_log_decisions": false,
		}
		env := startTestEnv(t, cfg, nil)
		defer env.cleanup()

		st1, _, b1 := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("healthy remote OPA expected 200, got %d body=%+v", st1, b1)
		}

		forceFail.Store(true)
		st2, _, b2 := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st2 != 503 {
			t.Fatalf("fail_closed outage expected 503, got %d body=%+v", st2, b2)
		}
		assertHasErrorCode(t, b2, "POLICY_ENGINE_ERROR")
	})

	t.Run("fail_open allows degraded traffic on outage", func(t *testing.T) {
		forceFail.Store(true)
		cfg := map[string]any{
			"enabled":             true,
			"mode":                "remote",
			"fail_mode":           "open",
			"remote_url":          opaSrv.URL + "/v1/data/cosmo/authz/decision",
			"eval_timeout":        "200ms",
			"jwt_secret":          testJWTSecret,
			"expected_issuer":     testIssuer,
			"expected_audience":   testAudience,
			"enforce_pre_origin":  false,
			"audit_log_decisions": false,
		}
		env := startTestEnv(t, cfg, nil)
		defer env.cleanup()

		st, _, b := doGraphQL(t, env.baseURL, `query GetOrder { order(id: "ord-1", tenantId: "tenant-a") { id } }`, "GetOrder", nil, map[string]string{"Authorization": "Bearer " + viewerToken})
		if st != 200 || len(b.Errors) > 0 {
			t.Fatalf("fail_open outage expected 200, got %d body=%+v", st, b)
		}
	})

	t.Run("dry_run evaluates policy without blocking", func(t *testing.T) {
		cfg := defaultEmbeddedConfig(t)
		cfg["dry_run"] = true
		env := startTestEnv(t, cfg, nil)
		defer env.cleanup()

		st, hdr, b := doGraphQL(t, env.baseURL, `query GetOrders { orders(tenantId: "tenant-a") { id } }`, "GetOrders", nil, nil)
		if st != 200 || len(b.Errors) > 0 {
			t.Fatalf("dry_run expected 200, got %d body=%+v", st, b)
		}
		if hdr.Get("X-OPA-Decision-ID") == "" {
			t.Fatal("expected decision ID even in dry_run")
		}
	})
}
