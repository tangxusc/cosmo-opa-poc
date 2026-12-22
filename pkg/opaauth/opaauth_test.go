package opaauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"
)

func generateRSAKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA pub: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return priv, string(pubPEM)
}

func TestAuthenticator_JWTSchemesAndAttacks(t *testing.T) {
	priv, pubPEM := generateRSAKeyPair(t)
	cfg := &Config{
		JWTSecret:        "super-secret-hs256",
		JWTPublicKeyPEM:  pubPEM,
		ExpectedIssuer:   "cosmo-poc-idp",
		ExpectedAudience: "cosmo-graphql",
		TrustProxyMTLS:   true,
		TrustForwardedFor: true,
	}
	a, err := newAuthenticator(cfg)
	if err != nil {
		t.Fatalf("newAuthenticator: %v", err)
	}

	makeHS := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		s, err := tok.SignedString([]byte(cfg.JWTSecret))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	makeRS := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	now := time.Now()
	validClaims := jwt.MapClaims{
		"sub":       "user-1",
		"iss":       "cosmo-poc-idp",
		"aud":       "cosmo-graphql",
		"exp":       now.Add(time.Hour).Unix(),
		"nbf":       now.Add(-time.Minute).Unix(),
		"tenant_id": "tenant-a",
		"roles":     []string{"viewer"},
	}

	t.Run("valid HS256", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+makeHS(validClaims))
		got := a.ExtractAuth(r, nil)
		if got.AuthError != "" || got.AuthType != "jwt" || got.Claims["sub"] != "user-1" {
			t.Fatalf("unexpected auth result: %+v", got)
		}
	})

	t.Run("valid RS256", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+makeRS(validClaims))
		got := a.ExtractAuth(r, nil)
		if got.AuthError != "" || got.AuthType != "jwt" || got.Claims["sub"] != "user-1" {
			t.Fatalf("unexpected auth result: %+v", got)
		}
	})

	t.Run("alg none attack rejected", func(t *testing.T) {
		tok := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims)
		s, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+s)
		got := a.ExtractAuth(r, nil)
		if got.AuthError == "" {
			t.Fatalf("expected alg=none to be rejected, got: %+v", got)
		}
	})

	t.Run("HS256 signed with RSA public key confusion attack rejected", func(t *testing.T) {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims)
		s, err := tok.SignedString([]byte(pubPEM))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+s)
		got := a.ExtractAuth(r, nil)
		if got.AuthError == "" {
			t.Fatalf("expected key-confusion attack to be rejected, got: %+v", got)
		}
	})

	t.Run("expired JWT rejected", func(t *testing.T) {
		expired := jwt.MapClaims{
			"sub": "u1", "iss": "cosmo-poc-idp", "aud": "cosmo-graphql",
			"exp": now.Add(-time.Hour).Unix(),
		}
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+makeHS(expired))
		got := a.ExtractAuth(r, nil)
		if !strings.Contains(got.AuthError, "expired") {
			t.Fatalf("expected expired error, got: %+v", got)
		}
	})

	t.Run("not-yet-valid nbf rejected", func(t *testing.T) {
		future := jwt.MapClaims{
			"sub": "u1", "iss": "cosmo-poc-idp", "aud": "cosmo-graphql",
			"exp": now.Add(2 * time.Hour).Unix(),
			"nbf": now.Add(time.Hour).Unix(),
		}
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("Authorization", "Bearer "+makeHS(future))
		got := a.ExtractAuth(r, nil)
		if !strings.Contains(got.AuthError, "not valid yet") {
			t.Fatalf("expected nbf error, got: %+v", got)
		}
	})

	t.Run("wrong issuer and audience rejected", func(t *testing.T) {
		badIss := jwt.MapClaims{"sub": "u1", "iss": "evil", "aud": "cosmo-graphql", "exp": now.Add(time.Hour).Unix()}
		r1 := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r1.Header.Set("Authorization", "Bearer "+makeHS(badIss))
		if !strings.Contains(a.ExtractAuth(r1, nil).AuthError, "issuer") {
			t.Fatal("expected issuer error")
		}

		badAud := jwt.MapClaims{"sub": "u1", "iss": "cosmo-poc-idp", "aud": "other", "exp": now.Add(time.Hour).Unix()}
		r2 := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r2.Header.Set("Authorization", "Bearer "+makeHS(badAud))
		if !strings.Contains(a.ExtractAuth(r2, nil).AuthError, "audience") {
			t.Fatal("expected audience error")
		}
	})

	t.Run("mTLS unverified header rejected", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("X-Client-Cert-Verify", "FAILED:expired")
		r.Header.Set("X-Client-Cert-DN", "CN=evil")
		got := a.ExtractAuth(r, nil)
		if got.AuthError == "" || got.MTLSVerified {
			t.Fatalf("expected unverified mTLS error, got: %+v", got)
		}
	})

	t.Run("mTLS ignored when trust_proxy_mtls is false", func(t *testing.T) {
		untrusted, _ := newAuthenticator(&Config{TrustProxyMTLS: false})
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.Header.Set("X-Client-Cert-Verify", "SUCCESS")
		r.Header.Set("X-Client-Cert-DN", "CN=billing-worker.internal,O=Acme")
		got := untrusted.ExtractAuth(r, nil)
		if got.AuthType != "none" {
			t.Fatalf("expected untrusted mTLS to be ignored, got: %+v", got)
		}
	})

	t.Run("X-Forwarded-For extraction", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		r.RemoteAddr = "10.0.0.1:54321"
		r.Header.Set("X-Forwarded-For", "203.0.113.42, 10.0.0.1")
		if ip := a.ExtractClientIP(r); ip != "203.0.113.42" {
			t.Fatalf("got IP %q, want 203.0.113.42", ip)
		}
	})
}

func TestExtractGraphQLOperation_AliasesFragmentsVarsDirectives(t *testing.T) {
	sdl := `
		directive @requiresMFA on FIELD_DEFINITION
		directive @requiresRole(role: String!) on FIELD_DEFINITION
		directive @internalOnly on FIELD_DEFINITION
		directive @public on FIELD_DEFINITION

		type User {
			id: ID!
			email: String!
			ssn: String @requiresMFA
		}
		type Order {
			id: ID!
			tenantId: String!
			paymentCardLast4: String @requiresRole(role: "finance_director")
		}
		type Query {
			publicCatalog: String @public
			user(id: ID!, tenantId: String!): User
			adminAuditLogs: [String!]! @internalOnly
		}
		type Mutation {
			refundOrder(orderId: ID!, amount: Float!, tenantId: String!): Boolean
		}
	`
	cache := NewSchemaCache(4)
	key := &struct{}{}
	idx := cache.GetOrParse(key, sdl)

	t.Run("alias and fragment cannot bypass canonical field extraction", func(t *testing.T) {
		query := `
			fragment UserSecrets on User {
				secretId: ssn
			}
			query sneaky($tid: String = "tenant-b") {
				harmless: adminAuditLogs
				u: user(id: "1", tenantId: $tid) {
					...UserSecrets
					... on User {
						mail: email
					}
				}
			}
		`
		ext, err := ExtractGraphQLOperation(query, "sneaky", `{}`, idx)
		if err != nil {
			t.Fatal(err)
		}
		fieldSet := map[string]bool{}
		for _, f := range ext.Fields {
			fieldSet[f] = true
		}
		for _, want := range []string{"Query.adminAuditLogs", "Query.user", "User.ssn", "User.email"} {
			if !fieldSet[want] {
				t.Errorf("missing canonical field %q in %v", want, ext.Fields)
			}
		}
		if ext.Arguments["Query.user"]["tenantId"] != "tenant-b" {
			t.Errorf("expected default variable tenantId=tenant-b, got %v", ext.Arguments["Query.user"])
		}
		if len(ext.Directives["User.ssn"]) == 0 || ext.Directives["User.ssn"][0] != "@requiresMFA" {
			t.Errorf("expected @requiresMFA on User.ssn, got %v", ext.Directives)
		}
		if len(ext.Directives["Query.adminAuditLogs"]) == 0 || ext.Directives["Query.adminAuditLogs"][0] != "@internalOnly" {
			t.Errorf("expected @internalOnly on Query.adminAuditLogs, got %v", ext.Directives)
		}
	})

	t.Run("multi-operation document without operationName flagged ambiguous", func(t *testing.T) {
		query := `
			query OpA { publicCatalog }
			query OpB { adminAuditLogs }
		`
		ext, err := ExtractGraphQLOperation(query, "", "", idx)
		if err != nil {
			t.Fatal(err)
		}
		if !ext.MultiOperationAmbiguous {
			t.Fatal("expected MultiOperationAmbiguous=true")
		}
	})

	t.Run("variable overrides default value for argument inspection", func(t *testing.T) {
		query := `mutation Refund($amt: Float = 10) { refundOrder(orderId: "o1", amount: $amt, tenantId: "tenant-a") }`
		ext, err := ExtractGraphQLOperation(query, "Refund", `{"amt": 50000}`, idx)
		if err != nil {
			t.Fatal(err)
		}
		if ext.Arguments["Mutation.refundOrder"]["amount"] != float64(50000) {
			t.Fatalf("expected amount=50000, got %#v", ext.Arguments["Mutation.refundOrder"]["amount"])
		}
	})
}

func TestEmbeddedEngine_AtomicHotReloadAndRollback(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policy.rego")
	v1 := `package cosmo.authz
import rego.v1
decision := {"allow": true, "http_status": 200, "code": "OK", "policy_version": "v1"}
`
	if err := os.WriteFile(policyFile, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode:           ModeEmbedded,
		PolicyPath:     dir,
		Query:          "data.cosmo.authz.decision",
		ReloadInterval: "0",
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEmbeddedEngine(cfg, zap.NewNop(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	d1, err := eng.Evaluate(context.Background(), &PolicyInput{})
	if err != nil || !d1.Allow || d1.PolicyVersion != "v1" {
		t.Fatalf("unexpected v1 decision: %+v err=%v", d1, err)
	}
	ep1 := eng.PolicyEpoch()

	// Write broken Rego syntax -> reload MUST fail and preserve v1!
	if err := os.WriteFile(policyFile, []byte(`package cosmo.authz {{{ BROKEN`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.ForceReload(context.Background()); err == nil {
		t.Fatal("expected broken policy reload to fail")
	}
	dStillV1, err := eng.Evaluate(context.Background(), &PolicyInput{})
	if err != nil || !dStillV1.Allow || dStillV1.PolicyVersion != "v1" {
		t.Fatalf("last-known-good snapshot was lost: %+v err=%v", dStillV1, err)
	}

	// Write valid v2 policy -> reload MUST atomically swap and bump epoch!
	v2 := `package cosmo.authz
import rego.v1
decision := {"allow": false, "http_status": 403, "code": "POLICY_V2_DENY", "policy_version": "v2"}
`
	if err := os.WriteFile(policyFile, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.ForceReload(context.Background()); err != nil {
		t.Fatalf("expected v2 reload to succeed: %v", err)
	}
	d2, err := eng.Evaluate(context.Background(), &PolicyInput{})
	if err != nil || d2.Allow || d2.PolicyVersion != "v2" || d2.Code != "POLICY_V2_DENY" {
		t.Fatalf("unexpected v2 decision: %+v err=%v", d2, err)
	}
	if eng.PolicyEpoch() <= ep1 {
		t.Fatalf("expected policy epoch bump (%d -> %d)", ep1, eng.PolicyEpoch())
	}
}

func TestDecisionCache_EpochAndTTLInvalidation(t *testing.T) {
	c := NewDecisionCache(80*time.Millisecond, 2)
	in := &PolicyInput{
		Stage:   "middleware",
		Request: RequestInput{ClientIP: "127.0.0.1", TimestampSec: 1734868800},
		Auth:    AuthInput{AuthType: "jwt", Claims: map[string]any{"sub": "u1"}},
		Operation: OperationInput{Name: "GetOrders", Type: "query"},
	}
	k1 := c.BuildKey(1, in)
	c.Set(k1, 1, &Decision{Allow: true, Code: "OK"})

	if d, ok := c.Get(k1, 1); !ok || !d.CacheHit {
		t.Fatalf("expected cache hit, got ok=%v d=%+v", ok, d)
	}
	if _, ok := c.Get(k1, 2); ok {
		t.Fatal("expected cache miss on newer policy epoch")
	}
	time.Sleep(100 * time.Millisecond)
	if _, ok := c.Get(k1, 1); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}
}

func TestRemoteEngine_CircuitBreaker(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{"allow": true, "http_status": 200, "code": "OK"},
		})
	}))
	defer srv.Close()

	cfg := &Config{
		Mode:                    ModeRemote,
		RemoteURL:               srv.URL,
		EvalTimeout:             "100ms",
		CircuitBreakerThreshold: 2,
		CircuitBreakerCooldown:  "120ms",
	}
	_ = cfg.normalizeAndValidate()
	eng := NewRemoteEngine(cfg)
	defer eng.Close()

	// Two failures trip the circuit breaker.
	for i := 0; i < 2; i++ {
		if _, err := eng.Evaluate(context.Background(), &PolicyInput{}); err == nil {
			t.Fatal("expected failure")
		}
	}
	// Third call should fast-fail locally without hitting the server.
	if _, err := eng.Evaluate(context.Background(), &PolicyInput{}); err == nil || !strings.Contains(err.Error(), "circuit breaker") {
		t.Fatalf("expected circuit breaker open error, got: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected circuit breaker to suppress call #3, server calls=%d", calls.Load())
	}
	// After cooldown, call succeeds again and resets breaker.
	time.Sleep(150 * time.Millisecond)
	d, err := eng.Evaluate(context.Background(), &PolicyInput{})
	if err != nil || !d.Allow {
		t.Fatalf("expected recovery after cooldown, d=%+v err=%v", d, err)
	}
}
