package test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/cosmo-opa-poc/pkg/opaauth"
	"go.uber.org/zap"
)

func sampleBenchmarkInput() *opaauth.PolicyInput {
	return &opaauth.PolicyInput{
		Stage: "middleware",
		Request: opaauth.RequestInput{
			Method:       "POST",
			Path:         "/graphql",
			ClientIP:     "10.0.0.8",
			Headers:      map[string]string{"x-tenant-id": "tenant-a"},
			TimestampSec: 1797940800,
		},
		Auth: opaauth.AuthInput{
			AuthType: "jwt",
			Claims: map[string]any{
				"sub":       "bench-user",
				"tenant_id": "tenant-a",
				"roles":     []string{"manager"},
				"clearance": 2,
				"mfa":       true,
			},
		},
		Operation: opaauth.OperationInput{
			Name:       "GetOrder",
			Type:       "query",
			Sha256Hash: "abc123def456",
			RootFields: []string{"order"},
			Fields:     []string{"Query.order", "Order.id", "Order.item"},
			Arguments:  map[string]map[string]any{"Query.order": {"id": "ord-1", "tenantId": "tenant-a"}},
			Directives: map[string][]string{},
			Complexity: opaauth.ComplexityInput{Depth: 2, TotalFields: 3, RootFields: 1},
			QueryPlan:  opaauth.QueryPlanInput{TotalSubgraphFetches: 1},
		},
	}
}

func newBenchEmbedded(b *testing.B) *opaauth.EmbeddedEngine {
	b.Helper()
	policyDir, err := filepath.Abs("../policies")
	if err != nil {
		b.Fatal(err)
	}
	cfg := &opaauth.Config{
		Mode:           opaauth.ModeEmbedded,
		PolicyPath:     policyDir,
		DataPath:       filepath.Join(policyDir, "data.json"),
		Query:          "data.cosmo.authz.decision",
		ReloadInterval: "0",
	}
	eng, err := opaauth.NewEmbeddedEngine(cfg, zap.NewNop(), nil)
	if err != nil {
		b.Fatal(err)
	}
	return eng
}

func BenchmarkOPA_Embedded_Direct(b *testing.B) {
	eng := newBenchEmbedded(b)
	defer eng.Close()
	in := sampleBenchmarkInput()
	ctx := context.Background()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d, err := eng.Evaluate(ctx, in)
		if err != nil || !d.Allow {
			b.Fatalf("eval failed: d=%+v err=%v", d, err)
		}
	}
}

func BenchmarkOPA_Embedded_Parallel(b *testing.B) {
	eng := newBenchEmbedded(b)
	defer eng.Close()
	in := sampleBenchmarkInput()
	ctx := context.Background()

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			d, err := eng.Evaluate(ctx, in)
			if err != nil || !d.Allow {
				b.Fatalf("eval failed: d=%+v err=%v", d, err)
			}
		}
	})
}

func BenchmarkOPA_DecisionCache_Hit(b *testing.B) {
	eng := newBenchEmbedded(b)
	defer eng.Close()
	cache := opaauth.NewDecisionCache(30*time.Second, 4096)
	in := sampleBenchmarkInput()
	d, err := eng.Evaluate(context.Background(), in)
	if err != nil || !d.Allow {
		b.Fatalf("warmup eval failed: %v", err)
	}
	epoch := eng.PolicyEpoch()
	cache.Set(cache.BuildKey(epoch, in), epoch, d)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		key := cache.BuildKey(epoch, in)
		got, ok := cache.Get(key, epoch)
		if !ok || !got.Allow {
			b.Fatalf("expected cache hit")
		}
	}
}

func BenchmarkOPA_RemoteHTTP_KeepAlive(b *testing.B) {
	embedded := newBenchEmbedded(b)
	defer embedded.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input opaauth.PolicyInput `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		d, err := embedded.Evaluate(r.Context(), &req.Input)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": d})
	}))
	defer srv.Close()

	cfg := &opaauth.Config{
		Mode:        opaauth.ModeRemote,
		RemoteURL:   srv.URL + "/v1/data/cosmo/authz/decision",
		EvalTimeout: "500ms",
	}
	remote := opaauth.NewRemoteEngine(cfg)
	defer remote.Close()
	in := sampleBenchmarkInput()
	ctx := context.Background()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d, err := remote.Evaluate(ctx, in)
		if err != nil || !d.Allow {
			b.Fatalf("remote eval failed: d=%+v err=%v", d, err)
		}
	}
}

func BenchmarkGraphQLASTExtract(b *testing.B) {
	sdl := `
		directive @requiresMFA on FIELD_DEFINITION
		type User { id: ID! email: String! ssn: String @requiresMFA }
		type Order { id: ID! item: String! user: User }
		type Query { order(id: ID!, tenantId: String!): Order }
	`
	sc := opaauth.NewSchemaCache(8)
	key := &struct{}{}
	idx := sc.GetOrParse(key, sdl)
	query := `fragment U on User { id email } query GetOrder($tid: String!) { o: order(id: "ord-1", tenantId: $tid) { id item user { ...U } } }`
	vars := `{"tid":"tenant-a"}`

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := opaauth.ExtractGraphQLOperation(query, "GetOrder", vars, idx); err != nil {
			b.Fatal(err)
		}
	}
}
