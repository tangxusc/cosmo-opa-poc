package test

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestE2E_CrossSubgraphFieldPruning(t *testing.T) {
	bizTime := func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }
	cfg := defaultEmbeddedConfig(t)
	cfg["enable_field_pruning"] = true

	env := startTestEnv(t, cfg, bizTime)
	defer env.cleanup()

	aliceViewer := signJWT(t, jwt.MapClaims{
		"sub": "u-100", "tenant_id": "tenant-a", "roles": []string{"viewer"},
		"clearance": 1, "mfa": false,
	})
	adminMFA := signJWT(t, jwt.MapClaims{
		"sub": "u-admin", "tenant_id": "tenant-a", "roles": []string{"admin"},
		"clearance": 4, "mfa": true,
	})

	t.Run("partial cross-subgraph field pruning strips unauthorized fields before subgraphs see them", func(t *testing.T) {
		env.cluster.ResetCaptured()
		q := `query OrderWithSecrets {
			order(id: "ord-1", tenantId: "tenant-a") {
				id
				item
				paymentCardLast4
				secretNote
				user {
					id
					name
					ssn
				}
			}
		}`
		st, hdr, body := doGraphQL(t, env.baseURL, q, "OrderWithSecrets", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 200 || len(body.Errors) > 0 {
			t.Fatalf("expected 200 with 0 errors after pruning, got %d body=%+v", st, body)
		}

		// Response keys must be completely OMITTED (not null, no @requiresScopes error!).
		ord := body.Data["order"].(map[string]any)
		if ord["id"] != "ord-1" || ord["item"] == nil {
			t.Fatalf("expected allowed order fields present, got %+v", ord)
		}
		if _, exists := ord["paymentCardLast4"]; exists {
			t.Fatalf("paymentCardLast4 must be pruned from response, got %+v", ord)
		}
		if _, exists := ord["secretNote"]; exists {
			t.Fatalf("secretNote must be pruned from response, got %+v", ord)
		}
		usr := ord["user"].(map[string]any)
		if usr["id"] != "u-100" || usr["name"] != "Alice" {
			t.Fatalf("expected allowed user fields present, got %+v", usr)
		}
		if _, exists := usr["ssn"]; exists {
			t.Fatalf("user.ssn must be pruned from response, got %+v", usr)
		}

		// Wire-level proof: subgraphs NEVER received the pruned field names!
		orderReqs := env.cluster.CapturedFor("orders")
		userReqs := env.cluster.CapturedFor("users")
		if len(orderReqs) != 1 || len(userReqs) != 1 {
			t.Fatalf("expected 1 orders req (%d) and 1 users req (%d)", len(orderReqs), len(userReqs))
		}
		if strings.Contains(orderReqs[0].Query, "paymentCardLast4") || strings.Contains(orderReqs[0].Query, "secretNote") {
			t.Fatalf("orders subgraph leaked pruned field in query: %s", orderReqs[0].Query)
		}
		if strings.Contains(userReqs[0].Query, "ssn") {
			t.Fatalf("users subgraph leaked pruned field in _entities query: %s", userReqs[0].Query)
		}
		if prunedHdr := hdr.Get("X-OPA-Pruned-Fields"); !strings.Contains(prunedHdr, "Order.paymentCardLast4") || !strings.Contains(prunedHdr, "User.ssn") {
			t.Fatalf("expected X-OPA-Pruned-Fields header, got %q", prunedHdr)
		}
	})

	t.Run("bottom-up empty branch pruning completely eliminates cross-subgraph users fetch", func(t *testing.T) {
		env.cluster.ResetCaptured()
		q := `query OrdersWithOnlyUserSecrets {
			order(id: "ord-1", tenantId: "tenant-a") {
				id
				item
				user {
					ssn
					phone
				}
			}
		}`
		st, hdr, body := doGraphQL(t, env.baseURL, q, "OrdersWithOnlyUserSecrets", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 200 || len(body.Errors) > 0 {
			t.Fatalf("expected 200 after eliminating empty user branch, got %d body=%+v", st, body)
		}
		ord := body.Data["order"].(map[string]any)
		if _, exists := ord["user"]; exists {
			t.Fatalf("empty Order.user branch must be pruned from response, got %+v", ord)
		}
		// Critical cross-subgraph proof: users subgraph got ZERO HTTP requests!
		if n := len(env.cluster.CapturedFor("users")); n != 0 {
			t.Fatalf("expected 0 requests to users subgraph after branch pruning, got %d", n)
		}
		if !strings.Contains(hdr.Get("X-OPA-Pruned-Fields"), "Order.user (empty)") {
			t.Fatalf("expected Order.user (empty) in X-OPA-Pruned-Fields, got %q", hdr.Get("X-OPA-Pruned-Fields"))
		}
	})

	t.Run("multi-root cross-subgraph pruning skips unauthorized admin subgraph", func(t *testing.T) {
		env.cluster.ResetCaptured()
		q := `query MixedRoots {
			orders(tenantId: "tenant-a") { id item }
			adminAuditLogs
		}`
		st, _, body := doGraphQL(t, env.baseURL, q, "MixedRoots", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 200 || len(body.Errors) > 0 {
			t.Fatalf("expected 200 with orders intact, got %d body=%+v", st, body)
		}
		if _, exists := body.Data["adminAuditLogs"]; exists {
			t.Fatalf("adminAuditLogs must be pruned from response, got %+v", body.Data)
		}
		if n := len(env.cluster.CapturedFor("admin")); n != 0 {
			t.Fatalf("expected 0 requests to admin subgraph, got %d", n)
		}
		if len(env.cluster.CapturedFor("orders")) != 1 {
			t.Fatalf("expected 1 request to orders subgraph")
		}
	})

	t.Run("aliases, named fragments, inline fragments, and unused variables pruned cleanly", func(t *testing.T) {
		env.cluster.ResetCaptured()
		q := `
			fragment UserSecrets on User {
				hiddenSsn: ssn
			}
			fragment UserPublic on User {
				id
				name
				...UserSecrets
			}
			query FragPrune($tid: String!, $orderId: ID!) {
				order(id: $orderId, tenantId: $tid) {
					id
					cardAlias: paymentCardLast4
					user {
						...UserPublic
						... on User {
							mob: phone
						}
					}
				}
				adminAuditLogs
			}
		`
		st, _, body := doGraphQL(t, env.baseURL, q, "FragPrune", map[string]any{"tid": "tenant-a", "orderId": "ord-1"}, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 200 || len(body.Errors) > 0 {
			t.Fatalf("expected 200 after fragment/alias pruning, got %d body=%+v", st, body)
		}
		ord := body.Data["order"].(map[string]any)
		if _, exists := ord["cardAlias"]; exists {
			t.Fatalf("aliased paymentCardLast4 must be pruned, got %+v", ord)
		}
		usr := ord["user"].(map[string]any)
		if _, exists := usr["hiddenSsn"]; exists {
			t.Fatalf("fragment-nested User.ssn must be pruned, got %+v", usr)
		}
		if _, exists := usr["mob"]; exists {
			t.Fatalf("inline-fragment User.phone must be pruned, got %+v", usr)
		}
		if usr["name"] != "Alice" {
			t.Fatalf("expected allowed User.name intact, got %+v", usr)
		}
		if len(env.cluster.CapturedFor("admin")) != 0 {
			t.Fatal("admin subgraph must not be fetched")
		}
	})

	t.Run("all fields pruned returns 403 ALL_FIELDS_PRUNED with zero subgraph calls", func(t *testing.T) {
		env.cluster.ResetCaptured()
		st, _, body := doGraphQL(t, env.baseURL, `query OnlyAdmin { adminAuditLogs internalMetrics }`, "OnlyAdmin", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 403 {
			t.Fatalf("expected 403 ALL_FIELDS_PRUNED, got %d body=%+v", st, body)
		}
		assertHasErrorCode(t, body, "ALL_FIELDS_PRUNED")
		if len(env.cluster.Captured()) != 0 {
			t.Fatal("no subgraph should be called when all fields are pruned")
		}
	})

	t.Run("self user query and super_admin+MFA are NOT pruned", func(t *testing.T) {
		superAdminMFA := signJWT(t, jwt.MapClaims{
			"sub": "u-root", "tenant_id": "tenant-internal", "roles": []string{"super_admin"},
			"clearance": 5, "mfa": true,
		})
		st1, hdr1, b1 := doGraphQL(t, env.baseURL, `query Me { user(id: "u-100", tenantId: "tenant-a") { id name ssn phone } }`, "Me", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("self query expected 200, got %d body=%+v", st1, b1)
		}
		me := b1.Data["user"].(map[string]any)
		if me["ssn"] != "111-11-1111" || hdr1.Get("X-OPA-Pruned-Fields") != "" {
			t.Fatalf("self query must NOT be pruned, got me=%+v hdr=%q", me, hdr1.Get("X-OPA-Pruned-Fields"))
		}

		// Verify adminMFA has zero pruned fields when not requesting read:billing-scoped card field.
		st2, hdr2, b2 := doGraphQL(t, env.baseURL, `query AdminOrder { order(id: "ord-1", tenantId: "tenant-a") { id user { id ssn } } }`, "AdminOrder", nil, map[string]string{
			"Authorization": "Bearer " + adminMFA,
		})
		if st2 != 200 || len(b2.Errors) > 0 {
			t.Fatalf("admin+MFA expected 200, got %d body=%+v", st2, b2)
		}
		if hdr2.Get("X-OPA-Pruned-Fields") != "" {
			t.Fatalf("admin+MFA must NOT be pruned, got hdr=%q", hdr2.Get("X-OPA-Pruned-Fields"))
		}

		// super_admin+MFA retains read:billing + ssn with zero pruning.
		st3, hdr3, b3 := doGraphQL(t, env.baseURL, `query RootOrder { order(id: "ord-1", tenantId: "tenant-a") { id paymentCardLast4 user { id ssn } } }`, "RootOrder", nil, map[string]string{
			"Authorization": "Bearer " + superAdminMFA,
		})
		if st3 != 200 || len(b3.Errors) > 0 {
			t.Fatalf("super_admin+MFA expected 200, got %d body=%+v", st3, b3)
		}
		if hdr3.Get("X-OPA-Pruned-Fields") != "" {
			t.Fatalf("super_admin+MFA must NOT be pruned, got hdr=%q", hdr3.Get("X-OPA-Pruned-Fields"))
		}
	})
}
