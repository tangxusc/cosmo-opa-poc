package test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestE2E_PartialFieldAndOwnershipAuthorization(t *testing.T) {
	bizTime := func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }
	env := startTestEnv(t, defaultEmbeddedConfig(t), bizTime)
	defer env.cleanup()

	aliceViewer := signJWT(t, jwt.MapClaims{
		"sub": "u-100", "tenant_id": "tenant-a", "roles": []string{"viewer"},
		"clearance": 1, "mfa": false,
	})
	aliceManager := signJWT(t, jwt.MapClaims{
		"sub": "u-100", "tenant_id": "tenant-a", "roles": []string{"manager"},
		"clearance": 2, "mfa": false,
	})
	financeToken := signJWT(t, jwt.MapClaims{
		"sub": "u-cfo", "tenant_id": "tenant-a", "roles": []string{"finance_director"},
		"clearance": 3, "mfa": true,
	})
	adminNoMFA := signJWT(t, jwt.MapClaims{
		"sub": "u-admin", "tenant_id": "tenant-a", "roles": []string{"admin"},
		"clearance": 4, "mfa": false,
	})
	adminMFA := signJWT(t, jwt.MapClaims{
		"sub": "u-admin", "tenant_id": "tenant-a", "roles": []string{"admin"},
		"clearance": 4, "mfa": true,
	})

	t.Run("argument-level self-only: viewer can view own ssn but not another user's ssn", func(t *testing.T) {
		q := `query GetUser($id: ID!) { user(id: $id, tenantId: "tenant-a") { id name email phone ssn } }`

		// Alice querying herself -> 200 with full fields.
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "GetUser", map[string]any{"id": "u-100"}, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("self query expected 200, got %d body=%+v", st1, b1)
		}
		user1 := b1.Data["user"].(map[string]any)
		if user1["ssn"] != "111-11-1111" || user1["phone"] != "+1-415-555-0100" {
			t.Fatalf("expected own ssn/phone visible, got %+v", user1)
		}

		// Alice querying Bob -> 403 blocked pre-fetch.
		env.cluster.ResetCaptured()
		st2, _, _ := doGraphQL(t, env.baseURL, q, "GetUser", map[string]any{"id": "u-200"}, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st2 != 403 {
			t.Fatalf("other user ssn query expected 403, got %d", st2)
		}
		if len(env.cluster.CapturedFor("users")) != 0 {
			t.Fatal("denied other-user query must not hit users subgraph")
		}
	})

	t.Run("OnOriginResponse per-object partial redaction in users list query", func(t *testing.T) {
		q := `query ListUsers { users(tenantId: "tenant-a") { id name email phone ssn } }`

		// Alice (manager, u-100): sees own full fields; Bob's (u-200) ssn/phone=null, email=***REDACTED***.
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "ListUsers", nil, map[string]string{
			"Authorization": "Bearer " + aliceManager,
		})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("list users expected 200, got %d body=%+v", st1, b1)
		}
		users := b1.Data["users"].([]any)
		if len(users) != 2 {
			t.Fatalf("expected 2 users, got %d", len(users))
		}
		alice := users[0].(map[string]any)
		bob := users[1].(map[string]any)

		if alice["id"] != "u-100" || alice["ssn"] != "111-11-1111" || alice["phone"] != "+1-415-555-0100" || alice["email"] != "alice@tenant-a.example.com" {
			t.Fatalf("Alice should see ALL her own fields, got %+v", alice)
		}
		if bob["id"] != "u-200" || bob["name"] != "Bob" || bob["ssn"] != nil || bob["phone"] != nil || bob["email"] != "***REDACTED***" {
			t.Fatalf("Bob's sensitive fields should be partially redacted, got %+v", bob)
		}

		// Admin WITHOUT MFA: sees Bob's email & phone, but Bob's ssn is null (MFA required for override).
		st2, _, b2 := doGraphQL(t, env.baseURL, q, "ListUsers", nil, map[string]string{
			"Authorization": "Bearer " + adminNoMFA,
		})
		if st2 != 200 || len(b2.Errors) > 0 {
			t.Fatalf("adminNoMFA list users expected 200, got %d body=%+v", st2, b2)
		}
		bobAdminNoMFA := b2.Data["users"].([]any)[1].(map[string]any)
		if bobAdminNoMFA["email"] != "bob@tenant-a.example.com" || bobAdminNoMFA["phone"] != "+1-415-555-0200" || bobAdminNoMFA["ssn"] != nil {
			t.Fatalf("adminNoMFA should see Bob's email/phone but ssn=null, got %+v", bobAdminNoMFA)
		}

		// Admin WITH MFA: sees BOTH Alice and Bob completely.
		st3, _, b3 := doGraphQL(t, env.baseURL, q, "ListUsers", nil, map[string]string{
			"Authorization": "Bearer " + adminMFA,
		})
		if st3 != 200 || len(b3.Errors) > 0 {
			t.Fatalf("adminMFA list users expected 200, got %d body=%+v", st3, b3)
		}
		bobAdminMFA := b3.Data["users"].([]any)[1].(map[string]any)
		if bobAdminMFA["ssn"] != "222-22-2222" {
			t.Fatalf("adminMFA should see Bob's ssn, got %+v", bobAdminMFA)
		}
	})

	t.Run("federated _entities join applies per-object ownership redaction", func(t *testing.T) {
		q := `query OrdersWithOwners { orders(tenantId: "tenant-a") { id item user { id name email phone ssn } } }`
		st, _, body := doGraphQL(t, env.baseURL, q, "OrdersWithOwners", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st != 200 || len(body.Errors) > 0 {
			t.Fatalf("orders join expected 200, got %d body=%+v", st, body)
		}
		orders := body.Data["orders"].([]any)
		if len(orders) != 2 {
			t.Fatalf("expected 2 orders, got %d", len(orders))
		}
		aliceOwner := orders[0].(map[string]any)["user"].(map[string]any)
		bobOwner := orders[1].(map[string]any)["user"].(map[string]any)

		if aliceOwner["id"] != "u-100" || aliceOwner["ssn"] != "111-11-1111" || aliceOwner["phone"] != "+1-415-555-0100" {
			t.Fatalf("Alice should see her own federated User fields, got %+v", aliceOwner)
		}
		if bobOwner["id"] != "u-200" || bobOwner["name"] != "Bob" || bobOwner["ssn"] != nil || bobOwner["phone"] != nil || bobOwner["email"] != "***REDACTED***" {
			t.Fatalf("Bob's federated User sensitive fields should be redacted, got %+v", bobOwner)
		}
	})

	t.Run("SetCustomFieldValueRenderer partially nulls Order.secretNote without failing request", func(t *testing.T) {
		q := `query GetOrderNote { order(id: "ord-1", tenantId: "tenant-a") { id item secretNote } }`

		// Viewer: HTTP 200, id/item intact, secretNote=null!
		st1, _, b1 := doGraphQL(t, env.baseURL, q, "GetOrderNote", nil, map[string]string{
			"Authorization": "Bearer " + aliceViewer,
		})
		if st1 != 200 || len(b1.Errors) > 0 {
			t.Fatalf("viewer secretNote query expected 200 (redacted, not 403), got %d body=%+v", st1, b1)
		}
		ord1 := b1.Data["order"].(map[string]any)
		if ord1["id"] != "ord-1" || ord1["secretNote"] != nil {
			t.Fatalf("expected id=ord-1 and secretNote=null, got %+v", ord1)
		}

		// Finance director: HTTP 200, secretNote visible!
		st2, _, b2 := doGraphQL(t, env.baseURL, q, "GetOrderNote", nil, map[string]string{
			"Authorization": "Bearer " + financeToken,
		})
		if st2 != 200 || len(b2.Errors) > 0 {
			t.Fatalf("finance secretNote query expected 200, got %d body=%+v", st2, b2)
		}
		ord2 := b2.Data["order"].(map[string]any)
		if ord2["secretNote"] != "VIP discount code: ACME-50" {
			t.Fatalf("expected finance_director to see secretNote, got %+v", ord2)
		}
	})
}
