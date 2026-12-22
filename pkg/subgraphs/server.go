package subgraphs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	nodev1 "github.com/wundergraph/cosmo/router/gen/proto/wg/cosmo/node/v1"
)

// CapturedRequest records every subgraph request for assertions on header propagation,
// anti-spoofing, HMAC signatures, tenant isolation, and short-circuiting.
type CapturedRequest struct {
	Subgraph string
	Query    string
	Headers  http.Header
}

// Cluster hosts three real local federated GraphQL HTTP subgraphs: users, orders, and admin.
type Cluster struct {
	Users  *httptest.Server
	Orders *httptest.Server
	Admin  *httptest.Server

	mu       sync.Mutex
	captured []CapturedRequest
}

// ComposedSDL is the composed supergraph SDL served by Cosmo Router, including custom directives.
const ComposedSDL = `
directive @public on FIELD_DEFINITION
directive @requiresMFA on FIELD_DEFINITION
directive @requiresRole(role: String!) on FIELD_DEFINITION
directive @internalOnly on FIELD_DEFINITION

type User {
	id: ID!
	name: String!
	email: String!
	phone: String
	ssn: String
	tenantId: String!
}

type Order {
	id: ID!
	item: String!
	amount: Float!
	tenantId: String!
	paymentCardLast4: String
	secretNote: String
	user: User
}

type Query {
	publicCatalog: String! @public
	systemVersion: String! @public
	user(id: ID!, tenantId: String!): User
	users(tenantId: String!): [User!]!
	order(id: ID!, tenantId: String!): Order
	orders(tenantId: String!): [Order!]!
	adminAuditLogs: [String!]! @internalOnly
	internalMetrics: String! @requiresMFA @internalOnly
}

type Mutation {
	createOrder(tenantId: String!, item: String!, amount: Float!): Order
	deleteOrder(id: ID!, tenantId: String!): Boolean! @requiresMFA
	refundOrder(orderId: ID!, tenantId: String!, amount: Float!): Boolean!
	updateTenantConfig(tenantId: String!, key: String!, value: String!): Boolean! @requiresRole(role: "admin") @requiresMFA @internalOnly
}
`

func StartCluster() *Cluster {
	c := &Cluster{}

	makeUsers := func(tenant string) []map[string]any {
		return []map[string]any{
			{
				"__typename": "User",
				"id":         "u-100",
				"name":       "Alice",
				"email":      "alice@" + tenant + ".example.com",
				"phone":      "+1-415-555-0100",
				"ssn":        "111-11-1111",
				"tenantId":   tenant,
			},
			{
				"__typename": "User",
				"id":         "u-200",
				"name":       "Bob",
				"email":      "bob@" + tenant + ".example.com",
				"phone":      "+1-415-555-0200",
				"ssn":        "222-22-2222",
				"tenantId":   tenant,
			},
		}
	}

	c.Users = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := decodeReq(r)
		c.record("users", body.Query, r.Header.Clone())
		tenant := r.Header.Get("X-Auth-Tenant")
		if tenant == "" {
			tenant = "unknown"
		}

		allUsers := makeUsers(tenant)
		byID := map[string]map[string]any{
			"u-100": allUsers[0],
			"u-200": allUsers[1],
		}

		// Handle Federation _entities join for User.
		if strings.Contains(body.Query, "_entities") {
			entities := []map[string]any{}
			if reps, ok := body.Variables["representations"].([]any); ok && len(reps) > 0 {
				for _, rep := range reps {
					if rm, ok := rep.(map[string]any); ok {
						id, _ := rm["id"].(string)
						if u, found := byID[id]; found {
							entities = append(entities, u)
							continue
						}
					}
					entities = append(entities, allUsers[0])
				}
			} else {
				entities = append(entities, allUsers[0])
			}
			writeJSON(w, map[string]any{"data": map[string]any{"_entities": entities}})
			return
		}

		selectedUser := allUsers[0]
		if id, ok := body.Variables["id"].(string); ok {
			if u, found := byID[id]; found {
				selectedUser = u
			}
		} else if strings.Contains(body.Query, `"u-200"`) {
			selectedUser = allUsers[1]
		}
		writeJSON(w, map[string]any{
			"data": map[string]any{
				"user":  selectedUser,
				"users": allUsers,
			},
		})
	}))

	c.Orders = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := decodeReq(r)
		c.record("orders", body.Query, r.Header.Clone())
		tenant := r.Header.Get("X-Auth-Tenant")
		if tenant == "" {
			tenant = "tenant-a"
		}
		orderAlice := map[string]any{
			"id":               "ord-1",
			"item":             "Enterprise Plan (" + tenant + ")",
			"amount":           499.0,
			"tenantId":         tenant,
			"paymentCardLast4": "4242",
			"secretNote":       "VIP discount code: ACME-50",
			"user": map[string]any{
				"__typename": "User",
				"id":         "u-100",
			},
		}
		orderBob := map[string]any{
			"id":               "ord-2",
			"item":             "Pro Plan (" + tenant + ")",
			"amount":           199.0,
			"tenantId":         tenant,
			"paymentCardLast4": "9999",
			"secretNote":       "Internal risk note: review",
			"user": map[string]any{
				"__typename": "User",
				"id":         "u-200",
			},
		}
		data := map[string]any{
			"publicCatalog": "public-items-v1",
			"systemVersion": "2026.12.22",
			"order":         orderAlice,
			"orders":        []any{orderAlice, orderBob},
			"createOrder":   orderAlice,
			"deleteOrder":   true,
			"refundOrder":   true,
		}
		writeJSON(w, map[string]any{"data": data})
	}))

	c.Admin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := decodeReq(r)
		c.record("admin", body.Query, r.Header.Clone())
		writeJSON(w, map[string]any{
			"data": map[string]any{
				"adminAuditLogs":     []string{"audit:login:u-100", "audit:order:ord-1"},
				"internalMetrics":    "cpu=12%,mem=34%",
				"updateTenantConfig": true,
			},
		})
	}))

	return c
}

func (c *Cluster) Close() {
	c.Users.Close()
	c.Orders.Close()
	c.Admin.Close()
}

func (c *Cluster) ResetCaptured() {
	c.mu.Lock()
	c.captured = nil
	c.mu.Unlock()
}

func (c *Cluster) Captured() []CapturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]CapturedRequest, len(c.captured))
	copy(cp, c.captured)
	return cp
}

func (c *Cluster) CapturedFor(subgraph string) []CapturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []CapturedRequest
	for _, r := range c.captured {
		if r.Subgraph == subgraph {
			out = append(out, r)
		}
	}
	return out
}

func (c *Cluster) record(subgraph, query string, headers http.Header) {
	c.mu.Lock()
	c.captured = append(c.captured, CapturedRequest{
		Subgraph: subgraph,
		Query:    query,
		Headers:  headers,
	})
	c.mu.Unlock()
}

// BuildRouterConfig constructs a valid Cosmo Router execution config pointing to the 3 live subgraphs.
func (c *Cluster) BuildRouterConfig() *nodev1.RouterConfig {
	staticURL := func(u string) *nodev1.ConfigurationVariable {
		return &nodev1.ConfigurationVariable{
			Kind:                  nodev1.ConfigurationVariableKind_STATIC_CONFIGURATION_VARIABLE,
			StaticVariableContent: u,
		}
	}

	usersSDL := `
		type User @key(fields: "id") {
			id: ID!
			name: String!
			email: String!
			phone: String
			ssn: String
			tenantId: String!
		}
		type Query {
			user(id: ID!, tenantId: String!): User
			users(tenantId: String!): [User!]!
		}
	`
	ordersSDL := `
		type User @key(fields: "id") {
			id: ID!
		}
		type Order {
			id: ID!
			item: String!
			amount: Float!
			tenantId: String!
			paymentCardLast4: String
			secretNote: String
			user: User
		}
		type Query {
			publicCatalog: String!
			systemVersion: String!
			order(id: ID!, tenantId: String!): Order
			orders(tenantId: String!): [Order!]!
		}
		type Mutation {
			createOrder(tenantId: String!, item: String!, amount: Float!): Order
			deleteOrder(id: ID!, tenantId: String!): Boolean!
			refundOrder(orderId: ID!, tenantId: String!, amount: Float!): Boolean!
		}
	`
	adminSDL := `
		type Query {
			adminAuditLogs: [String!]!
			internalMetrics: String!
		}
		type Mutation {
			updateTenantConfig(tenantId: String!, key: String!, value: String!): Boolean!
		}
	`

	return &nodev1.RouterConfig{
		Version: "poc-v1",
		Subgraphs: []*nodev1.Subgraph{
			{Id: "sg-users", Name: "users", RoutingUrl: c.Users.URL},
			{Id: "sg-orders", Name: "orders", RoutingUrl: c.Orders.URL},
			{Id: "sg-admin", Name: "admin", RoutingUrl: c.Admin.URL},
		},
		EngineConfig: &nodev1.EngineConfiguration{
			DefaultFlushInterval: 500,
			GraphqlSchema:        ComposedSDL,
			StringStorage: map[string]string{
				"users-sdl":  usersSDL,
				"orders-sdl": ordersSDL,
				"admin-sdl":  adminSDL,
			},
			FieldConfigurations: func() []*nodev1.FieldConfiguration {
				args := func(names ...string) []*nodev1.ArgumentConfiguration {
					out := make([]*nodev1.ArgumentConfiguration, len(names))
					for i, n := range names {
						out[i] = &nodev1.ArgumentConfiguration{
							Name:       n,
							SourceType: nodev1.ArgumentSource_FIELD_ARGUMENT,
						}
					}
					return out
				}
				return []*nodev1.FieldConfiguration{
					{TypeName: "Query", FieldName: "user", ArgumentsConfiguration: args("id", "tenantId")},
					{TypeName: "Query", FieldName: "users", ArgumentsConfiguration: args("tenantId")},
					{TypeName: "Query", FieldName: "order", ArgumentsConfiguration: args("id", "tenantId")},
					{TypeName: "Query", FieldName: "orders", ArgumentsConfiguration: args("tenantId")},
					{TypeName: "Mutation", FieldName: "createOrder", ArgumentsConfiguration: args("tenantId", "item", "amount")},
					{TypeName: "Mutation", FieldName: "deleteOrder", ArgumentsConfiguration: args("id", "tenantId")},
					{TypeName: "Mutation", FieldName: "refundOrder", ArgumentsConfiguration: args("orderId", "tenantId", "amount")},
					{TypeName: "Mutation", FieldName: "updateTenantConfig", ArgumentsConfiguration: args("tenantId", "key", "value")},
					{
						TypeName:  "Order",
						FieldName: "paymentCardLast4",
						AuthorizationConfiguration: &nodev1.AuthorizationConfiguration{
							RequiresAuthentication: true,
							RequiredOrScopes: []*nodev1.Scopes{
								{RequiredAndScopes: []string{"read:billing"}},
							},
						},
					},
					{
						TypeName:  "Query",
						FieldName: "adminAuditLogs",
						AuthorizationConfiguration: &nodev1.AuthorizationConfiguration{
							RequiresAuthentication: true,
							RequiredOrScopes: []*nodev1.Scopes{
								{RequiredAndScopes: []string{"read:audit"}},
							},
						},
					},
				}
			}(),
			DatasourceConfigurations: []*nodev1.DataSourceConfiguration{
				{
					Id:   "sg-users",
					Kind: nodev1.DataSourceKind_GRAPHQL,
					RootNodes: []*nodev1.TypeField{
						{TypeName: "Query", FieldNames: []string{"user", "users"}},
						{TypeName: "User", FieldNames: []string{"id", "name", "email", "phone", "ssn", "tenantId"}},
					},
					ChildNodes: []*nodev1.TypeField{
						{TypeName: "User", FieldNames: []string{"id", "name", "email", "phone", "ssn", "tenantId"}},
					},
					Keys: []*nodev1.RequiredField{
						{TypeName: "User", SelectionSet: "id"},
					},
					CustomGraphql: &nodev1.DataSourceCustom_GraphQL{
						Fetch: &nodev1.FetchConfiguration{
							Url:    staticURL(c.Users.URL),
							Method: nodev1.HTTPMethod_POST,
						},
						Subscription:   &nodev1.GraphQLSubscriptionConfiguration{},
						UpstreamSchema: &nodev1.InternedString{Key: "users-sdl"},
						Federation: &nodev1.GraphQLFederationConfiguration{
							Enabled:    true,
							ServiceSdl: usersSDL,
						},
					},
				},
				{
					Id:   "sg-orders",
					Kind: nodev1.DataSourceKind_GRAPHQL,
					RootNodes: []*nodev1.TypeField{
						{TypeName: "Query", FieldNames: []string{"publicCatalog", "systemVersion", "order", "orders"}},
						{TypeName: "Mutation", FieldNames: []string{"createOrder", "deleteOrder", "refundOrder"}},
					},
					ChildNodes: []*nodev1.TypeField{
						{TypeName: "Order", FieldNames: []string{"id", "item", "amount", "tenantId", "paymentCardLast4", "secretNote", "user"}},
						{TypeName: "User", FieldNames: []string{"id"}},
					},
					Keys: []*nodev1.RequiredField{
						{TypeName: "User", SelectionSet: "id"},
					},
					CustomGraphql: &nodev1.DataSourceCustom_GraphQL{
						Fetch: &nodev1.FetchConfiguration{
							Url:    staticURL(c.Orders.URL),
							Method: nodev1.HTTPMethod_POST,
						},
						Subscription:   &nodev1.GraphQLSubscriptionConfiguration{},
						UpstreamSchema: &nodev1.InternedString{Key: "orders-sdl"},
						Federation: &nodev1.GraphQLFederationConfiguration{
							Enabled:    true,
							ServiceSdl: ordersSDL,
						},
					},
				},
				{
					Id:   "sg-admin",
					Kind: nodev1.DataSourceKind_GRAPHQL,
					RootNodes: []*nodev1.TypeField{
						{TypeName: "Query", FieldNames: []string{"adminAuditLogs", "internalMetrics"}},
						{TypeName: "Mutation", FieldNames: []string{"updateTenantConfig"}},
					},
					CustomGraphql: &nodev1.DataSourceCustom_GraphQL{
						Fetch: &nodev1.FetchConfiguration{
							Url:    staticURL(c.Admin.URL),
							Method: nodev1.HTTPMethod_POST,
						},
						Subscription:   &nodev1.GraphQLSubscriptionConfiguration{},
						UpstreamSchema: &nodev1.InternedString{Key: "admin-sdl"},
						Federation: &nodev1.GraphQLFederationConfiguration{
							Enabled:    true,
							ServiceSdl: adminSDL,
						},
					},
				},
			},
		},
	}
}

type gqlReqBody struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables"`
}

func decodeReq(r *http.Request) gqlReqBody {
	var b gqlReqBody
	_ = json.NewDecoder(r.Body).Decode(&b)
	return b
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
