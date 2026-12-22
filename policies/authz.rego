package cosmo.authz

import rego.v1

# Default-deny posture: every request is denied unless explicitly allowed
# and zero deny rules trigger.
default allow := false
default needs_audit := false
default is_cross_tenant_override := false

# Main structured decision returned to Cosmo Router Go extension.
decision := {
	"allow": allow,
	"http_status": http_status,
	"code": decision_code,
	"reasons": sort(deny_reasons),
	"matched_rules": sort(matched_rules),
	"policy_version": data.policy_version,
	"principal": effective_principal,
	"obligations": {
		"audit": needs_audit,
		"audit_level": audit_level,
		"scopes": sort(effective_scopes),
		"cross_tenant_override": is_cross_tenant_override,
		"redact_fields": redact_fields,
		"prune_fields": sort(prune_fields),
	},
}

# ==============================================================================
# 1. Identity & Authentication Normalization (authn)
# ==============================================================================

# Resolve current unix timestamp (input.request.timestamp_sec or OPA wall clock).
now_sec := input.request.timestamp_sec if {
	is_number(input.request.timestamp_sec)
	input.request.timestamp_sec > 0
} else := time.now_ns() / 1000000000

# Resolve authenticated principal from the input extracted by Go module.
# Note: If input.auth.auth_error is present, authentication explicitly failed
# and we MUST NOT fall back to anonymous/public bypass for invalid credentials.
authn_failed if {
	input.auth.auth_error != ""
	input.auth.auth_error != null
}

# JWT-based principal (already signature/exp/iss/aud verified by Go module or Router JWKS)
jwt_principal := {
	"authenticated": true,
	"auth_type": "jwt",
	"id": object.get(claims, "sub", ""),
	"tenant_id": object.get(claims, "tenant_id", ""),
	"roles": object.get(claims, "roles", []),
	"scopes": object.get(claims, "scopes", []),
	"clearance": object.get(claims, "clearance", 0),
	"mfa": object.get(claims, "mfa", false),
	"email_verified": object.get(claims, "email_verified", false),
	"jti": object.get(claims, "jti", ""),
	"break_glass": object.get(claims, "break_glass", false),
} if {
	input.auth.auth_type == "jwt"
	not authn_failed
	claims := input.auth.claims
	object.get(claims, "sub", "") != ""
}

# API-Key-based principal (looked up dynamically in data.api_keys)
api_key_record := data.api_keys[input.auth.api_key] if {
	input.auth.auth_type == "api_key"
	not authn_failed
	input.auth.api_key != ""
}

api_key_principal := {
	"authenticated": true,
	"auth_type": "api_key",
	"id": api_key_record.id,
	"tenant_id": api_key_record.tenant_id,
	"roles": api_key_record.roles,
	"scopes": [],
	"clearance": api_key_record.clearance,
	"mfa": false,
	"email_verified": true,
	"jti": "",
	"break_glass": false,
} if {
	api_key_record
}

# mTLS-based principal (trusted gateway header already validated by Go module)
mtls_record := data.mtls_services[input.auth.mtls_dn] if {
	input.auth.auth_type == "mtls"
	not authn_failed
	input.auth.mtls_verified == true
	input.auth.mtls_dn != ""
}

mtls_principal := {
	"authenticated": true,
	"auth_type": "mtls",
	"id": mtls_record.id,
	"tenant_id": mtls_record.tenant_id,
	"roles": mtls_record.roles,
	"scopes": [],
	"clearance": mtls_record.clearance,
	"mfa": true,
	"email_verified": true,
	"jti": "",
	"break_glass": false,
} if {
	mtls_record
}

anonymous_principal := {
	"authenticated": false,
	"auth_type": "anonymous",
	"id": "anonymous",
	"tenant_id": "",
	"roles": [],
	"scopes": [],
	"clearance": 0,
	"mfa": false,
	"email_verified": false,
	"jti": "",
	"break_glass": false,
}

effective_principal := jwt_principal if {
	jwt_principal
} else := api_key_principal if {
	api_key_principal
} else := mtls_principal if {
	mtls_principal
} else := anonymous_principal

is_authenticated := effective_principal.authenticated

# Expand inherited roles recursively through data.role_hierarchy
effective_roles contains r if {
	some r in effective_principal.roles
}

effective_roles contains inherited if {
	some r in effective_principal.roles
	some inherited in data.role_hierarchy[r]
}

effective_roles contains inherited2 if {
	some r in effective_principal.roles
	some inherited in data.role_hierarchy[r]
	some inherited2 in data.role_hierarchy[inherited]
}

# Compute derived scopes for Cosmo Router @requiresScopes integration
effective_scopes contains s if {
	some s in effective_principal.scopes
}

effective_scopes contains s if {
	some r in effective_roles
	some s in data.role_scopes[r]
}

# ==============================================================================
# 2. Request / Operation Helpers
# ==============================================================================

is_public_operation if {
	count(input.operation.root_fields) > 0
	every f in input.operation.root_fields {
		is_public_field(f)
	}
}

is_public_field(field_name) if {
	field_name in data.public_root_fields
}

is_public_field(field_name) if {
	op_prefix := sprintf("%s.%s", [operation_type_title, field_name])
	data.field_rules[op_prefix].public == true
}

is_public_field(field_name) if {
	some d in object.get(input.operation.directives, sprintf("%s.%s", [operation_type_title, field_name]), [])
	d == "@public"
}

is_public_field(field_name) if {
	field_name == "__typename"
}

operation_type_title := "Query" if {
	lower(input.operation.type) == "query"
} else := "Mutation" if {
	lower(input.operation.type) == "mutation"
} else := "Subscription" if {
	lower(input.operation.type) == "subscription"
} else := "Unknown"

is_introspection if {
	input.operation.is_introspection == true
}

is_admin_ip if {
	some cidr in data.allowed_admin_cidrs
	net.cidr_contains(cidr, input.request.client_ip)
}

is_business_hours if {
	# Parse UTC hour from timestamp (seconds since epoch)
	ts_ns := now_sec * 1000000000
	clock := time.clock(ts_ns)
	hour := clock[0]
	hour >= 8
	hour < 20
}

has_any_role(required_roles) if {
	some r in required_roles
	r in effective_roles
}

# All field paths referenced in this operation (e.g. "Query.order", "Order.paymentCardLast4", "User.ssn")
referenced_fields := input.operation.fields

# ==============================================================================
# 3. Hard Deny Rules (AuthN, Security, Limits, Tenant, ABAC, Field Rules)
# ==============================================================================

# --- 3.1 Authentication Errors (401) ---
auth_deny_reasons contains msg if {
	authn_failed
	msg := sprintf("authentication failed: %s", [input.auth.auth_error])
}

auth_deny_reasons contains "invalid or unknown api key" if {
	input.auth.auth_type == "api_key"
	not authn_failed
	not api_key_record
}

auth_deny_reasons contains "api key is revoked or inactive" if {
	api_key_record
	api_key_record.active == false
}

auth_deny_reasons contains "api key is expired" if {
	api_key_record
	api_key_record.expires_at < now_sec
}

auth_deny_reasons contains "jwt token has been revoked" if {
	jwt_principal
	jwt_principal.jti != ""
	jwt_principal.jti in data.revoked_jtis
}

auth_deny_reasons contains "mtls identity not recognized or unverified" if {
	input.auth.auth_type == "mtls"
	not authn_failed
	not mtls_record
}

auth_deny_reasons contains "user account is suspended" if {
	is_authenticated
	effective_principal.id in data.suspended_users
}

auth_deny_reasons contains "authentication required for this operation" if {
	not authn_failed
	not is_authenticated
	not is_public_operation
}

# --- 3.2 API Key IP & Operation Restrictions (403) ---
authz_deny_reasons contains msg if {
	api_key_record
	not api_key_ip_allowed
	msg := sprintf("api key '%s' is not allowed from IP '%s'", [api_key_record.id, input.request.client_ip])
}

api_key_ip_allowed if {
	some cidr in api_key_record.allowed_cidrs
	net.cidr_contains(cidr, input.request.client_ip)
}

authz_deny_reasons contains msg if {
	api_key_record
	not "*" in api_key_record.allowed_operations
	not input.operation.name in api_key_record.allowed_operations
	msg := sprintf("api key '%s' cannot execute operation '%s'", [api_key_record.id, input.operation.name])
}

# --- 3.3 Geo / Risk / Context Controls (403) ---
authz_deny_reasons contains msg if {
	country := object.get(input.request.headers, "x-request-country", "")
	country != ""
	upper(country) in data.blocked_countries
	msg := sprintf("requests from country '%s' are blocked", [country])
}

authz_deny_reasons contains "high risk score requires MFA verification" if {
	risk_raw := object.get(input.request.headers, "x-risk-score", "0")
	risk := to_number(risk_raw)
	risk >= 80
	is_authenticated
	not effective_principal.mfa
}

# --- 3.4 Ambiguous Multi-Operation / Introspection / Persisted Op Allowlist ---
authz_deny_reasons contains "multiple operations in one document without operationName are not allowed" if {
	input.operation.multi_operation_ambiguous == true
}

authz_deny_reasons contains "introspection queries are forbidden in production for non-admin callers" if {
	is_introspection
	data.environment == "production"
	not has_any_role(["admin", "super_admin"])
}

authz_deny_reasons contains "operation sha256 hash is not in persisted operation allowlist" if {
	data.persisted_op_allowlist.enabled == true
	not is_public_operation
	not input.operation.sha256_hash in data.persisted_op_allowlist.hashes
}

# --- 3.5 Query Complexity & Subgraph Fetch Limits ---
authz_deny_reasons contains msg if {
	depth := object.get(input.operation.complexity, "depth", 0)
	depth > data.limits.max_complexity_depth
	not "super_admin" in effective_roles
	msg := sprintf("query depth %d exceeds limit %d", [depth, data.limits.max_complexity_depth])
}

authz_deny_reasons contains msg if {
	total := object.get(input.operation.complexity, "total_fields", 0)
	total > data.limits.max_total_fields
	not "super_admin" in effective_roles
	msg := sprintf("query total fields %d exceeds limit %d", [total, data.limits.max_total_fields])
}

authz_deny_reasons contains msg if {
	fetches := object.get(input.operation.query_plan, "total_subgraph_fetches", 0)
	fetches > data.limits.max_subgraph_fetches
	not "super_admin" in effective_roles
	msg := sprintf("query plan subgraph fetches %d exceeds limit %d", [fetches, data.limits.max_subgraph_fetches])
}

# --- 3.6 Multi-Tenant Isolation (Header + GraphQL Argument) ---
requested_header_tenant := object.get(input.request.headers, "x-tenant-id", "")

authz_deny_reasons contains msg if {
	is_authenticated
	requested_header_tenant != ""
	requested_header_tenant != effective_principal.tenant_id
	not "super_admin" in effective_roles
	msg := sprintf("tenant header mismatch: caller='%s' header='%s'", [effective_principal.tenant_id, requested_header_tenant])
}

authz_deny_reasons contains msg if {
	is_authenticated
	some field_path, args in input.operation.arguments
	arg_tenant := object.get(args, "tenantId", "")
	arg_tenant != ""
	arg_tenant != effective_principal.tenant_id
	not "super_admin" in effective_roles
	msg := sprintf("cross-tenant argument denied on %s: caller='%s' target='%s'", [field_path, effective_principal.tenant_id, arg_tenant])
}

is_cross_tenant_override if {
	"super_admin" in effective_roles
	requested_header_tenant != ""
	requested_header_tenant != effective_principal.tenant_id
}

is_cross_tenant_override if {
	"super_admin" in effective_roles
	some _, args in input.operation.arguments
	arg_tenant := object.get(args, "tenantId", "")
	arg_tenant != ""
	arg_tenant != effective_principal.tenant_id
}

# --- 3.7 Field-Level, Self-Ownership & Schema-Directive Authorization Rules ---

# True when Query.user explicitly targets the caller's own record.
is_self_user_query if {
	is_authenticated
	args := input.operation.arguments["Query.user"]
	object.get(args, "id", "") == effective_principal.id
}

# List/federated-join queries (Query.users or Query.orders) defer per-object
# User.* ownership checks to post_origin so unauthorized rows are partially redacted (HTTP 200)
# rather than rejecting the whole list with 403.
defer_self_only_field_to_post_origin(f) if {
	data.self_only_fields[f]
	is_self_user_query
}

defer_self_only_field_to_post_origin(f) if {
	data.self_only_fields[f]
	some root in input.operation.root_fields
	root in ["users", "orders"]
}

authz_deny_reasons contains msg if {
	input.stage != "post_origin"
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	not rule.public == true
	required_roles := object.get(rule, "roles", [])
	count(required_roles) > 0
	is_authenticated
	not has_any_role(required_roles)
	msg := sprintf("field '%s' requires one of roles %v", [f, required_roles])
}

authz_deny_reasons contains msg if {
	input.stage != "post_origin"
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	min_c := object.get(rule, "min_clearance", 0)
	min_c > 0
	is_authenticated
	effective_principal.clearance < min_c
	msg := sprintf("field '%s' requires clearance >= %d (caller has %d)", [f, min_c, effective_principal.clearance])
}

authz_deny_reasons contains msg if {
	input.stage != "post_origin"
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	rule.require_mfa == true
	is_authenticated
	not effective_principal.mfa
	msg := sprintf("field '%s' requires MFA", [f])
}

authz_deny_reasons contains msg if {
	some f in referenced_fields
	rule := data.field_rules[f]
	rule.require_admin_cidr == true
	not is_admin_ip
	msg := sprintf("field '%s' requires admin IP CIDR (caller IP '%s')", [f, input.request.client_ip])
}

authz_deny_reasons contains msg if {
	some f in referenced_fields
	rule := data.field_rules[f]
	rule.business_hours_only == true
	not is_business_hours
	not effective_principal.break_glass
	not "super_admin" in effective_roles
	msg := sprintf("field '%s' is only allowed during business hours (08:00-20:00 UTC)", [f])
}

# Check schema directives extracted from ExecutionConfig.Schema()
authz_deny_reasons contains msg if {
	some f, dirs in input.operation.directives
	"@requiresMFA" in dirs
	is_authenticated
	not effective_principal.mfa
	msg := sprintf("directive @requiresMFA denied field '%s'", [f])
}

authz_deny_reasons contains msg if {
	some f, dirs in input.operation.directives
	"@internalOnly" in dirs
	not is_admin_ip
	msg := sprintf("directive @internalOnly denied field '%s' from IP '%s'", [f, input.request.client_ip])
}

# Enforce @requiresRole(role: "...") parsed directly from composed schema
authz_deny_reasons contains msg if {
	some f, required_role in input.operation.required_roles_from_schema
	is_authenticated
	not required_role in effective_roles
	msg := sprintf("directive @requiresRole('%s') denied field '%s'", [required_role, f])
}

# --- 3.8 Argument-Value ABAC Rule (High-Value Refund) ---
authz_deny_reasons contains msg if {
	args := input.operation.arguments["Mutation.refundOrder"]
	amount := to_number(object.get(args, "amount", 0))
	threshold := data.field_rules["Mutation.refundOrder"].high_value_threshold
	amount > threshold
	not has_any_role(["finance_director", "super_admin"])
	msg := sprintf("refund amount %.2f exceeds %.2f threshold; requires finance_director or super_admin", [amount, threshold])
}

authz_deny_reasons contains msg if {
	args := input.operation.arguments["Mutation.refundOrder"]
	amount := to_number(object.get(args, "amount", 0))
	threshold := data.field_rules["Mutation.refundOrder"].high_value_threshold
	amount > threshold
	not effective_principal.mfa
	msg := sprintf("refund amount %.2f exceeds %.2f threshold; requires MFA", [amount, threshold])
}

# --- 3.9 Unknown Root Field Default-Deny (unless authenticated super_admin or public) ---
authz_deny_reasons contains msg if {
	some f in input.operation.root_fields
	not is_public_field(f)
	not is_introspection
	op_field := sprintf("%s.%s", [operation_type_title, f])
	not data.field_rules[op_field]
	not "super_admin" in effective_roles
	msg := sprintf("no policy rule permits root field '%s' (default deny)", [op_field])
}

# --- 3.10 Subgraph-Level Policy (used in EnginePreOriginHandler) ---
authz_deny_reasons contains msg if {
	input.stage == "pre_origin"
	subgraph := object.get(input, "subgraph", "")
	subgraph != ""
	mtls_record
	not subgraph in mtls_record.allowed_subgraphs
	msg := sprintf("mtls service '%s' is not permitted to access subgraph '%s'", [mtls_record.id, subgraph])
}

authz_deny_reasons contains msg if {
	input.stage == "pre_origin"
	input.subgraph == "admin"
	not has_any_role(["auditor", "admin", "super_admin"])
	msg := sprintf("subgraph 'admin' requires auditor/admin/super_admin role", [])
}

# ==============================================================================
# 4. Explicit Allow Rules & Match Tracking
# ==============================================================================

matched_rules contains "allow_public_operation" if {
	not authn_failed
	is_public_operation
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

matched_rules contains "allow_introspection_admin" if {
	is_introspection
	has_any_role(["admin", "super_admin"])
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

matched_rules contains "allow_authenticated_by_policy" if {
	is_authenticated
	count(input.operation.root_fields) > 0
	not is_public_operation
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

matched_rules contains "allow_pre_origin_subgraph" if {
	input.stage == "pre_origin"
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

matched_rules contains "allow_post_origin_redaction" if {
	input.stage == "post_origin"
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

matched_rules contains "allow_prune_stage" if {
	input.stage == "prune"
	is_authenticated
}

allow if {
	count(matched_rules) > 0
	count(auth_deny_reasons) == 0
	count(authz_deny_reasons) == 0
}

# ==============================================================================
# 5. Status Codes, Error Codes, Redaction, Pruning & Obligations
# ==============================================================================

# Fields to prune from the GraphQL AST BEFORE Cosmo Router validates, plans, or
# calls any subgraph (used when enable_field_pruning=true in RouterOnRequest).
prune_fields contains f if {
	input.stage == "prune"
	is_authenticated
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	not rule.public == true
	required_roles := object.get(rule, "roles", [])
	count(required_roles) > 0
	not has_any_role(required_roles)
}

prune_fields contains f if {
	input.stage == "prune"
	is_authenticated
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	rule.require_mfa == true
	not effective_principal.mfa
}

prune_fields contains f if {
	input.stage == "prune"
	is_authenticated
	some f in referenced_fields
	not defer_self_only_field_to_post_origin(f)
	rule := data.field_rules[f]
	rule.require_admin_cidr == true
	not is_admin_ip
}

prune_fields contains f if {
	input.stage == "prune"
	is_authenticated
	some f in referenced_fields
	not is_self_user_query
	rule := data.self_only_fields[f]
	not has_override_for_self_only(rule)
}

prune_fields contains f if {
	input.stage == "prune"
	is_authenticated
	some f in referenced_fields
	rule := data.masked_fields[f]
	not has_any_role(rule.allowed_roles)
}

# Unconditional masked fields enforced by Cosmo's native SetCustomFieldValueRenderer
# (returns HTTP 200 with only unauthorized fields nulled/masked).
redact_fields[coord] := rule.strategy if {
	input.stage == "middleware"
	some coord, rule in data.masked_fields
	coord in referenced_fields
	not has_any_role(rule.allowed_roles)
}

# Per-object ownership partial field redaction enforced in OnOriginResponse (post_origin).
# Returns HTTP 200: caller sees all own fields (resource.id == principal.id), while
# other users' sensitive fields are nulled or masked unless caller has override role (+ MFA).
is_self_resource if {
	input.stage == "post_origin"
	object.get(input.resource, "type", "") == "User"
	object.get(input.resource, "id", "") == effective_principal.id
}

has_override_for_self_only(rule) if {
	has_any_role(rule.override_roles)
	not rule.require_mfa_for_override
}

has_override_for_self_only(rule) if {
	has_any_role(rule.override_roles)
	rule.require_mfa_for_override == true
	effective_principal.mfa == true
}

redact_fields[coord] := rule.strategy if {
	input.stage == "post_origin"
	object.get(input.resource, "type", "") == "User"
	not is_self_resource
	some coord, rule in data.self_only_fields
	startswith(coord, "User.")
	not has_override_for_self_only(rule)
}

deny_reasons := auth_deny_reasons | authz_deny_reasons

http_status := 200 if {
	allow
} else := 401 if {
	count(auth_deny_reasons) > 0
} else := 403

decision_code := "OK" if {
	allow
} else := "TOKEN_REVOKED" if {
	"jwt token has been revoked" in auth_deny_reasons
} else := "UNAUTHENTICATED" if {
	count(auth_deny_reasons) > 0
} else := "TENANT_ISOLATION_VIOLATION" if {
	some r in authz_deny_reasons
	contains(r, "tenant")
} else := "COMPLEXITY_EXCEEDED" if {
	some r in authz_deny_reasons
	contains(r, "exceeds limit")
} else := "FORBIDDEN"

needs_audit if {
	not allow
}

needs_audit if {
	is_cross_tenant_override
}

needs_audit if {
	some f in referenced_fields
	data.field_rules[f].audit_level
}

needs_audit if {
	lower(input.operation.type) == "mutation"
}

audit_level := "CRITICAL" if {
	some f in referenced_fields
	data.field_rules[f].audit_level == "CRITICAL"
} else := "CRITICAL" if {
	is_cross_tenant_override
} else := "HIGH" if {
	some f in referenced_fields
	data.field_rules[f].audit_level == "HIGH"
} else := "MEDIUM" if {
	not allow
} else := "MEDIUM" if {
	lower(input.operation.type) == "mutation"
} else := "LOW"
