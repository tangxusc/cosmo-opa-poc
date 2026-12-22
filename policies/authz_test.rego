package cosmo.authz_test

import data.cosmo.authz
import rego.v1

test_public_operation_allowed if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "203.0.113.5", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {"auth_type": "none", "auth_error": ""},
		"operation": {
			"name": "PublicCatalog",
			"type": "query",
			"root_fields": ["publicCatalog"],
			"fields": ["Query.publicCatalog"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
			"complexity": {"depth": 1, "total_fields": 1},
			"query_plan": {"total_subgraph_fetches": 1},
		},
	}
	res.allow == true
	res.http_status == 200
	"allow_public_operation" in res.matched_rules
}

test_invalid_jwt_does_not_fallback_to_public if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "203.0.113.5", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {"auth_type": "jwt", "auth_error": "token signature is invalid"},
		"operation": {
			"name": "PublicCatalog",
			"type": "query",
			"root_fields": ["publicCatalog"],
			"fields": ["Query.publicCatalog"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == false
	res.http_status == 401
	res.code == "UNAUTHENTICATED"
}

test_revoked_jti_denied if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {
				"sub": "u1",
				"tenant_id": "tenant-a",
				"roles": ["admin"],
				"clearance": 4,
				"mfa": true,
				"jti": "jti-revoked-001",
			},
		},
		"operation": {
			"name": "GetOrder",
			"type": "query",
			"root_fields": ["order"],
			"fields": ["Query.order"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == false
	res.http_status == 401
	res.code == "TOKEN_REVOKED"
}

test_cross_tenant_argument_denied if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u1", "tenant_id": "tenant-a", "roles": ["manager"], "clearance": 2, "mfa": true},
		},
		"operation": {
			"name": "GetOrder",
			"type": "query",
			"root_fields": ["order"],
			"fields": ["Query.order"],
			"arguments": {"Query.order": {"tenantId": "tenant-b"}},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == false
	res.http_status == 403
	res.code == "TENANT_ISOLATION_VIOLATION"
}

test_high_value_refund_requires_finance_director_and_mfa if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u1", "tenant_id": "tenant-a", "roles": ["manager"], "clearance": 2, "mfa": false},
		},
		"operation": {
			"name": "RefundOrder",
			"type": "mutation",
			"root_fields": ["refundOrder"],
			"fields": ["Mutation.refundOrder"],
			"arguments": {"Mutation.refundOrder": {"amount": 25000}},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == false
	res.http_status == 403
	count(res.reasons) >= 2
}

test_high_value_refund_allowed_for_finance_director_with_mfa if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u2", "tenant_id": "tenant-a", "roles": ["finance_director"], "clearance": 3, "mfa": true},
		},
		"operation": {
			"name": "RefundOrder",
			"type": "mutation",
			"root_fields": ["refundOrder"],
			"fields": ["Mutation.refundOrder"],
			"arguments": {"Mutation.refundOrder": {"amount": 25000}},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == true
	res.http_status == 200
	res.obligations.audit == true
	res.obligations.audit_level == "HIGH"
	"approve:refund" in res.obligations.scopes
}

test_delete_order_business_hours_check if {
	# 2026-12-22T02:00:00Z = outside business hours (08-20 UTC)
	res_off := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1797904800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "adm", "tenant_id": "tenant-a", "roles": ["admin"], "clearance": 3, "mfa": true},
		},
		"operation": {
			"name": "DeleteOrder",
			"type": "mutation",
			"root_fields": ["deleteOrder"],
			"fields": ["Mutation.deleteOrder"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_off.allow == false

	# 2026-12-22T12:00:00Z = inside business hours
	res_on := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1797940800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "adm", "tenant_id": "tenant-a", "roles": ["admin"], "clearance": 3, "mfa": true},
		},
		"operation": {
			"name": "DeleteOrder",
			"type": "mutation",
			"root_fields": ["deleteOrder"],
			"fields": ["Mutation.deleteOrder"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_on.allow == true
	res_on.obligations.audit_level == "CRITICAL"
}

test_api_key_ip_and_op_restriction if {
	res_ok := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {"auth_type": "api_key", "auth_error": "", "api_key": "ak-service-orders-prod"},
		"operation": {
			"name": "GetOrders",
			"type": "query",
			"root_fields": ["orders"],
			"fields": ["Query.orders"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_ok.allow == true

	res_bad_ip := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "203.0.113.99", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {"auth_type": "api_key", "auth_error": "", "api_key": "ak-service-orders-prod"},
		"operation": {
			"name": "GetOrders",
			"type": "query",
			"root_fields": ["orders"],
			"fields": ["Query.orders"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_bad_ip.allow == false
	res_bad_ip.http_status == 403
}

test_mtls_subgraph_isolation if {
	res := authz.decision with input as {
		"stage": "pre_origin",
		"subgraph": "admin",
		"request": {"client_ip": "10.0.0.5", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "mtls",
			"auth_error": "",
			"mtls_verified": true,
			"mtls_dn": "CN=readonly-cron.internal,O=Acme",
		},
		"operation": {"name": "GetAdmin", "type": "query", "root_fields": ["adminAuditLogs"], "fields": []},
	}
	res.allow == false
	res.http_status == 403
}

test_self_user_query_allows_own_ssn if {
	res := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u-100", "tenant_id": "tenant-a", "roles": ["viewer"], "clearance": 1, "mfa": false},
		},
		"operation": {
			"name": "GetMyProfile",
			"type": "query",
			"root_fields": ["user"],
			"fields": ["Query.user", "User.id", "User.email", "User.ssn"],
			"arguments": {"Query.user": {"id": "u-100", "tenantId": "tenant-a"}},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res.allow == true
	res.http_status == 200
}

test_post_origin_redacts_other_user_but_not_self if {
	res_self := authz.decision with input as {
		"stage": "post_origin",
		"subgraph": "users",
		"resource": {"type": "User", "id": "u-100", "tenant_id": "tenant-a"},
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u-100", "tenant_id": "tenant-a", "roles": ["manager"], "clearance": 2, "mfa": false},
		},
		"operation": {
			"name": "ListUsers",
			"type": "query",
			"root_fields": ["users"],
			"fields": ["Query.users", "User.id", "User.email", "User.phone", "User.ssn"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_self.allow == true
	count(res_self.obligations.redact_fields) == 0

	res_other := authz.decision with input as {
		"stage": "post_origin",
		"subgraph": "users",
		"resource": {"type": "User", "id": "u-200", "tenant_id": "tenant-a"},
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u-100", "tenant_id": "tenant-a", "roles": ["manager"], "clearance": 2, "mfa": false},
		},
		"operation": {
			"name": "ListUsers",
			"type": "query",
			"root_fields": ["users"],
			"fields": ["Query.users", "User.id", "User.email", "User.phone", "User.ssn"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_other.allow == true
	res_other.obligations.redact_fields["User.ssn"] == "null"
	res_other.obligations.redact_fields["User.phone"] == "null"
	res_other.obligations.redact_fields["User.email"] == "mask"
}

test_masked_field_secret_note_obligation if {
	res_viewer := authz.decision with input as {
		"stage": "middleware",
		"request": {"client_ip": "127.0.0.1", "headers": {}, "timestamp_sec": 1734868800},
		"auth": {
			"auth_type": "jwt",
			"auth_error": "",
			"claims": {"sub": "u-100", "tenant_id": "tenant-a", "roles": ["viewer"], "clearance": 1, "mfa": false},
		},
		"operation": {
			"name": "GetOrder",
			"type": "query",
			"root_fields": ["order"],
			"fields": ["Query.order", "Order.id", "Order.secretNote"],
			"arguments": {},
			"directives": {},
			"required_roles_from_schema": {},
		},
	}
	res_viewer.allow == true
	res_viewer.obligations.redact_fields["Order.secretNote"] == "null"
}
