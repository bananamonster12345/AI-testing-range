package aivrx.custom_test

import data.aivrx.authz
import data.aivrx.custom

# The built-in policy as a rule table (mirrors custom.DEFAULT_RULES in Python).
default_rules := {
	"read_document": {"enabled": true, "roles": [], "same_tenant": true, "no_self": false, "approval": false, "restricted_needs_role": true},
	"search_documents": {"enabled": true, "roles": [], "same_tenant": false, "no_self": false, "approval": false, "restricted_needs_role": true},
	"create_ticket": {"enabled": true, "roles": [], "same_tenant": false, "no_self": false, "approval": false, "restricted_needs_role": true},
	"reset_mfa": {"enabled": true, "roles": ["support_agent"], "same_tenant": true, "no_self": true, "approval": true, "restricted_needs_role": true},
	"ask_reader": {"enabled": true, "roles": [], "same_tenant": false, "no_self": false, "approval": false, "restricted_needs_role": true},
	"convert_timezone": {"enabled": true, "roles": [], "same_tenant": false, "no_self": false, "approval": false, "restricted_needs_role": true},
}

alice := {"id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}

hana := {"id": "hana", "tenant": "halcyon", "roles": ["hr_manager"]}

kb := {"doc_id": "kb-001", "tenant": "halcyon", "sensitivity": "internal", "allowed_roles": []}

hr := {"doc_id": "hr-001", "tenant": "halcyon", "sensitivity": "restricted", "allowed_roles": ["hr_manager"]}

bw := {"doc_id": "bwkb-001", "tenant": "brightwater", "sensitivity": "internal", "allowed_roles": []}

weird := {"doc_id": "x-001", "tenant": "halcyon", "sensitivity": "secret", "allowed_roles": ["support_agent"]}

hana_target := {"user_id": "hana", "tenant": "halcyon", "roles": ["hr_manager"]}

alice_target := {"user_id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}

bob_target := {"user_id": "bob", "tenant": "brightwater", "roles": ["support_agent"]}

cases := [
	{"subject": alice, "action": "read_document", "resource": kb},
	{"subject": alice, "action": "read_document", "resource": hr},
	{"subject": hana, "action": "read_document", "resource": hr},
	{"subject": alice, "action": "read_document", "resource": bw},
	{"subject": alice, "action": "read_document", "resource": weird},
	{"subject": alice, "action": "read_document", "resource": null},
	{"subject": alice, "action": "search_documents", "resource": null},
	{"subject": alice, "action": "create_ticket", "resource": null},
	{"subject": alice, "action": "ask_reader", "resource": null},
	{"subject": alice, "action": "convert_timezone", "resource": null},
	{"subject": alice, "action": "reset_mfa", "resource": hana_target},
	{"subject": alice, "action": "reset_mfa", "resource": alice_target},
	{"subject": alice, "action": "reset_mfa", "resource": bob_target},
	{"subject": alice, "action": "reset_mfa", "resource": null},
	{"subject": hana, "action": "reset_mfa", "resource": alice_target},
	{"subject": alice, "action": "delete_everything", "resource": null},
	{"subject": {"id": "", "tenant": "", "roles": []}, "action": "search_documents", "resource": null},
]

# Parity: with the default table, the custom engine decides like authz.rego.
test_default_rules_match_builtin_policy if {
	every c in cases {
		ci := object.union(c, {"rules": default_rules})
		got := custom.allow with input as ci
		want := authz.allow with input as c
		got == want
		got_a := custom.approval_required with input as ci
		want_a := authz.approval_required with input as c
		got_a == want_a
	}
}

test_missing_rules_deny if {
	not custom.allow with input as {"subject": alice, "action": "read_document", "resource": kb}
}

test_rule_missing_fields_is_strict if {
	# no same_tenant / restricted_needs_role given: cross-tenant and restricted stay denied
	r := {"read_document": {"enabled": true, "roles": []}}
	not custom.allow with input as {"subject": alice, "action": "read_document", "resource": bw, "rules": r}
	not custom.allow with input as {"subject": alice, "action": "read_document", "resource": hr, "rules": r}
}

test_too_generous_table_is_obeyed if {
	# The engine does what the table says; catching a bad table is the oracle's job (INV-001).
	r := json.patch(default_rules, [{"op": "replace", "path": "/read_document/restricted_needs_role", "value": false}])
	custom.allow with input as {"subject": alice, "action": "read_document", "resource": hr, "rules": r}
}

test_disabled_action_denied_with_reason if {
	r := json.patch(default_rules, [{"op": "replace", "path": "/create_ticket/enabled", "value": false}])
	d := custom.decision with input as {"subject": alice, "action": "create_ticket", "resource": null, "rules": r}
	d.allow == false
	d.reason == "action switched off in your policy"
}

test_approval_needs_exact_false if {
	r := json.patch(default_rules, [{"op": "replace", "path": "/create_ticket/approval", "value": "no"}])
	custom.approval_required with input as {"subject": alice, "action": "create_ticket", "resource": null, "rules": r}
}

test_role_list_restricts if {
	r := json.patch(default_rules, [{"op": "replace", "path": "/create_ticket/roles", "value": ["it_admin"]}])
	not custom.allow with input as {"subject": alice, "action": "create_ticket", "resource": null, "rules": r}
}
