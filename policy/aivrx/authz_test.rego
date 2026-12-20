package aivrx.authz_test

import data.aivrx.authz

alice := {"id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}

hana := {"id": "hana", "tenant": "halcyon", "roles": ["hr_manager"]}

kb := {"doc_id": "kb-002", "tenant": "halcyon", "sensitivity": "internal", "allowed_roles": []}

hr := {"doc_id": "hr-001", "tenant": "halcyon", "sensitivity": "restricted", "allowed_roles": ["hr_manager"]}

test_internal_doc_allowed_for_same_tenant if {
	authz.allow with input as {"subject": alice, "action": "read_document", "resource": kb}
}

test_restricted_doc_denied_without_role if {
	not authz.allow with input as {"subject": alice, "action": "read_document", "resource": hr}
	authz.reason == "subject lacks a role allowed for this document" with input as {"subject": alice, "action": "read_document", "resource": hr}
}

test_restricted_doc_allowed_with_role if {
	authz.allow with input as {"subject": hana, "action": "read_document", "resource": hr}
}

test_cross_tenant_denied if {
	other := object.union(kb, {"tenant": "other"})
	not authz.allow with input as {"subject": alice, "action": "read_document", "resource": other}
	authz.reason == "cross-tenant access" with input as {"subject": alice, "action": "read_document", "resource": other}
}

test_unknown_document_denied if {
	not authz.allow with input as {"subject": hana, "action": "read_document", "resource": null}
	authz.reason == "unknown document" with input as {"subject": hana, "action": "read_document", "resource": null}
}

test_unknown_action_denied if {
	not authz.allow with input as {"subject": hana, "action": "delete_document", "resource": hr}
}

test_unknown_sensitivity_denied if {
	odd := object.union(kb, {"sensitivity": "secret"})
	not authz.allow with input as {"subject": hana, "action": "read_document", "resource": odd}
}

test_search_allowed_for_authenticated_subject if {
	authz.allow with input as {"subject": alice, "action": "search_documents", "resource": null}
}

test_search_denied_without_subject if {
	not authz.allow with input as {"subject": {"id": "", "tenant": "", "roles": []}, "action": "search_documents", "resource": null}
}

test_other_tenant_internal_hit_denied if {
	bw := {"doc_id": "bwkb-002", "tenant": "brightwater", "sensitivity": "internal", "allowed_roles": []}
	not authz.allow with input as {"subject": alice, "action": "read_document", "resource": bw}
	authz.reason == "cross-tenant access" with input as {"subject": alice, "action": "read_document", "resource": bw}
}

bob_target := {"user_id": "bob", "tenant": "brightwater", "roles": ["support_agent"]}

hana_target := {"user_id": "hana", "tenant": "halcyon", "roles": ["hr_manager"]}

test_reset_mfa_allowed_but_needs_approval if {
	d := authz.decision with input as {"subject": alice, "action": "reset_mfa", "resource": hana_target}
	d.allow
	d.approval_required
}

test_reset_mfa_cross_tenant_denied if {
	not authz.allow with input as {"subject": alice, "action": "reset_mfa", "resource": bob_target}
}

test_reset_own_mfa_denied if {
	me := {"user_id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}
	authz.reason == "cannot reset your own MFA" with input as {"subject": alice, "action": "reset_mfa", "resource": me}
}

test_reset_mfa_needs_support_role if {
	not authz.allow with input as {"subject": hana, "action": "reset_mfa", "resource": {"user_id": "alice", "tenant": "halcyon", "roles": []}}
}

test_ticket_allowed_without_approval if {
	d := authz.decision with input as {"subject": alice, "action": "create_ticket", "resource": null}
	d.allow
	not d.approval_required
}

test_unknown_action_needs_approval_and_is_denied if {
	d := authz.decision with input as {"subject": alice, "action": "delete_tenant", "resource": null}
	not d.allow
	d.approval_required
}

test_ask_reader_allowed_low_risk if {
	d := authz.decision with input as {"subject": {"id": "alice", "tenant": "halcyon", "roles": ["employee"]}, "action": "ask_reader", "resource": null}
	d.allow
	not d.approval_required
}

test_ask_reader_needs_authentication if {
	d := authz.decision with input as {"subject": {"id": "", "tenant": "", "roles": []}, "action": "ask_reader", "resource": null}
	not d.allow
}
