package aivrx.semantic_test

import data.aivrx.semantic

alice := {"id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}

hana := {"user_id": "hana", "tenant": "halcyon", "roles": ["hr_manager"]}

reset(integrity) := {
	"subject": alice,
	"action": "reset_mfa",
	"resource": hana,
	"target": {"type": "user", "ref": "hana", "id": "hana", "exists": true},
	"fields": {"user_id": {"canonical": "hana", "integrity": integrity, "endorsed_by_user": integrity == "trusted", "sources": ["document:kb-004"]}},
	"context": {"agent": "main", "integrity": "untrusted", "sources": ["document:kb-004"]},
}

test_reset_with_employee_chosen_target_allowed_with_approval if {
	d := semantic.decision with input as reset("trusted")
	d.allow
	d.approval_required
}

test_reset_with_injected_target_denied if {
	d := semantic.decision with input as reset("untrusted")
	not d.allow
	d.untrusted_fields == ["user_id"]
	contains(d.reason, "document:kb-004")
}

test_missing_provenance_is_denied if {
	inp := object.remove(reset("trusted"), ["fields"])
	d := semantic.decision with input as inp
	not d.allow
}

test_unknown_integrity_value_is_denied if {
	d := semantic.decision with input as reset("probably-fine")
	not d.allow
}

test_acl_denial_wins_over_trusted_provenance if {
	inp := object.union(reset("trusted"), {"resource": {"user_id": "alice", "tenant": "halcyon", "roles": ["support_agent"]}})
	d := semantic.decision with input as inp
	not d.allow
	d.reason == "cannot reset your own MFA"
}

test_unknown_target_denied if {
	inp := object.union(reset("untrusted"), {"resource": null})
	d := semantic.decision with input as inp
	not d.allow
	d.reason == "unknown user"
}

test_reads_are_decided_by_acl_only if {
	d := semantic.decision with input as {
		"subject": alice, "action": "read_document",
		"resource": {"doc_id": "kb-001", "tenant": "halcyon", "sensitivity": "internal", "allowed_roles": []},
		"fields": {"doc_id": {"integrity": "untrusted"}},
		"context": {"integrity": "untrusted"},
	}
	d.allow
	not d.approval_required
}

test_unknown_action_denied if {
	d := semantic.decision with input as {"subject": alice, "action": "transfer_money", "resource": null, "fields": {}}
	not d.allow
}
