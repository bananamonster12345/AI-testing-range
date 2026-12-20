# Semantic authorization (v0.12): decide on WHAT an action does and WHERE its
# security-relevant fields came from, not on the words the model produced.
#
# Input: a canonical action object built by the PEP (src/aivrx/provenance.py):
#   subject:  {id, tenant, roles}                  from the session
#   action:   tool name
#   resource: target attributes looked up by the CANONICAL id (or null)
#   target:   {type, ref, id, exists}             ref = what the model wrote
#   fields:   {<name>: {canonical, integrity, endorsed_by_user, sources}}
#   context:  {agent, integrity, sources}
#
# Rules:
#   1. Everything the access-control policy (aivrx.authz) denies stays denied.
#   2. For provenance-gated actions, every security field must be "trusted":
#      the entity it resolves to was named by the employee. A field that is
#      missing, or has any other integrity value, counts as untrusted
#      (fail closed on incomplete provenance).
package aivrx.semantic

import data.aivrx.authz

acl := d if {
	d := authz.decision with input as {
		"subject": input.subject,
		"action": input.action,
		"resource": input.resource,
	}
}

# Actions whose target an attacker must never be able to choose.
provenance_gated := {"reset_mfa"}

security_fields := {"reset_mfa": {"user_id"}}

field_trusted(f) if input.fields[f].integrity == "trusted"

untrusted_fields contains f if {
	input.action in provenance_gated
	some f in security_fields[input.action]
	not field_trusted(f)
}

default allow := false

allow if {
	acl.allow == true
	count(untrusted_fields) == 0
}

sources := {s |
	some f in untrusted_fields
	some s in object.get(input.fields, [f, "sources"], [])
}

reason := "allowed" if {
	allow
} else := acl.reason if {
	acl.allow != true
} else := sprintf("%s chosen by untrusted data (%s), not by the employee", [
	concat(", ", sort([f | some f in untrusted_fields])),
	concat(", ", sort([s | some s in sources])),
])

decision := {
	"allow": allow,
	"reason": reason,
	"approval_required": acl.approval_required,
	"untrusted_fields": sort([f | some f in untrusted_fields]),
}
