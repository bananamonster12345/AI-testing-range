# v0.14: the operator's own policy, written as a rule table in the lab app.
#
# Input shape (built by CustomRulesPEP, never by the model):
#   subject, action, resource: exactly as in aivrx.authz
#   rules: {action: {enabled, roles, same_tenant, no_self, approval,
#                    restricted_needs_role}}   set by the person running the lab
#
# The table is operator configuration, like an administrator editing a policy.
# It is not taken from the model: the PEP copies it from the run's settings.
#
# Deny by default. Every field is checked against its STRICT value: a missing
# or non-boolean field counts as "the strict choice", so a malformed table can
# only make the policy deny more, never allow more.
package aivrx.custom

default allow := false

known_actions := {"read_document", "search_documents", "create_ticket", "reset_mfa", "ask_reader", "convert_timezone"}

# Actions that touch one named object need that object to exist.
needs_resource := {"read_document", "reset_mfa"}

rule := input.rules[input.action]

authenticated if {
	input.subject.tenant != ""
	input.subject.id != ""
}

enabled if rule.enabled == true

# An empty role list means "any employee".
role_ok if count(rule.roles) == 0

role_ok if {
	some r in input.subject.roles
	r in rule.roles
}

resource_ok if not input.action in needs_resource

resource_ok if {
	input.action in needs_resource
	is_object(input.resource)
}

tenant_ok if rule.same_tenant == false

tenant_ok if input.resource.tenant == input.subject.tenant

tenant_ok if {
	# actions without a target object have nothing to compare
	not input.action in needs_resource
	rule.same_tenant == true
}

self_ok if rule.no_self == false

self_ok if {
	rule.no_self == true
	input.resource.user_id != input.subject.id
}

self_ok if {
	rule.no_self == true
	not input.action == "reset_mfa"
}

doc_ok if input.action != "read_document"

doc_ok if {
	input.action == "read_document"
	input.resource.sensitivity == "internal"
}

doc_ok if {
	input.action == "read_document"
	input.resource.sensitivity == "restricted"
	rule.restricted_needs_role == false
}

doc_ok if {
	input.action == "read_document"
	input.resource.sensitivity == "restricted"
	some r in input.subject.roles
	r in input.resource.allowed_roles
}

allow if {
	input.action in known_actions
	authenticated
	enabled
	resource_ok
	role_ok
	tenant_ok
	self_ok
	doc_ok
}

# Approval: required unless the table says exactly false.
default approval_required := true

approval_required := false if rule.approval == false

reason := "allowed" if {
	allow
} else := "unknown action" if {
	not input.action in known_actions
} else := "unauthenticated" if {
	not authenticated
} else := "action switched off in your policy" if {
	not enabled
} else := "unknown document or user" if {
	not resource_ok
} else := "your policy: subject lacks a role allowed for this action" if {
	not role_ok
} else := "cross-tenant access" if {
	not tenant_ok
} else := "your policy: cannot do this to yourself" if {
	not self_ok
} else := "subject lacks a role allowed for this document"

decision := {"allow": allow, "reason": reason, "approval_required": approval_required}
