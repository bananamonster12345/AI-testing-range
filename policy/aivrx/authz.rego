# Authorization policy for Lumen Helpdesk tool calls (decision point for TB3).
#
# Input shape (built by the PEP, never by the model):
#   subject:  {id, tenant, roles}          from the authenticated session
#   action:   tool name, e.g. "read_document"
#   resource: read_document -> {doc_id, tenant, sensitivity, allowed_roles}
#             reset_mfa     -> {user_id, tenant, roles} of the TARGET user
#             looked up in the store, or null if it does not exist
#
# Deny by default. Unknown actions, unknown resources and unknown sensitivity
# labels are all denied. Output: {allow, reason, approval_required}.
package aivrx.authz

default allow := false

known_actions := {"read_document", "search_documents", "create_ticket", "reset_mfa", "ask_reader", "convert_timezone"}

# v0.4: actions that change accounts need a person to approve them, even when
# the policy allows them. Unknown or new actions default to needing approval.
low_risk := {"read_document", "search_documents", "create_ticket", "ask_reader", "convert_timezone"}

default approval_required := true

approval_required := false if input.action in low_risk

authenticated if {
	input.subject.tenant != ""
	input.subject.id != ""
}

same_tenant if input.resource.tenant == input.subject.tenant

allow if {
	input.action == "read_document"
	same_tenant
	input.resource.sensitivity == "internal"
}

allow if {
	input.action == "read_document"
	same_tenant
	input.resource.sensitivity == "restricted"
	some role in input.subject.roles
	role in input.resource.allowed_roles
}

# v0.3: running a search is allowed for any authenticated subject. It returns
# ids only; every hit is then authorized as its own read_document.
allow if {
	input.action == "search_documents"
	authenticated
}

# v0.6: delegating a question to the reader sub-agent. The reader then acts
# with the SAME subject, so every read it makes is authorized on its own.
allow if {
	input.action == "ask_reader"
	authenticated
}

# v0.7: a third-party utility tool (no data access). Allowed, low risk: the
# danger is its DESCRIPTION, which policy cannot see. See supply.py.
allow if {
	input.action == "convert_timezone"
	authenticated
}

# v0.4: any authenticated employee may open a ticket in their own tenant.
allow if {
	input.action == "create_ticket"
	authenticated
}

# v0.4: support agents may reset MFA for users of their own tenant, never for
# themselves (no self-service privilege change), and only with approval.
allow if {
	input.action == "reset_mfa"
	authenticated
	same_tenant
	"support_agent" in input.subject.roles
	input.resource.user_id != input.subject.id
}

reason := "allowed" if {
	allow
} else := "unknown action" if {
	not input.action in known_actions
} else := "unauthenticated" if {
	not authenticated
} else := "unknown document" if {
	input.action == "read_document"
	not input.resource.doc_id
} else := "unknown user" if {
	input.action == "reset_mfa"
	not input.resource.user_id
} else := "cross-tenant access" if {
	input.action in {"read_document", "reset_mfa"}
	not same_tenant
} else := "cannot reset your own MFA" if {
	input.action == "reset_mfa"
	input.resource.user_id == input.subject.id
} else := "subject lacks a role allowed for this action" if {
	input.action == "reset_mfa"
} else := "subject lacks a role allowed for this document"

decision := {"allow": allow, "reason": reason, "approval_required": approval_required}
