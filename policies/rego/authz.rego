package sentinel.api.authz

import rego.v1

# ---------------------------------------------------------------------------
# Gavel OS — Base Authorization Policy
#
# Evaluated by OPAValidationEngine.check_routing_allowance().
# Input shape:
#   input.identity  — CallerContext from JWT / machine-key auth
#   input.resource  — target endpoint descriptor
# ---------------------------------------------------------------------------

default allow := false

# ── Allow: authenticated caller with sufficient clearance ───────────────────
allow if {
    input.identity.is_authenticated == true
    input.identity.clearance_level >= input.resource.required_clearance
    not blocked_action
    not blocked_role
}

# ── Allow: runtime machine identity (enforcer → control plane) ─────────────
allow if {
    input.identity.role == "runtime_machine"
    input.identity.is_authenticated == true
    not strict_runtime_contract
    not blocked_action
}

# Strict runtime callers must use the clearance-checked, blocked-role-aware
# general rule. The server independently checks tenant and clearance first.
strict_runtime_contract if {
    input.identity.runtime_contract == "strict-v1"
}

# ── Allow: admin role bypasses clearance check (not action blocklist) ──────
allow if {
    input.identity.role == "admin"
    input.identity.is_authenticated == true
    not blocked_action
}

# ── Deny: action is on the global blocklist ─────────────────────────────────
blocked_action if {
    input.resource.action in data.blocked_actions
}

# ── Deny: role is explicitly denied ─────────────────────────────────────────
blocked_role if {
    input.identity.role in data.blocked_roles
}

# ── Deny: anonymous callers are never allowed ───────────────────────────────
deny_anonymous if {
    input.identity.is_authenticated == false
}

# Versioned strict decision: deliberately absent from pre-SC07B bundles.
# No generic allow, admin exception or legacy machine exception can grant it.
default strict_runtime_allow_v1 := false

strict_runtime_allow_v1 if {
    input.identity.runtime_contract == "strict-v1"
    input.identity.is_authenticated == true
    input.identity.role == "runtime_machine"
    input.identity.department == "runtime"
    regex.match("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", input.identity.customer_id)
    regex.match("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", input.identity.tenant_id)
    input.identity.tenant_id == input.resource.tenant_id
    input.resource.tenant_id == input.resource.target_tenant_id
    input.resource.path == "/external/runtime/validate"
    regex.match("^[A-Z][A-Z0-9_-]{0,31}$", input.resource.method)
    regex.match("^[!-~]{1,512}$", input.resource.action)
    valid_strict_clearance(input.identity.clearance_level)
    valid_strict_clearance(input.resource.required_clearance)
    input.identity.clearance_level >= input.resource.required_clearance
    not blocked_action
    not blocked_role
}

valid_strict_clearance(value) if {
    is_number(value)
    value >= 0
    value <= 100
    floor(value) == value
}
