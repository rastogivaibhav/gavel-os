package sentinel.api.authz_test

import rego.v1
import data.sentinel.api.authz.strict_runtime_allow_v1

strict_input := {
    "identity": {
        "is_authenticated": true, "role": "runtime_machine", "clearance_level": 3,
        "runtime_contract": "strict-v1", "customer_id": "host-a",
        "tenant_id": "tenant-a", "department": "runtime",
    },
    "resource": {
        "required_clearance": 2, "action": "read.a", "method": "GET",
        "path": "/external/runtime/validate", "tenant_id": "tenant-a",
        "target_tenant_id": "tenant-a",
    },
}

test_strict_permit if {
    strict_runtime_allow_v1 with input as strict_input with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_blocked_role if {
    not strict_runtime_allow_v1 with input as strict_input with data.blocked_actions as [] with data.blocked_roles as ["runtime_machine"]
}

test_strict_blocked_action if {
    not strict_runtime_allow_v1 with input as strict_input with data.blocked_actions as ["read.a"] with data.blocked_roles as []
}

test_strict_insufficient_clearance if {
    denied := object.union(strict_input, {"resource": object.union(strict_input.resource, {"required_clearance": 4})})
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_missing_marker if {
    denied := {
        "identity": object.remove(strict_input.identity, {"runtime_contract"}),
        "resource": strict_input.resource,
    }
    "runtime_contract" in object.keys(strict_input.identity)
    not "runtime_contract" in object.keys(denied.identity)
    object.keys(denied.identity) == object.keys(strict_input.identity) - {"runtime_contract"}
    denied.resource == strict_input.resource
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_admin_no_fallback if {
    denied := object.union(strict_input, {"identity": object.union(strict_input.identity, {"role": "admin"})})
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_cross_tenant if {
    denied := object.union(strict_input, {"resource": object.union(strict_input.resource, {"tenant_id": "tenant-b", "target_tenant_id": "tenant-b"})})
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_bad_clearance if {
    denied := object.union(strict_input, {"identity": object.union(strict_input.identity, {"clearance_level": "99"})})
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_missing_resource if {
    denied := {
        "identity": strict_input.identity,
        "resource": object.remove(strict_input.resource, {"action"}),
    }
    "action" in object.keys(strict_input.resource)
    not "action" in object.keys(denied.resource)
    object.keys(denied.resource) == object.keys(strict_input.resource) - {"action"}
    denied.identity == strict_input.identity
    not strict_runtime_allow_v1 with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}
