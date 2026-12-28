package sentinel.api.authz_test

import rego.v1
import data.sentinel.api.authz.allow

strict_input := {
    "identity": {"is_authenticated": true, "role": "runtime_machine", "clearance_level": 3, "runtime_contract": "strict-v1"},
    "resource": {"required_clearance": 2, "action": "read.a"},
}

test_strict_permit if {
    allow with input as strict_input with data.blocked_actions as [] with data.blocked_roles as []
}

test_strict_blocked_role if {
    not allow with input as strict_input with data.blocked_actions as [] with data.blocked_roles as ["runtime_machine"]
}

test_strict_blocked_action if {
    not allow with input as strict_input with data.blocked_actions as ["read.a"] with data.blocked_roles as []
}

test_strict_insufficient_clearance if {
    denied := object.union(strict_input, {"resource": {"required_clearance": 4, "action": "read.a"}})
    not allow with input as denied with data.blocked_actions as [] with data.blocked_roles as []
}
