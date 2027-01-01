"""Server-owned identity and resource contracts for strict runtime validation."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

from fastapi import HTTPException, Request

from api.control_plane import control_plane_status_from_app
from api.machine_principals import (
    STRICT_VALIDATION_AUTH_MODE,
    VALIDATION_CONTRACT_ENV,
    strict_runtime_validation_enabled,
)
from api.runtime_contract import MachineValidateRequest

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_METHOD = re.compile(r"[A-Z][A-Z0-9_-]{0,31}")
_ACTION = re.compile(r"[!-~]{1,512}")
_MAX_BYTES = 64 * 1024
_SPOOF_HEADERS = {
    b"x-tenant-id",
    b"x-clearance-level",
    b"x-department",
    b"x-role",
    b"x-customer-id",
    b"x-user-id",
    b"x-gavel-tenant-id",
    b"x-gavel-clearance-level",
    b"x-gavel-role",
}


@dataclass(frozen=True)
class RuntimeContract:
    host_id: str
    subject_tenant: str
    clearance: int
    action: str
    method: str
    target_tenant: str
    required_clearance: int

    def identity(self) -> dict:
        return {
            "is_authenticated": True,
            "role": "runtime_machine",
            "customer_id": self.host_id,
            "tenant_id": self.subject_tenant,
            "clearance_level": self.clearance,
            "department": "runtime",
            "runtime_contract": "strict-v1",
        }

    def resource(self) -> dict:
        return {
            "method": self.method,
            "path": "/external/runtime/validate",
            "tenant_id": self.target_tenant,
            "target_tenant_id": self.target_tenant,
            "required_clearance": self.required_clearance,
            "action": self.action,
        }


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate validation contract field")
        obj[key] = value
    return obj


def _matches(pattern: re.Pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _clearance(value) -> bool:
    # bool is an int subclass in Python; reject it in operator config.
    return type(value) is int and 0 <= value <= 100


def _parse_contract(raw: str | None):
    if not raw or len(raw) > _MAX_BYTES or len(raw.encode("utf-8")) > _MAX_BYTES:
        raise ValueError("invalid validation contract")
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(obj, dict) or set(obj) != {"subjects", "resources"}:
        raise ValueError("invalid validation contract")
    subjects, resources = obj["subjects"], obj["resources"]
    if not isinstance(subjects, dict) or not 1 <= len(subjects) <= 256:
        raise ValueError("invalid validation subjects")
    if not isinstance(resources, list) or not 1 <= len(resources) <= 512:
        raise ValueError("invalid validation resources")
    for host, subject in subjects.items():
        if (
            not _matches(_IDENTIFIER, host)
            or not isinstance(subject, dict)
            or set(subject) != {"tenant", "clearance"}
            or not _matches(_IDENTIFIER, subject["tenant"])
            or not _clearance(subject["clearance"])
        ):
            raise ValueError("invalid validation subject")
    targets = {}
    for resource in resources:
        if (
            not isinstance(resource, dict)
            or set(resource) != {"action", "method", "tenant", "required_clearance"}
            or not _matches(_ACTION, resource["action"])
            or not _matches(_METHOD, resource["method"])
            or not _matches(_IDENTIFIER, resource["tenant"])
            or not _clearance(resource["required_clearance"])
        ):
            raise ValueError("invalid validation resource")
        key = (resource["action"], resource["method"])
        if key in targets:
            raise ValueError("ambiguous validation resource")
        targets[key] = resource
    return subjects, targets


def strict_validation_requested(request: Request) -> bool:
    return (
        request.scope.get("state", {}).get("gavel_auth_mode") == STRICT_VALIDATION_AUTH_MODE
        or strict_runtime_validation_enabled()
    )


def resolve_strict_runtime_contract(
    request: Request, payload: MachineValidateRequest
) -> RuntimeContract:
    state = request.scope.get("state", {})
    host = state.get("gavel_machine_host_id")
    if state.get("gavel_auth_mode") != STRICT_VALIDATION_AUTH_MODE or not _matches(
        _IDENTIFIER, host
    ):
        raise HTTPException(status_code=401, detail="Runtime machine authentication required")
    denied = HTTPException(status_code=403, detail="Runtime authorization contract denied")
    if host != payload.host_id or any(
        name.lower() in _SPOOF_HEADERS for name, _ in request.scope.get("headers", [])
    ):
        raise denied
    try:
        subjects, targets = _parse_contract(os.getenv(VALIDATION_CONTRACT_ENV))
    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(
            status_code=503, detail="Runtime authorization contract unavailable"
        ) from None
    subject = subjects.get(host)
    target = targets.get((payload.action, payload.method))
    if subject is None or target is None:
        raise denied
    if (
        subject["tenant"] != target["tenant"]
        or payload.target_tenant_id != target["tenant"]
        or payload.required_clearance != target["required_clearance"]
        or subject["clearance"] < target["required_clearance"]
    ):
        raise denied
    return RuntimeContract(
        host_id=host,
        subject_tenant=subject["tenant"],
        clearance=subject["clearance"],
        action=target["action"],
        method=target["method"],
        target_tenant=target["tenant"],
        required_clearance=target["required_clearance"],
    )


def evaluate_strict_runtime_decision(
    app, payload: MachineValidateRequest, contract: RuntimeContract
) -> dict:
    from api.routes import query as query_route

    allowed = False
    status = "degraded"
    reason = "Control plane dependencies are degraded"
    code = "CONTROL_PLANE_DEGRADED"
    try:
        status = control_plane_status_from_app(app)
        if status == "online":
            result, _ = query_route.opa_engine.check_strict_runtime_allowance(
                identity_context=contract.identity(), target_endpoint=contract.resource()
            )
            allowed = result is True
            code = "POLICY_ALLOW" if allowed else "POLICY_DENY"
            reason = "Authorized by OPA" if allowed else "Access denied by policy"
    except Exception:
        # No arbitrary exception text in responses or emitted runtime events.
        status = "degraded"
        allowed = False
        reason = "Control plane dependencies are degraded"
        code = "CONTROL_PLANE_DEGRADED"
    return {
        "is_allowed": allowed,
        "reason": reason,
        "reason_code": code,
        "runtime_mode": payload.runtime_mode.value,
        "enforcement_capable": payload.enforcement_capable,
        "auth_status": "authenticated",
        "control_plane_status": status,
        "host_id": contract.host_id,
        "agent_id": payload.agent_id,
        "runtime_os": payload.runtime_os.value,
        "runtime_arch": payload.runtime_arch,
    }
