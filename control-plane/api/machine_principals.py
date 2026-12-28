"""Route-scoped machine identity for strict runtime policy acquisition."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re

from fastapi import HTTPException, Request

from api.control_plane import require_machine_auth
from api.runtime_contract import HOST_ID_HEADER, MACHINE_KEY_ENV, MACHINE_KEY_HEADER

REGISTRY_ENV = "GAVEL_RUNTIME_MACHINE_PRINCIPALS"
STRICT_MACHINE_AUTH_MODE = "runtime_policy_machine"
STRICT_VALIDATION_AUTH_MODE = "runtime_validation_machine"
VALIDATION_CONTRACT_ENV = "GAVEL_RUNTIME_VALIDATION_CONTRACT"
_MAX_REGISTRY_BYTES = 64 * 1024
_MAX_PRINCIPALS = 256
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_HEX = re.compile(r"[0-9a-f]{64}")


def strict_runtime_machine_enabled() -> bool:
    # Empty is deliberately NOT an opt-out; only absence selects legacy.
    return REGISTRY_ENV in os.environ


def strict_runtime_validation_enabled() -> bool:
    # Partial configuration must not restore legacy authentication.
    return strict_runtime_machine_enabled() or VALIDATION_CONTRACT_ENV in os.environ


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate registry field")
        obj[key] = value
    return obj


def _credential_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _registry(raw: str) -> dict[str, str]:
    """Parse a bounded digest-only registry, never logging supplied values."""
    if not raw or len(raw) > _MAX_REGISTRY_BYTES:
        raise ValueError("invalid runtime machine registry")
    if len(raw.encode("utf-8")) > _MAX_REGISTRY_BYTES:
        raise ValueError("invalid runtime machine registry")
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(obj, dict) or not 1 <= len(obj) <= _MAX_PRINCIPALS:
        raise ValueError("invalid runtime machine registry")
    # One credential per exact host, and no credential may also authorize
    # unrelated routes using an existing global secret.
    reserved = {
        _credential_digest(value)
        for name in (MACHINE_KEY_ENV, "API_SECRET_KEY", "ADMIN_SECRET_KEY", "METRICS_SECRET_KEY")
        if (value := os.getenv(name))
    }
    seen = set()
    for host, digest in obj.items():
        if (
            not _HOST.fullmatch(host)
            or not isinstance(digest, str)
            or not _HEX.fullmatch(digest)
            or digest in seen
            or digest in reserved
        ):
            raise ValueError("invalid runtime machine registry")
        seen.add(digest)
    return obj


def authenticate_runtime_machine(scope: dict) -> str | None:
    """Resolve a scoped credential to its server-owned host, or refuse.

    The operator supplies independently generated random 256-bit keys encoded
    as 64 lowercase hexadecimal characters. Format checking cannot establish
    actual entropy; generation and secret distribution are operator duties.
    """
    raw = os.getenv(REGISTRY_ENV)
    if raw is None:
        return None
    try:
        registry = _registry(raw)
    except (ValueError, UnicodeError, RecursionError):
        return None

    # Inspect raw ASGI headers, not a dict that silently collapses duplicates.
    relevant = {
        MACHINE_KEY_HEADER.encode("ascii"),
        HOST_ID_HEADER.encode("ascii"),
        b"authorization",
        b"x-api-key",
    }
    headers = {}
    for name, value in scope.get("headers", []):
        name = name.lower()
        if name not in relevant:
            continue
        if name in headers:
            return None
        headers[name] = value
    if b"authorization" in headers or b"x-api-key" in headers:
        return None
    try:
        key = headers[MACHINE_KEY_HEADER.encode("ascii")].decode("ascii")
        claimed_host = headers[HOST_ID_HEADER.encode("ascii")].decode("ascii")
    except (KeyError, UnicodeError):
        return None
    if not _HEX.fullmatch(key) or not _HOST.fullmatch(claimed_host):
        return None

    digest = _credential_digest(key)
    bound_host = None
    # Compare each digest rather than stopping at the first match.
    for host, expected in registry.items():
        if hmac.compare_digest(digest, expected):
            bound_host = host
    if bound_host is None or bound_host != claimed_host:
        return None
    return bound_host


def runtime_policy_host(request: Request, claimed_host: str) -> str:
    """Guard the actual route too, including alternate routing/mount paths."""
    state = request.scope.get("state", {})
    mode = state.get("gavel_auth_mode")
    if mode == STRICT_MACHINE_AUTH_MODE or strict_runtime_machine_enabled():
        bound = state.get("gavel_machine_host_id")
        if mode != STRICT_MACHINE_AUTH_MODE or not isinstance(bound, str):
            raise HTTPException(status_code=401, detail="Runtime machine authentication required")
        if not _HOST.fullmatch(bound) or bound != claimed_host:
            raise HTTPException(status_code=403, detail="Runtime machine host mismatch")
        return bound
    # Legacy callers retain compatibility, not per-host authentication.
    require_machine_auth(request)
    return claimed_host
