"""
API authentication middleware for bearer tokens, API keys, and machine keys.
"""

from __future__ import annotations

import hmac
import logging
import os
import sys

from fastapi.responses import JSONResponse

from api.machine_principals import (
    STRICT_MACHINE_AUTH_MODE,
    STRICT_VALIDATION_AUTH_MODE,
    authenticate_runtime_machine,
    strict_runtime_machine_enabled,
    strict_runtime_validation_enabled,
)
from api.runtime_contract import MACHINE_KEY_ENV, MACHINE_KEY_HEADER

logger = logging.getLogger("sentinel.auth")

_PUBLIC_PATHS = {
    "/",
    "/api",
    "/health",
    "/ready",
    "/readyz",
    "/live",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/auth/token",
    "/auth/jwks",
    "/.well-known/jwks.json",
    "/audit-ledger",
    "/policies",
    "/policy-editor",
    "/live-monitor",
}
_PUBLIC_PREFIXES = {"/static/"}

# ── Startup guard: ALLOW_INSECURE_DEV_AUTH must never be enabled outside dev ──
_insecure_dev_auth_raw = os.getenv("ALLOW_INSECURE_DEV_AUTH", "false").lower()
_env = os.getenv("ENV", "production")

if _insecure_dev_auth_raw == "true" and _env != "development":
    logger.critical(
        "FATAL: ALLOW_INSECURE_DEV_AUTH=true is set but ENV=%s. "
        "This flag bypasses all authentication and must never be enabled outside "
        "a local development environment. "
        "Set ENV=development or remove ALLOW_INSECURE_DEV_AUTH.",
        _env,
    )
    sys.exit(1)


class AuthMiddleware:
    """ASGI middleware for JWT, API-key, and machine-key authentication."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = scope["path"]
        # _env and _insecure_dev_auth_raw are module-level; startup guard already
        # rejected the combination ENV!=development + ALLOW_INSECURE_DEV_AUTH=true.
        insecure_dev_auth = _insecure_dev_auth_raw == "true" and _env == "development"
        # Route-scoped credentials never flow through the legacy shared-key,
        # API-key, bearer or development-bypass branches.
        scoped_mode = None
        if scope["type"] == "http":
            if path == "/external/runtime/policy" and strict_runtime_machine_enabled():
                scoped_mode = STRICT_MACHINE_AUTH_MODE
            elif path == "/external/runtime/validate" and strict_runtime_validation_enabled():
                scoped_mode = STRICT_VALIDATION_AUTH_MODE
        if scoped_mode is not None:
            host_id = None if insecure_dev_auth else authenticate_runtime_machine(scope)
            if host_id is None:
                response = JSONResponse(
                    status_code=401, content={"detail": "Runtime machine authentication required"}
                )
                await response(scope, receive, send)
                return
            state = scope.setdefault("state", {})
            state["gavel_auth_mode"] = scoped_mode
            state["gavel_machine_host_id"] = host_id
            await self.app(scope, receive, send)
            return

        is_public_path = path in _PUBLIC_PATHS or any(
            path.startswith(prefix) for prefix in _PUBLIC_PREFIXES
        )
        if insecure_dev_auth or is_public_path:
            # In dev-bypass mode, stamp gavel_auth_mode so require_machine_auth
            # and any other scope-state consumers don't 401 on internal endpoints.
            if insecure_dev_auth:
                logger.warning(
                    "ALLOW_INSECURE_DEV_AUTH is active — all authentication bypassed for %s", path
                )
                scope.setdefault("state", {})["gavel_auth_mode"] = "machine"
            await self.app(scope, receive, send)
            return

        headers = {
            key.decode("utf-8").lower(): value.decode("utf-8")
            for key, value in scope.get("headers", [])
        }
        auth_header = headers.get("authorization", "")
        api_key_header = headers.get("x-api-key", "")
        machine_key_header = headers.get(MACHINE_KEY_HEADER, "")

        configured_api_key = os.getenv("API_SECRET_KEY", "")
        configured_machine_key = os.getenv(MACHINE_KEY_ENV, "")

        scope_state = scope.setdefault("state", {})
        failure_detail = "Missing or invalid authentication credentials"

        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            try:
                from auth.jwt_handler import verify_token

                scope_state["gavel_auth_mode"] = "bearer"
                scope_state["gavel_auth_claims"] = verify_token(token)
                await self.app(scope, receive, send)
                return
            except Exception as exc:
                logger.warning("Bearer authentication failed: %s", exc)
                failure_detail = "Invalid or expired bearer token"

        if configured_api_key and hmac.compare_digest(api_key_header, configured_api_key):
            scope_state["gavel_auth_mode"] = "api_key"
            await self.app(scope, receive, send)
            return

        if configured_machine_key and hmac.compare_digest(
            machine_key_header, configured_machine_key
        ):
            scope_state["gavel_auth_mode"] = "machine"
            await self.app(scope, receive, send)
            return

        if scope["type"] == "http":
            response = JSONResponse(status_code=401, content={"detail": failure_detail})
            await response(scope, receive, send)
            return

        await send({"type": "websocket.close", "code": 4001})
