"""Strict runtime authorization through actual ASGI and OPA HTTP client."""

from __future__ import annotations

import hashlib
import json
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.error import HTTPError, URLError
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from api.machine_principals import REGISTRY_ENV, VALIDATION_CONTRACT_ENV
from api.middleware.auth import AuthMiddleware
from api.routes import external
from sentinel.opa_engine import OPAValidationEngine


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


@pytest.fixture
def setup(monkeypatch):
    hosts = ["host-a-" + uuid4().hex, "host-b-" + uuid4().hex]
    keys = [digest("fixture-" + h) for h in hosts]
    registry = dict(zip(hosts, map(digest, keys)))
    contract = {
        "subjects": {
            hosts[0]: {"tenant": "tenant-a", "clearance": 3},
            hosts[1]: {"tenant": "tenant-b", "clearance": 2},
        },
        "resources": [
            {"action": "read.a", "method": "GET", "tenant": "tenant-a", "required_clearance": 2},
            {"action": "read.b", "method": "GET", "tenant": "tenant-b", "required_clearance": 2},
            {"action": "write.b", "method": "POST", "tenant": "tenant-b", "required_clearance": 3},
        ],
    }
    monkeypatch.setenv(REGISTRY_ENV, json.dumps(registry))
    monkeypatch.setenv(VALIDATION_CONTRACT_ENV, json.dumps(contract))
    monkeypatch.setenv("GAVEL_MACHINE_KEY", "synthetic-global-key")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_insecure_dev_auth_raw", "false")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_env", "development")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)
    app.include_router(external.router, prefix="/external")
    app.state.audit_ledger = AsyncMock()
    app.state.policy_loader = MagicMock()
    app.state.verdict_engine = MagicMock()
    return app, hosts, keys, contract


def payload(host, tenant="tenant-a", action="read.a", method="GET", clearance=2):
    return {
        "host_id": host, "runtime_os": "linux", "runtime_arch": "amd64",
        "runtime_mode": "enforce", "enforcement_capable": True,
        "action": action, "method": method, "target_tenant_id": tenant,
        "required_clearance": clearance, "agent_id": "synthetic-agent",
    }


def headers(key, host):
    return [("X-Gavel-Machine-Key", key), ("X-Gavel-Host-Id", host)]


def response(body):
    result = MagicMock()
    result.__enter__.return_value = result
    result.read.return_value = body
    return result


@pytest.mark.asyncio
@pytest.mark.parametrize("index,allowed", [(0, True), (1, True), (0, False), (1, False)])
async def test_strict_runtime_actual_opa_contract(setup, index, allowed):
    app, hosts, keys, _ = setup
    host = hosts[index]
    tenant = ["tenant-a", "tenant-b"][index]
    action = ["read.a", "read.b"][index]
    expected = {
        "identity": {
            "is_authenticated": True, "role": "runtime_machine", "customer_id": host,
            "tenant_id": tenant, "clearance_level": [3, 2][index], "department": "runtime",
            "runtime_contract": "strict-v1",
        },
        "resource": {
            "method": "GET", "path": "/external/runtime/validate", "tenant_id": tenant,
            "target_tenant_id": tenant, "required_clearance": 2, "action": action,
        },
    }
    captured = []

    def http(req, timeout):
        if req.full_url.endswith("/health"):
            assert req.get_method() == "GET"
            return response(b"{}")
        assert req.full_url.endswith("/v1/data/sentinel/api/authz/strict_runtime_allow_v1")
        assert req.get_method() == "POST"
        captured.append(json.loads(req.data))
        return response(json.dumps({"result": allowed}).encode())

    opa = OPAValidationEngine()
    # The strict endpoint is fixed even if the legacy package is configured differently.
    opa.package_path = "legacy/custom"
    with (
        patch("api.routes.query.opa_engine", opa),
        patch("sentinel.opa_engine.urlopen", side_effect=http),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            result = await client.post(
                "/external/runtime/validate", json=payload(host, tenant, action),
                headers=headers(keys[index], host),
            )
    assert result.status_code == 200
    assert result.json()["is_allowed"] is allowed
    assert result.json()["host_id"] == host
    assert captured == [{"input": expected}]
    audit = app.state.audit_ledger.append.await_args.args[0]
    assert audit.actor == host and audit.target_system == tenant and audit.action == action
    assert audit.outcome == ("SUCCESS" if allowed else "FAILURE")
    emitted = event.await_args.args[0]
    assert emitted.host_id == host
    assert emitted.verdict.value == ("ALLOW" if allowed else "DENY")


@pytest.mark.asyncio
@pytest.mark.parametrize("case", [
    "cross-header", "cross-body", "cross-tenant", "target-tenant", "weak-clearance",
    "stronger-claim", "insufficient-clearance", "unknown-action", "unknown-method",
    "tenant-header", "clearance-header", "role-header", "department-header",
    "global-key", "unknown-key", "missing-key", "missing-host", "duplicate-key",
    "dev-bypass", "missing-registry", "missing-contract", "blank-contract",
    "malformed-contract", "duplicate-field", "duplicate-resource", "bool-clearance",
    "unknown-subject", "invalid-resource", "alternate-mount",
])
async def test_strict_runtime_refuses_before_opa_or_effects(setup, case, monkeypatch):
    app, hosts, keys, contract = setup
    body = payload(hosts[0])
    h = headers(keys[0], hosts[0])
    status = 403
    path = "/external/runtime/validate"
    if case == "cross-header":
        h = headers(keys[0], hosts[1])
        status = 401
    elif case == "cross-body":
        body["host_id"] = hosts[1]
    elif case == "cross-tenant":
        body = payload(hosts[0], "tenant-b", "read.b")
    elif case == "target-tenant":
        body["target_tenant_id"] = "tenant-b"
    elif case == "weak-clearance":
        body["required_clearance"] = 1
    elif case == "stronger-claim":
        body["required_clearance"] = 4
    elif case == "insufficient-clearance":
        h = headers(keys[1], hosts[1])
        body = payload(hosts[1], "tenant-b", "write.b", "POST", 3)
    elif case == "unknown-action":
        body["action"] = "read.unknown"
    elif case == "unknown-method":
        body["method"] = "POST"
    elif case.endswith("-header"):
        name = {
            "tenant-header": "X-Tenant-Id", "clearance-header": "X-Clearance-Level",
            "role-header": "X-Role", "department-header": "X-Department",
        }[case]
        h += [(name, "synthetic-spoof")]
    elif case == "global-key":
        h = headers("synthetic-global-key", hosts[0])
        status = 401
    elif case == "unknown-key":
        h = headers(digest("unknown"), hosts[0])
        status = 401
    elif case == "missing-key":
        h = h[1:]
        status = 401
    elif case == "missing-host":
        h = h[:1]
        status = 401
    elif case == "duplicate-key":
        h += [("x-gavel-machine-key", keys[0])]
        status = 401
    elif case == "dev-bypass":
        monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_insecure_dev_auth_raw", "true")
        status = 401
    elif case == "missing-registry":
        monkeypatch.delenv(REGISTRY_ENV)
        status = 401
    elif case == "missing-contract":
        monkeypatch.delenv(VALIDATION_CONTRACT_ENV)
        status = 503
    elif case == "blank-contract":
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, "")
        status = 503
    elif case == "malformed-contract":
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, "{")
        status = 503
    elif case == "duplicate-field":
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, '{"subjects":{},"subjects":{},"resources":[]}')
        status = 503
    elif case == "duplicate-resource":
        contract["resources"].append(contract["resources"][0])
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, json.dumps(contract))
        status = 503
    elif case == "bool-clearance":
        contract["subjects"][hosts[0]]["clearance"] = True
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, json.dumps(contract))
        status = 503
    elif case == "unknown-subject":
        del contract["subjects"][hosts[0]]
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, json.dumps(contract))
    elif case == "invalid-resource":
        contract["resources"][0]["required_clearance"] = -1
        monkeypatch.setenv(VALIDATION_CONTRACT_ENV, json.dumps(contract))
        status = 503
    elif case == "alternate-mount":
        app.include_router(external.router, prefix="/alternate")
        path = "/alternate/runtime/validate"
        h = headers("synthetic-global-key", hosts[0])
        status = 401
    else:
        raise AssertionError("unknown case")

    with (
        patch("api.routes.query.opa_engine", OPAValidationEngine()),
        patch("sentinel.opa_engine.urlopen") as http,
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            result = await client.post(path, json=body, headers=h)
    assert result.status_code == status, result.text
    assert keys[0] not in result.text and keys[1] not in result.text
    http.assert_not_called()
    app.state.audit_ledger.append.assert_not_awaited()
    event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["offline", "exception", "string", "number", "object", "missing", "malformed"])
async def test_strict_runtime_opa_failure_denies(setup, fault):
    app, hosts, keys, _ = setup
    bodies = {
        "string": b'{"result":"true"}', "number": b'{"result":1}',
        "object": b'{"result":{"allow":true}}', "missing": b'{}', "malformed": b'not-json',
    }

    def http(req, timeout):
        if fault == "offline":
            raise URLError("synthetic outage")
        if req.full_url.endswith("/health"):
            return response(b"{}")
        assert req.full_url.endswith("/v1/data/sentinel/api/authz/strict_runtime_allow_v1")
        if fault == "exception":
            raise RuntimeError("synthetic fault")
        return response(bodies[fault])

    with (
        patch("api.routes.query.opa_engine", OPAValidationEngine()),
        patch("sentinel.opa_engine.urlopen", side_effect=http),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            result = await client.post(
                "/external/runtime/validate", json=payload(hosts[0]),
                headers=headers(keys[0], hosts[0]),
            )
    assert result.status_code == 200 and result.json()["is_allowed"] is False
    audit = app.state.audit_ledger.append.await_args.args[0]
    assert audit.actor == hosts[0] and audit.outcome == "FAILURE"
    assert event.await_args.args[0].verdict.value == "DENY"


@pytest.mark.asyncio
async def test_strict_validation_does_not_extend_other_routes(setup, monkeypatch):
    app, hosts, keys, _ = setup
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        denied = await client.post(
            "/external/heartbeat",
            json={k: v for k, v in payload(hosts[0]).items()
                  if k in ("host_id", "runtime_os", "runtime_arch", "runtime_mode", "enforcement_capable")},
            headers=headers(keys[0], hosts[0]),
        )
        assert denied.status_code == 401
        monkeypatch.delenv(REGISTRY_ENV)
        monkeypatch.delenv(VALIDATION_CONTRACT_ENV)
        with (
            patch("api.control_plane.control_plane_status_from_app", return_value="online"),
            patch("api.routes.query.opa_engine.check_routing_allowance", return_value=(True, "ok")),
            patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock),
        ):
            legacy = await client.post(
                "/external/runtime/validate", json=payload(hosts[0]),
                headers=headers("synthetic-global-key", hosts[0]),
            )
        assert legacy.status_code == 200 and legacy.json()["is_allowed"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["undefined", "not-found"])
async def test_stale_opa_bundle_never_falls_back(setup, missing):
    app, hosts, keys, _ = setup
    posts = []

    def http(req, timeout):
        if req.full_url.endswith("/health"):
            return response(b"{}")
        posts.append(req.full_url)
        # Emulate the prior policy which still authorizes runtime_machine
        # using the legacy branch even when the strict marker is present.
        if req.full_url.endswith("/allow"):
            return response(b'{"result":true}')
        assert req.full_url.endswith("/v1/data/sentinel/api/authz/strict_runtime_allow_v1")
        if missing == "not-found":
            raise HTTPError(req.full_url, 404, "not found", {}, None)
        return response(b"{}")

    opa = OPAValidationEngine()
    opa.package_path = "sentinel/api/authz"
    with (
        patch("api.routes.query.opa_engine", opa),
        patch("sentinel.opa_engine.urlopen", side_effect=http),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            result = await client.post(
                "/external/runtime/validate", json=payload(hosts[0]),
                headers=headers(keys[0], hosts[0]),
            )
        assert result.status_code == 200
        assert result.json()["is_allowed"] is False
        assert result.json()["host_id"] == hosts[0]
        assert len(posts) == 1 and posts[0].endswith("/strict_runtime_allow_v1")
        assert app.state.audit_ledger.append.await_args.args[0].outcome == "FAILURE"
        assert event.await_args.args[0].verdict.value == "DENY"
