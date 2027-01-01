"""Actual ASGI route/middleware tests for scoped runtime machine identities."""

from __future__ import annotations

import hashlib
import json
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from api.machine_principals import REGISTRY_ENV
from api.middleware.auth import AuthMiddleware
from api.routes import external


def digest(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


@pytest.fixture
def principals(monkeypatch):
    suffix = uuid4().hex
    hosts = ("host-a-" + suffix, "host-b-" + suffix)
    # Deterministic synthetic credentials, never production keys.
    keys = tuple(digest("synthetic-fixture-" + host) for host in hosts)
    registry = dict(zip(hosts, map(digest, keys)))
    monkeypatch.setenv(REGISTRY_ENV, json.dumps(registry))
    monkeypatch.setenv("GAVEL_MACHINE_KEY", "synthetic-global-key")
    monkeypatch.setenv("API_SECRET_KEY", "synthetic-api-key")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_insecure_dev_auth_raw", "false")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_env", "development")
    for name in (
        "GAVEL_RUNTIME_MONITORED_PIDS", "GAVEL_RUNTIME_BLOCKED_IPV6",
        "GAVEL_RUNTIME_BLOCKED_TARGETS", "GAVEL_RUNTIME_MONITORED_PROCESSES",
        "GAVEL_RUNTIME_PROXY_IPV4", "GAVEL_RUNTIME_PROXY_PORT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GAVEL_RUNTIME_BLOCKED_IPS", "192.0.2.1")
    return hosts, keys, registry


def payload(host):
    return {
        "host_id": host,
        "runtime_os": "linux",
        "runtime_arch": "amd64",
        "runtime_mode": "enforce",
        "enforcement_capable": True,
        "agent_id": "linux-runtime",
        "component": "linux-runtime",
    }


def headers(key, host):
    return [("X-Gavel-Machine-Key", key), ("X-Gavel-Host-Id", host)]


def app():
    instance = FastAPI()
    instance.add_middleware(AuthMiddleware)
    instance.include_router(external.router, prefix="/external")

    @instance.get("/other-machine-route")
    async def other():
        return {"ok": True}

    return instance


@pytest.mark.asyncio
async def test_scoped_runtime_policy_two_hosts(principals):
    hosts, keys, _ = principals
    with (
        patch("api.control_plane.control_plane_status_from_app", return_value="online"),
        patch.object(external, "build_runtime_policy", wraps=external.build_runtime_policy) as build,
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app()), base_url="http://test") as client:
            for host, key in zip(hosts, keys):
                response = await client.post(
                    "/external/runtime/policy", headers=headers(key, host), json=payload(host)
                )
                assert response.status_code == 200
                result = response.json()
                assert result["host_id"] == host
                assert result["auth_status"] == "authenticated"
                assert result["reason_code"] == "POLICY_SYNC_READY"
                assert result["blocked_ipv4"] == ["192.0.2.1"]
                assert result["proxy_ipv4"] is None and result["proxy_port"] is None
                assert build.call_args.kwargs["host_id"] == host
                assert event.await_args.args[0].host_id == host
                unrelated = await client.get("/other-machine-route", headers=headers(key, host))
                assert unrelated.status_code == 401
            assert build.call_count == event.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("case", [
    "cross-host", "wrong-header", "wrong-body", "unknown", "missing-key", "missing-host",
    "duplicate-key", "duplicate-host", "comma-key", "comma-host", "bearer", "api-key",
    "global-key", "no-auth", "digest-as-key", "uppercase-key",
    "dev-bypass", "dev-with-valid-key", "blank-registry", "empty-registry", "bad-json",
    "duplicate-host-registry", "duplicate-digest", "bad-digest", "bad-host",
    "global-key-reuse", "non-object", "too-many",
])
async def test_scoped_runtime_policy_refuses_before_effects(case, principals, monkeypatch):
    hosts, keys, registry = principals
    host, key = hosts[0], keys[0]
    body = payload(host)
    request_headers = headers(key, host)
    status = 401
    if case in ("cross-host", "wrong-header"):
        request_headers = headers(key, hosts[1])
        if case == "cross-host":
            body = payload(hosts[1])
    elif case == "wrong-body":
        body = payload(hosts[1])
        status = 403
    elif case == "unknown":
        request_headers = headers(digest("unknown-fixture"), host)
    elif case == "missing-key":
        request_headers = request_headers[1:]
    elif case == "missing-host":
        request_headers = request_headers[:1]
    elif case == "duplicate-key":
        request_headers += [("x-gavel-machine-key", key)]
    elif case == "duplicate-host":
        request_headers += [("x-gavel-host-id", host)]
    elif case == "comma-key":
        request_headers = headers(key + "," + keys[1], host)
    elif case == "comma-host":
        request_headers = headers(key, host + "," + hosts[1])
    elif case == "bearer":
        request_headers += [("Authorization", "Bearer synthetic")]
    elif case == "api-key":
        request_headers += [("X-API-Key", "synthetic-api-key")]
    elif case == "global-key":
        request_headers = headers("synthetic-global-key", host)
    elif case == "no-auth":
        request_headers = []
    elif case == "digest-as-key":
        request_headers = headers(registry[host], host)
    elif case == "uppercase-key":
        request_headers = headers(key.upper(), host)
    elif case.startswith("dev-"):
        monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_insecure_dev_auth_raw", "true")
        if case == "dev-bypass":
            request_headers = []
    elif case == "blank-registry":
        monkeypatch.setenv(REGISTRY_ENV, "")
    elif case == "empty-registry":
        monkeypatch.setenv(REGISTRY_ENV, "{}")
    elif case == "bad-json":
        monkeypatch.setenv(REGISTRY_ENV, "{")
    elif case == "duplicate-host-registry":
        monkeypatch.setenv(
            REGISTRY_ENV,
            "{" + json.dumps(host) + ":" + json.dumps(registry[host]) + ","
            + json.dumps(host) + ":" + json.dumps(registry[host]) + "}",
        )
    elif case == "duplicate-digest":
        monkeypatch.setenv(REGISTRY_ENV, json.dumps(dict.fromkeys(hosts, registry[host])))
    elif case == "bad-digest":
        monkeypatch.setenv(REGISTRY_ENV, json.dumps({host: "not-a-digest"}))
    elif case == "bad-host":
        monkeypatch.setenv(REGISTRY_ENV, json.dumps({" host": registry[host]}))
    elif case == "global-key-reuse":
        monkeypatch.setenv("GAVEL_MACHINE_KEY", key)
    elif case == "non-object":
        monkeypatch.setenv(REGISTRY_ENV, "[]")
    elif case == "too-many":
        monkeypatch.setenv(
            REGISTRY_ENV, json.dumps({f"host-{n}": digest(str(n)) for n in range(257)})
        )
    else:
        raise AssertionError("unknown test case")

    with (
        patch.object(external, "build_runtime_policy") as build,
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(transport=ASGITransport(app=app()), base_url="http://test") as client:
            response = await client.post(
                "/external/runtime/policy", headers=request_headers, json=body
            )
        assert response.status_code == status
        assert key not in response.text and registry[host] not in response.text
        build.assert_not_called()
        event.assert_not_awaited()


@pytest.mark.asyncio
async def test_runtime_policy_legacy_and_route_guard(principals, monkeypatch):
    hosts, keys, _ = principals
    host = hosts[0]
    # The route also refuses a legacy-authenticated caller if mounted under
    # another prefix, where the strict middleware selector cannot match.
    alternative = FastAPI()
    alternative.add_middleware(AuthMiddleware)
    alternative.include_router(external.router, prefix="/alternate")
    with (
        patch.object(external, "build_runtime_policy") as build,
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        async with AsyncClient(
            transport=ASGITransport(app=alternative), base_url="http://test"
        ) as client:
            result = await client.post(
                "/alternate/runtime/policy",
                headers=headers("synthetic-global-key", host),
                json=payload(host),
            )
        assert result.status_code == 401
        build.assert_not_called()
        event.assert_not_awaited()
    monkeypatch.delenv(REGISTRY_ENV)
    with (
        patch("api.control_plane.control_plane_status_from_app", return_value="online"),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock),
    ):
        async with AsyncClient(transport=ASGITransport(app=app()), base_url="http://test") as client:
            response = await client.post(
                "/external/runtime/policy",
                headers=headers("synthetic-global-key", hosts[1]),
                json=payload(host),
            )
            assert response.status_code == 200 and response.json()["host_id"] == host
            unrelated = await client.get(
                "/other-machine-route", headers=headers("synthetic-global-key", host)
            )
            assert unrelated.status_code == 200
            scoped = await client.post(
                "/external/runtime/policy", headers=headers(keys[0], host), json=payload(host)
            )
            assert scoped.status_code == 401
