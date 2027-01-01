"""Strict composed policy delivery through real ASGI auth, route and builder."""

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

IP4 = "GAVEL_RUNTIME_BLOCKED_IPS"
IP6 = "GAVEL_RUNTIME_BLOCKED_IPV6"
VERSION = "GAVEL_RUNTIME_POLICY_VERSION"
PID = "GAVEL_RUNTIME_MONITORED_PIDS"
PROCESS = "GAVEL_RUNTIME_MONITORED_PROCESSES"
TARGET = "GAVEL_RUNTIME_BLOCKED_TARGETS"
PROXY_IP = "GAVEL_RUNTIME_PROXY_IPV4"
PROXY_PORT = "GAVEL_RUNTIME_PROXY_PORT"


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


@pytest.fixture
def setup(monkeypatch):
    hosts = ("host-a-" + uuid4().hex, "host-b-" + uuid4().hex)
    keys = tuple(digest("fixture-" + host) for host in hosts)
    monkeypatch.setenv(REGISTRY_ENV, json.dumps(dict(zip(hosts, map(digest, keys)))))
    monkeypatch.setenv("GAVEL_MACHINE_KEY", "synthetic-global-key")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_insecure_dev_auth_raw", "false")
    monkeypatch.setitem(AuthMiddleware.__call__.__globals__, "_env", "development")
    for name in (IP4, IP6, VERSION, PID, PROCESS, TARGET, PROXY_IP, PROXY_PORT):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(IP4, "192.0.2.10, 192.0.2.2,192.0.2.10")
    monkeypatch.setenv(IP6, "2001:0DB8:0:0:0:0:0:2,2001:db8::1,2001:db8::2")
    monkeypatch.setenv(VERSION, "synthetic-v1")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)
    app.include_router(external.router, prefix="/external")
    return app, hosts, keys


def payload(host):
    return {
        "host_id": host, "runtime_os": "linux", "runtime_arch": "amd64",
        "runtime_mode": "enforce", "enforcement_capable": True,
        "agent_id": "linux-runtime", "component": "linux-runtime",
    }


def headers(key, host):
    return {"X-Gavel-Machine-Key": key, "X-Gavel-Host-Id": host}


async def request(app, host, key, body=None):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(
            "/external/runtime/policy", headers=headers(key, host),
            json=payload(host) if body is None else body,
        )


def expected(host, ipv4, ipv6, version="synthetic-v1", arch="amd64"):
    return {
        "host_id": host, "runtime_os": "linux", "runtime_arch": arch,
        "runtime_mode": "enforce", "enforcement_capable": True,
        "auth_status": "authenticated", "control_plane_status": "online",
        "policy_version": version, "reason_code": "POLICY_SYNC_READY",
        "monitored_pids": [], "blocked_ipv4": ipv4, "blocked_ipv6": ipv6,
        "blocked_targets": [], "monitored_processes": [],
        "proxy_ipv4": None, "proxy_port": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["both", "ipv4", "ipv6", "default-version"])
async def test_strict_policy_exact_contract(setup, family, monkeypatch):
    app, hosts, keys = setup
    ipv4 = ["192.0.2.2", "192.0.2.10"]
    ipv6 = ["2001:db8::1", "2001:db8::2"]
    version = "synthetic-v1"
    if family == "ipv4":
        monkeypatch.setenv(IP6, "")
        ipv6 = []
    elif family == "ipv6":
        monkeypatch.delenv(IP4)
        ipv4 = []
    elif family == "default-version":
        monkeypatch.delenv(VERSION)
        version = "2026-03-17"
    with (
        patch("api.control_plane.control_plane_status_from_app", return_value="online"),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        for index, (host, key) in enumerate(zip(hosts, keys)):
            arch = ["amd64", "arm64"][index]
            body = {**payload(host), "runtime_arch": arch}
            result = await request(app, host, key, body)
            assert result.status_code == 200, result.text
            assert result.json() == expected(host, ipv4, ipv6, version, arch)
            assert event.await_args.args[0].host_id == host
            assert event.await_args.args[0].reason_code == "POLICY_SYNC_READY"
        assert event.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {IP4: "192.0.2.1,synthetic-invalid"},
    {IP4: "192.0.2.1,2001:db8::1"},
    {IP4: "192.0.2.1,::ffff:192.0.2.1"},
    {IP4: "192.0.2.1/24"},
    {IP4: "192.0.02.1"},
    {IP4: "192.0.2.1,,192.0.2.2"},
    {IP4: ",192.0.2.1"},
    {IP4: "192.0.2.1,"},
    {IP4: " "},
    {IP4: "192.0.2.1,\t192.0.2.2"},
    {IP4: "192.0.2.1\n"},
    {IP4: "192.0.2.1;192.0.2.2"},
    {IP6: "2001:db8::1,synthetic-invalid"},
    {IP6: "2001:db8::1,192.0.2.1"},
    {IP6: "::ffff:192.0.2.1"},
    {IP6: "fe80::1%eth0"},
    {IP6: "2001:db8::/64"},
    {IP6: "2001:db8::1, ,2001:db8::2"},
    {IP6: "2001:db8::1,"},
    {PID: "123"},
    {PID: "123,synthetic-invalid"},
    {PROCESS: "python"},
    {TARGET: "example.invalid"},
    {PROXY_IP: "192.0.2.1"},
    {PROXY_PORT: "443"},
    {PROXY_IP: "192.0.2.1", PROXY_PORT: "443"},
    {PROXY_IP: "synthetic-invalid", PROXY_PORT: "invalid"},
    {PROXY_PORT: "0"},
    {PROXY_IP: " "},
    {IP4: "", IP6: ""},
    {IP4: None, IP6: None},
    {VERSION: ""},
    {VERSION: " "},
    {VERSION: "v1\n"},
    {VERSION: "v 1"},
    {VERSION: "v" * 129},
    {VERSION: "v☃"},
    {IP4: ",".join(["192.0.2.1"] * 1025)},
    {IP6: "x" * 65537},
])
async def test_strict_policy_refuses_entire_config(setup, changes, monkeypatch):
    app, hosts, keys = setup
    for name, value in changes.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with (
        patch("api.control_plane.control_plane_status_from_app", return_value="online"),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        result = await request(app, hosts[0], keys[0])
    assert result.status_code == 503, result.text
    assert result.json() == {"detail": "Strict runtime policy unavailable"}
    event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {"runtime_os": "windows"}, {"runtime_os": "macos"},
    {"runtime_mode": "audit_only"}, {"runtime_arch": "386"},
    {"runtime_arch": " amd64"}, {"enforcement_capable": False},
    {"auth_status": "anonymous"}, {"control_plane_status": "degraded"},
    {"agent_id": ""}, {"component": ""}, {"component": "invalid\ncomponent"},
])
async def test_strict_policy_refuses_metadata(setup, changes):
    app, hosts, keys = setup
    with (
        patch("api.control_plane.control_plane_status_from_app") as health,
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        result = await request(app, hosts[0], keys[0], {**payload(hosts[0]), **changes})
    assert result.status_code == 400, result.text
    assert result.json() == {"detail": "Unsupported strict runtime policy request"}
    health.assert_not_called()
    event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["degraded", "exception"])
async def test_strict_policy_refuses_unhealthy_controller(setup, fault):
    app, hosts, keys = setup
    health = (
        {"return_value": "degraded"} if fault == "degraded"
        else {"side_effect": RuntimeError("synthetic-private-error")}
    )
    with (
        patch("api.control_plane.control_plane_status_from_app", **health),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        result = await request(app, hosts[0], keys[0])
    assert result.status_code == 503
    assert result.json() == {"detail": "Strict runtime policy unavailable"}
    event.assert_not_awaited()


@pytest.mark.asyncio
async def test_strict_policy_snapshot_not_reread_after_health(setup, monkeypatch):
    app, hosts, keys = setup

    def health(_app):
        monkeypatch.setenv(IP4, "synthetic-invalid")
        monkeypatch.setenv(VERSION, "changed")
        return "online"

    with (
        patch("api.control_plane.control_plane_status_from_app", side_effect=health),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        result = await request(app, hosts[0], keys[0])
    assert result.status_code == 200
    assert result.json() == expected(
        hosts[0], ["192.0.2.2", "192.0.2.10"], ["2001:db8::1", "2001:db8::2"]
    )
    event.assert_awaited_once()


@pytest.mark.asyncio
async def test_strict_policy_no_legacy_fallback_and_legacy_unchanged(setup, monkeypatch):
    app, hosts, keys = setup
    monkeypatch.setenv(IP4, "192.0.2.1,synthetic-invalid")
    monkeypatch.setenv(IP6, "")
    monkeypatch.setenv(PID, "123,synthetic-invalid")
    monkeypatch.setenv(TARGET, "example.invalid")
    monkeypatch.setenv(PROXY_IP, "synthetic-invalid")
    with (
        patch("api.control_plane.control_plane_status_from_app", return_value="online"),
        patch.object(external, "_broadcast_runtime_event", new_callable=AsyncMock) as event,
    ):
        refused = await request(app, hosts[0], keys[0])
        assert refused.status_code == 503
        event.assert_not_awaited()
        fallback = await request(app, hosts[0], "synthetic-global-key")
        assert fallback.status_code == 401
        event.assert_not_awaited()
        monkeypatch.delenv(REGISTRY_ENV)
        legacy = await request(app, hosts[0], "synthetic-global-key")
        assert legacy.status_code == 200
        assert legacy.json()["blocked_ipv4"] == ["192.0.2.1"]
        assert legacy.json()["monitored_pids"] == [123]
        assert legacy.json()["blocked_targets"] == []
        assert legacy.json()["proxy_ipv4"] is None
        event.assert_awaited_once()
