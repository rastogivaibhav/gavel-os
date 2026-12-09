"""Tests use synthetic observations; no real kernel attestation is implied."""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from api.middleware.auth import AuthMiddleware
from api.protection_snapshot import MAX_HOSTS, ProtectionSnapshots, protection_snapshots
from api.routes import external, telemetry
from api.runtime_contract import MachineHeartbeatRequest


def heartbeat(host="host-1", **overrides):
    fields = {
        "host_id": host,
        "runtime_os": "linux",
        "runtime_arch": "amd64",
        "runtime_mode": "enforce",
        "enforcement_capable": True,
        "component": "linux-runtime",
        "protection_state": "attached",
        "enforcement_attached": True,
        "protection_reason": "ENFORCEMENT_READY",
    }
    return MachineHeartbeatRequest(**{**fields, **overrides})


def test_expiry_and_legacy_replacement():
    now = [100.0]
    store = ProtectionSnapshots(clock=lambda: now[0])
    assert store.snapshot()["hosts"] == []
    store.record(heartbeat(), "online")
    now[0] += 89
    assert store.snapshot()["hosts"][0]["display_state"] == "attached"
    now[0] += 1
    row = store.snapshot()["hosts"][0]
    assert row["display_state"] == "stale"
    assert row["reported_state"] == "attached"
    store.record(heartbeat(protection_state=None, enforcement_attached=None,
                           protection_reason=None), "degraded")
    row = store.snapshot()["hosts"][0]
    assert row["display_state"] == "unknown"
    assert row["enforcement_attached"] is None
    assert row["control_plane_status"] == "degraded"


def test_bounded_inventory_and_unrelated_component():
    store = ProtectionSnapshots()
    store.record(heartbeat(component="other"), "online")
    assert store.snapshot()["hosts"] == []
    for i in range(MAX_HOSTS + 1):
        store.record(heartbeat(host=f"host-{i}"), "online")
    rows = store.snapshot()["hosts"]
    assert len(rows) == MAX_HOSTS
    assert rows[0]["host_id"] == f"host-{MAX_HOSTS}"
    assert not any(row["host_id"] == "host-0" for row in rows)


@pytest.mark.asyncio
async def test_snapshot_requires_operator_and_preserves_authenticated_heartbeat(monkeypatch):
    monkeypatch.setenv("API_SECRET_KEY", "test-operator-key")
    monkeypatch.setenv("GAVEL_MACHINE_KEY", "test-machine-key")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)
    app.include_router(telemetry.router)
    app.include_router(external.router, prefix="/external")
    protection_snapshots(app)
    route = "/internal/protection/snapshot"
    machine = {"X-Gavel-Machine-Key": "test-machine-key", "X-Gavel-Host-Id": "snapshot-test"}
    operator = {"X-API-Key": "test-operator-key"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get(route)).status_code == 401
        assert (await client.get(route, headers=machine)).status_code == 403
        initial = await client.get(route, headers=operator)
        assert initial.json()["hosts"] == []
        assert initial.headers["cache-control"] == "no-store"
        with (
            patch("api.routes.external._control_plane_status", return_value="degraded"),
            patch("api.routes.external.telemetry_manager.broadcast", new_callable=AsyncMock),
        ):
            response = await client.post("/external/heartbeat", headers=machine,
                                         json=heartbeat().model_dump(mode="json"))
        assert response.status_code == 200, response.text
        rows = (await client.get(route, headers=operator)).json()["hosts"]
        assert len(rows) == 1
        assert rows[0]["display_state"] == "attached"
        assert rows[0]["control_plane_status"] == "degraded"
