"""Fault injection at the OPA HTTP transport; real breaker and API contract."""

from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.error import URLError
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from api.middleware.auth import AuthMiddleware
from api.routes import external
from sentinel.circuit_breaker import CircuitState
from sentinel.opa_engine import OPAValidationEngine


def engine():
    opa = OPAValidationEngine()
    opa.circuit_breaker.failure_threshold = 2
    opa.circuit_breaker.recovery_timeout_seconds = 60
    return opa


def routing(opa):
    return opa.check_routing_allowance(
        identity_context={"is_authenticated": True},
        target_endpoint={"action": "read.data"},
    )


def runtime(opa):
    return opa.evaluate_runtime_policy(
        action="connect:synthetic.example",
        method="CONNECT",
        host_id="synthetic-host",
        runtime_os="linux",
        agent_id="synthetic-agent",
    )


def response(body):
    result = MagicMock()
    result.__enter__.return_value = result
    result.read.return_value = body
    return result


def test_real_breaker_opens_denies_and_recovers():
    opa = engine()
    with patch("sentinel.opa_engine.urlopen", side_effect=URLError("synthetic outage")) as http:
        assert opa.is_available() is False
        assert opa.is_available() is False
        assert opa.circuit_breaker.state == CircuitState.OPEN
        assert opa.is_available() is False
        assert routing(opa)[0] is False
        assert runtime(opa)[0] is False
        assert http.call_count == 2, "Open circuit must not invoke transport"

    # Advance the recovery window deterministically, without sleeping.
    opa.circuit_breaker.opened_at -= timedelta(seconds=61)
    with patch("sentinel.opa_engine.urlopen", return_value=response(b'{"result":true}')):
        assert opa.is_available() is True
        assert opa.circuit_breaker.state == CircuitState.CLOSED
        assert routing(opa)[0] is True
        assert runtime(opa)[0] is True


@pytest.mark.parametrize("body", [
    b'{"result":"false"}', b'{"result":1}', b'{"result":[]}',
    b'{"result":{"allow":true}}', b'{}', b'null', b'[]', b'not-json',
])
@pytest.mark.parametrize("decision", [routing, runtime])
def test_malformed_policy_never_grants_authority(body, decision):
    opa = engine()
    with patch("sentinel.opa_engine.urlopen", side_effect=[response(b'{}'), response(body)]):
        assert decision(opa)[0] is False


@pytest.mark.asyncio
async def test_open_circuit_heartbeat_and_runtime_deny(monkeypatch):
    monkeypatch.setenv("GAVEL_MACHINE_KEY", "synthetic-machine-test-key")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)
    app.include_router(external.router, prefix="/external")
    app.state.audit_ledger = AsyncMock()
    app.state.policy_loader = MagicMock()
    app.state.verdict_engine = MagicMock()

    opa = engine()
    host_id = f"opa-fault-{uuid4().hex}"
    headers = {"X-Gavel-Machine-Key": "synthetic-machine-test-key",
               "X-Gavel-Host-Id": host_id}
    state = {"host_id": host_id, "runtime_os": "linux", "runtime_arch": "amd64",
             "runtime_mode": "enforce", "enforcement_capable": True}
    with (
        patch("api.routes.query.opa_engine", opa),
        patch("sentinel.opa_engine.urlopen", side_effect=URLError("synthetic outage")) as http,
        patch("api.routes.external.telemetry_manager.broadcast", new_callable=AsyncMock) as broadcast,
    ):
        assert opa.is_available() is False
        assert opa.is_available() is False
        assert opa.circuit_breaker.state == CircuitState.OPEN
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            heartbeat = await client.post("/external/heartbeat", json=state, headers=headers)
            assert heartbeat.status_code == 200, heartbeat.text
            assert heartbeat.json()["control_plane_status"] == "degraded"
            assert heartbeat.json()["reason_code"] == "CONTROL_PLANE_DEGRADED"
            assert broadcast.await_args.args[0]["payload"]["verdict"] == "DEGRADED"
            decision = await client.post(
                "/external/runtime/validate",
                json={**state, "action": "connect:synthetic.example"},
                headers=headers,
            )
            assert decision.status_code == 200, decision.text
            assert decision.json()["is_allowed"] is False
            assert decision.json()["reason_code"] == "CONTROL_PLANE_DEGRADED"
            assert broadcast.await_args.args[0]["payload"]["verdict"] == "DENY"
            policy = await client.post("/external/runtime/policy", json=state, headers=headers)
            assert policy.status_code == 200, policy.text
            assert policy.json()["reason_code"] == "CONTROL_PLANE_DEGRADED"
        assert http.call_count == 2
