#!/usr/bin/env python3
"""Disposable loopback SC07D fixture; actual policy router/auth/builder.

Only readiness dependencies and telemetry observation are fixture-specific.
The supervisor owns the pre-bound listener and kills/reaps this subprocess.
Do not deploy this app or expose it on a non-loopback interface.
"""

import json
import os
import socket
import time

import uvicorn
from fastapi import FastAPI

from api.middleware.auth import AuthMiddleware
from api.routes import external, query
from api.routes.telemetry import manager


def main():
    if os.getenv("GAVEL_RUN_KERNEL_TESTS") != "1":
        raise RuntimeError("requires authorized disposable VM")
    listener = socket.socket(fileno=3)
    if listener.getsockname()[0] != "127.0.0.1":
        raise RuntimeError("fixture requires inherited loopback listener")
    app = FastAPI()
    app.add_middleware(AuthMiddleware)
    app.include_router(external.router, prefix="/external")
    # No production DB, loader, verdict engine or OPA service. Only the
    # health predicates are stubbed; the actual status helper is exercised.
    app.state.audit_ledger = object()
    app.state.policy_loader = object()
    app.state.verdict_engine = object()
    query.opa_engine.is_available = lambda: True
    broadcast = manager.broadcast

    async def observe(message):
        await broadcast(message)
        event = message["payload"]
        print(
            "CONTROLLER EVENT host=" + event["host_id"]
            + " reason=" + event["reason_code"],
            flush=True,
        )

    manager.broadcast = observe

    @app.get("/health")
    async def health():
        return {"fixture": "ready"}

    async def observe_response(scope, receive, send):
        # Observe, but do not alter, the actual ASGI policy response. Never
        # log the request, headers, credentials or unsuccessful response.
        successful = False

        async def observed_send(message):
            nonlocal successful
            if message["type"] == "http.response.start":
                successful = message["status"] == 200
            if (
                scope.get("path") == "/external/runtime/policy"
                and successful
                and message["type"] == "http.response.body"
                and not message.get("more_body", False)
            ):
                policy = json.loads(message["body"])
                print("CONTROLLER RESPONSE " + json.dumps({
                    "host": policy["host_id"], "version": policy["policy_version"],
                    "ipv4": policy["blocked_ipv4"], "time_ns": time.time_ns(),
                }), flush=True)
            await send(message)

        await app(scope, receive, observed_send)

    print("CONTROLLER FIXTURE actual ASGI route; synthetic dependency readiness", flush=True)
    config = uvicorn.Config(
        observe_response, log_level="warning", access_log=False, lifespan="off",
        proxy_headers=False, timeout_keep_alive=1,
    )
    uvicorn.Server(config).run(sockets=[listener])


if __name__ == "__main__":
    main()
