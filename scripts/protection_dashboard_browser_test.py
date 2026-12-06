"""Browser acceptance of the shipped dashboard with a controlled snapshot API.

The API is intercepted to exercise UI transitions deterministically. The
authenticated API itself is covered separately by test_protection_snapshot.py.
No external websites or real credentials are used.
"""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1] / "control-plane"
KEY = "synthetic-browser-operator"
HOST = "<img src=x onerror=window.injected=true>"


def main():
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(ROOT))
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page()
                page.clock.install()
                mode = {"status": 200, "state": "attached"}
                requests = []

                def intercept(route):
                    url = route.request.url
                    if url == origin + "/internal/protection/snapshot":
                        requests.append(route.request.headers.get("x-api-key"))
                        if mode["status"] != 200:
                            route.fulfill(status=mode["status"], json={"detail": "synthetic failure"})
                            return
                        state = mode["state"]
                        hosts = [] if state == "empty" else [{
                            "host_id": HOST,
                            "display_state": state,
                            "age_seconds": 90 if state == "stale" else 1,
                            "control_plane_status": "degraded",
                        }]
                        route.fulfill(json={
                            "scope": "process_local_linux_runtime_reports",
                            "stale_after_seconds": 90,
                            "hosts": hosts,
                        })
                    elif url.startswith(origin + "/"):
                        route.continue_()
                    else:
                        route.abort()

                page.route("**/*", intercept)
                page.goto(origin + "/static/pages/dashboard.html", wait_until="domcontentloaded")
                status = page.locator("#protection-status")
                rows = page.locator("#protection-hosts li")
                field = page.locator("#protection-key")
                expect(status).to_contain_text("Unknown")
                expect(rows).to_have_count(0)
                assert not requests, "No operator request before login"
                expect(page.get_by_text("Illustrative dashboard metrics", exact=False)).to_be_visible()

                field.fill(KEY)
                page.get_by_role("button", name="Load evidence").click()
                expect(rows).to_contain_text("Reported attached — not attested")
                expect(rows).to_contain_text(HOST)
                expect(rows).to_contain_text("degraded")
                expect(field).to_have_value("")
                assert requests == [KEY]
                assert page.evaluate("window.injected") is None
                assert page.locator("#protection-hosts img").count() == 0
                assert page.evaluate("localStorage.length + sessionStorage.length") == 0

                for state, label in [
                    ("preflight_ready_not_attached", "Ready — not attached"),
                    ("explicit_unprotected_audit", "Audit only — unprotected"),
                    ("blocked_not_attached", "Blocked — not attached"),
                    ("stale", "Stale — current protection unknown"),
                    ("unknown", "Unknown — no attachment evidence"),
                    ("invalid", "Unknown — no attachment evidence"),
                ]:
                    mode["state"] = state
                    page.clock.fast_forward(11000)
                    expect(rows).to_contain_text(label)
                mode["state"] = "empty"
                page.clock.fast_forward(11000)
                expect(status).to_contain_text("no Linux heartbeat evidence")
                expect(rows).to_have_count(0)

                mode["state"] = "attached"
                page.clock.fast_forward(11000)
                expect(rows).to_contain_text("Reported attached")
                mode["status"] = 503
                page.clock.fast_forward(11000)
                expect(status).to_contain_text("evidence unavailable")
                expect(rows).to_have_count(0)
                mode["status"] = 200
                page.clock.fast_forward(11000)
                expect(rows).to_contain_text("Reported attached")
                mode["status"] = 403
                page.clock.fast_forward(11000)
                expect(status).to_contain_text("operator authentication required")
                expect(rows).to_have_count(0)
                request_count = len(requests)
                page.clock.fast_forward(30000)
                assert len(requests) == request_count, "Auth failure must stop polling"

                mode["status"] = 200
                field.fill(KEY)
                page.get_by_role("button", name="Load evidence").click()
                expect(rows).to_contain_text("Reported attached")
                page.get_by_role("button", name="Clear and disconnect").click()
                expect(status).to_contain_text("disconnected")
                expect(rows).to_have_count(0)
                expect(field).to_have_value("")
                request_count = len(requests)
                page.clock.fast_forward(30000)
                assert len(requests) == request_count, "Manual disconnect must stop polling"
                print("PASS: Chromium dashboard states, authentication, XSS text safety, failure and disconnect")
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
