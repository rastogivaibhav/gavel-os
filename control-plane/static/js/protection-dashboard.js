(() => {
  "use strict";
  const form = document.getElementById("protection-login");
  const keyField = document.getElementById("protection-key");
  const status = document.getElementById("protection-status");
  const hosts = document.getElementById("protection-hosts");
  const labels = {
    attached: "Reported attached — not attested",
    preflight_ready_not_attached: "Ready — not attached",
    explicit_unprotected_audit: "Audit only — unprotected",
    blocked_not_attached: "Blocked — not attached",
    stale: "Stale — current protection unknown",
    unknown: "Unknown — no attachment evidence"
  };
  let key = "", generation = 0, timer, controller;
  function clear(message) {
    hosts.replaceChildren();
    status.textContent = message;
  }
  function lock(message) {
    generation++;
    key = "";
    keyField.value = "";
    clearTimeout(timer);
    controller?.abort();
    clear(message);
  }
  async function poll(current) {
    if (!key || current !== generation) return;
    controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch("/internal/protection/snapshot", {
        headers: {"X-API-Key": key},
        cache: "no-store",
        redirect: "error",
        signal: controller.signal
      });
      if (current !== generation) return;
      if (response.status === 401 || response.status === 403) {
        lock("Unknown — operator authentication required.");
        return;
      }
      if (!response.ok) throw new Error("Snapshot unavailable");
      const data = await response.json();
      if (current !== generation) return;
      if (!Array.isArray(data.hosts) || data.scope !== "process_local_linux_runtime_reports") {
        throw new Error("Invalid snapshot");
      }
      hosts.replaceChildren();
      for (const host of data.hosts) {
        const row = document.createElement("li");
        const state = Object.hasOwn(labels, host.display_state) ? host.display_state : "unknown";
        row.textContent = `${host.host_id}: ${labels[state]} | received ${host.age_seconds}s ago | control plane at receipt: ${host.control_plane_status}`;
        hosts.appendChild(row);
      }
      status.textContent = data.hosts.length
        ? "Latest reports on this control-plane process only. Reports become stale after 90 seconds."
        : "Unknown — no Linux heartbeat evidence on this process.";
    } catch (_) {
      if (current === generation) clear("Unknown — evidence unavailable. Retrying.");
    } finally {
      clearTimeout(timeout);
      if (current === generation && key) timer = setTimeout(() => poll(current), 10000);
    }
  }
  form.addEventListener("submit", event => {
    event.preventDefault();
    const supplied = keyField.value;
    lock("Unknown — loading evidence.");
    if (location.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
      clear("Unknown — HTTPS required for operator credentials.");
      return;
    }
    key = supplied;
    poll(generation);
  });
  document.getElementById("protection-lock").addEventListener("click", () => lock("Unknown — disconnected."));
  window.addEventListener("pagehide", () => lock("Unknown — disconnected."));
})();
