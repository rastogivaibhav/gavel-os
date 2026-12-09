"""Operator-visible Linux heartbeat evidence; not kernel attestation."""

from collections import OrderedDict
from datetime import UTC, datetime
from time import monotonic

from api.runtime_contract import MachineHeartbeatRequest, RuntimeOS

STALE_AFTER_SECONDS = 90
MAX_HOSTS = 256


class ProtectionSnapshots:
    """Process-local, bounded latest observations, not a durable host inventory."""

    def __init__(self, clock=monotonic):
        self.clock = clock
        self.records = OrderedDict()

    def record(self, payload: MachineHeartbeatRequest, control_plane_status: str):
        if payload.runtime_os != RuntimeOS.LINUX or payload.component != "linux-runtime":
            return
        if len(payload.host_id) > 256 or len(payload.protection_reason or "") > 128:
            return
        record = {
            "host_id": payload.host_id,
            "reported_state": payload.protection_state,
            "enforcement_attached": payload.enforcement_attached,
            "protection_reason": payload.protection_reason,
            "control_plane_status": control_plane_status,
            "received_at": datetime.now(UTC).isoformat(),
        }
        self.records[payload.host_id] = (self.clock(), record)
        self.records.move_to_end(payload.host_id)
        while len(self.records) > MAX_HOSTS:
            self.records.popitem(last=False)

    def snapshot(self):
        now = self.clock()
        hosts = []
        for received, record in reversed(self.records.values()):
            age = max(0, now - received)
            state = record["reported_state"] or "unknown"
            if age >= STALE_AFTER_SECONDS:
                state = "stale"
            hosts.append({**record, "display_state": state, "age_seconds": int(age)})
        return {
            "scope": "process_local_linux_runtime_reports",
            "stale_after_seconds": STALE_AFTER_SECONDS,
            "hosts": hosts,
        }


def protection_snapshots(app) -> ProtectionSnapshots:
    # Both routes are async and these operations contain no awaits.
    store = getattr(app.state, "protection_snapshots", None)
    if store is None:
        store = ProtectionSnapshots()
        app.state.protection_snapshots = store
    return store
