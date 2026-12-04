#!/usr/bin/env bash
# Run ONLY in an explicitly authorized, disposable systemd Linux VM.
set -euo pipefail
if [[ "${1:-}" != --isolated-vm || $# != 2 || "$(id -u)" != 0 ]]; then
  echo "requires root, --isolated-vm and a compiled enforcer path" >&2; exit 2
fi
[[ "$(cat /proc/1/comm)" == systemd ]]
[[ "$(stat -fc %T /sys/fs/cgroup)" == cgroup2fs ]]
[[ "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)" == bpf ]]
root="$(cd "$(dirname "$0")/.." && pwd)"
binary="$(realpath "$2")"
[[ -f "$binary" && -x "$binary" ]]
# Refuse any pre-existing guarded workload or boot marker. Never take over
# a configured host. The CI job is disposable even if a test is interrupted.
shopt -s nullglob
existing=(/sys/fs/cgroup/gavel-agent-* /sys/fs/bpf/gavel-agents/gavel-agent-* /run/gavel-guarded-lifecycle/*.recovery.json)
if [[ -e /run/gavel-guarded-lifecycle/boot-ready.json || -L /run/gavel-guarded-lifecycle/boot-ready.json ]]; then
  existing+=(/run/gavel-guarded-lifecycle/boot-ready.json)
fi
(( ${#existing[@]} == 0 )) || { printf "unexpected pre-existing guarded state: %s\\n" "${existing[@]}"; exit 1; }
tmp="$(mktemp -d /run/gavel-systemd-proof-XXXXXXXX)"
chmod 0755 "$tmp"
boot="gavel-ci-boot-$$.service"
work="gavel-ci-workload-$$.service"
fixture="/sys/fs/cgroup/gavel-agent-$$"
unitdir=/run/systemd/system
made_fixture=0
receiver_pid=""
forced_cg=""
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$receiver_pid" ]]; then kill "$receiver_pid" 2>/dev/null || true; wait "$receiver_pid" 2>/dev/null || true; fi
  journalctl -b -u "$boot" -u "$work" --no-pager || true
  systemctl stop "$work" "$boot" || status=1
  # Recover only the exact test-owned orphan through the trusted recovery API.
  if [[ "$forced_cg" =~ ^/gavel-agent-[0-9]+$ && -d "/sys/fs/cgroup$forced_cg" ]]; then
    GAVEL_CGROUP_PATH=/sys/fs/cgroup "$tmp/gavel-enforcer" recover "${forced_cg#/}" || status=1
  fi
  systemctl reset-failed "$work" "$boot" || true
  rm -f "$unitdir/$work" "$unitdir/$boot"
  systemctl daemon-reload || status=1
  if (( made_fixture )); then rmdir "$fixture" || status=1; fi
  rm -f /run/gavel-guarded-lifecycle/boot-ready.json
  rm -rf -- "$tmp"
  exit "$status"
}
trap cleanup EXIT
install -m 0755 -o root -g root "$binary" "$tmp/gavel-enforcer"
install -d -m 0700 -o 421347 -g 421347 "$tmp/payload"
printf '%s\n' 'GAVEL_CGROUP_PATH=/sys/fs/cgroup' > "$tmp/recovery.env"
printf '%s\n' 'GAVEL_CGROUP_PATH=/sys/fs/cgroup' 'GAVEL_AGENT_UID=421347' 'GAVEL_AGENT_GID=421347' 'GAVEL_MACHINE_KEY=' 'GAVEL_BLOCKED_IPS=127.0.0.2' > "$tmp/workload.env"
chmod 0600 "$tmp/"*.env
cat > "$tmp/probe.py" <<'PY'
import errno, os, pathlib, socket, subprocess, sys, time
directory = pathlib.Path(sys.argv[1])
role = sys.argv[2]
child = None
if role == "parent":
    child = subprocess.Popen([sys.executable, __file__, str(directory), "child"])
def probe():
    port = int((directory / "port").read_text())
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        pass
    try:
        with socket.create_connection(("127.0.0.2", int((directory / "denied-port").read_text())), timeout=2):
            raise RuntimeError("denied connection succeeded")
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EACCES):
            raise

probe()
(directory / (role + ".pid")).write_text(str(os.getpid()))
post_crash = False
while True:
    if role == "child" and not post_crash and (directory / "after-crash-gate").exists():
        probe()
        (directory / "after-crash.pid").write_text(str(os.getpid()))
        post_crash = True
    time.sleep(0.05)
PY
# Both receivers are real loopback listeners; the denied receiver must observe
# zero connections rather than merely relying on a missing service.
cat > "$tmp/receivers.py" <<'PY'
import pathlib, select, socket, sys, time
d = pathlib.Path(sys.argv[1])
a = socket.socket()
b = socket.socket()
a.bind(("127.0.0.1", 0))
b.bind(("127.0.0.2", 0))
a.listen(8)
b.listen(8)
(d / "port").write_text(str(a.getsockname()[1]))
(d / "denied-port").write_text(str(b.getsockname()[1]))
allowed = denied = 0
deadline = time.monotonic() + 55
while time.monotonic() < deadline:
    if (d / "receiver-stop").exists():
        break
    for s in select.select([a, b], [], [], 0.1)[0]:
        conn, _ = s.accept()
        conn.close()
        if s is a: allowed += 1
        else: denied += 1
# Drain already queued connections before reporting the receiver counters.
while True:
    ready = select.select([a, b], [], [], 0)[0]
    if not ready:
        break
    for s in ready:
        conn, _ = s.accept()
        conn.close()
        if s is a: allowed += 1
        else: denied += 1
(d / "receiver-result").write_text(f"{allowed} {denied}")
PY
chmod 0644 "$tmp/probe.py" "$tmp/receivers.py"
# Validate both embedded Python fixtures before any service or workload starts.
python3 -m py_compile "$tmp/probe.py" "$tmp/receivers.py"
# Exercise the shipped unit dependency and command lines. Names, fixture
# paths, and workload Type=oneshot are test-only substitutions to make
# systemctl synchronously report the payload outcome.
sed -e "s|/usr/local/bin/gavel-enforcer|$tmp/gavel-enforcer|g" \
    -e "s|/etc/gavel/recovery.env|$tmp/recovery.env|g" \
    "$root/deploy/systemd/gavel-guarded-boot.service" > "$unitdir/$boot"
sed -e "s|gavel-guarded-boot.service|$boot|g" \
    -e "s|/usr/local/bin/gavel-enforcer|$tmp/gavel-enforcer|g" \
    -e "s|/etc/gavel/guarded-workload.env|$tmp/workload.env|g" \
    -e "s|/opt/gavel/workload|/usr/bin/touch $tmp/payload/ran|g" \
    -e 's/^Type=simple$/Type=oneshot/' \
    "$root/deploy/systemd/gavel-guarded-workload.service.example" > "$unitdir/$work"
systemd-analyze verify "$unitdir/$boot" "$unitdir/$work"
systemctl daemon-reload
mkdir "$fixture"
made_fixture=1
if systemctl start "$work"; then
  echo "SECURITY FAILURE: workload start succeeded with unresolved boot state"; exit 1
fi
[[ ! -e "$tmp/payload/ran" && -d "$fixture" ]]
[[ ! -e /run/gavel-guarded-lifecycle/boot-ready.json ]]
[[ "$(systemctl show -p Result --value "$boot")" == exit-code ]]
echo "SYSTEMD PROOF: failed required boot service prevented dependent payload; unknown cgroup preserved"
rmdir "$fixture"
made_fixture=0
systemctl reset-failed "$boot" "$work" || true
systemctl start "$work"
[[ -f "$tmp/payload/ran" ]]
[[ "$(stat -c %u "$tmp/payload/ran")" == 421347 ]]
[[ "$(systemctl is-active "$boot")" == active ]]
[[ -f /run/gavel-guarded-lifecycle/boot-ready.json ]]
residual=(/sys/fs/cgroup/gavel-agent-* /sys/fs/bpf/gavel-agents/gavel-agent-* /run/gavel-guarded-lifecycle/*.recovery.json)
(( ${#residual[@]} == 0 ))
echo "SYSTEMD PROOF: successful required boot service admitted unprivileged guarded workload; no residual cgroup or pins"

# Repeat using the shipped Type=simple unit and a real parent/descendant.
# The controller and receiver run outside the guarded workload.
python3 "$tmp/receivers.py" "$tmp/payload" &
receiver_pid=$!
for _ in {1..100}; do
  [[ -s "$tmp/payload/port" && -s "$tmp/payload/denied-port" ]] && break
  sleep .05
done
[[ -s "$tmp/payload/port" && -s "$tmp/payload/denied-port" ]]
sed -e "s|gavel-guarded-boot.service|$boot|g" \
    -e "s|/usr/local/bin/gavel-enforcer|$tmp/gavel-enforcer|g" \
    -e "s|/etc/gavel/guarded-workload.env|$tmp/workload.env|g" \
    -e "s|/opt/gavel/workload|/usr/bin/python3 $tmp/probe.py $tmp/payload parent|g" \
    "$root/deploy/systemd/gavel-guarded-workload.service.example" > "$unitdir/$work"
systemd-analyze verify "$unitdir/$boot" "$unitdir/$work"
systemctl daemon-reload
systemctl start "$work"
for _ in {1..200}; do
  [[ -s "$tmp/payload/parent.pid" && -s "$tmp/payload/child.pid" ]] && break
  sleep .05
done
[[ -s "$tmp/payload/parent.pid" && -s "$tmp/payload/child.pid" ]]
pp="$(cat "$tmp/payload/parent.pid")"
cp="$(cat "$tmp/payload/child.pid")"
[[ "$pp" =~ ^[0-9]+$ && "$cp" =~ ^[0-9]+$ && "$pp" != "$cp" ]]
mainpid="$(systemctl show -p MainPID --value "$work")"
[[ "$(readlink -f "/proc/$mainpid/exe")" == "$tmp/gavel-enforcer" ]]
cg="$(sed -n 's/^0:://p' "/proc/$pp/cgroup")"
[[ "$cg" =~ ^/gavel-agent-[0-9]+$ ]]
[[ "$(sed -n 's/^0:://p' "/proc/$cp/cgroup")" == "$cg" ]]
for suffix in '' _v6 _udp4 _udp6; do
  [[ -e "/sys/fs/bpf/gavel-agents/${cg#/}$suffix" ]]
done
systemctl stop "$work"
[[ "$(systemctl show -p Result --value "$work")" == success ]]
[[ "$(systemctl show -p ActiveState --value "$work")" == inactive ]]
[[ ! -e "/sys/fs/cgroup$cg" ]]
for suffix in '' _v6 _udp4 _udp6; do
  [[ ! -e "/sys/fs/bpf/gavel-agents/${cg#/}$suffix" ]]
done
# A dead task may briefly remain a zombie awaiting PID 1 reaping. It cannot
# execute; require that no surviving executable task remains.
for pid in "$pp" "$cp"; do
  if [[ -r "/proc/$pid/status" ]]; then
    grep -q '^State:[[:space:]]*Z' "/proc/$pid/status"
  fi
done
touch "$tmp/payload/receiver-stop"
wait "$receiver_pid"
receiver_pid=""
[[ "$(cat "$tmp/payload/receiver-result")" == "2 0" ]]
residual=(/sys/fs/cgroup/gavel-agent-* /sys/fs/bpf/gavel-agents/gavel-agent-* /run/gavel-guarded-lifecycle/*.recovery.json)
(( ${#residual[@]} == 0 ))
echo "SYSTEMD PROOF: direct supervisor SIGTERM drained live parent and descendant; two allowed connections, zero denied receiver connections; clean service exit and no residual pins"

# Force a real systemd stop timeout. Systemd sends SIGCONT after its initial
# stop signal, so SIGSTOP alone cannot reliably simulate a hung supervisor.
# A test-only KillSignal=SIGCONT deliberately leaves the running supervisor
# unaffected; systemd must then escalate to SIGKILL. Production SIGTERM and
# the 30s timeout remain unchanged; graceful SIGTERM is tested above.
rm -f "$tmp/payload/"{parent.pid,child.pid,port,denied-port,receiver-stop,receiver-result,after-crash-gate,after-crash.pid}
sed -i -e 's/^TimeoutStopSec=30s$/TimeoutStopSec=3s/' -e '/^KillMode=mixed$/a KillSignal=SIGCONT' "$unitdir/$work"
systemd-analyze verify "$unitdir/$boot" "$unitdir/$work"
systemctl daemon-reload
[[ "$(systemctl show -p TimeoutStopUSec --value "$work")" == 3s ]]
[[ "$(systemctl show -p KillSignal --value "$work")" == "$(kill -l CONT)" ]]
python3 "$tmp/receivers.py" "$tmp/payload" &
receiver_pid=$!
for _ in {1..100}; do
  [[ -s "$tmp/payload/port" && -s "$tmp/payload/denied-port" ]] && break
  sleep .05
done
[[ -s "$tmp/payload/port" && -s "$tmp/payload/denied-port" ]]
systemctl start "$work"
for _ in {1..200}; do
  [[ -s "$tmp/payload/parent.pid" && -s "$tmp/payload/child.pid" ]] && break
  sleep .05
done
[[ -s "$tmp/payload/parent.pid" && -s "$tmp/payload/child.pid" ]]
pp="$(cat "$tmp/payload/parent.pid")"
cp="$(cat "$tmp/payload/child.pid")"
[[ "$pp" =~ ^[0-9]+$ && "$cp" =~ ^[0-9]+$ && "$pp" != "$cp" ]]
mainpid="$(systemctl show -p MainPID --value "$work")"
[[ "$mainpid" =~ ^[0-9]+$ && "$(readlink -f "/proc/$mainpid/exe")" == "$tmp/gavel-enforcer" ]]
forced_cg="$(sed -n 's/^0:://p' "/proc/$cp/cgroup")"
[[ "$forced_cg" =~ ^/gavel-agent-[0-9]+$ ]]
[[ "$(sed -n 's/^0:://p' "/proc/$pp/cgroup")" == "$forced_cg" ]]
for suffix in '' _v6 _udp4 _udp6; do
  [[ -e "/sys/fs/bpf/gavel-agents/${forced_cg#/}$suffix" ]]
done
# A live supervisor still owns the lease: independent recovery must refuse.
if GAVEL_CGROUP_PATH=/sys/fs/cgroup "$tmp/gavel-enforcer" recover "${forced_cg#/}"; then
  echo "SECURITY FAILURE: live supervisor recovery accepted"; exit 1
fi
# systemctl's own exit status differs by version; the service's recorded
# timeout result and SIGKILL status are the mandatory proof.
systemctl stop "$work" || true
[[ "$(systemctl show -p Result --value "$work")" == timeout ]]
[[ "$(systemctl show -p ExecMainStatus --value "$work")" == 9 ]]
[[ "$(systemctl show -p MainPID --value "$work")" == 0 ]]
[[ ! -e "/proc/$mainpid/exe" ]]
[[ -r "/proc/$cp/status" ]]
! grep -q '^State:[[:space:]]*Z' "/proc/$cp/status"
[[ "$(sed -n 's/^0:://p' "/proc/$cp/cgroup")" == "$forced_cg" ]]
for suffix in '' _v6 _udp4 _udp6; do
  [[ -e "/sys/fs/bpf/gavel-agents/${forced_cg#/}$suffix" ]]
done
touch "$tmp/payload/after-crash-gate"
for _ in {1..200}; do
  [[ -s "$tmp/payload/after-crash.pid" ]] && break
  sleep .05
done
[[ "$(cat "$tmp/payload/after-crash.pid")" == "$cp" ]]
echo "SYSTEMD PROOF: real stop timeout escalated to SIGKILL; surviving descendant completed allowed and denied network probes with all four pins present"
# Exercise independent trusted recovery with the real deployed CLI.
GAVEL_CGROUP_PATH=/sys/fs/cgroup "$tmp/gavel-enforcer" recover "${forced_cg#/}"
[[ ! -e "/sys/fs/cgroup$forced_cg" ]]
for suffix in '' _v6 _udp4 _udp6; do
  [[ ! -e "/sys/fs/bpf/gavel-agents/${forced_cg#/}$suffix" ]]
done
for pid in "$pp" "$cp"; do
  if [[ -r "/proc/$pid/status" ]]; then
    grep -q '^State:[[:space:]]*Z' "/proc/$pid/status"
  fi
done
forced_cg=""
touch "$tmp/payload/receiver-stop"
wait "$receiver_pid"
receiver_pid=""
[[ "$(cat "$tmp/payload/receiver-result")" == "3 0" ]]
# Confirm a new guarded launch is admissible after recovery, not merely
# that the orphan disappeared. Use the original synchronous touch fixture.
systemctl reset-failed "$work"
rm -f "$tmp/payload/ran"
sed -e "s|gavel-guarded-boot.service|$boot|g" \
    -e "s|/usr/local/bin/gavel-enforcer|$tmp/gavel-enforcer|g" \
    -e "s|/etc/gavel/guarded-workload.env|$tmp/workload.env|g" \
    -e "s|/opt/gavel/workload|/usr/bin/touch $tmp/payload/ran|g" \
    -e 's/^Type=simple$/Type=oneshot/' \
    "$root/deploy/systemd/gavel-guarded-workload.service.example" > "$unitdir/$work"
systemd-analyze verify "$unitdir/$boot" "$unitdir/$work"
systemctl daemon-reload
systemctl start "$work"
[[ -f "$tmp/payload/ran" && "$(stat -c %u "$tmp/payload/ran")" == 421347 ]]
residual=(/sys/fs/cgroup/gavel-agent-* /sys/fs/bpf/gavel-agents/gavel-agent-* /run/gavel-guarded-lifecycle/*.recovery.json)
(( ${#residual[@]} == 0 ))
echo "SYSTEMD PROOF: independent recovery drained forced-stop orphan before unpin; three allowed connections, zero denied receiver connections; fresh guarded launch succeeded"
