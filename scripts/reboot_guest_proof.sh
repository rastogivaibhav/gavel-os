#!/usr/bin/env bash
# Executed only inside the purpose-built disposable QEMU guest.
set -euo pipefail
[[ "$(id -u)" == 0 && -f /etc/gavel-reboot-proof-fixture ]]
[[ "$(cat /proc/1/comm)" == systemd ]]
root=/usr/local/lib/gavel-reboot-proof
state=/var/lib/gavel-reboot-proof
bin="$root/gavel-enforcer"
mkdir -p "$state"
chmod 0700 "$state"
# Console output is retained by the outer QEMU operator.
exec > >(tee -a "$state/guest.log") 2>&1
trap 'echo "GAVEL_REBOOT_FAILURE line=$LINENO"' ERR
if ! mountpoint -q /sys/fs/bpf; then mount -t bpf bpf /sys/fs/bpf; fi
[[ "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)" == bpf ]]
[[ "$(stat -fc %T /sys/fs/cgroup)" == cgroup2fs ]]
boot="$(cat /proc/sys/kernel/random/boot_id)"
echo "GAVEL_REBOOT_ENV boot=$boot kernel=$(uname -r) binary=$(sha256sum "$bin" | cut -d" " -f1)"
export GAVEL_CGROUP_PATH=/sys/fs/cgroup
export GAVEL_MACHINE_KEY= GAVEL_BLOCKED_IPS=127.0.0.2 GAVEL_AGENT_UID=421348 GAVEL_AGENT_GID=421348
ready=/run/gavel-guarded-lifecycle/boot-ready.json
if [[ ! -e "$state/phase1" ]]; then
  bash "$root/scripts/systemd_startup_proof.sh" --isolated-vm "$bin"
  "$bin" boot-init
  cp "$ready" "$state/old-ready.json"
  # Real guarded workload: its grandchild survives supervisor SIGKILL.
  # The original BPF links must still be present when guest reboot begins.
  mkfifo "$state/orphan.fifo"
  cat "$state/orphan.fifo" >"$state/orphan.log" &
  GAVEL_REQUIRE_BOOT_INIT=1 "$bin" run /bin/sh -c '/bin/sleep 600 & wait' >"$state/orphan.fifo" 2>&1 &
  supervisor=$!
  cg=
  for i in $(seq 1 160); do
    shopt -s nullglob
    candidates=(/sys/fs/cgroup/gavel-agent-*)
    if (( ${#candidates[@]} == 1 )); then
      candidate="${candidates[0]}"
      if [[ "$(wc -l < "$candidate/cgroup.procs")" -ge 2 ]]; then cg="$candidate"; break; fi
    fi
    sleep .25
  done
  [[ -n "$cg" ]]
  name="${cg##*/}"
  for suffix in '' _v6 _udp4 _udp6; do [[ -e "/sys/fs/bpf/gavel-agents/$name$suffix" ]]; done
  kill -KILL "$supervisor"
  set +e
  wait "$supervisor"
  status=$?
  set -e
  [[ "$status" == 137 ]]
  grep -qx 'populated 1' "$cg/cgroup.events"
  for suffix in '' _v6 _udp4 _udp6; do [[ -e "/sys/fs/bpf/gavel-agents/$name$suffix" ]]; done
  printf '%s\n%s\n' "$boot" "$name" > "$state/phase1"
  echo "GAVEL_REBOOT_PHASE1 boot=$boot orphan=$name four_pins=present survivor=present"
  sync
  # Do not reboot the GitHub runner: this script runs only in the fixture guest.
  systemctl --no-block reboot
  exit 0
fi
mapfile -t prior < "$state/phase1"
[[ "${#prior[@]}" == 2 && "$boot" != "${prior[0]}" ]]
name="${prior[1]}"
[[ "$name" =~ ^gavel-agent-[0-9]+$ ]]
[[ ! -e "/sys/fs/cgroup/$name" && ! -e "$ready" ]]
for suffix in '' _v6 _udp4 _udp6; do [[ ! -e "/sys/fs/bpf/gavel-agents/$name$suffix" ]]; done
# Restore the actual previous-boot marker from persistent disk as a negative
# control, not a synthetic fabricated UUID. A new payload must never run.
install -d -m 0700 /run/gavel-guarded-lifecycle
install -m 0600 "$state/old-ready.json" "$ready"
probe="$(mktemp -d /tmp/gavel-reboot-probe-XXXXXXXX)"
chown 421348:421348 "$probe"
if GAVEL_REQUIRE_BOOT_INIT=1 "$bin" run /usr/bin/touch "$probe/ran" 2>&1 | tee "$state/stale.log"; then
  echo "SECURITY FAILURE: previous-boot readiness accepted"; exit 1
fi
cat "$state/stale.log"
grep -q 'boot readiness identity mismatch' "$state/stale.log"
[[ ! -e "$probe/ran" ]]
rmdir "$probe"
rm "$ready"
bash "$root/scripts/systemd_startup_proof.sh" --isolated-vm "$bin"
echo "GAVEL_REBOOT_PHASE2 boot=$boot prior=${prior[0]} old_state=absent stale_marker=refused fresh_start=passed"
sync
echo "GAVEL_REBOOT_ACCEPTANCE_PASS"
systemctl --no-block poweroff
