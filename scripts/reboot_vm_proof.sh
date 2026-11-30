#!/usr/bin/env bash
# Outer operator: never reboot the CI host. Only the disposable guest reboots.
set -euo pipefail
[[ "${1:-}" == --isolated-vm && $# == 2 && "$(id -u)" != 0 ]] || { echo 'usage: reboot_vm_proof.sh --isolated-vm NEW_EVIDENCE_DIR'; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
evidence="$(realpath -m "$2")"
mkdir "$evidence"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
image=ubuntu-26.04-server-cloudimg-amd64.img
url="https://cloud-images.ubuntu.com/releases/resolute/release-20261016/$image"
sha=5645d0318ad21f643ebb1ac4567514620e9893380b07b0201fda163baa5b7eb5
{
  git -C "$root" rev-parse HEAD HEAD^{tree}
  printf 'image_url=%s\nimage_sha256=%s\n' "$url" "$sha"
  qemu-system-x86_64 --version
} >"$evidence/environment.txt"
curl --fail --location --proto '=https' --retry 2 --max-time 300 "$url" -o "$tmp/base.img"
printf '%s  %s\n' "$sha" "$tmp/base.img" | sha256sum -c | tee -a "$evidence/environment.txt"
qemu-img info "$tmp/base.img" >>"$evidence/environment.txt"
qemu-img create -f qcow2 -F qcow2 -b "$tmp/base.img" "$tmp/guest.qcow2" 12G
seed="$tmp/seed"
mkdir -p "$seed/scripts" "$seed/deploy/systemd"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$root/enforcer" build -o "$seed/gavel-enforcer" .
sha256sum "$seed/gavel-enforcer" | tee -a "$evidence/environment.txt"
cp "$root/scripts/reboot_guest_proof.sh" "$root/scripts/systemd_startup_proof.sh" "$seed/scripts/"
cp "$root/deploy/systemd/gavel-guarded-boot.service" "$root/deploy/systemd/gavel-guarded-workload.service.example" "$seed/deploy/systemd/"
printf '%s\n' 'instance-id: gavel-reboot-proof' 'local-hostname: gavel-reboot-proof' >"$seed/meta-data"
cat >"$seed/user-data" <<'EOF'
#cloud-config
network:
  config: disabled
ssh_pwauth: false
disable_root: true
package_update: false
package_upgrade: false
runcmd:
  - [bash, -ec, "mkdir -p /mnt/gavel-seed; mount -o ro LABEL=cidata /mnt/gavel-seed; bash /mnt/gavel-seed/bootstrap.sh; umount /mnt/gavel-seed"]
EOF
cat >"$seed/bootstrap.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
src=/mnt/gavel-seed
dst=/usr/local/lib/gavel-reboot-proof
install -d -m 0755 "$dst/scripts" "$dst/deploy/systemd"
install -m 0755 "$src/gavel-enforcer" "$dst/gavel-enforcer"
install -m 0755 "$src/scripts/"*.sh "$dst/scripts/"
install -m 0644 "$src/deploy/systemd/"* "$dst/deploy/systemd/"
touch /etc/gavel-reboot-proof-fixture
cat >/etc/systemd/system/gavel-reboot-proof.service <<'UNIT'
[Unit]
Description=Disposable GavelOS two-boot proof
After=local-fs.target
Conflicts=serial-getty@ttyS0.service
Before=serial-getty@ttyS0.service
ConditionPathExists=/etc/gavel-reboot-proof-fixture
[Service]
Type=oneshot
ExecStart=/bin/bash /usr/local/lib/gavel-reboot-proof/scripts/reboot_guest_proof.sh
TimeoutStartSec=300
StandardOutput=append:/dev/ttyS0
StandardError=inherit
[Install]
WantedBy=multi-user.target
UNIT
systemctl mask systemd-networkd-wait-online.service NetworkManager-wait-online.service serial-getty@ttyS0.service
systemctl stop serial-getty@ttyS0.service
systemctl daemon-reload
systemctl enable gavel-reboot-proof.service
systemctl start --no-block gavel-reboot-proof.service
EOF
genisoimage -quiet -J -R -V cidata -o "$tmp/seed.iso" "$seed"
accel=(-accel tcg,thread=multi -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=(-accel kvm -cpu host); fi
printf 'qemu_acceleration=%s\n' "${accel[*]}" >>"$evidence/environment.txt"
# No network interface, shared host filesystem, host credentials or monitor.
# Reboot must occur inside this guest; no -no-reboot flag.
set +e
timeout --kill-after=30s 900s qemu-system-x86_64 "${accel[@]}" \
  -m 3072 -smp 2 -display none -monitor none -serial "file:$evidence/serial.log" \
  -nic none -drive "file=$tmp/guest.qcow2,format=qcow2,if=virtio" \
  -drive "file=$tmp/seed.iso,format=raw,media=cdrom,readonly=on" \
  >"$evidence/qemu.log" 2>&1
status=$?
set -e
printf 'qemu_exit=%s\n' "$status" | tee -a "$evidence/environment.txt"
tail -n 120 "$evidence/serial.log" || true
[[ "$status" == 0 ]]
python3 - "$evidence" <<'PY'
import hashlib,json,re,sys
from pathlib import Path
d=Path(sys.argv[1]); raw=(d/'serial.log').read_bytes(); s=raw.decode(errors='replace').replace('\r','')
uuid=r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
a=re.findall(r'GAVEL_REBOOT_PHASE1 boot=('+uuid+r') orphan=(gavel-agent-[0-9]+) four_pins=present survivor=present',s)
b=re.findall(r'GAVEL_REBOOT_PHASE2 boot=('+uuid+r') prior=('+uuid+r') old_state=absent stale_marker=refused fresh_start=passed',s)
env=re.findall(r'GAVEL_REBOOT_ENV boot=('+uuid+r') kernel=(\S+) binary=([0-9a-f]{64})',s)
expected=re.search(r'^([0-9a-f]{64})\s+.*?/gavel-enforcer$',(d/'environment.txt').read_text(),re.M)
assert len(a)==len(b)==1 and a[0][0]==b[0][1] and a[0][0]!=b[0][0], (a,b)
assert len(env)==2 and [x[0] for x in env]==[a[0][0],b[0][0]] and expected and all(x[2]==expected[1] for x in env), env
assert s.count('GAVEL_REBOOT_ACCEPTANCE_PASS')==1 and 'GAVEL_REBOOT_FAILURE' not in s
assert s.count('SYSTEMD PROOF: successful required boot service admitted unprivileged guarded workload')==2
assert s.count('SYSTEMD PROOF: failed required boot service prevented dependent payload')==2
report={'status':'passed','scope':'actual two-boot disposable QEMU guest, project-owned CI','first_boot':a[0][0],'second_boot':b[0][0],'prior_orphan':a[0][1],'guest_kernels':[x[1] for x in env],'binary_sha256':expected[1],'serial_sha256':hashlib.sha256(raw).hexdigest()}
(d/'results.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
PY
