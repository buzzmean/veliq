#!/usr/bin/env bash
# Offline VM only. Uses a new overlay and never writes to the original image.
set -euo pipefail
[[ $# == 5 ]] || {
  echo 'usage: run-vm.sh VERIFIED_DEBIAN_QCOW2 SEED_DIR NEW_OUTPUT_DIR QEMU_DATA_DIR SEABIOS_ROM' >&2
  exit 2
}
base="$(realpath -e "$1")"
seed="$(realpath -e "$2")"
out="$3"
firmware="$(realpath -e "$4")"
bios="$(realpath -e "$5")"
[[ "$out" == /* && ! -e "$out" && -f "$seed/payload/registry.test" && -f "$bios" ]]
mkdir -m 0700 "$out"
xorriso -as mkisofs -volid cidata -joliet -rock -output "$out/seed.iso" "$seed"
qemu-img create -f qcow2 -F qcow2 -b "$base" "$out/guest.qcow2"
timeout --signal=TERM --kill-after=10s 295s qemu-system-x86_64 \
  -L "$firmware" -bios "$bios" -machine pc,accel=tcg -cpu max -smp 2 -m 1200 \
  -smbios type=1,product=VELIQ-FI-ISOLATED-VM -nic none \
  -vga std -display none -monitor none -serial stdio -no-reboot \
  -drive "file=$out/guest.qcow2,if=virtio,format=qcow2" \
  -drive "file=$out/seed.iso,media=cdrom,format=raw,readonly=on" 2>&1 | tee "$out/serial.log"
grep -q 'SYSTEMD_FI_RETURN_VERIFIED' "$out/serial.log"
grep -q 'VELIQ_VM_GUEST_EXIT=0' "$out/serial.log"
