#!/usr/bin/env bash
# Reproducible Phase 4.3 QEMU & hardware runtime runner for ABANTO Kernel V8.1 + abanto-browser.aep
#
# Matches the exact QEMU flags in `abanto-kernel-v8.0/xtask/src/main.rs` (lines 930-970).
# Does NOT fabricate boot or runtime output if `qemu-system-x86_64` or disk images are absent.
set -euo pipefail

KERNEL_DIR="${1:-/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0}"
AEP_BIN="abanto-web-engine/target/abanto-browser.aep"
STATUS_OUT="reports/phase4_3_qemu_status.json"

mkdir -p reports

if [[ ! -f "$AEP_BIN" ]]; then
  echo "[phase4.3-qemu] Missing $AEP_BIN. Build it first with tools/pack_aep.py." >&2
  exit 1
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  cat > "$STATUS_OUT" <<EOF
{
  "status": "NOT_TESTED",
  "reason": "qemu-system-x86_64 is not installed in this environment",
  "aep_artifact": "$AEP_BIN",
  "kernel_dir": "$KERNEL_DIR",
  "reproducible_build_command": "RUSTFLAGS=\"-C relocation-model=static -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float -C link-arg=-T\$(pwd)/abanto-web-engine/runtime/abanto-browser-app/app-aep.ld\" cargo build --release --manifest-path abanto-web-engine/runtime/abanto-browser-app/Cargo.toml --target x86_64-unknown-none && python3 tools/pack_aep.py --elf abanto-web-engine/runtime/abanto-browser-app/target/x86_64-unknown-none/release/abanto-browser-app --out abanto-web-engine/target/abanto-browser.aep",
  "reproducible_qemu_command": "qemu-system-x86_64 -machine pc -cpu Skylake-Server,+pku -vga none -device virtio-gpu-pci -m 1024M -smp 4 -drive format=raw,file=$KERNEL_DIR/target/abanto.img -drive file=$KERNEL_DIR/target/nvme.img,if=none,id=nvm,format=raw -device nvme,serial=ABANTO01,drive=nvm -netdev user,id=n0 -device e1000e,netdev=n0 -device qemu-xhci -device usb-kbd -device usb-mouse -boot c -serial stdio -no-reboot",
  "hardware_note": "To run on bare metal x86_64 UEFI hardware, flash the Kernel V8.1 boot image to USB, place abanto-browser.aep inside AFS v30 user apps, and capture COM1 serial output at 115200 8N1."
}
EOF
  echo "[phase4.3-qemu] NOT_TESTED: qemu-system-x86_64 is not installed. Wrote $STATUS_OUT."
  exit 0
fi

KERNEL_IMG="$KERNEL_DIR/target/abanto.img"
NVME_IMG="$KERNEL_DIR/target/nvme.img"
if [[ ! -f "$KERNEL_IMG" || ! -f "$NVME_IMG" ]]; then
  cat > "$STATUS_OUT" <<EOF
{
  "status": "NOT_TESTED",
  "reason": "Kernel disk image (abanto.img / nvme.img) not built in $KERNEL_DIR/target; kernel repository is kept read-only.",
  "aep_artifact": "$AEP_BIN",
  "kernel_dir": "$KERNEL_DIR"
}
EOF
  echo "[phase4.3-qemu] NOT_TESTED: Kernel disk images missing under $KERNEL_DIR/target."
  exit 0
fi

echo "[phase4.3-qemu] Booting ABANTO Kernel V8.1 with QEMU (serial on stdio)..."
exec qemu-system-x86_64 \
  -machine pc \
  -cpu Skylake-Server,+pku \
  -vga none -device virtio-gpu-pci \
  -m 1024M -smp 4 \
  -drive "format=raw,file=$KERNEL_IMG" \
  -drive "file=$NVME_IMG,if=none,id=nvm,format=raw" \
  -device nvme,serial=ABANTO01,drive=nvm \
  -netdev user,id=n0 -device e1000e,netdev=n0 \
  -device qemu-xhci -device usb-kbd -device usb-mouse \
  -boot c -serial stdio -no-reboot
