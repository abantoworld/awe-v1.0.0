#!/usr/bin/env bash
# Phase 4.4 Reproducible QEMU Runtime & Serial Log Capture Workflow
#
# Attempts to locate:
#   1. Built AEP8 browser image: abanto-web-engine/target/abanto-browser.aep
#   2. Read-only Kernel V8.1 tree: /tmp/abanto-kernel-v8.1/abanto-kernel-v8.0
#   3. Prebuilt kernel disk images: abanto.img & nvme.img
#   4. Host emulator: qemu-system-x86_64
#
# When QEMU or kernel disk images are missing, writes honest NOT_TESTED logs and exits 0
# so automated pipelines never confuse AEP8 compilation with Ring-0/Ring-3 QEMU execution.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL_DIR="${1:-/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0}"
AEP_BIN="$ROOT/abanto-web-engine/target/abanto-browser.aep"
STATUS_JSON="$ROOT/reports/phase4_4_qemu_status.json"
SERIAL_LOG="$ROOT/reports/phase4_4_qemu_serial.log"
mkdir -p "$ROOT/reports"

BUILD_CMD="RUSTFLAGS=\"-C relocation-model=static -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float -C link-arg=-T$ROOT/abanto-web-engine/runtime/abanto-browser-app/app-aep.ld\" cargo build --release --manifest-path $ROOT/abanto-web-engine/runtime/abanto-browser-app/Cargo.toml --target x86_64-unknown-none && python3 $ROOT/tools/pack_aep.py --elf $ROOT/abanto-web-engine/runtime/abanto-browser-app/target/x86_64-unknown-none/release/abanto-browser-app --out $AEP_BIN"
QEMU_CMD="qemu-system-x86_64 -machine pc -cpu Skylake-Server,+pku -vga none -device virtio-gpu-pci -m 1024M -smp 4 -drive format=raw,file=$KERNEL_DIR/target/abanto.img -drive file=$KERNEL_DIR/target/nvme.img,if=none,id=nvm,format=raw -device nvme,serial=ABANTO01,drive=nvm -netdev user,id=n0 -device e1000e,netdev=n0 -device qemu-xhci -device usb-kbd -device usb-mouse -boot c -serial stdio -no-reboot"

if [[ ! -f "$AEP_BIN" ]]; then
  echo "[phase4.4-qemu] Missing $AEP_BIN. Build it first via tools/pack_aep.py." >&2
  exit 1
fi

python3 "$ROOT/tools/verify_aep8_loader.py" > "$ROOT/reports/phase4_4_aep8_loader_check.json"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  cat > "$SERIAL_LOG" <<EOF
[phase4.4-qemu] status=NOT_TESTED
[phase4.4-qemu] reason=qemu-system-x86_64 binary not installed in container environment
[phase4.4-qemu] aep_verified_on_host=reports/phase4_4_aep8_loader_check.json
[phase4.4-qemu] note=AEP8 compilation/static checks MUST NOT be treated as kernel execution.
EOF
  python3 - "$STATUS_JSON" "$KERNEL_DIR" "$BUILD_CMD" "$QEMU_CMD" <<'PY'
import json, sys
out_path, kdir, build_cmd, qemu_cmd = sys.argv[1:5]
data = {
    "status": "NOT_TESTED",
    "qemu_installed": False,
    "kernel_images_present": False,
    "reason": "qemu-system-x86_64 is not installed in this environment",
    "serial_log_path": "reports/phase4_4_qemu_serial.log",
    "loader_check_path": "reports/phase4_4_aep8_loader_check.json",
    "aep_artifact": "abanto-web-engine/target/abanto-browser.aep",
    "kernel_dir": kdir,
    "expected_boot_markers": [
        "[AEP] Installed slot",
        "[awe] app_main entered (AEP8 Ring-3, #![no_std])",
        "[awe] GAP: AppContext omits net_sock_cap, ipc_cap, input_cap, audio_cap",
        "[awe] app_close invoked; resetting Ring-3 arena",
        "[FAULT #PF]",
    ],
    "reproducible_build_command": build_cmd,
    "reproducible_qemu_command": qemu_cmd,
}
open(out_path, "w", encoding="utf-8").write(json.dumps(data, indent=2) + "\n")
PY
  echo "[phase4.4-qemu] NOT_TESTED: qemu-system-x86_64 unavailable. Wrote $STATUS_JSON & $SERIAL_LOG."
  exit 0
fi

KERNEL_IMG="$KERNEL_DIR/target/abanto.img"
NVME_IMG="$KERNEL_DIR/target/nvme.img"
if [[ ! -f "$KERNEL_IMG" || ! -f "$NVME_IMG" ]]; then
  cat > "$SERIAL_LOG" <<EOF
[phase4.4-qemu] status=NOT_TESTED
[phase4.4-qemu] reason=Kernel disk images (abanto.img / nvme.img) absent under $KERNEL_DIR/target (repo kept read-only)
EOF
  python3 - "$STATUS_JSON" "$KERNEL_DIR" "$BUILD_CMD" "$QEMU_CMD" <<'PY'
import json, sys
out_path, kdir, build_cmd, qemu_cmd = sys.argv[1:5]
data = {
    "status": "NOT_TESTED",
    "qemu_installed": True,
    "kernel_images_present": False,
    "reason": f"Kernel disk images missing in {kdir}/target; read-only kernel repository was not built into disk images.",
    "serial_log_path": "reports/phase4_4_qemu_serial.log",
    "loader_check_path": "reports/phase4_4_aep8_loader_check.json",
    "aep_artifact": "abanto-web-engine/target/abanto-browser.aep",
    "kernel_dir": kdir,
    "reproducible_build_command": build_cmd,
    "reproducible_qemu_command": qemu_cmd,
}
open(out_path, "w", encoding="utf-8").write(json.dumps(data, indent=2) + "\n")
PY
  echo "[phase4.4-qemu] NOT_TESTED: Kernel images missing under $KERNEL_DIR/target."
  exit 0
fi

echo "[phase4.4-qemu] Booting ABANTO Kernel V8.1 (60s timeout) and capturing COM1 serial..."
set +e
timeout 60s qemu-system-x86_64 \
  -machine pc \
  -cpu Skylake-Server,+pku \
  -vga none -device virtio-gpu-pci \
  -m 1024M -smp 4 \
  -drive "format=raw,file=$KERNEL_IMG" \
  -drive "file=$NVME_IMG,if=none,id=nvm,format=raw" \
  -device nvme,serial=ABANTO01,drive=nvm \
  -netdev user,id=n0 -device e1000e,netdev=n0 \
  -device qemu-xhci -device usb-kbd -device usb-mouse \
  -boot c -display none -serial stdio -no-reboot | tee "$SERIAL_LOG"
QEMU_RC=${PIPESTATUS[0]}
set -e

HAS_AEP_LOG=false
if grep -q "\[awe\] app_main entered" "$SERIAL_LOG" 2>/dev/null; then
  HAS_AEP_LOG=true
fi

cat > "$STATUS_JSON" <<EOF
{
  "status": "$( $HAS_AEP_LOG && echo PASS || echo PARTIAL )",
  "qemu_installed": true,
  "kernel_images_present": true,
  "qemu_exit_code": $QEMU_RC,
  "awe_ring3_observed": $HAS_AEP_LOG,
  "serial_log_path": "reports/phase4_4_qemu_serial.log",
  "loader_check_path": "reports/phase4_4_aep8_loader_check.json"
}
EOF
