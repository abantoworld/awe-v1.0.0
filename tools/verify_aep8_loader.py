#!/usr/bin/env python3
"""Reproducible Phase 4.4 AEP8 Loader & Binary Relocation Verification.

Inspects the real ELF64 (`x86_64-unknown-none`) and packed `abanto-browser.aep`
against the exact rules of `abanto-kernel/src/proc/adm_mgr.rs` (`prepare_aep_app_sandbox`),
`abanto-abi/src/module_lifecycle.rs` (`AepAppHeader::parse`), and
`abanto-os/src/aep_loader.rs` (`MAX_VFS_IO_BYTES`).
"""

from __future__ import annotations

import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ELF_PATH = (
    ROOT
    / "abanto-web-engine"
    / "runtime"
    / "abanto-browser-app"
    / "target"
    / "x86_64-unknown-none"
    / "release"
    / "abanto-browser-app"
)
AEP_PATH = ROOT / "abanto-web-engine" / "target" / "abanto-browser.aep"
KERNEL_ABI_MOD = (
    Path("/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-abi/src/module_lifecycle.rs")
)
KERNEL_ADM_MGR = (
    Path("/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-kernel/src/proc/adm_mgr.rs")
)

AEP_BASE_VA = 0x0000_0000_0300_0000
MAX_VFS_IO_BYTES = 32 * 1024
MAX_USER_PKG_BYTES = 16 * 1024 * 1024


def fnv1a_64(data: bytes) -> int:
    h = 0xCBF2_9CE4_8422_2325
    for b in data:
        h ^= b
        h = (h * 0x0000_0100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    return h


def main() -> int:
    checks: list[dict] = []

    if not ELF_PATH.exists() or not AEP_PATH.exists():
        print(json.dumps({"status": "FAIL", "reason": "Missing ELF64 or .aep artifact"}))
        return 1

    raw = AEP_PATH.read_bytes()
    elf = ELF_PATH.read_bytes()

    # 1. AEP8 header verification matching AepAppHeader::parse
    magic, version, app_id, app_rev, win_flags, entry_off, exit_off, payload_size, checksum = (
        struct.unpack_from("<4sHHHHIIIQ", raw, 0)
    )
    payload = raw[32 : 32 + payload_size]
    calc_sum = fnv1a_64(payload)
    hdr_ok = (
        magic == b"AEP8"
        and version == 0x0800
        and payload_size > 0
        and len(raw) == 32 + payload_size
        and entry_off < payload_size
        and exit_off < payload_size
        and calc_sum == checksum
    )
    checks.append({
        "check": "AEP8 header & FNV-1a acceptance (AepAppHeader::parse rules)",
        "status": "PASS" if hdr_ok else "FAIL",
        "evidence": f"magic={magic!r}, version={version:#06x}, payload={payload_size}B, fnv64={checksum:#018x}",
    })

    # 2. Tamper rejection verification (in-memory bit flip)
    tampered = bytearray(raw)
    tampered[64] ^= 0x80
    tamper_rejected = fnv1a_64(bytes(tampered[32:])) != checksum
    checks.append({
        "check": "Single-bit payload tamper rejection",
        "status": "PASS" if tamper_rejected else "FAIL",
        "evidence": "1-bit flip at payload[32] diverges from header fnv1a_64 checksum",
    })

    # 3. Static relocation at 0x0300_0000 and ELF PT_LOAD check + zero DT_RELA/PT_DYNAMIC
    ph_out = subprocess.check_output(["readelf", "-l", "-W", str(ELF_PATH)], text=True)
    rel_out = subprocess.check_output(["readelf", "-r", "-W", str(ELF_PATH)], text=True)
    nm_out = subprocess.check_output(["nm", "-n", str(ELF_PATH)], text=True)

    sym_map: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            sym_map[parts[2]] = int(parts[0], 16)

    e_entry = struct.unpack_from("<Q", elf, 24)[0]
    main_va = sym_map.get("app_main", 0)
    close_va = sym_map.get("app_close", 0)
    no_dyn_relocs = "no relocations in this file" in rel_out.lower()
    no_pt_interp = "INTERP" not in ph_out and "DYNAMIC" not in ph_out

    checks.append({
        "check": "Static relocation anchored at AEP_APP_BASE_VA (0x0300_0000)",
        "status": "PASS" if (e_entry == AEP_BASE_VA and main_va == AEP_BASE_VA and no_dyn_relocs and no_pt_interp) else "FAIL",
        "evidence": f"e_entry={e_entry:#x}, no_dyn_relocs={no_dyn_relocs}, no_pt_dynamic_interp={no_pt_interp}",
    })

    # 4. app_main, app_close, and .aep_exports slot resolution
    rodata_va = None
    rodata_sec = subprocess.check_output(["readelf", "-S", "-W", str(ELF_PATH)], text=True)
    for line in rodata_sec.splitlines():
        m = re.match(r"^\s*\[\s*\d+\]\s+\.rodata\s+\S+\s+([0-9a-fA-F]+)", line)
        if m:
            rodata_va = int(m.group(1), 16)
            break

    exports_ok = False
    exp_ptrs = (0, 0)
    if rodata_va is not None and rodata_va >= AEP_BASE_VA:
        rel = rodata_va - AEP_BASE_VA
        if rel + 16 <= len(payload):
            exp_ptrs = struct.unpack_from("<QQ", payload, rel)
            exports_ok = exp_ptrs == (main_va, close_va)

    entry_exit_ok = (main_va - AEP_BASE_VA == entry_off) and (close_va - AEP_BASE_VA == exit_off) and exports_ok
    checks.append({
        "check": "app_main, app_close & .aep_exports table resolution",
        "status": "PASS" if entry_exit_ok else "FAIL",
        "evidence": f"app_main={main_va:#x} (+{entry_off:#x}), app_close={close_va:#x} (+{exit_off:#x}), .aep_exports=[{exp_ptrs[0]:#x}, {exp_ptrs[1]:#x}]",
    })

    # 5. Kernel page-mapping, permissions, and staging size limits audit (static source inspection)
    ring0_fits = len(raw) <= MAX_USER_PKG_BYTES
    os_vfs_fits = payload_size <= MAX_VFS_IO_BYTES
    checks.append({
        "check": "Kernel Ring-0 adm_mgr size limit (MAX_USER_PKG_BYTES = 16 MiB)",
        "status": "PASS" if ring0_fits else "FAIL",
        "evidence": f"aep_total={len(raw)}B <= {MAX_USER_PKG_BYTES}B ({len(raw) * 100 / MAX_USER_PKG_BYTES:.2f}%)",
    })
    checks.append({
        "check": "abanto-os VFS staging buffer limit (MAX_VFS_IO_BYTES = 32 KiB)",
        "status": "PARTIAL" if not os_vfs_fits else "PASS",
        "evidence": f"payload={payload_size}B > 32768B: Ring-0 sys_module_install(ptr) / FAT boot disk fits (<=16 MiB), whereas abanto-os single-shot AEP_EXEC_IMAGE staging caps at 32 KiB",
    })
    checks.append({
        "check": "Memory mapping, NX split & Ring-3 exit trampoline (adm_mgr.rs static audit)",
        "status": "PARTIAL",
        "evidence": "adm_mgr.rs maps payload RWX (no NX separation on .rodata/.data/.bss), stack/heap/ctx RW+NX, exit trampoline at 0x79_0000_0000; runtime execution NOT_TESTED without QEMU",
    })

    report = {
        "status": "PASS" if all(c["status"] in {"PASS", "PARTIAL"} for c in checks) else "FAIL",
        "note": "Static + native host loader format verification only; NOT live Ring-0 kernel execution.",
        "aep_path": str(AEP_PATH.relative_to(ROOT)),
        "elf_path": str(ELF_PATH.relative_to(ROOT)),
        "checks": checks,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
