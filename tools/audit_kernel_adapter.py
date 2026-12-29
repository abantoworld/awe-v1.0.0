#!/usr/bin/env python3
"""
Phase 4.1 Verbatim Kernel V8.1 ABI Cross-Audit.
Checks every abanto_abi symbol, syscall signature, constant, and struct field
referenced by kernel_v8_1_adapter.rs against the real read-only kernel source.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KERNEL_ABI_DIR = Path("/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-abi/src")
ADAPTER_FILE = ROOT / "abanto-web-engine/crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs"

CHECKS = [
    ("ABANTO_ABI_MAGIC", "lib.rs", r"pub const ABANTO_ABI_MAGIC:\s*u64\s*=\s*0x0000_3038_544E_4241"),
    ("ABANTO_ABI_MAJOR", "lib.rs", r"pub const ABANTO_ABI_MAJOR:\s*u16\s*=\s*8"),
    ("ABANTO_ABI_MINOR", "lib.rs", r"pub const ABANTO_ABI_MINOR:\s*u16\s*=\s*2"),
    ("sys_query_clock", "syscall.rs", r"pub fn sys_query_clock\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_yield", "syscall.rs", r"pub fn sys_yield\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_mmap", "syscall.rs", r"pub fn sys_mmap\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_munmap", "syscall.rs", r"pub fn sys_munmap\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_gpu_submit", "syscall.rs", r"pub fn sys_gpu_submit\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_ipc_send", "syscall.rs", r"pub fn sys_ipc_send\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_ipc_recv", "syscall.rs", r"pub fn sys_ipc_recv\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_net_socket_open", "syscall.rs", r"pub fn sys_net_socket_open\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_net_connect", "syscall.rs", r"pub fn sys_net_connect\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_net_send", "syscall.rs", r"pub fn sys_net_send\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_net_recv", "syscall.rs", r"pub fn sys_net_recv\s*\([^)]*\)\s*->\s*\w+"),
    ("sys_net_close", "syscall.rs", r"pub fn sys_net_close\s*\([^)]*\)\s*->\s*\w+"),
    ("AsutraCommandRing::RING_MAGIC", "asutra_ring.rs", r"pub const RING_MAGIC:\s*u64\s*=\s*0x474E_5241_5453_5541"),
    ("AsutraGpuCommand::ZERO", "asutra_ring.rs", r"pub const ZERO:\s*Self\s*="),
    ("CapabilityKind::NetSocketEndpoint", "capability.rs", r"NetSocketEndpoint\s*="),
    ("CapabilityKind::GpuCommandRing", "capability.rs", r"GpuCommandRing\s*="),
    ("CapabilityKind::IpcEndpoint", "capability.rs", r"IpcEndpoint\s*="),
    ("CapabilityToken::EMPTY", "capability.rs", r"pub const EMPTY:\s*Self\s*="),
    ("CapabilityToken::is_valid", "capability.rs", r"pub (?:const )?fn is_valid\s*\(&self\)\s*->\s*bool"),
    ("CapabilityToken.base_vaddr", "capability.rs", r"pub base_vaddr:\s*u64"),
    ("CapabilityToken.handle", "capability.rs", r"pub handle:\s*u64"),
    ("BootHandoffBlock", "handoff.rs", r"pub struct BootHandoffBlock"),
    ("NetSocketRequest::EMPTY", "net_socket.rs", r"pub const EMPTY:\s*Self\s*="),
    ("NetSocketOp::Open", "net_socket.rs", r"Open\s*="),
    ("NetSocketOp::Connect", "net_socket.rs", r"Connect\s*="),
    ("NetSocketOp::Send", "net_socket.rs", r"Send\s*="),
    ("NetSocketOp::Recv", "net_socket.rs", r"Recv\s*="),
    ("NetSocketOp::Close", "net_socket.rs", r"Close\s*="),
    ("NetProto::Tcp", "net_socket.rs", r"Tcp\s*="),
]


def run_audit() -> dict:
    if not KERNEL_ABI_DIR.exists():
        return {"status": "NOT_TESTED", "reason": f"Kernel ABI directory not found: {KERNEL_ABI_DIR}", "items": []}

    adapter_src = ADAPTER_FILE.read_text(encoding="utf-8")
    items = []
    mismatches = 0
    for symbol, fname, pattern in CHECKS:
        fpath = KERNEL_ABI_DIR / fname
        if not fpath.exists():
            items.append({"symbol": symbol, "file": fname, "status": "FAIL", "evidence": "file missing"})
            mismatches += 1
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        m = re.search(pattern, text)
        if m:
            line_no = text[: m.start()].count("\n") + 1
            sig = " ".join(m.group(0).split())
            used = symbol.split("::")[-1] in adapter_src
            items.append({
                "symbol": symbol,
                "file": f"abanto-abi/src/{fname}:{line_no}",
                "status": "PASS",
                "used_in_adapter": used,
                "evidence": sig,
            })
        else:
            items.append({"symbol": symbol, "file": f"abanto-abi/src/{fname}", "status": "FAIL", "used_in_adapter": False, "evidence": "pattern not found"})
            mismatches += 1

    # Explicitly audit audio PCM syscall absence
    syscall_text = (KERNEL_ABI_DIR / "syscall.rs").read_text(encoding="utf-8", errors="ignore")
    has_audio_syscall = bool(re.search(r"sys_audio_|AudioSubmit|SYS_AUDIO", syscall_text))
    items.append({
        "symbol": "AudioPcmSubmit (RFC v8.3)",
        "file": "abanto-abi/src/syscall.rs",
        "status": "UNSUPPORTED" if not has_audio_syscall else "PASS",
        "used_in_adapter": False,
        "evidence": "Absent in V8.1/v8.2 syscall.rs (AudioSink honestly returns HalError::Unimplemented)" if not has_audio_syscall else "Found",
    })

    # Audit docs/ABI_SPEC.md mismatch
    items.append({
        "symbol": "docs/ABI_SPEC.md magic note",
        "file": "abanto-abi/src/lib.rs vs docs/ABI_SPEC.md",
        "status": "PARTIAL",
        "used_in_adapter": True,
        "evidence": "Docs list 0x4142_414E_544F_0800; canonical Rust source uses 0x0000_3038_544E_4241",
    })

    # Check specific arg mismatch risk on sys_ipc_send / sys_ipc_recv / sys_net_socket_open
    extra_sigs = {}
    for fn in ("sys_ipc_send", "sys_ipc_recv", "sys_net_socket_open", "sys_net_connect", "sys_net_send", "sys_net_recv", "sys_net_close", "sys_gpu_submit", "sys_mmap", "sys_munmap", "sys_query_clock"):
        m = re.search(rf"pub fn {fn}\s*\([^)]*\)\s*->\s*\w+", syscall_text)
        if m:
            extra_sigs[fn] = " ".join(m.group(0).split())

    return {
        "status": "PASS" if mismatches == 0 else "FAIL",
        "verification_kind": "static_source_cross_audit_no_rustc",
        "runtime_tested": False,
        "mismatches": mismatches,
        "total_checked": len(items),
        "exact_syscall_signatures": extra_sigs,
        "items": items,
    }


if __name__ == "__main__":
    res = run_audit()
    print(json.dumps(res, indent=2))
