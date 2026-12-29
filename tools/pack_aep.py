#!/usr/bin/env python3
"""Pack a freestanding ELF64 (`x86_64-unknown-none`) linked with `app-aep.ld`
into an ABANTO Kernel V8.1 legacy `AEP8` v1 binary matching
`abanto_abi::module_lifecycle::AepAppHeader::parse` byte-for-byte.

Header layout (`#[repr(C, packed)]`, 32 bytes):
  magic        : [u8; 4] = b"AEP8"
  version      : u16 LE  = 0x0800
  app_id       : u16 LE
  app_rev      : u16 LE
  window_flags : u16 LE
  entry_offset : u32 LE  = app_main_va - 0x0300_0000
  exit_offset  : u32 LE  = app_close_va - 0x0300_0000
  payload_size : u32 LE  = len(payload) including zeroed .bss tail
  checksum     : u64 LE  = fnv1a_64(payload)
"""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

AEP_MAGIC = b"AEP8"
AEP_VERSION = 0x0800
AEP_BASE_VA = 0x0000_0000_0300_0000
FNV_OFFSET = 0xCBF2_9CE4_8422_2325
FNV_PRIME = 0x0000_0100_0000_01B3
MASK64 = 0xFFFF_FFFF_FFFF_FFFF


def fnv1a_64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def find_symbol_va(elf_path: Path, symbol: str) -> int:
    out = subprocess.check_output(["nm", "-n", str(elf_path)], text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == symbol:
            return int(parts[0], 16)
    raise RuntimeError(f"Symbol '{symbol}' not found in {elf_path}")


def verify_aep_header(raw: bytes) -> dict:
    if len(raw) < 32:
        raise ValueError("AEP binary smaller than 32-byte header")
    magic, version, app_id, app_rev, win_flags, entry_off, exit_off, payload_size, checksum = (
        struct.unpack_from("<4sHHHHIIIQ", raw, 0)
    )
    if magic != AEP_MAGIC:
        raise ValueError(f"Invalid magic: {magic!r}")
    if version != AEP_VERSION:
        raise ValueError(f"Invalid version: {version:#x}")
    if payload_size == 0 or 32 + payload_size > len(raw):
        raise ValueError("Invalid or truncated payload_size")
    if entry_off >= payload_size or exit_off >= payload_size:
        raise ValueError("entry_offset or exit_offset outside payload")
    payload = raw[32 : 32 + payload_size]
    computed = fnv1a_64(payload)
    if computed != checksum:
        raise ValueError(f"FNV-1a checksum mismatch: header={checksum:#018x} computed={computed:#018x}")
    return {
        "magic": magic.decode("ascii"),
        "version": f"0x{version:04x}",
        "app_id": f"0x{app_id:04x}",
        "app_rev": app_rev,
        "window_flags": win_flags,
        "entry_offset": f"0x{entry_off:x}",
        "exit_offset": f"0x{exit_off:x}",
        "payload_size_bytes": payload_size,
        "header_size_bytes": 32,
        "total_size_bytes": len(raw),
        "fnv1a_64": f"0x{checksum:016x}",
        "header_verified": True,
    }


def pack_aep(elf_path: Path, out_path: Path, app_id: int, app_rev: int, window_flags: int) -> dict:
    elf = elf_path.read_bytes()
    if len(elf) < 64 or elf[:4] != b"\x7fELF":
        raise ValueError(f"{elf_path} is not a valid ELF64 file")

    e_entry = struct.unpack_from("<Q", elf, 24)[0]
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize = struct.unpack_from("<H", elf, 54)[0]
    e_phnum = struct.unpack_from("<H", elf, 56)[0]

    main_va = find_symbol_va(elf_path, "app_main")
    close_va = find_symbol_va(elf_path, "app_close")
    if main_va != e_entry:
        print(f"[pack_aep] note: e_entry={e_entry:#x}, app_main={main_va:#x}", file=sys.stderr)

    init_end = AEP_BASE_VA
    mem_end = AEP_BASE_VA
    segments: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", elf, off)[0]
        if p_type != 1:  # PT_LOAD
            continue
        p_offset = struct.unpack_from("<Q", elf, off + 8)[0]
        p_vaddr = struct.unpack_from("<Q", elf, off + 16)[0]
        p_filesz = struct.unpack_from("<Q", elf, off + 32)[0]
        p_memsz = struct.unpack_from("<Q", elf, off + 40)[0]
        if p_memsz == 0:
            continue
        if p_vaddr < AEP_BASE_VA:
            raise ValueError(f"PT_LOAD p_vaddr {p_vaddr:#x} below AEP_BASE_VA {AEP_BASE_VA:#x}")
        if p_filesz > 0:
            if p_offset + p_filesz > len(elf):
                raise ValueError("PT_LOAD segment extends beyond ELF file")
            init_end = max(init_end, p_vaddr + p_filesz)
        mem_end = max(mem_end, p_vaddr + p_memsz)
        segments.append((p_offset, p_vaddr, p_filesz))

    init_size = init_end - AEP_BASE_VA
    bss_size = max(0, mem_end - init_end)
    if init_size <= 0:
        raise ValueError("Empty initialized flat payload")

    payload = bytearray(init_size + bss_size)
    for p_offset, p_vaddr, p_filesz in segments:
        if p_filesz > 0:
            rel = p_vaddr - AEP_BASE_VA
            payload[rel : rel + p_filesz] = elf[p_offset : p_offset + p_filesz]

    entry_off = main_va - AEP_BASE_VA
    exit_off = close_va - AEP_BASE_VA
    checksum = fnv1a_64(payload)

    header = struct.pack(
        "<4sHHHHIIIQ",
        AEP_MAGIC,
        AEP_VERSION,
        app_id,
        app_rev,
        window_flags,
        entry_off,
        exit_off,
        len(payload),
        checksum,
    )
    assert len(header) == 32
    raw = header + bytes(payload)
    meta = verify_aep_header(raw)
    meta["init_size_bytes"] = init_size
    meta["bss_size_bytes"] = bss_size
    meta["base_va"] = f"0x{AEP_BASE_VA:016x}"
    meta["elf_path"] = str(elf_path)
    meta["aep_path"] = str(out_path)
    meta["format"] = "AEP8-LEGACY-v1 (unencrypted flat PT_LOAD)"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--app-id", type=lambda s: int(s, 0), default=0x00A1)
    ap.add_argument("--app-rev", type=int, default=1)
    ap.add_argument("--window-flags", type=int, default=1)
    ap.add_argument("--meta-out", type=Path, default=None)
    args = ap.parse_args()

    meta = pack_aep(args.elf, args.out, args.app_id, args.app_rev, args.window_flags)
    text = json.dumps(meta, indent=2)
    if args.meta_out:
        args.meta_out.parent.mkdir(parents=True, exist_ok=True)
        args.meta_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
