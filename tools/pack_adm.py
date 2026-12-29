#!/usr/bin/env python3
"""Pack a freestanding ELF64 (`x86_64-unknown-none`) linked with `driver-adm.ld`
into an ABANTO Kernel V8.1 `ADM8` v1 driver binary (`awe.adm`) matching
`abanto_abi::module_lifecycle::AdmModuleHeader::parse` byte-for-byte.

Header layout (`#[repr(C, packed)]`, 32 bytes):
  magic         : [u8; 4] = b"ADM8"
  version       : u16 LE  = 0x0800
  module_id     : u16 LE  = 0 (dynamic registry assigns >= ADM_DYNAMIC_ID_BASE = 256)
  pci_vendor_id : u16 LE  = 0xFFFF (virtual driver)
  pci_device_id : u16 LE  = 0xAE01 (ABANTO Web Engine v1)
  entry_offset  : u32 LE  = module_init_va - 0x0200_0000
  unload_offset : u32 LE  = module_unload_va - 0x0200_0000
  payload_size  : u32 LE  = len(payload) including zeroed .bss tail
  checksum      : u64 LE  = fnv1a_64(payload)
"""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

ADM_MAGIC = b"ADM8"
ADM_VERSION = 0x0800
ADM_BASE_VA = 0x0000_0000_0200_0000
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


def verify_adm_header(raw: bytes) -> dict:
    if len(raw) < 32:
        raise ValueError("ADM binary smaller than 32-byte header")
    magic, version, module_id, pci_vid, pci_did, entry_off, unload_off, payload_size, checksum = (
        struct.unpack_from("<4sHHHHIIIQ", raw, 0)
    )
    if magic != ADM_MAGIC:
        raise ValueError(f"Invalid magic: {magic!r}")
    if version != ADM_VERSION:
        raise ValueError(f"Invalid version: {version:#x}")
    if payload_size == 0 or 32 + payload_size > len(raw):
        raise ValueError("Invalid or truncated payload_size")
    if entry_off >= payload_size or unload_off >= payload_size:
        raise ValueError("entry_offset or unload_offset outside payload")
    payload = raw[32 : 32 + payload_size]
    computed = fnv1a_64(payload)
    if computed != checksum:
        raise ValueError(f"FNV-1a checksum mismatch: header={checksum:#018x} computed={computed:#018x}")
    return {
        "magic": magic.decode("ascii"),
        "version": f"0x{version:04x}",
        "module_id": module_id,
        "pci_vendor_id": f"0x{pci_vid:04x}",
        "pci_device_id": f"0x{pci_did:04x}",
        "entry_offset": f"0x{entry_off:x}",
        "unload_offset": f"0x{unload_off:x}",
        "payload_size_bytes": payload_size,
        "header_size_bytes": 32,
        "total_size_bytes": len(raw),
        "fnv1a_64": f"0x{checksum:016x}",
        "header_verified": True,
    }


def pack_adm(elf_path: Path, out_path: Path, module_id: int, pci_vid: int, pci_did: int) -> dict:
    elf = elf_path.read_bytes()
    if len(elf) < 64 or elf[:4] != b"\x7fELF":
        raise ValueError(f"{elf_path} is not a valid ELF64 file")

    e_entry = struct.unpack_from("<Q", elf, 24)[0]
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize = struct.unpack_from("<H", elf, 54)[0]
    e_phnum = struct.unpack_from("<H", elf, 56)[0]

    init_va = find_symbol_va(elf_path, "module_init")
    unload_va = find_symbol_va(elf_path, "module_unload")
    if init_va != e_entry:
        print(f"[pack_adm] note: e_entry={e_entry:#x}, module_init={init_va:#x}", file=sys.stderr)

    init_end = ADM_BASE_VA
    mem_end = ADM_BASE_VA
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
        if p_vaddr < ADM_BASE_VA:
            raise ValueError(f"PT_LOAD p_vaddr {p_vaddr:#x} below ADM_BASE_VA {ADM_BASE_VA:#x}")
        if p_filesz > 0:
            if p_offset + p_filesz > len(elf):
                raise ValueError("PT_LOAD segment extends beyond ELF file")
            init_end = max(init_end, p_vaddr + p_filesz)
        mem_end = max(mem_end, p_vaddr + p_memsz)
        segments.append((p_offset, p_vaddr, p_filesz))

    init_size = init_end - ADM_BASE_VA
    bss_size = max(0, mem_end - init_end)
    if init_size <= 0:
        raise ValueError("Empty initialized flat payload")

    payload = bytearray(init_size + bss_size)
    for p_offset, p_vaddr, p_filesz in segments:
        if p_filesz > 0:
            rel = p_vaddr - ADM_BASE_VA
            payload[rel : rel + p_filesz] = elf[p_offset : p_offset + p_filesz]

    entry_off = init_va - ADM_BASE_VA
    unload_off = unload_va - ADM_BASE_VA
    checksum = fnv1a_64(payload)

    header = struct.pack(
        "<4sHHHHIIIQ",
        ADM_MAGIC,
        ADM_VERSION,
        module_id,
        pci_vid,
        pci_did,
        entry_off,
        unload_off,
        len(payload),
        checksum,
    )
    assert len(header) == 32
    raw = header + bytes(payload)
    meta = verify_adm_header(raw)
    meta["init_size_bytes"] = init_size
    meta["bss_size_bytes"] = bss_size
    meta["base_va"] = f"0x{ADM_BASE_VA:016x}"
    meta["elf_path"] = str(elf_path)
    meta["adm_path"] = str(out_path)
    meta["format"] = "ADM8-v1 (unencrypted flat PT_LOAD)"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--module-id", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--pci-vendor", type=lambda s: int(s, 0), default=0xFFFF)
    ap.add_argument("--pci-device", type=lambda s: int(s, 0), default=0xAE01)
    ap.add_argument("--meta-out", type=Path, default=None)
    args = ap.parse_args()

    meta = pack_adm(args.elf, args.out, args.module_id, args.pci_vendor, args.pci_device)
    text = json.dumps(meta, indent=2)
    if args.meta_out:
        args.meta_out.parent.mkdir(parents=True, exist_ok=True)
        args.meta_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
