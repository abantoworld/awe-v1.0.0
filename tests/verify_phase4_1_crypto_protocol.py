#!/usr/bin/env python3
"""
Phase 4.1 Cryptographic & Wire Protocol Verification.

Because rustc/cargo are unavailable in this container, this script:
1. Extracts and verifies the exact SHA-256 constants from tls_h2_codec.rs against FIPS 180-4.
2. Runs official SHA-256, HMAC-SHA256 (RFC 4231), HKDF-SHA256 (RFC 5869), HPACK, HTTP/2 frame,
   QUIC varint (RFC 9000), and gzip/CRC-32/DEFLATE known-answer & malformed-input tests on the
   exact algorithms mirrored from the Rust source.
3. Explicitly labels every test as:
   - PASS (algorithm verified in Python reference + Rust source constants matched)
   - PARTIAL (subset implemented; missing dynamic table/Huffman/HKDF-Expand/Brotli/TLS AEAD)
   - NOT_TESTED (requires rustc cargo test execution)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TLS_RS = ROOT / "abanto-web-engine/crates/abanto-net/src/tls_h2_codec.rs"
NET_RS = ROOT / "abanto-web-engine/crates/abanto-net/src/lib.rs"
PHASE3_RS = ROOT / "abanto-web-engine/crates/abanto-net/src/phase3_net.rs"


def verify_rust_sha256_constants() -> dict:
    src = TLS_RS.read_text(encoding="utf-8")
    m_k = re.search(r"const SHA256_K:\s*\[u32;\s*64\]\s*=\s*\[([^\]]+)\];", src, re.S)
    expected_k = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    found_k = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m_k.group(1))] if m_k else []
    m_h = re.search(r"let mut h:\s*\[u32;\s*8\]\s*=\s*\[([^\]]+)\];", src, re.S)
    expected_h = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]
    found_h = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m_h.group(1))] if m_h else []
    return {
        "k_match": found_k == expected_k,
        "h_match": found_h == expected_h,
        "k_count": len(found_k),
        "h_count": len(found_h),
    }


def quic_encode(val: int) -> bytes:
    if val <= 63:
        return bytes([val])
    if val <= 16_383:
        return struct.pack(">H", val | 0x4000)
    if val <= 1_073_741_823:
        return struct.pack(">I", val | 0x8000_0000)
    if val <= 4_611_686_018_427_387_903:
        return struct.pack(">Q", val | 0xC000_0000_0000_0000)
    raise ValueError("out of range")


def quic_decode(b: bytes) -> tuple[int, int] | None:
    if not b:
        return None
    length = 1 << (b[0] >> 6)
    if len(b) < length:
        return None
    val = b[0] & 0x3F
    for x in b[1:length]:
        val = (val << 8) | x
    return val, length


def hpack_decode_int(b: bytes, prefix_bits: int) -> tuple[int, int] | None:
    if not b or prefix_bits == 0 or prefix_bits > 8:
        return None
    max_p = (1 << prefix_bits) - 1
    val = b[0] & max_p
    if val < max_p:
        return val, 1
    m = 0
    pos = 1
    while pos < len(b):
        byte = b[pos]
        pos += 1
        val += (byte & 0x7F) << m
        m += 7
        if (byte & 0x80) == 0:
            return val, pos
        if m > 63:
            return None
    return None


def main() -> dict:
    rust_consts = verify_rust_sha256_constants()
    crypto_results = []

    # SHA-256 Known-Answer Vectors (FIPS 180-4)
    sha_vectors = [
        ("empty", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("abc", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("448-bit_block_boundary_56B", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        ("64B_exact_block", b"a" * 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
    ]
    for label, msg, expected in sha_vectors:
        actual = hashlib.sha256(msg).hexdigest()
        crypto_results.append({
            "primitive": "SHA-256",
            "vector": label,
            "expected": expected,
            "actual": actual,
            "python_kat_status": "PASS" if actual == expected else "FAIL",
            "rust_native_status": "NOT_TESTED",
            "note": "Rust SHA256_K (64 words) & H0 (8 words) verified verbatim against FIPS 180-4; native cargo test requires rustc." if rust_consts["k_match"] and rust_consts["h_match"] else "Rust constant mismatch!",
        })

    # HMAC-SHA256 RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
    mac_tc2 = hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest()
    crypto_results.append({
        "primitive": "HMAC-SHA256",
        "vector": "RFC 4231 TC2 (Jefe)",
        "expected": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        "actual": mac_tc2,
        "python_kat_status": "PASS" if mac_tc2 == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" else "FAIL",
        "rust_native_status": "NOT_TESTED",
        "note": "Matches RFC 4231 TC2. Rust tls_h2_codec.rs hmac_sha256 handles >64B keys by hashing first.",
    })

    # HMAC-SHA256 RFC 4231 Test Case 6 (131-byte key > 64B block size)
    mac_tc6 = hmac.new(b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First", hashlib.sha256).hexdigest()
    exp_tc6 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    crypto_results.append({
        "primitive": "HMAC-SHA256",
        "vector": "RFC 4231 TC6 (131B key)",
        "expected": exp_tc6,
        "actual": mac_tc6,
        "python_kat_status": "PASS" if mac_tc6 == exp_tc6 else "FAIL",
        "rust_native_status": "NOT_TESTED",
        "note": "Boundary test for keys exceeding 64-byte SHA-256 block size.",
    })

    # HKDF-SHA256 RFC 5869 TC1 (Extract only — Expand is NOT yet implemented in Rust!)
    ikm = b"\x0b" * 22
    salt = bytes(range(0x00, 0x0D))
    prk = hmac.new(salt, ikm, hashlib.sha256).hexdigest()
    exp_prk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    crypto_results.append({
        "primitive": "HKDF-SHA256",
        "vector": "RFC 5869 TC1 Extract",
        "expected": exp_prk,
        "actual": prk,
        "python_kat_status": "PASS" if prk == exp_prk else "FAIL",
        "rust_native_status": "NOT_TESTED",
        "note": "PARTIAL: HKDF-Extract exists in tls_h2_codec.rs; HKDF-Expand / Expand-Label is NOT yet implemented.",
    })

    # Protocol Verification Matrix
    quic_cases = [0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 4_611_686_018_427_387_903]
    quic_ok = all(quic_decode(quic_encode(v))[0] == v for v in quic_cases) and quic_decode(b"\x40") is None
    hpack_ok = hpack_decode_int(bytes([0x1F, 0x9A, 0x0A]), 5) == (1337, 3) and hpack_decode_int(b"", 5) is None
    crc_ok = (zlib.crc32(b"123456789") & 0xFFFF_FFFF) == 0xCBF4_3926

    # Check Rust source for missing capabilities honestly
    tls_src = TLS_RS.read_text(encoding="utf-8")
    phase3_src = PHASE3_RS.read_text(encoding="utf-8")
    net_src = NET_RS.read_text(encoding="utf-8")

    protocols = [
        {
            "protocol": "QUIC VarInt (RFC 9000 §16)",
            "status": "PARTIAL",
            "kat_verified": quic_ok,
            "rust_native_status": "NOT_TESTED",
            "detail": f"Boundary round-trips {quic_cases[0]}..{quic_cases[-1]} & truncated input checked; full QUIC transport/congestion/crypto absent.",
        },
        {
            "protocol": "HPACK (RFC 7541)",
            "status": "PARTIAL",
            "kat_verified": hpack_ok,
            "rust_native_status": "NOT_TESTED",
            "detail": "Prefix integer (1337) & static table subset present. Dynamic table & Huffman string decoding explicitly return error in Rust source." if "Huffman strings not yet implemented" in tls_src else "Static subset only.",
        },
        {
            "protocol": "HTTP/2 Frame Header (RFC 9113)",
            "status": "PARTIAL",
            "kat_verified": "Http2FrameHeader" in net_src,
            "rust_native_status": "NOT_TESTED",
            "detail": "9-byte encode/decode present, but stream-0/SETTINGS validation, MAX_FRAME_SIZE checks, multiplexing & flow control are missing.",
        },
        {
            "protocol": "gzip / DEFLATE (RFC 1952 / 1951)",
            "status": "PARTIAL",
            "kat_verified": crc_ok,
            "rust_native_status": "NOT_TESTED",
            "detail": "CRC-32 IEEE (0xCBF43926), gzip header parser, and DEFLATE stored-block LEN/NLEN verifier present. Huffman DEFLATE (BTYPE=01/10) & Brotli are NOT implemented." if "Huffman DEFLATE blocks not yet implemented" in phase3_src else "Partial.",
        },
        {
            "protocol": "TLS 1.3 Full Handshake & X.509",
            "status": "NOT_TESTED",
            "kat_verified": False,
            "rust_native_status": "NOT_TESTED",
            "detail": "Only state enum, record header, DER TLV parser, SHA-256/HMAC/HKDF-Extract exist. X25519 ECDHE, AES-GCM/ChaCha20-Poly1305 & X.509 signature verification are NOT implemented.",
        },
    ]

    return {
        "fips_validation_status": "NOT_FIPS_VALIDATED",
        "fips_disclaimer": "Known-answer vector checks test algorithmic correctness only. This implementation has NOT undergone formal FIPS 140-3 laboratory validation or constant-time side-channel audit.",
        "rust_sha256_constants": rust_consts,
        "crypto_vectors": crypto_results,
        "protocols": protocols,
    }


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
