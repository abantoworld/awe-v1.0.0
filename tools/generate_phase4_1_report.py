#!/usr/bin/env python3
"""
Generates reproducible Phase 4.1 Native Validation & Protocol Verification Report:
  reports/phase4_1_validation.json

Strict status taxonomy:
  - PASS: Demonstrated by an actual executed test or verbatim static source match
  - PARTIAL: Only a subset is implemented or verified
  - NOT_TESTED: Required runtime/toolchain (e.g., rustc nightly-2025-02-01, QEMU) is absent
  - UNSUPPORTED: Capability does not exist in ABANTO Kernel V8.1/v8.2
  - FAIL: Actual mismatch or test failure
"""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = ROOT / "reports" / "phase4_1_validation.json"

CRATES = [
    "abanto-kernel-hal",
    "abanto-html",
    "abanto-css",
    "abanto-layout",
    "abanto-js",
    "abanto-wasm",
    "abanto-render",
    "abanto-net",
    "abanto-runtime",
    "abanto-media",
    "abanto-sdk",
]


def run_json_script(cmd: list[str]) -> dict:
    out = subprocess.check_output(cmd, cwd=ROOT, text=True)
    return json.loads(out)


def run_js_browser_tests() -> dict:
    proc = subprocess.run(
        ["npx", "tsx", "tests/run_phase4_1_browser_tests.ts"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    items = []
    for line in proc.stdout.splitlines():
        for prefix in ("PASS: ", "PARTIAL: ", "NOT_TESTED: ", "FAIL: "):
            if line.startswith(prefix):
                status = prefix[:-2]
                rest = line[len(prefix) :]
                cat = "General"
                if rest.startswith("[") and "]" in rest:
                    cat, rest = rest[1:].split("]", 1)
                    rest = rest.strip()
                test_id, evidence = (rest.split(" — ", 1) + [""])[:2]
                items.append({"id": test_id, "category": cat, "status": status, "evidence": evidence})
                break
    return {
        "exit_code": proc.returncode,
        "items": items,
        "raw_summary": proc.stdout.splitlines()[-1] if proc.stdout.splitlines() else "",
    }


def main() -> int:
    rustc_path = shutil.which("rustc")
    cargo_path = shutil.which("cargo")
    rustup_path = shutil.which("rustup")
    qemu_path = shutil.which("qemu-system-x86_64")

    native_build = {
        "requested_toolchain": "nightly-2025-02-01",
        "requested_target": "x86_64-unknown-none",
        "rustc_available": bool(rustc_path),
        "cargo_available": bool(cargo_path),
        "rustup_available": bool(rustup_path),
        "qemu_available": bool(qemu_path),
        "workspace_cargo_check": "NOT_TESTED" if not cargo_path else "PENDING",
        "workspace_cargo_test": "NOT_TESTED" if not cargo_path else "PENDING",
        "reason": "Neither rustup, rustc, cargo, nor qemu-system-x86_64 is installed in this container.",
        "per_crate": [
            {
                "crate": c,
                "cargo_check": "NOT_TESTED",
                "cargo_test": "NOT_TESTED",
                "note": "Requires local rustup toolchain nightly-2025-02-01 + target x86_64-unknown-none",
            }
            for c in CRATES
        ],
    }

    kernel_audit = run_json_script(["python3", "tools/audit_kernel_adapter.py"])
    crypto_proto = run_json_script(["python3", "tests/verify_phase4_1_crypto_protocol.py"])
    js_browser = run_js_browser_tests()

    # Honest 5-site x 8-dimension compatibility matrix (NEVER counts HTTP 200 as browser pass)
    site_compat = [
        {
            "site": "Google Search",
            "url": "https://www.google.com",
            "http_probe_only": "HTTP/2 200 (host curl only — NOT engine compat)",
            "dimensions": {
                "html": "PARTIAL",
                "css": "PARTIAL",
                "javascript": "PARTIAL",
                "navigation": "NOT_TESTED",
                "interaction": "PARTIAL",
                "authentication": "NOT_TESTED",
                "storage": "PARTIAL",
                "media": "PARTIAL",
            },
            "overall": "NOT_READY",
        },
        {
            "site": "YouTube",
            "url": "https://www.youtube.com",
            "http_probe_only": "HTTP/2 200 (host curl only — NOT engine compat)",
            "dimensions": {
                "html": "PARTIAL",
                "css": "PARTIAL",
                "javascript": "FAIL",
                "navigation": "NOT_TESTED",
                "interaction": "PARTIAL",
                "authentication": "NOT_TESTED",
                "storage": "PARTIAL",
                "media": "FAIL",
            },
            "overall": "NOT_READY",
        },
        {
            "site": "Facebook",
            "url": "https://www.facebook.com",
            "http_probe_only": "HTTP/2 302 -> /login/ (host curl only — NOT engine compat)",
            "dimensions": {
                "html": "PARTIAL",
                "css": "PARTIAL",
                "javascript": "FAIL",
                "navigation": "NOT_TESTED",
                "interaction": "PARTIAL",
                "authentication": "NOT_TESTED",
                "storage": "PARTIAL",
                "media": "PARTIAL",
            },
            "overall": "NOT_READY",
        },
        {
            "site": "GitHub",
            "url": "https://github.com",
            "http_probe_only": "HTTP/2 200 (host curl only — NOT engine compat)",
            "dimensions": {
                "html": "PARTIAL",
                "css": "PARTIAL",
                "javascript": "FAIL",
                "navigation": "NOT_TESTED",
                "interaction": "PARTIAL",
                "authentication": "NOT_TESTED",
                "storage": "PARTIAL",
                "media": "PARTIAL",
            },
            "overall": "NOT_READY",
        },
        {
            "site": "Wikipedia",
            "url": "https://www.wikipedia.org",
            "http_probe_only": "HTTP/2 200 (host curl only — NOT engine compat)",
            "dimensions": {
                "html": "PARTIAL",
                "css": "PARTIAL",
                "javascript": "PARTIAL",
                "navigation": "NOT_TESTED",
                "interaction": "PARTIAL",
                "authentication": "NOT_TESTED",
                "storage": "PARTIAL",
                "media": "PARTIAL",
            },
            "overall": "PARTIAL",
        },
    ]

    reproducible_commands = [
        "rustup toolchain install nightly-2025-02-01 --target x86_64-unknown-none",
        "cargo +nightly-2025-02-01 check --workspace --manifest-path abanto-web-engine/Cargo.toml --target x86_64-unknown-none",
        "cargo +nightly-2025-02-01 test --workspace --manifest-path abanto-web-engine/Cargo.toml --lib",
        "python3 tools/audit_kernel_adapter.py",
        "python3 tests/verify_phase4_1_crypto_protocol.py",
        "npx tsx tests/run_phase4_1_browser_tests.ts",
        "python3 tools/generate_phase4_1_report.py",
    ]

    known_limitations = [
        "No rustc/cargo/rustup/QEMU in this container: zero Rust crates have been compiled or executed natively here (all Rust native tests = NOT_TESTED).",
        "SHA-256/HMAC-SHA256/HKDF-Extract checked via Python KAT & Rust constant match only; NOT formally FIPS 140-3 validated.",
        "HKDF-Expand / Expand-Label, X25519 ECDHE, AES-GCM/ChaCha20-Poly1305, and X.509 RSA/ECDSA verification are NOT implemented.",
        "HPACK dynamic table & Huffman decoding, HTTP/2 stream-0/SETTINGS validation & multiplexing, QUIC transport, Huffman DEFLATE, and Brotli are NOT implemented.",
        "JS AST interpreter passes arrays/indexing/closures/DOM/context isolation, but lacks class/new, try/catch, and Promise/async/await syntax.",
        "Audio PCM output has NO Kernel syscall in ABANTO Kernel V8.1/v8.2 (AudioSink returns HalError::Unimplemented; RFC v8.3 remains proposed only).",
        "Placeholder count of 0 means regex did not hit todo!()/unimplemented!(); it does NOT mean feature completeness.",
    ]

    report = {
        "phase": "4.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "acceptance_policy": "PASS only when executed test or verbatim source match proves it; NOT_TESTED when runtime absent; PARTIAL when subset only.",
        "native_build": native_build,
        "kernel_audit": kernel_audit,
        "crypto_and_protocol": crypto_proto,
        "js_and_browser_tests": js_browser,
        "site_compatibility_8d": site_compat,
        "reproducible_commands": reproducible_commands,
        "known_limitations": known_limitations,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {OUT_JSON}")
    print(f"  kernel_audit: {kernel_audit['status']} ({kernel_audit['mismatches']} mismatches / {kernel_audit['total_checked']} checked)")
    print(f"  crypto vectors: {sum(1 for v in crypto_proto['crypto_vectors'] if v['python_kat_status']=='PASS')}/{len(crypto_proto['crypto_vectors'])} Python KAT PASS (FIPS: {crypto_proto['fips_validation_status']})")
    print(f"  js/browser: {js_browser['raw_summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
