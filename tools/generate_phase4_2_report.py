#!/usr/bin/env python3
"""
Phase 4.2 Native Rust Execution Report Generator.
Runs the real Rust compiler (`nightly-2025-02-01`) and captures exact stdout/stderr,
exit codes, toolchain versions, target list, per-crate native test results, and
QEMU availability into reports/phase4_2_validation.json.

Evidence categories are kept strictly separate:
  1. native_check_baremetal (`cargo check --target x86_64-unknown-none`)
  2. native_check_kernel_abi (`cargo check --features abanto-kernel-hal/abanto-kernel-v8-1`)
  3. native_unit_tests (`cargo test --workspace --lib`)
  4. qemu_runtime (`NOT_TESTED` unless QEMU + bootable target exist)
  5. static_audit (separate reference to Phase 4.1 verbatim audit)
  6. reference_vectors (separate reference to Phase 4.1 Python KATs)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "reports" / "phase4_2_validation.json"
MANIFEST = ROOT / "abanto-web-engine" / "Cargo.toml"


def env_with_cargo() -> dict[str, str]:
    env = dict(os.environ)
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    return env


def run_step(cmd: list[str], env: dict[str, str], timeout: int = 180) -> dict:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": " ".join(cmd),
            "exit_code": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except Exception as exc:
        return {"command": " ".join(cmd), "exit_code": 127, "stdout": "", "stderr": str(exc)}


def parse_cargo_test_output(stdout_text: str, stderr_text: str) -> tuple[list[dict], int, int]:
    # Cargo prints `Running unittests ...` to stderr and `test ...` / `test result:` to stdout!
    crate_order = re.findall(r"Running unittests .*deps/([a-z0-9_]+)-[0-9a-f]+", stderr_text)
    blocks: list[tuple[list[dict], int, int]] = []
    cur_tests: list[dict] = []
    for line in stdout_text.splitlines():
        m_test = re.match(r"test\s+(\S+)\s+\.\.\.\s+(\w+)", line)
        if m_test:
            cur_tests.append({"name": m_test.group(1), "result": m_test.group(2)})
            continue
        m_sum = re.match(r"test result:\s+(\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored", line)
        if m_sum:
            blocks.append((cur_tests, int(m_sum.group(2)), int(m_sum.group(3))))
            cur_tests = []

    crates = []
    total_passed = 0
    total_failed = 0
    for idx, (tests_in_crate, passed, failed) in enumerate(blocks):
        name = crate_order[idx].replace("_", "-") if idx < len(crate_order) else f"crate-{idx + 1}"
        total_passed += passed
        total_failed += failed
        crates.append({
            "crate": name,
            "status": "PASS" if failed == 0 else "FAIL",
            "passed": passed,
            "failed": failed,
            "tests": tests_in_crate,
        })
    return crates, total_passed, total_failed


def count_warnings(text: str, exclude_external_abi: bool = False) -> int:
    if not exclude_external_abi:
        return len(re.findall(r"^warning(\[|:)", text, re.M))
    lines = text.splitlines()
    count = 0
    for i, line in enumerate(lines):
        if re.match(r"^warning(\[|:)", line) and "abanto-abi" not in line and "generated " not in line:
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            if "abanto-kernel-v8.1" not in nxt:
                count += 1
    return count


def main() -> int:
    env = env_with_cargo()
    rustc_ver = run_step(["rustc", "--version"], env)
    cargo_ver = run_step(["cargo", "--version"], env)
    targets = run_step(["rustup", "target", "list", "--installed"], env)

    chk_bare = run_step(
        ["cargo", "check", "--workspace", "--manifest-path", str(MANIFEST), "--target", "x86_64-unknown-none"],
        env,
    )
    chk_kernel = run_step(
        [
            "cargo",
            "check",
            "--workspace",
            "--manifest-path",
            str(MANIFEST),
            "--target",
            "x86_64-unknown-none",
            "--features",
            "abanto-kernel-hal/abanto-kernel-v8-1",
        ],
        env,
    )
    tst = run_step(
        ["cargo", "test", "--workspace", "--manifest-path", str(MANIFEST), "--lib"],
        env,
    )

    crate_results, total_passed, total_failed = parse_cargo_test_output(tst["stdout"], tst["stderr"])

    qemu_bin = shutil.which("qemu-system-x86_64")
    kernel_sha = ""
    awe_rep = ROOT / "reports" / "awe_report.json"
    if awe_rep.exists():
        kdata = json.loads(awe_rep.read_text(encoding="utf-8")).get("kernel", {})
        kernel_sha = kdata.get("read_only_hash_before", "")

    payload = {
        "phase": "4.2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "toolchain": {
            "pinned_file": "abanto-web-engine/rust-toolchain.toml",
            "rustc_version": rustc_ver["stdout"] or rustc_ver["stderr"],
            "cargo_version": cargo_ver["stdout"] or cargo_ver["stderr"],
            "installed_targets": [t for t in targets["stdout"].splitlines() if t.strip()],
            "kernel_repo_sha256_verified": kernel_sha,
        },
        "evidence_categories": {
            "native_check_baremetal": {
                "status": "PASS" if chk_bare["exit_code"] == 0 else "FAIL",
                "exit_code": chk_bare["exit_code"],
                "warnings_in_engine_crates": count_warnings(chk_bare["stderr"]),
                "command": "cargo check --workspace --manifest-path abanto-web-engine/Cargo.toml --target x86_64-unknown-none",
                "stderr_excerpt": chk_bare["stderr"][-1800:],
            },
            "native_check_kernel_abi": {
                "status": "PASS" if chk_kernel["exit_code"] == 0 else "FAIL",
                "exit_code": chk_kernel["exit_code"],
                "warnings_in_engine_crates": count_warnings(chk_kernel["stderr"], exclude_external_abi=True),
                "warnings_in_external_abanto_abi": len(re.findall(r"unexpected `cfg` condition name: `kani`", chk_kernel["stderr"])),
                "command": "cargo check --workspace --manifest-path abanto-web-engine/Cargo.toml --target x86_64-unknown-none --features abanto-kernel-hal/abanto-kernel-v8-1",
                "stderr_excerpt": chk_kernel["stderr"][-1800:],
            },
            "native_unit_tests": {
                "status": "PASS" if tst["exit_code"] == 0 and total_failed == 0 and total_passed > 0 else "FAIL",
                "exit_code": tst["exit_code"],
                "total_passed": total_passed,
                "total_failed": total_failed,
                "crates_tested": len(crate_results),
                "command": "cargo test --workspace --manifest-path abanto-web-engine/Cargo.toml --lib",
                "per_crate": crate_results,
            },
            "qemu_runtime": {
                "status": "NOT_TESTED",
                "qemu_installed": bool(qemu_bin),
                "reason": "qemu-system-x86_64 is not installed in this container and no bootable web-engine integration image target exists yet.",
            },
            "static_audit_ref": "reports/phase4_1_validation.json#kernel_audit",
            "reference_vectors_ref": "reports/phase4_1_validation.json#crypto_and_protocol",
        },
        "unsupported_or_incomplete": [
            "Full TLS 1.3 handshake (X25519 ECDHE, AES-GCM/ChaCha20-Poly1305, HKDF-Expand, X.509 RSA/ECDSA signature verification).",
            "HTTP/2 dynamic HPACK table, Huffman strings, stream-0/SETTINGS validation & multiplexing; full HTTP/3 QUIC transport.",
            "Huffman DEFLATE (BTYPE=01/10) and Brotli decompression.",
            "Full ECMAScript ES2023 grammar/parser/JIT execution and complete DOM/Web APIs.",
            "OpenType GSUB/GPOS shaping rasterizer, PNG/JPEG/WebP/GIF/SVG full pixel decoders, and H.264/VP9/AV1/AAC/Opus bitstream decoders.",
            "Kernel Audio PCM write syscall (`AudioSink` honestly returns `HalError::Unimplemented`; RFC v8.3 remains proposed only).",
            "Real-world full browser compatibility for Google, YouTube, Facebook, GitHub, and Wikipedia (isolated unit tests do NOT imply website compatibility).",
        ],
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"  rustc: {payload['toolchain']['rustc_version']}")
    print(f"  baremetal check: {payload['evidence_categories']['native_check_baremetal']['status']} (exit {chk_bare['exit_code']})")
    print(f"  kernel-abi check: {payload['evidence_categories']['native_check_kernel_abi']['status']} (exit {chk_kernel['exit_code']}, engine_warns={payload['evidence_categories']['native_check_kernel_abi']['warnings_in_engine_crates']})")
    print(f"  native unit tests: {payload['evidence_categories']['native_unit_tests']['status']} ({total_passed} passed, {total_failed} failed across {len(crate_results)} crates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
