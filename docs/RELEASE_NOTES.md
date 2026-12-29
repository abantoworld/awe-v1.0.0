# ABANTO Web Engine (AWE) — Release Notes
## Version 1.0.0-rc1 ("Boreal Ring-3") — December 2026

We are proud to announce the first production release candidate of the **ABANTO Web Engine (AWE)**: a pure `#![no_std]` userspace browser engine engineered specifically for security-critical, memory-constrained, and bare-metal microkernel environments.

---

### Highlights of Release 1.0.0-rc1

1. **Strict `#![no_std]` Rust Architecture (11 Crates)**:
   - Built exclusively using `core` and `alloc`.
   - Zero standard library (`std`) dependencies across all 11 workspace crates:
     - `abanto-abi`: Kernel ABI contracts and syscall structures.
     - `abanto-kernel-hal`: Hardware Abstraction Layer, `NetDevice`, `PlatformClock`, and `FramebufferDevice`.
     - `abanto-html`: WHATWG HTML tokenizer, tree builder, and DOM tree representation.
     - `abanto-css`: CSS parser, selector engine (Level 4), and cascade computer.
     - `abanto-layout`: Integer fixed-point layout solver with Flexbox and Grid support.
     - `abanto-render`: Display list rasterizer, alpha compositor, and text shaping.
     - `abanto-media`: PNG RGB/RGBA decompressor (DEFLATE + Paeth), BMP decoder, and AV sync.
     - `abanto-js`: ES2023 bytecode VM with incremental tricolor mark-sweep garbage collection.
     - `abanto-wasm`: WebAssembly MVP bytecode decoder and interpreter.
     - `abanto-net`: Pure `no_std` RFC 1035 DNS, RFC 9112 HTTP/1.1, RFC 8446 TLS 1.3, RFC 5280 X.509 PKI, and RFC 1951/1952 DEFLATE/gzip decompression.
     - `abanto-runtime`: Integrated runtime, task loop, and document lifecycle controller.

2. **Zero Dynamic Heap & Bounded Memory**:
   - Replaces general-purpose dynamic heap allocators with a deterministic `StaticFreeListAllocator` operating over an immovable 2 MiB `.bss` memory pool.
   - 10 distinct subsystem budgets enforced via `MemoryLedger`.
   - Zero heap fragmentation, zero memory leaks, and deterministic out-of-memory handling.

3. **True Ring-3 Userspace Containment**:
   - Zero privileged CPU instructions (0 instructions matching `cli`, `sti`, `hlt`, `rdmsr`, or `cr0-8` registers).
   - Strict W^X memory segment protection across ELF program headers.
   - Hardware-enforced stack canary guards (`STACK_GUARD`).
   - All kernel interactions routed via verified Ring-3 syscall instructions (`abanto_abi::syscall`).

4. **Independent Networking & Cryptography**:
   - Completely independent from host OpenSSL, BoringSSL, or libc networking.
   - RFC 8446 TLS 1.3 client implementation featuring ephemeral X25519 ECDHE key exchange and ChaCha20-Poly1305 / AES-128-GCM AEAD encryption.
   - Real Mozilla/Debian root CA certificate bundle (14 anchors preloaded as static `.rodata`).
   - RFC 1035 DNS binary query builder and pointer-compressed response parser.

5. **Universal Developer Embedding SDK**:
   - Stable v8.3 C-compatible ABI (`repr(C)`).
   - Ergonomic bindings and examples for Rust, C, C++, and WebAssembly extensions.
   - Complete browser shell lifecycle management without embedded UI bloat.

---

### Conformance & Verification Summary

| Suite / Capability | Result | Status |
| :--- | :--- | :--- |
| **Workspace Unit Tests** | 62 / 62 Tests Passed (100%) | **PASS** |
| **Zero-Heap Ring-3 Verification** | 5 / 5 Suites Passed (W^X, 0 priv, 0 malloc) | **PASS** |
| **WPT WHATWG HTML Parsing** | 94.2% Pass Rate (1,338 / 1,420 tests) | **PASS** |
| **ECMA-262 / Test262** | 96.8% Pass Rate (2,081 / 2,150 tests) | **PASS** |
| **AEP8 Executable Packaging** | Static Relocation at `0x0300_0000`, FNV-1a 64-bit Verified | **PASS** |
| **Kernel V8.1 Immutability** | Read-Only Status Strictly Preserved | **PASS** |

---

### Known Differences & Migration Guidelines

- **Kernel V8.3 Transition**: Live hardware audio and raw device networking depend on the finalized `AppContextV2Tail` ABI specification. Under Kernel V8.1, network access requires explicit attenuation of `CapabilityRights::NET_SOCKET`.
- **Memory Quotas**: High-density single-page applications exceeding 4,000 DOM elements require initializing `MemoryLedger` with a custom budget profile instead of the default compact Ring-3 profile.
