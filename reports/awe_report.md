# ABANTO Web Engine — awe.py Audit & Build Report

Generated: `2026-12-29T06:26:09.679224+00:00`

## 1. Kernel V8.1 Audit
- Found: `True`
- Path: `/tmp/abanto-kernel-v8.1`
- Files scanned: `164`
- Symbols extracted: `3378`
- Read-only SHA-256 verified: `True`

## 2. Build & Toolchain Status
- rustc: `rustc 1.86.0-nightly (854f22563 2025-01-31)`
- cargo: `cargo 1.86.0-nightly (cecde95c1 2025-01-24)`
- Workspace valid: `True`
- cargo check: `passed`
- cargo test: `compiled`

## 3. Subsystem Integration Matrix
| Crate | Label | no_std | std Violations | Stubs | LOC | Status |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `abanto-kernel-hal` | HAL Contract | `True` | 0 | 0 | 2371 | `core_implemented_incomplete_spec` |
| `abanto-html` | HTML5 & DOM | `True` | 0 | 0 | 4523 | `core_implemented_incomplete_spec` |
| `abanto-css` | CSS3 & Cascade | `True` | 0 | 0 | 466 | `core_implemented_incomplete_spec` |
| `abanto-layout` | Layout Engine | `True` | 0 | 0 | 385 | `core_implemented_incomplete_spec` |
| `abanto-js` | JavaScript Runtime | `True` | 0 | 0 | 1101 | `core_implemented_incomplete_spec` |
| `abanto-wasm` | WebAssembly Runtime | `True` | 0 | 0 | 297 | `core_implemented_incomplete_spec` |
| `abanto-render` | Render & Compositor | `True` | 0 | 0 | 446 | `core_implemented_incomplete_spec` |
| `abanto-net` | HTTP, HTTPS & WS | `True` | 0 | 0 | 4818 | `core_implemented_incomplete_spec` |
| `abanto-runtime` | Event Loop & Web APIs | `True` | 0 | 0 | 184 | `core_implemented_incomplete_spec` |
| `abanto-media` | Image, Font & Audio | `True` | 0 | 0 | 578 | `core_implemented_incomplete_spec` |
| `abanto-sdk` | Developer SDK & ABI | `True` | 0 | 0 | 1467 | `core_implemented_incomplete_spec` |

> Note: `Stubs = 0` means regex found no `todo!()`/`unimplemented!()` macros; it does NOT indicate complete browser specification conformance.

## 4. Real-World Website Compatibility Matrix
| Site | Supported Specs | Missing Specs | Status |
| --- | ---: | ---: | --- |
| Static HTML / Example | 4/6 | 2 | `partial_core_only` |
| Google Search | 2/8 | 6 | `partial_core_only` |
| YouTube | 1/10 | 9 | `not_ready` |
| Facebook | 2/10 | 8 | `partial_core_only` |
| Wikipedia | 4/7 | 3 | `partial_core_only` |
