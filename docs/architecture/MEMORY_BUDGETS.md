# ABANTO Web Engine — Subsystem Memory Budgets & Limits

## 1. Two-Tier Static Budget Profiles (`BudgetProfile`)

`MemoryLedger` tracks `live_bytes`, `peak_bytes`, `live_objects`, and `oom_rejections` independently across **10 browser subsystems** (`SubsystemId`), ensuring exhaustion in one module (e.g. malicious HTML or oversized CSS) cannot starve other subsystems:

| Subsystem | `ring3_compact()` Bytes | `ring3_compact()` Objects | `desktop_4mib()` Bytes | `desktop_4mib()` Objects |
| --- | ---: | ---: | ---: | ---: |
| HTML Tokenizer & Parser | 128 KiB | 16,384 tokens | 256 KiB | 32,768 tokens |
| DOM Arena & Text | 256 KiB | 4,096 nodes | 512 KiB | 8,192 nodes |
| CSSOM & Cascade | 128 KiB | 2,048 rules/vars | 256 KiB | 4,096 rules/vars |
| JavaScript VM | 128 KiB | 1,024 frames/vals | 256 KiB | 2,048 frames/vals |
| JS Garbage Collector | 256 KiB | 2,048 objects | 512 KiB | 4,096 objects |
| Layout Engine | 192 KiB | 4,096 boxes | 256 KiB | 8,192 boxes |
| Display List & Compositor | 384 KiB | 4,096 cmds | 512 KiB | 8,192 cmds |
| Image & Media Decoder | 256 KiB | 64 surfaces | 512 KiB | 128 surfaces |
| Networking & Cookies | 128 KiB | 256 cookies/streams | 256 KiB | 512 cookies/streams |
| WebAssembly Runtime | 256 KiB | 512 stack/frames | 1,024 KiB | 1,024 stack/frames |
| **Total Compact Budget** | **2,176 KiB (~2.12 MiB)** | — | **4,352 KiB (~4.25 MiB)** | — |

In `abanto-browser-app` Ring-3 mode, `StaticFreeListAllocator<{ 2 * 1024 * 1024 }>` provides a fixed `2,097,152`-byte `.bss` pool with `MemoryLedger` enforcing per-subsystem ceilings before heap exhaustion.

## 2. Hard Per-Crate Limits & Graceful OOM Paths

Every parsing, layout, rendering, JS, WASM, networking, and runtime entry point checks explicit bounds with checked integer arithmetic (no panic on overflow):

| Crate | Hard Constants & Limits | Graceful Rejection API |
| --- | --- | --- |
| `abanto-html` | `DEFAULT_MAX_DOM_NODES = 8,192`, `DEFAULT_MAX_DOM_TEXT_BYTES = 524,288`, `HtmlParseLimits` (`max_nodes`, `max_depth`, `max_tokens`, `max_text_bytes`) | `Document::try_alloc_node`, `TreeBuilder::run_checked`, `parse_html_with_limits` |
| `abanto-css` | `MAX_CSS_RULES = 2,048`, `MAX_CSS_VARS = 512`, `MAX_STYLE_DEPTH = 128` | `try_parse_stylesheet`, depth/var caps |
| `abanto-layout` | `MAX_LAYOUT_DEPTH = 128`, `MAX_LAYOUT_BOXES = 8,192` | `try_layout_document` |
| `abanto-render` | `MAX_DISPLAY_COMMANDS = 16,384`, `MAX_FRAMEBUFFER_PIXELS = 4096 * 4096` | `try_build_display_list`, `SoftwareCompositor::try_new` (checked mul) |
| `abanto-media` | `MAX_IMAGE_DIM = 4,096`, `MAX_IMAGE_PIXELS = 4,194,304` | `decode_bmp_24` (checked stride/pixel multiplication) |
| `abanto-js` | `DEFAULT_MAX_GC_OBJECTS = 4,096`, `max_stack_depth = 512`, `max_array_len = 4,096`, `TryCatchStack = 128`, `ClosureEnv = 256`, `AsyncMicrotaskQueue = 2,048` | `GcHeap::try_alloc_object`, `Vm::run`, `CallStackGuard::enter` |
| `abanto-net` | `MAX_COOKIES = 256`, `MAX_HTTP_RESPONSE_BYTES = 2 MiB` | `CookieJar::try_set_from_header`, `fetch_plain_http_bounded` |
| `abanto-wasm` | `MAX_WASM_PAGES = 16` (1 MiB linear memory), `MAX_WASM_STACK = 1,024` | `WasmInstance::try_new`, `exec_body` operand stack bound |
| `abanto-runtime` | `MAX_TIMERS = 512`, `MAX_STORAGE_KEYS_PER_ORIGIN = 512` | `EventLoop::try_set_timeout`, `OriginStorage::try_set_item` |
| `abanto-sdk` | Unified `MemoryLedger` + incremental GC stepping | `IntegratedRuntime::try_budget_alloc`, `collect_gc_step` |
