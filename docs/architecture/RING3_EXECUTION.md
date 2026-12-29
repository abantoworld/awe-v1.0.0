# ABANTO Web Engine — Ring-3 Userspace Execution Architecture

## 1. Privilege Model & Isolation Invariants

ABANTO Web Engine executes exclusively in **x86_64 Ring-3 (CPL=3)** userspace on top of **ABANTO Kernel V8.1** (`abanto-kernel-v8.1`, strictly read-only):

- **Zero Ring-0 execution**: All 11 engine crates (`#![no_std]`) and the AEP8 browser runtime (`abanto-browser-app`) compile for `x86_64-unknown-none` without inline privileged instructions.
- **No direct kernel memory dereference**: Ring-3 code runs strictly inside canonical lower-half virtual memory (`0x0000_0000_0040_0000`..=`0x0000_7FFF_FFFF_FFFF`).
- **Capability-based ABI boundary**: Every kernel interaction (console logging, monotonic ticks, ASUTRA framebuffer ring present, network socket requests, process exit) passes through `abanto_abi::syscall` (`syscall` instruction).
- **W^X ELF / AEP8 Segment Discipline**: No `PT_LOAD` segment is ever simultaneously writable and executable (`!(PF_W && PF_X)`).

## 2. Verified AEP8 Memory Map & ELF Disassembly Evidence

From `tools/verify_zero_heap_and_ring3.py` inspecting the compiled release `x86_64-unknown-none` ELF (`abanto-browser-app`, linked with `app-aep.ld` at base `0x0300_0000`):

| Region | Virtual Address | Size | Flags | Purpose |
| --- | --- | ---: | --- | --- |
| `.text` | `0x03000000` | 202,632 B | `R E` | Pure Ring-3 browser engine & runtime instructions |
| `.rodata` | `0x03032000` | 44,311 B | `R` | Read-only constants + immutable `STACK_GUARD` (`0x030320b0`) |
| `.data` | `0x0303d000` | 2,600 B | `RW` | Initialized globals |
| `.bss` | `0x0303da30` | 2,097,218 B | `RW` | Static `StaticFreeListAllocator<{ 2 * 1024 * 1024 }>` (`ALLOC`) |

### Disassembly & Symbol Verification (`objdump` + `nm` + `readelf`)
- **Instructions audited**: `51,541` instructions in `.text`
- **Privileged Ring-0 instructions (`cli`, `sti`, `hlt`, `lgdt`, `lidt`, `ltr`, `lldt`, `lmsw`, `wrmsr`, `rdmsr`, `invlpg`, `swapgs`, `sysret`, `iret`, `in`, `out`, `mov cr*`, `mov dr*`)**: **`0`** (`zero_privileged_instructions: true`)
- **Unprivileged ABI trap**: `22` `syscall` instructions emitted by `abanto_abi` wrappers
- **AEP8 package**: `abanto-browser.aep` (`2,350,424` bytes total, magic `AEP8`, version `0x0800`, verified FNV-1a-64 `0xb9a41dbb34f1e2dd`)

## 3. Ring-3 Security Guards (`abanto-kernel-hal/src/memory_budget.rs`)

1. **`validate_ring3_user_ptr(addr, size, align)`**:
   - Rejects null (`0`), non-canonical or kernel-half pointers (`> 0x0000_7FFF_FFFF_FFFF`), addresses below `0x0040_0000`, unaligned pointers, and `addr + size` wrap-around / crossing into kernel space.
   - Enforced at entry (`abanto-browser-app` `app_main` validates `ctx: *const AppContext`) and inside `kernel_v8_1_adapter.rs` (`present_argb8888` validates `self.cap.base_vaddr` before dereferencing `AsutraCommandRing`).
2. **`verify_wx_flags(readable, writable, executable)`**:
   - Rejects any segment mapping that sets both `W` and `X`.
3. **`StackGuard`**:
   - Dual 64-bit canary magic (`0xAB47_5743_4B47_5244` / `0x5249_4E47_335F_5758`) verified via `core::ptr::read_volatile` plus bounded `check_depth_bytes(sp)` checking stack underflow and overflow.

## 4. Kernel V8.1 Capability Boundary (Honest Gap Accounting)

Kernel V8.1 (`abanto-kernel-v8.1`) remains strictly unmodified (`git status --short` empty). Where kernel capabilities do not yet expose full POSIX equivalents (`net_sock_cap`, `ipc_cap`, `input_cap`, `audio_cap`), ABANTO Web Engine explicitly documents the capability boundary via `AppContextV2Tail` readiness checks (`abi_v8_3_readiness.rs`) rather than bypassing `ADM_SANDBOX` or inventing syscalls.
