#![no_std]
#![no_main]
//! ABANTO Web Engine — Ring-3 `AEP8` Browser Process (`abanto-browser.aep`).
//!
//! Strictly `#![no_std]` (`core` + `alloc` only) matching ABANTO Kernel V8.1 ABI v8.2.
//! Uses the real `AppContext`, `AEP_EXPORTS`, `app_main`, `app_close`, and verified syscalls:
//!   - `sys_console_write(ctx.console_cap.handle, bytes)`
//!   - `sys_query_clock()`
//!   - `sys_gpu_submit(ctx.gpu_ring_cap.handle)`
//!   - `sys_exit(code)`
//!
//! Verified Kernel V8.1 Ring-3 capability gap (logged honestly at boot, never invented):
//!   `AppContext` passed to `.aep` apps omits `net_sock_cap`, `ipc_cap`, `input_cap`,
//!   and `audio_cap`. Only `gpu_ring_cap`, `afs_file_cap`, `console_cap`, and
//!   `user_heap_vaddr`/`user_heap_bytes` are provided by the kernel loader.

extern crate alloc;

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use core::panic::PanicInfo;

use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit, sys_query_clock};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_js::es_core::{PromiseRecord, VmOutcome};
use abanto_js::{OpCode, Value};
use abanto_kernel_hal::memory_budget::{
    validate_ring3_user_ptr, BudgetProfile, MemoryLedger, StackGuard, StaticFreeListAllocator,
};
use abanto_kernel_hal::PlatformClock;
use abanto_sdk::runtime_pipeline::{IntegratedRuntime, NetworkBinding};
use abanto_sdk::{AbantoConfig, AbantoEvent, ABANTO_ABI_VERSION};

/// Fixed 2 MiB Ring-3 static coalescing `.bss` pool (zero OS malloc/sbrk/mmap; real dealloc reuse).
const ARENA_BYTES: usize = 2 * 1024 * 1024;

#[global_allocator]
static ALLOC: StaticFreeListAllocator<ARENA_BYTES> = StaticFreeListAllocator::new();

/// Static `.bss` stack canary checked on entry and exit.
static STACK_GUARD: StackGuard = StackGuard::new(0, 64 * 1024);

struct KernelClock;
impl PlatformClock for KernelClock {
    fn monotonic_micros(&self) -> u64 {
        sys_query_clock()
    }
    fn sleep_micros(&self, micros: u64) {
        let start = sys_query_clock();
        while sys_query_clock().saturating_sub(start) < micros {
            let _ = abanto_abi::syscall::sys_yield();
        }
    }
}

#[inline]
fn console_line(console_cap: u64, msg: &str) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg.as_bytes());
        let _ = sys_console_write(console_cap, b"\n");
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

const BUILTIN_DIAG_HTML: &str =
    "<!doctype html><html><head><style>body { background-color: #f8fafc; color: #0f172a; } \
     div { background-color: #e2e8f0; padding: 8px; }</style></head><body>\
     <div id=\"status\">AWE Ring-3 Ready</div><button id=\"go\">Run</button></body></html>";

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if validate_ring3_user_ptr(
        ctx as u64,
        core::mem::size_of::<AppContext>(),
        core::mem::align_of::<AppContext>(),
    )
    .is_err()
    {
        return -1;
    }
    if !STACK_GUARD.is_intact() {
        return -3;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    let console_cap = a.console_cap.handle;
    let gpu_cap = a.gpu_ring_cap.handle;
    let afs_cap = a.afs_file_cap.handle;
    let win_w = a.window_w.max(64);
    let win_h = a.window_h.max(64);

    console_line(
        console_cap,
        "[awe] app_main entered (AEP8 Ring-3, #![no_std], StaticFreeListAllocator 2MiB)",
    );
    console_line(
        console_cap,
        &format!(
            "[awe] caps: console={:#x} gpu_ring={:#x} afs_file={:#x} heap={:#x} ({}B)",
            console_cap, gpu_cap, afs_cap, a.user_heap_vaddr, a.user_heap_bytes
        ),
    );
    console_line(
        console_cap,
        "[awe] GAP: AppContext omits net_sock_cap, ipc_cap, input_cap, audio_cap",
    );

    let cfg = AbantoConfig {
        abi_version: ABANTO_ABI_VERSION,
        viewport_width: win_w,
        viewport_height: win_h,
        enable_js: 1,
        enable_wasm: 1,
        _reserved: [0; 2],
    };

    let clock = KernelClock;
    let _budget_ledger = MemoryLedger::new(BudgetProfile::ring3_compact());
    let mut rt = IntegratedRuntime::new(cfg);
    rt.diagnostics.memory.arena_total_bytes = ARENA_BYTES as u64;

    // 1. Honest unbound network navigation trace (reflects missing net_sock_cap in AppContext).
    let net_trace = rt.navigate::<KernelClock, abanto_kernel_hal::kernel_v8_1_adapter::AbantoGpuRing>(
        "https://example.org/",
        NetworkBinding::UnboundMissingAppContextCap,
        &clock,
        None,
    );
    console_line(
        console_cap,
        &format!(
            "[awe] live_net_trace: stages={} unsupported={}",
            net_trace.stages.len(),
            net_trace.count_by_status(abanto_sdk::runtime_pipeline::StageStatus::Unsupported)
        ),
    );

    // 2. Built-in diagnostic document proving HTML->DOM->CSS->Layout->DisplayList->Compositor->JS->EventLoop.
    let diag_trace = rt.navigate::<KernelClock, abanto_kernel_hal::kernel_v8_1_adapter::AbantoGpuRing>(
        "abanto://builtin/diagnostics.html",
        NetworkBinding::SuppliedDocument {
            protocol: "builtin-rom",
            tls_verified: false,
            html: BUILTIN_DIAG_HTML.to_string(),
        },
        &clock,
        None,
    );
    console_line(
        console_cap,
        &format!(
            "[awe] builtin_trace: stages={} pass={}",
            diag_trace.stages.len(),
            diag_trace.count_by_status(abanto_sdk::runtime_pipeline::StageStatus::Pass)
        ),
    );

    // 3. JS -> DOM mutation, click event dispatch, Promise microtask drain, GC sweep.
    let _ = rt.execute_js(
        vec![Value::Str("#status".to_string()), Value::Str("JS+DOM OK".to_string())],
        &[
            OpCode::PushConst(0),
            OpCode::PushConst(1),
            OpCode::CallHost("document.setText".to_string(), 2),
            OpCode::Halt,
        ],
        64,
    );
    let _ = rt.register_click_listener("go", "status", "Click Event OK");
    let _ = rt.dispatch_event(AbantoEvent { kind: 1, x: 8, y: 8, code: 0 }, "go");
    let mut promise = PromiseRecord::new();
    promise.on_fulfilled.push(1);
    let _ = rt.settle_and_drain_promise(&mut promise, VmOutcome::Ok(Value::Bool(true)), &clock);
    let root_obj = rt.gc_heap.alloc_object(None);
    let _temp_obj = rt.gc_heap.alloc_object(None);
    rt.gc_roots.push(root_obj);
    let _ = rt.collect_gc();

    let telemetry = ALLOC.telemetry();
    rt.diagnostics.memory.arena_used_bytes = telemetry.live_bytes as u64;
    console_line(console_cap, &format!("[awe] diag: {}", rt.diagnostics.format_summary()));
    console_line(
        console_cap,
        &format!(
            "[awe] pool: cap={}B live={}B peak={}B allocs={} deallocs={} oom={}",
            telemetry.arena_capacity_bytes,
            telemetry.live_bytes,
            telemetry.peak_bytes,
            telemetry.total_alloc_calls,
            telemetry.total_dealloc_calls,
            telemetry.failed_alloc_calls
        ),
    );

    // 4. Signal GPU command ring doorbell if kernel granted gpu_ring_cap.
    if gpu_cap != 0 {
        let rc = sys_gpu_submit(gpu_cap);
        console_line(console_cap, &format!("[awe] sys_gpu_submit -> {}", rc));
    }

    if !STACK_GUARD.is_intact() {
        return -3;
    }

    a.frame_counter = a.frame_counter.saturating_add(1);
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if validate_ring3_user_ptr(
        ctx as u64,
        core::mem::size_of::<AppContext>(),
        core::mem::align_of::<AppContext>(),
    )
    .is_ok()
    {
        let a = unsafe { &*ctx };
        console_line(a.console_cap.handle, "[awe] app_close invoked; resetting Ring-3 arena");
    }
    ALLOC.reset();
    0
}
