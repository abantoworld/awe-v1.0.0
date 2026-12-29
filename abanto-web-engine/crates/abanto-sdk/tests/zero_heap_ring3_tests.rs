//! Automated Integration Tests for Ring-3 Execution & Zero-System-Heap / Bounded-Memory Architecture
//!
//! Validates:
//! - StaticFreeListAllocator reuse, coalescing, >16B alignment, OOM rejection, and zero leak
//! - FixedVec & FixedArenaPool zero-heap bounded collections
//! - 10-subsystem MemoryLedger accounting and quota rejection
//! - Ring-3 canonical user pointer bounds, W^X segment check, and StackGuard canary
//! - Crate-level memory/depth limits across HTML, JS GC (tricolor incremental), JS VM, WASM, Media, Layout, Render, Net, Runtime

use core::alloc::{GlobalAlloc, Layout};

use abanto_css::{try_parse_stylesheet, MAX_CSS_RULES};
use abanto_html::{parse_html_with_limits, HtmlParseLimits};
use abanto_js::es2023_runtime::{AsyncMicrotaskQueue, CallStackGuard, TryCatchStack};
use abanto_js::es_core::{GcHeap, GcPhase, PromiseRecord, VmOutcome};
use abanto_js::{OpCode, Value, Vm};
use abanto_kernel_hal::memory_budget::{
    validate_ring3_user_ptr, verify_wx_flags, BudgetError, BudgetProfile, FixedArenaPool,
    FixedVec, MemoryLedger, StackGuard, StaticFreeListAllocator, SubsystemId,
};
use abanto_kernel_hal::{DirtyRect, FramebufferDevice, HalError, PlatformClock};
use abanto_layout::try_layout_document;
use abanto_media::decode_bmp_24;
use abanto_net::{CookieJar, MAX_COOKIES};
use abanto_render::{try_build_display_list, SoftwareCompositor};
use abanto_runtime::{EventLoop, OriginStorage, MAX_STORAGE_KEYS_PER_ORIGIN, MAX_TIMERS};
use abanto_sdk::runtime_pipeline::{IntegratedRuntime, NetworkBinding};
use abanto_sdk::{AbantoConfig, ABANTO_ABI_VERSION};
use abanto_wasm::{WasmInstance, MAX_WASM_PAGES};

struct DummyClock(u64);
impl PlatformClock for DummyClock {
    fn monotonic_micros(&self) -> u64 {
        self.0
    }
    fn sleep_micros(&self, _micros: u64) {}
}

struct DummyFb;
impl FramebufferDevice for DummyFb {
    fn dimensions(&self) -> (u32, u32) {
        (64, 64)
    }
    fn stride_pixels(&self) -> u32 {
        64
    }
    fn present_argb8888(&mut self, _pixels: &[u32], _dirty: &[DirtyRect]) -> Result<(), HalError> {
        Ok(())
    }
}

#[test]
fn static_free_list_allocator_coalesces_aligns_and_recovers_from_oom() {
    static ARENA: StaticFreeListAllocator<8192> = StaticFreeListAllocator::new();
    ARENA.reset();

    let l_a = Layout::from_size_align(2048, 8).unwrap();
    let l_b = Layout::from_size_align(2048, 16).unwrap();
    let l_c = Layout::from_size_align(2048, 64).unwrap();

    let pa = unsafe { ARENA.alloc(l_a) };
    let pb = unsafe { ARENA.alloc(l_b) };
    let pc = unsafe { ARENA.alloc(l_c) };
    assert!(!pa.is_null());
    assert!(!pb.is_null());
    assert!(!pc.is_null());
    assert_eq!((pc as usize) % 64, 0, "high-alignment block must honor 64B align");

    // Arena now near capacity: 4096B contiguous request must fail gracefully with null_mut()
    let l_huge = Layout::from_size_align(4096, 16).unwrap();
    let oom = unsafe { ARENA.alloc(l_huge) };
    assert!(oom.is_null());
    assert!(ARENA.telemetry().failed_alloc_calls >= 1);

    // Free pa & pb -> adjacent blocks coalesce so 3900B contiguous alloc succeeds!
    unsafe {
        ARENA.dealloc(pa, l_a);
        ARENA.dealloc(pb, l_b);
    }
    let l_merged = Layout::from_size_align(3900, 16).unwrap();
    let pm = unsafe { ARENA.alloc(l_merged) };
    assert!(!pm.is_null(), "coalesced free blocks must satisfy 3900B allocation");

    unsafe {
        ARENA.dealloc(pm, l_merged);
        ARENA.dealloc(pc, l_c);
    }
    let tel = ARENA.telemetry();
    assert_eq!(tel.live_bytes, 0, "all deallocated blocks must return live_bytes to zero");
    assert!(tel.peak_bytes >= 6144);
    assert_eq!(tel.total_alloc_calls, 4);
    assert_eq!(tel.total_dealloc_calls, 4);
}

#[test]
fn fixed_collections_and_ten_subsystem_budgets_work_independently() {
    let mut vec: FixedVec<u16, 4> = FixedVec::new();
    for i in 0..4 {
        assert!(vec.push(i).is_ok());
    }
    assert_eq!(vec.push(99), Err(BudgetError::CapacityExceeded));

    let mut pool: FixedArenaPool<u32, 2> = FixedArenaPool::new();
    let s0 = pool.alloc(11).unwrap();
    let _s1 = pool.alloc(22).unwrap();
    assert!(pool.alloc(33).is_err());
    assert_eq!(pool.free(s0), Some(11));
    assert!(pool.alloc(44).is_ok());

    let mut ledger = MemoryLedger::new(BudgetProfile::ring3_compact());
    for sub in SubsystemId::all() {
        assert!(ledger.try_alloc(sub, 1024, 1).is_ok());
    }
    assert_eq!(ledger.total_live_bytes(), 10 * 1024);

    // Exhausting HtmlParser must not block JsVm
    let html_cap = ledger.get(SubsystemId::HtmlParser).budget_bytes;
    let err = ledger.try_alloc(SubsystemId::HtmlParser, html_cap, 1);
    assert!(matches!(
        err,
        Err(BudgetError::QuotaExceeded {
            subsystem: SubsystemId::HtmlParser,
            ..
        })
    ));
    assert!(ledger.try_alloc(SubsystemId::JsVm, 4096, 4).is_ok());
    assert_eq!(ledger.total_oom_rejections(), 1);
}

#[test]
fn ring3_pointer_wx_and_stack_canary_guards_reject_violations() {
    assert!(validate_ring3_user_ptr(0, 16, 8).is_err());
    assert!(validate_ring3_user_ptr(0xFFFF_8000_0000_0000, 16, 8).is_err());
    assert!(validate_ring3_user_ptr(0x0000_7FFF_FFFF_FFF8, 32, 8).is_err());
    assert!(validate_ring3_user_ptr(0x0000_0000_0300_0002, 16, 8).is_err());
    assert!(validate_ring3_user_ptr(0x0000_0000_0300_1000, 64, 8).is_ok());

    assert!(verify_wx_flags(true, false, true));
    assert!(verify_wx_flags(true, true, false));
    assert!(!verify_wx_flags(true, true, true));

    let guard = StackGuard::new(0x0000_007A_0000_0000, 65536);
    assert!(guard.is_intact());
    assert_eq!(guard.check_depth_bytes(0x0000_007A_0000_C000).unwrap(), 16384);
    assert!(guard.check_depth_bytes(0x0000_0079_FFFF_FF00).is_err());
}

#[test]
fn incremental_tricolor_js_gc_and_vm_quotas_enforce_bounds() {
    let mut heap = GcHeap::with_capacity_limit(4);
    let root_proto = heap.try_alloc_object(None).unwrap();
    let root_child = heap.try_alloc_object(Some(root_proto)).unwrap();
    let _dead_a = heap.try_alloc_object(None).unwrap();
    let _dead_b = heap.try_alloc_object(None).unwrap();
    assert!(heap.try_alloc_object(None).is_err(), "5th object must hit JS GC quota");

    heap.start_incremental_gc(&[root_child]);
    assert_eq!(heap.gc_phase(), GcPhase::Marking);

    let mut steps = 0usize;
    let mut reclaimed = 0usize;
    loop {
        let (done, r) = heap.step_incremental_gc(1);
        reclaimed += r;
        steps += 1;
        if done || steps > 64 {
            break;
        }
    }
    assert_eq!(heap.gc_phase(), GcPhase::Idle);
    assert!(steps > 2, "incremental GC must span multiple bounded ticks");
    assert_eq!(reclaimed, 2, "both unreachable objects must be reclaimed");
    assert_eq!(heap.live_count(), 2);

    // VM stack depth, array length, step limit, try/catch depth, and call recursion bounds
    let mut vm_stack = Vm::new(vec![Value::Number(1.0)], 2);
    vm_stack.max_stack_depth = 3;
    let err_stack = vm_stack.run(&[
        OpCode::PushConst(0),
        OpCode::PushConst(0),
        OpCode::PushConst(0),
        OpCode::PushConst(0),
        OpCode::Halt,
    ]);
    assert_eq!(err_stack, Err("JS stack depth limit exceeded"));

    let mut vm_arr = Vm::new(vec![], 1);
    vm_arr.max_array_len = 2;
    assert_eq!(vm_arr.run(&[OpCode::BuildArray(5), OpCode::Halt]), Err("JS array length limit exceeded"));

    let mut call_guard = CallStackGuard::new(3);
    assert!(call_guard.enter().is_ok());
    assert!(call_guard.enter().is_ok());
    assert!(call_guard.enter().is_ok());
    assert_eq!(call_guard.enter(), Err("JS max recursion depth exceeded"));

    let mut tc = TryCatchStack::new();
    for _ in 0..128 {
        assert!(tc.try_enter_try(10, None).is_ok());
    }
    assert_eq!(tc.try_enter_try(10, None), Err("JS try/catch depth limit exceeded"));

    let mut mq = AsyncMicrotaskQueue::new(32);
    let mut prom = PromiseRecord::new();
    for i in 0..10 {
        prom.on_fulfilled.push(i);
    }
    assert_eq!(mq.settle_promise(&mut prom, VmOutcome::Ok(Value::Bool(true))), 10);
}

#[test]
fn parser_layout_render_media_wasm_net_and_runtime_enforce_limits() {
    // 1. HTML deep nesting & token limits
    let deep_html = "<div>".repeat(40) + "x" + &"</div>".repeat(40);
    let err = parse_html_with_limits(
        &deep_html,
        HtmlParseLimits {
            max_nodes: 256,
            max_depth: 12,
            max_tokens: 512,
            max_text_bytes: 4096,
        },
    );
    assert!(err.is_err());

    let bounded_doc = abanto_html::parse_html(&deep_html);
    assert!(bounded_doc.nodes.len() > 1);

    // 2. CSS rule limit
    let many_rules = "p { color: red; }\n".repeat(12);
    assert!(try_parse_stylesheet(&many_rules, 8).is_err());
    assert!(try_parse_stylesheet(&many_rules, MAX_CSS_RULES).is_ok());

    // 3. Layout depth limit
    let doc10 = abanto_html::parse_html(&("<div>".repeat(10) + "hi" + &"</div>".repeat(10)));
    let styles10 = abanto_css::compute_styles(&doc10, "");
    assert!(try_layout_document(&doc10, &styles10, 800.0, 4, 1024).is_err());
    let layout_ok = try_layout_document(&doc10, &styles10, 800.0, 64, 1024).unwrap();
    assert!(try_build_display_list(&layout_ok, 1).is_err());

    // 4. Compositor overflow protection
    assert!(SoftwareCompositor::try_new(100_000, 100_000).is_err());
    assert!(SoftwareCompositor::try_new(64, 64).is_ok());

    // 5. BMP integer overflow / huge dimensions protection
    let mut bad_bmp = vec![0u8; 54];
    bad_bmp[0..2].copy_from_slice(b"BM");
    bad_bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bad_bmp[18..22].copy_from_slice(&65_536i32.to_le_bytes());
    bad_bmp[22..26].copy_from_slice(&65_536i32.to_le_bytes());
    bad_bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    assert!(decode_bmp_24(&bad_bmp).is_err());

    // 6. WASM memory page budget
    assert!(WasmInstance::try_new(MAX_WASM_PAGES + 1).is_err());
    assert!(WasmInstance::try_new(2).is_ok());

    // 7. CookieJar & OriginStorage & EventLoop timer quotas
    let mut jar = CookieJar::new();
    for i in 0..MAX_COOKIES {
        assert!(jar.try_set_from_header("a.test", &format!("k{}=v", i)).is_ok());
    }
    assert!(jar.try_set_from_header("a.test", "overflow=1").is_err());

    let mut storage = OriginStorage::new();
    for i in 0..MAX_STORAGE_KEYS_PER_ORIGIN {
        assert!(storage.try_set_item("https://a.test", &format!("k{}", i), "v").is_ok());
    }
    assert!(storage.try_set_item("https://a.test", "overflow", "v").is_err());

    let clk = DummyClock(10);
    let mut ev = EventLoop::new();
    for i in 0..MAX_TIMERS {
        assert!(ev.try_set_timeout(&clk, i as u64, 5).is_ok());
    }
    assert!(ev.try_set_timeout(&clk, 9999, 5).is_err());

    // 8. IntegratedRuntime accounts subsystem ledger & incremental GC step
    let cfg = AbantoConfig {
        abi_version: ABANTO_ABI_VERSION,
        viewport_width: 64,
        viewport_height: 64,
        enable_js: 1,
        enable_wasm: 1,
        _reserved: [0; 2],
    };
    let mut rt = IntegratedRuntime::new(cfg);
    let _ = rt.navigate::<DummyClock, DummyFb>(
        "https://local.test/bounded",
        NetworkBinding::SuppliedDocument {
            protocol: "fixture",
            tls_verified: true,
            html: "<style>div { color: #111111; }</style><div>Bounded</div>".to_string(),
        },
        &clk,
        None,
    );
    assert!(rt.memory_ledger.total_live_bytes() > 0);
    let root = rt.gc_heap.alloc_object(None);
    let _garbage = rt.gc_heap.alloc_object(None);
    rt.gc_roots.push(root);
    let mut done = false;
    for _ in 0..32 {
        let (d, _) = rt.collect_gc_step(1);
        if d {
            done = true;
            break;
        }
    }
    assert!(done);
    assert_eq!(rt.gc_heap.live_count(), 1);
}
