#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
//! ABANTO Browser — Thin Sandboxed Ring-3 UI Client (`abanto-browser.aep`, `AEP8`).
//!
//! Strictly `#![no_std]` zero-OS-heap Ring-3 client targeting Kernel ABI v8.3:
//!   - Reads live `AppContextV2Tail` at offset `512` (`net_sock_cap`, `ipc_cap`, `input_cap`, `audio_cap`)
//!   - Resolves `"abanto.web_engine"` dynamically via `SyscallNumber::LookupService = 38`
//!     (`ServiceLookupResult`, `rc >= 1`, `service_id >= ADM_DYNAMIC_ID_BASE = 256`) instead of hardcoded IDs
//!   - Delegates HTML/CSS/JS/Wasm/TLS parsing to `awe.adm` over the resolved `IpcEndpoint`
//!   - Shares a page-aligned ARGB8888 surface via `GrantCreate (27)` + `asutra_gpu.adm (217)`
//!   - Emits full `AsutraCommandRing` frame (`ClearScanout`, `DrawSpatialPanel`, `DrawText`, `PresentFlip`) + `sys_gpu_submit` into `gpu_ring_cap`
//!   - Connects live `AudioSink` to `AsutraAudioRing` (`0x0038_0000_0000`) & `AudioSubmit (37)`

extern crate alloc;

use alloc::format;
use core::panic::PanicInfo;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_kernel_hal::abi_v8_3_live::{
    granted_mask_from_negotiated, read_app_context_v2_tail_from_ctx_ptr, sys_grant_revoke_v83,
    sys_lookup_service, AbantoAudioRingSink, AbantoAweFramebuffer, AbantoIpcSurface,
    ServiceLookupResult, ADM_DYNAMIC_ID_BASE, ADM_ID_ASUTRA_GPU, AUDIO_RING_VA, AWE_SERVICE_NAME,
    SYS_LOOKUP_SERVICE,
};
use abanto_kernel_hal::abi_v8_3_readiness::{
    validate_input_event_read, AbiTier, OptionalCapStatus, AEP_CONTEXT_V2_TAIL_OFFSET,
    ASUTRA_INPUT_RING_CAPACITY, ASUTRA_INPUT_RING_MAGIC,
};
use abanto_kernel_hal::memory_budget::{
    validate_ring3_user_ptr, StackGuard, StaticFreeListAllocator,
};
use abanto_kernel_hal::{AudioSink, DirtyRect, FramebufferDevice};
use abanto_sdk::awe_client::{send_and_recv_awe_ipc, AweIpcRequest, AweIpcResponse};

/// Compact 256 KiB Ring-3 static `.bss` pool (thin UI client; engine executes in `awe.adm`).
const ARENA_BYTES: usize = 256 * 1024;
/// `320 * 200 * 4 = 256,000` bytes (`63` 4K pages <= `GRANT_MAX_PAGES_4K = 64`), page-aligned.
const UI_FB_W: usize = 320;
const UI_FB_H: usize = 200;
const SHARED_FB_PIXELS: usize = 64 * 1024; // exact 64 * 4096 = 262,144 bytes
const DEFAULT_HOME_URL: &str = "https://example.org/";

#[global_allocator]
static ALLOC: StaticFreeListAllocator<ARENA_BYTES> = StaticFreeListAllocator::new();

/// Static `.bss` stack canary checked on entry and exit.
static STACK_GUARD: StackGuard = StackGuard::new(0, 64 * 1024);

#[repr(C, align(4096))]
struct SharedUiFramebuffer([u32; SHARED_FB_PIXELS]);

static mut SHARED_FB: SharedUiFramebuffer = SharedUiFramebuffer([0xFF0F_172A; SHARED_FB_PIXELS]);
static mut CLIENT_SESSION_ID: u32 = 0;
static mut CLIENT_DOMAIN_ID: u32 = 1;
static mut CLIENT_SERVICE_ID: u16 = 0;
static mut CLIENT_FB_GRANT_ID: u64 = 0;
static mut CLIENT_IPC_CAP: OptionalCapStatus = OptionalCapStatus::Missing;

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

fn draw_thin_ui_chrome(pixels: &mut [u32], w: usize, h: usize) {
    let bg = 0xFF0F_172Au32;
    let bar = 0xFF1E_293Bu32;
    let accent = 0xFF38_BDF8u32;
    for y in 0..h {
        let row = y * w;
        let color = if y < 32 {
            bar
        } else if y == 32 || y == 33 {
            accent
        } else {
            bg
        };
        for x in 0..w {
            pixels[row + x] = color;
        }
    }
}

/// Emits the complete `AsutraCommandRing` UI sequence (`clear_scanout`, `draw_spatial_panel`
/// for the browser window container & URL address bar, `draw_text` for title/URL/status/content,
/// and `present_flip`) into `gpu_ring_cap.base_vaddr`, then submits via `sys_gpu_submit` (Syscall 3).
fn emit_asutra_ring_ui(
    gpu_ring_vaddr: u64,
    gpu_cap: u64,
    canvas_w: u32,
    canvas_h: u32,
    service_id: u16,
    slot_id: u16,
    url: &str,
    status_line: &str,
    fence_value: u64,
) -> (u32, i64) {
    if gpu_cap == 0
        || validate_ring3_user_ptr(
            gpu_ring_vaddr,
            core::mem::size_of::<AsutraCommandRing>(),
            core::mem::align_of::<AsutraCommandRing>(),
        )
        .is_err()
    {
        return (0, -22);
    }

    let ring = unsafe { &*(gpu_ring_vaddr as *const AsutraCommandRing) };
    if ring.magic != AsutraCommandRing::RING_MAGIC {
        return (0, -22);
    }

    let panel_w = canvas_w.max(240);
    let panel_h = canvas_h.max(160);
    let url_bar_w = panel_w.saturating_sub(16).max(120);
    let title = format!("ABANTO Browser | svc={} slot={}", service_id, slot_id);

    let mut pushed = 0u32;
    let cmds = [
        AsutraGpuCommand::clear_scanout(0xFF0B_1220),
        // Browser window container backdrop
        AsutraGpuCommand::draw_spatial_panel(
            0,
            0,
            panel_w,
            panel_h,
            0xFF0F_172A,
            0xFF1E_293B,
            0,
            10,
            245,
        ),
        // URL address bar panel
        AsutraGpuCommand::draw_spatial_panel(
            8,
            28,
            url_bar_w,
            26,
            0xFF1E_293B,
            0xFF38_BDF8,
            0,
            6,
            255,
        ),
        AsutraGpuCommand::draw_text(12, 8, 0xFFF8_FAFC, 1, title.as_bytes()),
        AsutraGpuCommand::draw_text(16, 35, 0xFF38_BDF8, 1, url.as_bytes()),
        AsutraGpuCommand::draw_text(14, 68, 0xFF94_A3B8, 1, status_line.as_bytes()),
        AsutraGpuCommand::draw_text(
            14,
            92,
            0xFFCB_D5E1,
            1,
            b"Example Domain | ABANTO Web Engine v1.0",
        ),
        AsutraGpuCommand::present_flip(fence_value),
    ];

    for cmd in &cmds {
        if ring.try_push(cmd).is_ok() {
            pushed += 1;
        }
    }

    let rc = sys_gpu_submit(gpu_cap);
    (pushed, rc)
}

fn ipc_send_awe_req(
    ipc: &AbantoIpcSurface,
    req: &AweIpcRequest,
    out_resp: &mut AweIpcResponse,
) -> (bool, i64) {
    let ex = send_and_recv_awe_ipc(ipc, req, out_resp);
    (ex.reply_received && out_resp.status >= 0, ex.recv_rc)
}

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

    let (prefix, tail, neg) = match unsafe { read_app_context_v2_tail_from_ctx_ptr(ctx as u64) } {
        Ok(v) => v,
        Err(err) => {
            let fallback_prefix = unsafe { &*ctx };
            console_line(
                fallback_prefix.console_cap.handle,
                &format!(
                    "[browser.aep] AppContextV2Tail error at offset {}: {:?}",
                    AEP_CONTEXT_V2_TAIL_OFFSET, err
                ),
            );
            return -2;
        }
    };

    let console_cap = prefix.console_cap.handle;
    let gpu_cap = prefix.gpu_ring_cap.handle;
    let gpu_ring_vaddr = prefix.gpu_ring_cap.base_vaddr;
    let win_w = prefix.window_w.max(64).min(UI_FB_W as u32);
    let win_h = prefix.window_h.max(64).min(UI_FB_H as u32);
    let domain_id = neg.domain_id.max(1) as u32;
    let granted_mask = granted_mask_from_negotiated(&neg);

    // Dynamic Service Registry resolution via `SyscallNumber::LookupService = 38`.
    let mut service_lookup = ServiceLookupResult::EMPTY;
    let lookup_rc = sys_lookup_service(AWE_SERVICE_NAME, &mut service_lookup);
    let (resolved_ipc_cap, resolved_service_id, resolved_slot_id, resolved_dynamically) =
        if lookup_rc >= 1 && service_lookup.is_valid() {
            (
                OptionalCapStatus::Granted(service_lookup.ipc_cap),
                service_lookup.service_id,
                service_lookup.slot_id,
                true,
            )
        } else {
            (
                neg.ipc_cap,
                service_lookup.service_id,
                service_lookup.slot_id,
                false,
            )
        };

    unsafe {
        CLIENT_DOMAIN_ID = domain_id;
        CLIENT_SERVICE_ID = resolved_service_id;
        CLIENT_IPC_CAP = resolved_ipc_cap;
    }

    console_line(
        console_cap,
        &format!(
            "[browser.aep] thin UI client started (tier={:?} dom={} tail_ver={} dyn_svcs={} flags={:#x} mask={:#x})",
            neg.tier,
            domain_id,
            tail.version,
            tail.dynamic_service_count,
            tail.flags,
            granted_mask,
        ),
    );
    console_line(
        console_cap,
        &format!(
            "[browser.aep] lookup_sys={} service={} lookup_rc={} service_id={} slot_id={} ipc_cap.kind={} ok={} base={}",
            SYS_LOOKUP_SERVICE,
            AWE_SERVICE_NAME,
            lookup_rc,
            resolved_service_id,
            resolved_slot_id,
            service_lookup.ipc_cap.kind,
            resolved_dynamically,
            ADM_DYNAMIC_ID_BASE
        ),
    );
    console_line(
        console_cap,
        &format!(
            "[browser.aep] v8.3 caps: net={} ipc={} input={} audio={} gpu_ring={:#x} gpu_va={:#x}",
            neg.net_sock_cap.is_granted(),
            resolved_ipc_cap.is_granted(),
            neg.input_cap.is_granted(),
            neg.audio_cap.is_granted(),
            gpu_cap,
            gpu_ring_vaddr
        ),
    );

    // 1. Bind shared 4K-page-aligned ARGB8888 framebuffer surface (<= 64 4K pages via GrantCreate 27).
    let fb_all = unsafe { &mut (*core::ptr::addr_of_mut!(SHARED_FB)).0 };
    let active_pixels = (win_w as usize) * (win_h as usize);
    draw_thin_ui_chrome(&mut fb_all[..active_pixels], win_w as usize, win_h as usize);
    let aligned_bytes = ((active_pixels * 4) + 4095) & !4095;
    let grant_pixels = (aligned_bytes / 4).min(SHARED_FB_PIXELS);
    let mut fb = AbantoAweFramebuffer::from_static_surface(
        &mut fb_all[..grant_pixels],
        win_w,
        win_h,
        gpu_cap,
        resolved_ipc_cap,
    );
    unsafe {
        CLIENT_FB_GRANT_ID = fb.grant_id;
    }
    console_line(
        console_cap,
        &format!(
            "[browser.aep] fb_surface bound: grant_rc={} grant_id={} {}x{} ({}B)",
            fb.grant_rc, fb.grant_id, win_w, win_h, aligned_bytes
        ),
    );

    // 2. Connect over resolved IpcEndpoint to `"abanto.web_engine"` and drive session.
    let ipc = AbantoIpcSurface::from_cap(resolved_ipc_cap);
    let mut resp = AweIpcResponse::zeroed();
    let mut last_recv_rc: i64 = 0;
    let mut got_ipc_reply = false;
    if resolved_ipc_cap.is_granted() {
        let create_req = AweIpcRequest::create_session(domain_id, win_w, win_h);
        let (ok, rc0) = ipc_send_awe_req(&ipc, &create_req, &mut resp);
        last_recv_rc = rc0;
        if ok {
            got_ipc_reply = true;
            unsafe {
                CLIENT_SESSION_ID = resp.session_id;
            }
            let bind_req = AweIpcRequest::bind_framebuffer(
                domain_id,
                resp.session_id,
                fb.grant_id,
                win_w,
                win_h,
            );
            let (_, rc1) = ipc_send_awe_req(&ipc, &bind_req, &mut resp);
            last_recv_rc = rc1;

            if let Ok(nav_req) = AweIpcRequest::navigate(domain_id, resp.session_id, DEFAULT_HOME_URL) {
                let (nav_ok, rc2) = ipc_send_awe_req(&ipc, &nav_req, &mut resp);
                got_ipc_reply = nav_ok;
                last_recv_rc = rc2;
            }
        }
        console_line(
            console_cap,
            &format!(
                "[browser.aep] ipc->{}({}) reply={} recv_rc={} session={} grant={} http={} tls={} frames={}",
                AWE_SERVICE_NAME,
                resolved_service_id,
                got_ipc_reply,
                last_recv_rc,
                resp.session_id,
                fb.grant_id,
                resp.http_status,
                resp.tls_verified,
                resp.rendered_frames
            ),
        );
    } else if matches!(neg.tier, AbiTier::LegacyV82) {
        console_line(
            console_cap,
            "[browser.aep] legacy v8.2 context: service lookup & ipc_cap unavailable; UI chrome rendered locally",
        );
    }

    // 3. Validate RO+NX input ring boundary if input_cap was granted.
    if neg.input_cap.is_granted() {
        let ro_ok = validate_input_event_read(
            &neg.input_cap,
            ASUTRA_INPUT_RING_MAGIC,
            ASUTRA_INPUT_RING_CAPACITY,
            0,
            0,
            0,
            0,
            false,
        )
        .is_ok();
        console_line(console_cap, &format!("[browser.aep] input_cap RO+NX guard={}", ro_ok));
    }

    // 4. Connect live AudioSink to AsutraAudioRing (0x0038_0000_0000) & AudioSubmit (37).
    let mut audio = AbantoAudioRingSink::from_cap(neg.audio_cap);
    if neg.audio_cap.is_granted() {
        let sr = audio.sample_rate_hz();
        let _ = audio.drain();
        console_line(
            console_cap,
            &format!(
                "[browser.aep] audio_cap bound: AsutraAudioRing@{:#x} rate={}Hz",
                AUDIO_RING_VA, sr
            ),
        );
    }

    // 5. Emit AsutraCommandRing draw commands + present shared framebuffer surface to asutra_gpu.adm (217).
    let ring_status = if got_ipc_reply {
        format!("HTTP {} | frames={}", resp.http_status, resp.rendered_frames)
    } else {
        format!("ABI v8.3 ready | ipc_rc={}", last_recv_rc)
    };
    let ring_w = prefix.window_w.max(win_w);
    let ring_h = prefix.window_h.max(win_h);
    let fence_value = (prefix.frame_counter as u64).saturating_add(1);
    let (ring_cmds_pushed, ring_submit_rc) = emit_asutra_ring_ui(
        gpu_ring_vaddr,
        gpu_cap,
        ring_w,
        ring_h,
        resolved_service_id,
        resolved_slot_id,
        DEFAULT_HOME_URL,
        &ring_status,
        fence_value,
    );
    let dirty = [DirtyRect {
        x: 0,
        y: 0,
        width: win_w,
        height: win_h,
    }];
    let present_pixels = unsafe { &(*core::ptr::addr_of!(SHARED_FB)).0[..((win_w * win_h) as usize)] };
    let _ = fb.present_argb8888(present_pixels, &dirty);

    let tel = ALLOC.telemetry();
    console_line(
        console_cap,
        &format!(
            "[browser.aep] presented {}x{} via gpu({}) ring_cmds={} ring_rc={} grant={} pool={}B/{}B",
            win_w,
            win_h,
            ADM_ID_ASUTRA_GPU,
            ring_cmds_pushed,
            ring_submit_rc,
            fb.grant_id,
            tel.live_bytes,
            tel.arena_capacity_bytes
        ),
    );

    if !STACK_GUARD.is_intact() {
        return -3;
    }

    let a = unsafe { &mut *ctx };
    a.frame_counter = a.frame_counter.saturating_add(1);
    0
}

#[no_mangle]
pub extern "C" fn app_dispatch_event(event_kind: u32, x: i32, y: i32, code: u32) -> i32 {
    let cap = unsafe { CLIENT_IPC_CAP };
    if !cap.is_granted() {
        return -1;
    }
    let ipc = AbantoIpcSurface::from_cap(cap);
    let req = unsafe {
        AweIpcRequest::dispatch_input(CLIENT_DOMAIN_ID, CLIENT_SESSION_ID, event_kind, x, y, code)
    };
    let mut resp = AweIpcResponse::zeroed();
    let (ok, _) = ipc_send_awe_req(&ipc, &req, &mut resp);
    if ok {
        0
    } else {
        -2
    }
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    let cap = unsafe { CLIENT_IPC_CAP };
    if cap.is_granted() {
        let ipc = AbantoIpcSurface::from_cap(cap);
        let req = unsafe { AweIpcRequest::destroy_session(CLIENT_DOMAIN_ID, CLIENT_SESSION_ID) };
        let mut resp = AweIpcResponse::zeroed();
        let _ = ipc_send_awe_req(&ipc, &req, &mut resp);
    }
    let grant_id = unsafe { CLIENT_FB_GRANT_ID };
    if grant_id != 0 {
        let _ = sys_grant_revoke_v83(grant_id);
        unsafe {
            CLIENT_FB_GRANT_ID = 0;
        }
    }
    if validate_ring3_user_ptr(
        ctx as u64,
        core::mem::size_of::<AppContext>(),
        core::mem::align_of::<AppContext>(),
    )
    .is_ok()
    {
        let a = unsafe { &*ctx };
        console_line(
            a.console_cap.handle,
            "[browser.aep] app_close; IPC session & grant released, arena reset.",
        );
    }
    ALLOC.reset();
    0
}
