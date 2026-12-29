#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
//! ABANTO Browser — Thin Sandboxed Ring-3 UI Client (`abanto-browser.aep`, `AEP8`).
//!
//! Strictly `#![no_std]` zero-OS-heap Ring-3 client targeting Kernel ABI v8.3:
//!   - Reads live `AppContextV2Tail` (`net_sock_cap`, `ipc_cap`, `input_cap`, `audio_cap`)
//!   - Resolves `"abanto.web_engine"` dynamically via `SyscallNumber::LookupService = 38`
//!     (`ServiceLookupResult`, `module_id >= ADM_DYNAMIC_ID_BASE = 256`) instead of hardcoded IDs
//!   - Delegates HTML/CSS/JS/Wasm/TLS parsing to `awe.adm` over the resolved `IpcEndpoint`
//!   - Shares a page-aligned ARGB8888 surface via `GrantCreate (27)` + `asutra_gpu.adm (217)`
//!   - Connects live `AudioSink` to `AsutraAudioRing` (`0x0038_0000_0000`) & `AudioSubmit (37)`

extern crate alloc;

use alloc::format;
use core::panic::PanicInfo;

use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_kernel_hal::abi_v8_3_live::{
    granted_mask_from_negotiated, read_app_context_v2_tail_from_ctx_ptr, sys_grant_revoke_v83,
    sys_lookup_service, AbantoAudioRingSink, AbantoAweFramebuffer, AbantoIpcSurface,
    ServiceLookupResult, ADM_DYNAMIC_ID_BASE, ADM_ID_ASUTRA_GPU, AUDIO_RING_VA, AWE_SERVICE_NAME,
    SYS_LOOKUP_SERVICE,
};
use abanto_kernel_hal::abi_v8_3_readiness::{
    validate_input_event_read, AbiTier, OptionalCapStatus, ASUTRA_INPUT_RING_CAPACITY,
    ASUTRA_INPUT_RING_MAGIC,
};
use abanto_kernel_hal::memory_budget::{
    validate_ring3_user_ptr, StackGuard, StaticFreeListAllocator,
};
use abanto_kernel_hal::{AudioSink, DirtyRect, FramebufferDevice};
use abanto_sdk::awe_client::{AweIpcRequest, AweIpcResponse};

/// Compact 256 KiB Ring-3 static `.bss` pool (thin UI client; engine executes in `awe.adm`).
const ARENA_BYTES: usize = 256 * 1024;
const UI_FB_W: usize = 640;
const UI_FB_H: usize = 360;
const DEFAULT_HOME_URL: &str = "https://example.org/";

#[global_allocator]
static ALLOC: StaticFreeListAllocator<ARENA_BYTES> = StaticFreeListAllocator::new();

/// Static `.bss` stack canary checked on entry and exit.
static STACK_GUARD: StackGuard = StackGuard::new(0, 64 * 1024);

#[repr(C, align(4096))]
struct SharedUiFramebuffer([u32; UI_FB_W * UI_FB_H]);

static mut SHARED_FB: SharedUiFramebuffer = SharedUiFramebuffer([0xFF0F_172A; UI_FB_W * UI_FB_H]);
static mut CLIENT_SESSION_ID: u32 = 0;
static mut CLIENT_DOMAIN_ID: u32 = 1;
static mut CLIENT_SERVICE_MODULE_ID: u16 = 0;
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

fn ipc_send_awe_req(
    ipc: &AbantoIpcSurface,
    req: &AweIpcRequest,
    out_resp: &mut AweIpcResponse,
) -> bool {
    if ipc.send_frame(req.as_ipc_bytes()).is_err() {
        return false;
    }
    let mut rx_buf = [0u8; 256];
    if let Ok(n) = ipc.try_recv_into(&mut rx_buf) {
        if let Some(parsed) = AweIpcResponse::from_ipc_bytes(&rx_buf[..n]) {
            *out_resp = parsed;
            return parsed.status >= 0;
        }
    }
    false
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
        Err(_) => return -2,
    };

    let console_cap = prefix.console_cap.handle;
    let gpu_cap = prefix.gpu_ring_cap.handle;
    let win_w = prefix.window_w.max(64).min(UI_FB_W as u32);
    let win_h = prefix.window_h.max(64).min(UI_FB_H as u32);
    let domain_id = neg.domain_id.max(1) as u32;
    let granted_mask = granted_mask_from_negotiated(&neg);

    // Dynamic Service Registry resolution via `SyscallNumber::LookupService = 38`.
    let mut service_lookup = ServiceLookupResult::EMPTY;
    let lookup_rc = sys_lookup_service(AWE_SERVICE_NAME, &mut service_lookup);
    let (resolved_ipc_cap, resolved_module_id, resolved_dynamically) =
        if lookup_rc >= 0 && service_lookup.is_valid() {
            (OptionalCapStatus::Granted(service_lookup.ipc_cap), service_lookup.module_id, true)
        } else {
            (neg.ipc_cap, 0u16, false)
        };

    unsafe {
        CLIENT_DOMAIN_ID = domain_id;
        CLIENT_SERVICE_MODULE_ID = resolved_module_id;
        CLIENT_IPC_CAP = resolved_ipc_cap;
    }

    console_line(
        console_cap,
        &format!(
            "[browser.aep] thin UI client started (tier={:?} dom={} gen={} mask={:#x} service={} dynamic_id={} lookup_sys={} ok={} base={})",
            neg.tier,
            domain_id,
            tail.generation,
            granted_mask,
            AWE_SERVICE_NAME,
            resolved_module_id,
            SYS_LOOKUP_SERVICE,
            resolved_dynamically,
            ADM_DYNAMIC_ID_BASE
        ),
    );
    console_line(
        console_cap,
        &format!(
            "[browser.aep] v8.3 caps: net={} ipc={} input={} audio={} gpu_ring={:#x}",
            neg.net_sock_cap.is_granted(),
            resolved_ipc_cap.is_granted(),
            neg.input_cap.is_granted(),
            neg.audio_cap.is_granted(),
            gpu_cap
        ),
    );

    // 1. Bind shared ARGB8888 framebuffer surface (GrantCreate -> asutra_gpu.adm 217 / dynamic awe.adm >= 256).
    let fb_slice = unsafe { &mut (*core::ptr::addr_of_mut!(SHARED_FB)).0[..UI_FB_W * UI_FB_H] };
    draw_thin_ui_chrome(fb_slice, UI_FB_W, UI_FB_H);
    let mut fb = AbantoAweFramebuffer::from_static_surface(
        fb_slice,
        win_w,
        win_h,
        gpu_cap,
        resolved_ipc_cap,
    );
    unsafe {
        CLIENT_FB_GRANT_ID = fb.grant_id;
    }

    // 2. Connect over resolved IpcEndpoint to `"abanto.web_engine"` and drive session.
    let ipc = AbantoIpcSurface::from_cap(resolved_ipc_cap);
    let mut resp = AweIpcResponse::EMPTY;
    if resolved_ipc_cap.is_granted() {
        let create_req = AweIpcRequest::create_session(domain_id, win_w, win_h);
        if ipc_send_awe_req(&ipc, &create_req, &mut resp) {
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
            let _ = ipc_send_awe_req(&ipc, &bind_req, &mut resp);

            if let Ok(nav_req) = AweIpcRequest::navigate(domain_id, resp.session_id, DEFAULT_HOME_URL) {
                let _ = ipc_send_awe_req(&ipc, &nav_req, &mut resp);
            }
        }
        console_line(
            console_cap,
            &format!(
                "[browser.aep] ipc->{}({}) session={} grant={} http={} tls={} frames={}",
                AWE_SERVICE_NAME,
                resolved_module_id,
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

    // 5. Present shared framebuffer surface to asutra_gpu.adm (217).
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
            "[browser.aep] presented {}x{} via gpu({}) grant={} pool={}B/{}B",
            win_w, win_h, ADM_ID_ASUTRA_GPU, fb.grant_id, tel.live_bytes, tel.arena_capacity_bytes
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
    let mut resp = AweIpcResponse::EMPTY;
    if ipc_send_awe_req(&ipc, &req, &mut resp) {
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
        let mut resp = AweIpcResponse::EMPTY;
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
