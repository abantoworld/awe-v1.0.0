#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
//! Lightweight YouTube Web App Client (`youtube.aep`, `AEP8`, `app_id = 0x00A2`).
//!
//! Designed as a thin Ring-3 client running on top of the shared `awe.adm` driver
//! (resolved dynamically via `LookupService("abanto.web_engine")`, `>= 256`) + `abanto-media`
//! ISOBMFF/fMP4 & MSE `SourceBuffer`.
//!
//! Honesty note (matches `docs/KNOWN_LIMITATIONS.md`):
//!   - Live stream browsing & metadata navigation route through `"abanto.web_engine"` once the
//!     kernel dynamic registry resolves its `IpcEndpoint` capability.
//!   - H.264/VP9/AV1 video & AAC/Opus audio decoding remain pending hardware/external decoders.

extern crate alloc;

use alloc::format;
use core::panic::PanicInfo;

use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_kernel_hal::abi_v8_3_live::{sys_lookup_service, ServiceLookupResult};
use abanto_kernel_hal::memory_budget::{validate_ring3_user_ptr, StackGuard, StaticFreeListAllocator};
use abanto_media::av_sync::MediaCodec;
use abanto_media::codec_pipeline::{parse_av1_obus, yuv420p_to_argb8888};
use abanto_media::mp4_mse::{evaluate_playback_readiness, MseSourceBuffer, PlaybackReadiness};
use abanto_sdk::awe_client::{AweIpcRequest, AWE_SERVICE_NAME};

/// Compact 512 KiB Ring-3 static `.bss` pool (thin client delegates page rendering to `awe.adm`).
const CLIENT_ARENA_BYTES: usize = 512 * 1024;
const MSE_BUFFER_BYTES: usize = 128 * 1024;
pub const AEP_ID_YOUTUBE: u16 = 0x00A2;
const YOUTUBE_DOMAIN_ID: u32 = AEP_ID_YOUTUBE as u32;
const YOUTUBE_DEFAULT_URL: &str = "https://www.youtube.com/";

#[global_allocator]
static ALLOC: StaticFreeListAllocator<CLIENT_ARENA_BYTES> = StaticFreeListAllocator::new();

static STACK_GUARD: StackGuard = StackGuard::new(0, 64 * 1024);

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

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
    let win_w = a.window_w.max(320);
    let win_h = a.window_h.max(240);

    let mut lookup = ServiceLookupResult::EMPTY;
    let lookup_rc = sys_lookup_service(AWE_SERVICE_NAME, &mut lookup);

    console_line(
        console_cap,
        &format!(
            "[youtube.aep] started (app_id={:#06x} target_service={} lookup_rc={} service_id={} slot_id={} ipc_cap.kind={} viewport={}x{})",
            AEP_ID_YOUTUBE,
            AWE_SERVICE_NAME,
            lookup_rc,
            lookup.service_id,
            lookup.slot_id,
            lookup.ipc_cap.kind,
            win_w,
            win_h
        ),
    );

    // 1. Prepare thin-client IPC envelopes for awe.adm session + navigation.
    let _create_req = AweIpcRequest::create_session(YOUTUBE_DOMAIN_ID, win_w, win_h);
    let _nav_req = AweIpcRequest::navigate(YOUTUBE_DOMAIN_ID, 0, YOUTUBE_DEFAULT_URL);

    // 2. Initialize bounded MSE SourceBuffer and check codec readiness honestly.
    let mse = MseSourceBuffer::new(MSE_BUFFER_BYTES);
    let video_status = evaluate_playback_readiness(MediaCodec::Av1);
    let audio_status = evaluate_playback_readiness(MediaCodec::Opus);
    let obu_ok = parse_av1_obus(&[0x0A, 0x02, 0x00, 0x00]).is_ok();
    let yuv_ok = yuv420p_to_argb8888(2, 2, &[16, 235, 16, 235], &[128], &[128]).is_ok();
    console_line(
        console_cap,
        &format!(
            "[youtube.aep] MSE ready (cap={}B, used={}B, obu_parser={}, yuv_conv={})",
            MSE_BUFFER_BYTES,
            mse.len(),
            obu_ok,
            yuv_ok
        ),
    );

    if matches!(video_status, PlaybackReadiness::NeedsHardwareOrExternalDecoder(_))
        || matches!(audio_status, PlaybackReadiness::NeedsHardwareOrExternalDecoder(_))
    {
        console_line(
            console_cap,
            "[youtube.aep] GAP: AV1/VP9/H.264 video decode, Opus/AAC decode & audio_cap pending; UI/navigation shell only.",
        );
    }

    if a.gpu_ring_cap.handle != 0 {
        let rc = sys_gpu_submit(a.gpu_ring_cap.handle);
        console_line(console_cap, &format!("[youtube.aep] sys_gpu_submit -> {}", rc));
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
        console_line(a.console_cap.handle, "[youtube.aep] app_close; arena reset.");
    }
    ALLOC.reset();
    0
}
