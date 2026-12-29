#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
//! ABANTO Web Engine System Driver (`awe.adm`, `ADM8`, `module_id = 218`).
//!
//! Pure `#![no_std]` Ring-3 driver module for `abanto-kernel-v8.1`.
//! Runs as a shared OS web-engine service so lightweight `browser.aep` apps can
//! create isolated browsing sessions, navigate real HTTPS websites (with X.509
//! certificate verification via the 14 embedded Mozilla/Debian root CAs), and
//! receive rendered frames over `asutra-gpu.adm` / shared framebuffers.
//!
//! Verified `abanto-kernel-v8.1` ABI alignment:
//!   - Link base: `ADM_MODULE_BASE_VA = 0x0200_0000` (`driver-adm.ld`)
//!   - Header: 32-byte `AdmModuleHeader` (`b"ADM8"`, version `0x0800`, FNV-1a 64)
//!   - Exports: `ADM_EXPORTS = [module_init, module_unload]` in `.adm_exports`
//!   - Reserved IDs already taken in kernel: 200 (AbantoFS), 210 (ATA/AHCI),
//!     211 (ACPI), 212 (netstack.adm), 213 (PS/2), 214 (USB HID),
//!     215 (hybrid_input), 217 (asutra_gpu) -> `ADM_ID_AWE = 218` is free.
//!   - Network path: calls `DriverContext::net_dispatch` (`netstack.adm`) for
//!     raw DNS/TCP, then performs Ring-3 TLS 1.3 + X.509 verification in `abanto-net`
//!     because `driver-netstack/src/main.rs` does not validate X.509 chains.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::panic::PanicInfo;

use abanto_abi::module_lifecycle::{DriverContext, GdiDispatchFn, InputPollFn};
use abanto_abi::net_socket::{NetDispatchFn, NetIpAddr, NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_query_clock, sys_yield};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_kernel_hal::memory_budget::{
    validate_ring3_user_ptr, BudgetProfile, MemoryLedger, StackGuard, StaticFreeListAllocator,
};
use abanto_kernel_hal::{HalError, NetCapabilityPolicy, NetDevice, PlatformClock};
use abanto_net::http::fetch_url_with_policy;
use abanto_net::x509::TrustedRootStore;
use abanto_net::CookieJar;
use abanto_sdk::runtime_pipeline::{IntegratedRuntime, NetworkBinding};
use abanto_sdk::{AbantoConfig, AbantoEvent, ABANTO_ABI_VERSION};

/// Free canonical module ID in `abanto-kernel-v8.1` (`200, 210..=215, 217` are reserved).
pub const ADM_ID_AWE: u16 = 218;
pub const AWE_PCI_VENDOR: u16 = 0xFFFF; // Virtual/software driver
pub const AWE_PCI_DEVICE: u16 = 0xAE01; // ABANTO Web Engine v1
pub const AWE_IPC_ABI_VERSION: u32 = 1;
pub const MAX_AWE_SESSIONS: usize = 8;

/// Exact 2 MiB Ring-3 static coalescing `.bss` pool (matches `BudgetProfile::ring3_compact()`).
const ARENA_BYTES: usize = 2 * 1024 * 1024;

#[global_allocator]
static ALLOC: StaticFreeListAllocator<ARENA_BYTES> = StaticFreeListAllocator::new();

static STACK_GUARD: StackGuard = StackGuard::new(0, 64 * 1024);

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

struct KernelClock;
impl PlatformClock for KernelClock {
    fn monotonic_micros(&self) -> u64 {
        sys_query_clock()
    }
    fn sleep_micros(&self, micros: u64) {
        let start = sys_query_clock();
        while sys_query_clock().saturating_sub(start) < micros {
            let _ = sys_yield();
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

/// Adapts `abanto-kernel-v8.1`'s `DriverContext::net_dispatch` (`netstack.adm`)
/// into `abanto-kernel-hal::NetDevice` so `abanto-net` can perform real DNS/TCP
/// and verify TLS 1.3 + X.509 certificates against the 14 embedded root CAs.
struct DriverNetAdapter {
    ctx: *mut DriverContext,
    dispatch: NetDispatchFn,
}

impl NetDevice for DriverNetAdapter {
    type StreamId = i32;

    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<Self::StreamId, HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Open as u32;
        req.proto = NetProto::Tcp as u8;
        let rc_open = (self.dispatch)(self.ctx, &mut req);
        if rc_open < 0 {
            return Err(HalError::IoFailure(rc_open as i32));
        }

        let copy_len = host.len().min(req.host.len());
        req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        req.host_len = copy_len as u16;
        req.port = port;
        req.op = NetSocketOp::Connect as u32;
        let rc_conn = (self.dispatch)(self.ctx, &mut req);
        if rc_conn < 0 {
            let _ = self.tcp_close(req.conduit_slot);
            return Err(HalError::ConnectionRefused);
        }
        Ok(req.conduit_slot)
    }

    fn tcp_connect_ipv4(&mut self, ip: [u8; 4], port: u16) -> Result<Self::StreamId, HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Open as u32;
        req.proto = NetProto::Tcp as u8;
        let rc_open = (self.dispatch)(self.ctx, &mut req);
        if rc_open < 0 {
            return Err(HalError::IoFailure(rc_open as i32));
        }
        req.peer_ip = NetIpAddr::v4(ip[0], ip[1], ip[2], ip[3]);
        req.port = port;
        req.op = NetSocketOp::Connect as u32;
        let rc_conn = (self.dispatch)(self.ctx, &mut req);
        if rc_conn < 0 {
            let _ = self.tcp_close(req.conduit_slot);
            return Err(HalError::ConnectionRefused);
        }
        Ok(req.conduit_slot)
    }

    fn tcp_send(&mut self, stream: Self::StreamId, data: &[u8]) -> Result<usize, HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Send as u32;
        req.conduit_slot = stream;
        req.data_ptr = data.as_ptr() as u64;
        req.data_len = data.len() as u32;
        let rc = (self.dispatch)(self.ctx, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(req.bytes_transferred as usize)
        }
    }

    fn tcp_recv(&mut self, stream: Self::StreamId, out: &mut [u8]) -> Result<usize, HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Recv as u32;
        req.conduit_slot = stream;
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len() as u32;
        let rc = (self.dispatch)(self.ctx, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(req.bytes_transferred as usize)
        }
    }

    fn tcp_close(&mut self, stream: Self::StreamId) -> Result<(), HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Close as u32;
        req.conduit_slot = stream;
        let rc = (self.dispatch)(self.ctx, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(())
        }
    }

    fn dns_resolve(&mut self, host: &str) -> Result<[u8; 4], HalError> {
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::DnsResolve as u32;
        let copy_len = host.len().min(req.host.len());
        req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        req.host_len = copy_len as u16;
        let rc = (self.dispatch)(self.ctx, &mut req);
        if rc < 0 || req.status_code < 0 {
            return Err(HalError::DnsFailed);
        }
        let ip = req.peer_ip.as_v4();
        if ip == [0, 0, 0, 0] {
            Err(HalError::DnsFailed)
        } else {
            Ok(ip)
        }
    }
}

/// IPC operations exposed by `awe.adm` to thin `browser.aep` client applications.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AweIpcOp {
    CreateSession = 1,
    Navigate = 2,
    DispatchInput = 3,
    DestroySession = 4,
    QueryStatus = 5,
}

/// Fixed `#[repr(C)]` request envelope sent by `browser.aep` to `awe.adm`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AweIpcRequest {
    pub abi_version: u32,
    pub op: u32,
    pub owner_domain_id: u32,
    pub session_id: u32,
    pub viewport_w: u32,
    pub viewport_h: u32,
    pub event_kind: u32,
    pub event_x: i32,
    pub event_y: i32,
    pub event_code: u32,
    pub url_len: u16,
    pub _pad: u16,
    pub url: [u8; 256],
}

/// Fixed `#[repr(C)]` response returned by `awe.adm` to `browser.aep`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AweIpcResponse {
    pub status: i32,
    pub session_id: u32,
    pub http_status: u16,
    pub tls_verified: u8,
    pub _pad: u8,
    pub root_ca_count: u32,
    pub active_sessions: u32,
}

struct AweSession {
    owner_domain_id: u32,
    runtime: IntegratedRuntime,
    cookies: CookieJar,
}

struct AweDriverState {
    initialized: bool,
    driver_ctx: *mut DriverContext,
    net_dispatch: Option<NetDispatchFn>,
    gdi_dispatch: Option<GdiDispatchFn>,
    input_poll: Option<InputPollFn>,
    screen_w: u32,
    screen_h: u32,
    console_cap: u64,
    root_ca_count: u32,
    sessions: [Option<AweSession>; MAX_AWE_SESSIONS],
}

impl AweDriverState {
    const fn empty() -> Self {
        Self {
            initialized: false,
            driver_ctx: core::ptr::null_mut(),
            net_dispatch: None,
            gdi_dispatch: None,
            input_poll: None,
            screen_w: 1024,
            screen_h: 768,
            console_cap: 0,
            root_ca_count: 0,
            sessions: [None, None, None, None, None, None, None, None],
        }
    }

    fn active_count(&self) -> u32 {
        let mut n = 0u32;
        for slot in &self.sessions {
            if slot.is_some() {
                n += 1;
            }
        }
        n
    }
}

static mut AWE_STATE: AweDriverState = AweDriverState::empty();

/// Shared service dispatcher that `abanto-kernel` / `browser.aep` IPC proxy invokes.
#[no_mangle]
pub extern "C" fn awe_ipc_dispatch(
    req: *const AweIpcRequest,
    resp: *mut AweIpcResponse,
) -> i32 {
    if validate_ring3_user_ptr(
        req as u64,
        core::mem::size_of::<AweIpcRequest>(),
        core::mem::align_of::<AweIpcRequest>(),
    )
    .is_err()
        || validate_ring3_user_ptr(
            resp as u64,
            core::mem::size_of::<AweIpcResponse>(),
            core::mem::align_of::<AweIpcResponse>(),
        )
        .is_err()
    {
        return -1;
    }

    let r = unsafe { &*req };
    let out = unsafe { &mut *resp };
    out.status = -1;
    out.session_id = r.session_id;
    out.http_status = 0;
    out.tls_verified = 0;

    if r.abi_version != AWE_IPC_ABI_VERSION {
        return -2;
    }

    let state = unsafe { &mut *core::ptr::addr_of_mut!(AWE_STATE) };
    if !state.initialized {
        return -3;
    }
    out.root_ca_count = state.root_ca_count;

    match r.op {
        x if x == AweIpcOp::CreateSession as u32 => {
            for (idx, slot) in state.sessions.iter_mut().enumerate() {
                if slot.is_none() {
                    let cfg = AbantoConfig {
                        abi_version: ABANTO_ABI_VERSION,
                        viewport_width: r.viewport_w.max(64).min(state.screen_w.max(64)),
                        viewport_height: r.viewport_h.max(64).min(state.screen_h.max(64)),
                        enable_js: 1,
                        enable_wasm: 1,
                        _reserved: [0; 2],
                    };
                    *slot = Some(AweSession {
                        owner_domain_id: r.owner_domain_id,
                        runtime: IntegratedRuntime::new(cfg),
                        cookies: CookieJar::new(),
                    });
                    out.session_id = idx as u32;
                    out.status = 0;
                    out.active_sessions = state.active_count();
                    return 0;
                }
            }
            out.status = -4; // All MAX_AWE_SESSIONS slots busy
            -4
        }
        x if x == AweIpcOp::Navigate as u32 => {
            let sid = r.session_id as usize;
            let Some(Some(sess)) = state.sessions.get_mut(sid) else {
                return -5;
            };
            if sess.owner_domain_id != r.owner_domain_id {
                return -6; // Cross-domain session isolation
            }
            let url_len = (r.url_len as usize).min(r.url.len());
            let Ok(url) = core::str::from_utf8(&r.url[..url_len]) else {
                return -7;
            };
            let Some(dispatch) = state.net_dispatch else {
                out.status = -8; // netstack.adm not bound in DriverContext
                return -8;
            };

            let mut net = DriverNetAdapter {
                ctx: state.driver_ctx,
                dispatch,
            };
            let store = TrustedRootStore::with_system_roots();
            let policy = NetCapabilityPolicy::default();
            let clock = KernelClock;
            let is_https = url.starts_with("https://");

            match fetch_url_with_policy(&mut net, url, &policy, &store, &mut sess.cookies) {
                Ok(http_resp) => {
                    out.http_status = http_resp.status_code;
                    out.tls_verified = if is_https { 1 } else { 0 };
                    let html = String::from_utf8_lossy(&http_resp.body).into_owned();
                    let _trace = sess.runtime.navigate::<KernelClock, abanto_kernel_hal::kernel_v8_1_adapter::AbantoGpuRing>(
                        url,
                        NetworkBinding::SuppliedDocument {
                            protocol: if is_https { "tls13-http1" } else { "http1" },
                            tls_verified: is_https,
                            html,
                        },
                        &clock,
                        None,
                    );
                    out.status = 0;
                    out.active_sessions = state.active_count();
                    0
                }
                Err(_) => {
                    out.status = -9;
                    -9
                }
            }
        }
        x if x == AweIpcOp::DispatchInput as u32 => {
            let sid = r.session_id as usize;
            let Some(Some(sess)) = state.sessions.get_mut(sid) else {
                return -5;
            };
            if sess.owner_domain_id != r.owner_domain_id {
                return -6;
            }
            let _ = sess.runtime.dispatch_event(
                AbantoEvent {
                    kind: r.event_kind,
                    x: r.event_x,
                    y: r.event_y,
                    code: r.event_code,
                },
                "",
            );
            out.status = 0;
            out.active_sessions = state.active_count();
            0
        }
        x if x == AweIpcOp::DestroySession as u32 => {
            let sid = r.session_id as usize;
            if let Some(slot) = state.sessions.get_mut(sid) {
                if let Some(sess) = slot {
                    if sess.owner_domain_id != r.owner_domain_id {
                        return -6;
                    }
                }
                *slot = None;
                out.status = 0;
                out.active_sessions = state.active_count();
                return 0;
            }
            -5
        }
        x if x == AweIpcOp::QueryStatus as u32 => {
            out.status = 0;
            out.active_sessions = state.active_count();
            0
        }
        _ => -10,
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if validate_ring3_user_ptr(
        ctx as u64,
        core::mem::size_of::<DriverContext>(),
        core::mem::align_of::<DriverContext>(),
    )
    .is_err()
    {
        return -1;
    }
    if !STACK_GUARD.is_intact() {
        return -3;
    }

    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    d.module_id = ADM_ID_AWE;
    d.driver_rev = 1;
    let name = b"awe.adm\0";
    let n = name.len().min(d.driver_name.len());
    d.driver_name[..n].copy_from_slice(&name[..n]);

    let console_cap = d.console_cap.handle;
    let root_store = TrustedRootStore::with_system_roots();
    let _ledger = MemoryLedger::new(BudgetProfile::ring3_compact());

    let state = unsafe { &mut *core::ptr::addr_of_mut!(AWE_STATE) };
    state.initialized = true;
    state.driver_ctx = ctx;
    state.net_dispatch = d.net_dispatch;
    state.gdi_dispatch = d.gdi_dispatch;
    state.input_poll = d.input_poll_fn;
    state.screen_w = d.screen_width.max(64);
    state.screen_h = d.screen_height.max(64);
    state.console_cap = console_cap;
    state.root_ca_count = root_store.roots.len() as u32;

    d.status_flags = 0x1; // initialized
    if d.net_dispatch.is_some() {
        d.status_flags |= 0x2; // netstack.adm bound
    }
    if d.gdi_dispatch.is_some() {
        d.status_flags |= 0x4; // asutra_gpu.adm bound
    }
    if d.input_poll_fn.is_some() {
        d.status_flags |= 0x8; // hybrid_input bound
    }

    console_line(
        console_cap,
        &format!(
            "[ADM:awe] v1.0 initialized (id={} net={} gdi={} input={} roots={} pool={}B)",
            ADM_ID_AWE,
            d.net_dispatch.is_some(),
            d.gdi_dispatch.is_some(),
            d.input_poll_fn.is_some(),
            state.root_ca_count,
            ARENA_BYTES
        ),
    );
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let state = unsafe { &mut *core::ptr::addr_of_mut!(AWE_STATE) };
    for slot in &mut state.sessions {
        *slot = None;
    }
    state.initialized = false;
    state.driver_ctx = core::ptr::null_mut();
    state.net_dispatch = None;
    state.gdi_dispatch = None;
    state.input_poll = None;

    if validate_ring3_user_ptr(
        ctx as u64,
        core::mem::size_of::<DriverContext>(),
        core::mem::align_of::<DriverContext>(),
    )
    .is_ok()
    {
        let d = unsafe { &mut *ctx };
        d.status_flags = 0;
        console_line(d.console_cap.handle, "[ADM:awe] module_unload() completed; sessions & pool reset.");
    }
    ALLOC.reset();
    0
}
