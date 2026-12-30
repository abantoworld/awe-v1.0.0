//! Pure `#![no_std]` zero-heap IPC Client Contract for thin `*.aep` apps talking to `awe.adm`.
//!
//! Keeps `abanto-web-engine` independent from kernel internals:
//! any lightweight browser or video app (e.g. `abanto-browser.aep`, `youtube.aep`)
//! sends fixed `#[repr(C)]` 256-byte `AweIpcRequest` envelopes over Kernel ABI v8.3
//! `IpcEndpoint` (`IPC_MSG_MAX = 256`) to dynamically registered service `"abanto.web_engine"`
//! (module ID `>= ADM_DYNAMIC_ID_BASE = 256`, resolved via `SyscallNumber::LookupService = 38`)
//! and shares rendered ARGB8888 frames via `GrantCreate` zero-copy surfaces.

use abanto_kernel_hal::abi_v8_3_live::AbantoIpcSurface;

/// Base module ID assigned dynamically by the ABANTO Kernel v8.3 service registry.
pub const ADM_DYNAMIC_ID_BASE: u16 = 256;
pub const AWE_SERVICE_NAME: &str = "abanto.web_engine";
pub const AWE_SERVICE_NAME_BYTES: &[u8; 18] = b"abanto.web_engine\0";
pub const AWE_IPC_ABI_VERSION: u32 = 1;
/// 44B fixed header + 212B URL = 256B exact (`IPC_MSG_MAX`).
pub const AWE_MAX_URL_BYTES: usize = 212;

#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AweIpcOp {
    CreateSession = 1,
    Navigate = 2,
    DispatchInput = 3,
    DestroySession = 4,
    QueryStatus = 5,
    BindFramebuffer = 6,
    SubmitAudio = 7,
}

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
    pub url: [u8; AWE_MAX_URL_BYTES],
}

impl AweIpcRequest {
    pub const EMPTY: Self = Self {
        abi_version: AWE_IPC_ABI_VERSION,
        op: 0,
        owner_domain_id: 0,
        session_id: 0,
        viewport_w: 1024,
        viewport_h: 768,
        event_kind: 0,
        event_x: 0,
        event_y: 0,
        event_code: 0,
        url_len: 0,
        _pad: 0,
        url: [0u8; AWE_MAX_URL_BYTES],
    };

    pub fn create_session(owner_domain_id: u32, viewport_w: u32, viewport_h: u32) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::CreateSession as u32;
        r.owner_domain_id = owner_domain_id;
        r.viewport_w = viewport_w;
        r.viewport_h = viewport_h;
        r
    }

    pub fn navigate(owner_domain_id: u32, session_id: u32, url: &str) -> Result<Self, &'static str> {
        let bytes = url.as_bytes();
        if bytes.is_empty() || bytes.len() > AWE_MAX_URL_BYTES {
            return Err("URL length out of bounds for AweIpcRequest");
        }
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::Navigate as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r.url_len = bytes.len() as u16;
        r.url[..bytes.len()].copy_from_slice(bytes);
        Ok(r)
    }

    pub fn dispatch_input(
        owner_domain_id: u32,
        session_id: u32,
        event_kind: u32,
        event_x: i32,
        event_y: i32,
        event_code: u32,
    ) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::DispatchInput as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r.event_kind = event_kind;
        r.event_x = event_x;
        r.event_y = event_y;
        r.event_code = event_code;
        r
    }

    pub fn bind_framebuffer(
        owner_domain_id: u32,
        session_id: u32,
        grant_id: u64,
        viewport_w: u32,
        viewport_h: u32,
    ) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::BindFramebuffer as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r.viewport_w = viewport_w;
        r.viewport_h = viewport_h;
        r.url_len = 8;
        r.url[0..8].copy_from_slice(&grant_id.to_le_bytes());
        r
    }

    pub fn destroy_session(owner_domain_id: u32, session_id: u32) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::DestroySession as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r
    }

    pub fn query_status(owner_domain_id: u32, session_id: u32) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::QueryStatus as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r
    }

    #[inline]
    pub fn framebuffer_grant_id(&self) -> u64 {
        if self.url_len >= 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&self.url[0..8]);
            u64::from_le_bytes(b)
        } else {
            0
        }
    }

    #[inline]
    pub fn as_ipc_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                self as *const Self as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }

    #[inline]
    pub fn from_ipc_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < core::mem::size_of::<Self>() {
            return None;
        }
        Some(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) })
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AweIpcResponse {
    pub status: i32,
    pub session_id: u32,
    pub http_status: u16,
    pub tls_verified: u8,
    pub audio_active: u8,
    pub root_ca_count: u32,
    pub active_sessions: u32,
    pub rendered_frames: u32,
    pub framebuffer_grant_id: u64,
}

impl AweIpcResponse {
    pub const EMPTY: Self = Self {
        status: 0,
        session_id: 0,
        http_status: 0,
        tls_verified: 0,
        audio_active: 0,
        root_ca_count: 0,
        active_sessions: 0,
        rendered_frames: 0,
        framebuffer_grant_id: 0,
    };

    pub const fn zeroed() -> Self {
        Self::EMPTY
    }

    #[inline]
    pub fn as_ipc_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                self as *const Self as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }

    #[inline]
    pub fn from_ipc_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < core::mem::size_of::<Self>() {
            return None;
        }
        Some(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) })
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AweIpcExchange {
    pub send_ok: bool,
    pub recv_rc: i64,
    pub reply_received: bool,
}

/// Sends an `AweIpcRequest` over `SyscallNumber::IpcSend (5)` and polls `SyscallNumber::IpcRecv (6)`
/// with a zero-initialized `AweIpcResponse` and `[0u8; 256]` receive buffer.
/// When `sys_ipc_recv` returns `<= 0` (no reply queued yet), `out_resp` remains cleanly zeroed
/// instead of exposing uninitialized stack bytes.
pub fn send_and_recv_awe_ipc(
    ipc: &AbantoIpcSurface,
    req: &AweIpcRequest,
    out_resp: &mut AweIpcResponse,
) -> AweIpcExchange {
    *out_resp = AweIpcResponse::zeroed();
    if ipc.send_frame(req.as_ipc_bytes()).is_err() {
        return AweIpcExchange {
            send_ok: false,
            recv_rc: -22,
            reply_received: false,
        };
    }

    let mut rx_buf = [0u8; 256];
    match ipc.try_recv_with_rc(&mut rx_buf) {
        Ok(rc) if rc >= core::mem::size_of::<AweIpcResponse>() as i64 => {
            let n = (rc as usize).min(rx_buf.len());
            if let Some(parsed) = AweIpcResponse::from_ipc_bytes(&rx_buf[..n]) {
                *out_resp = parsed;
                return AweIpcExchange {
                    send_ok: true,
                    recv_rc: rc,
                    reply_received: true,
                };
            }
            AweIpcExchange {
                send_ok: true,
                recv_rc: rc,
                reply_received: false,
            }
        }
        Ok(rc) => AweIpcExchange {
            send_ok: true,
            recv_rc: rc,
            reply_received: false,
        },
        Err(_) => AweIpcExchange {
            send_ok: true,
            recv_rc: -5,
            reply_received: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abanto_kernel_hal::abi_v8_3_readiness::OptionalCapStatus;
    use core::mem::size_of;

    #[test]
    fn builds_valid_awe_ipc_requests_within_256b_ipc_mtu() {
        assert_eq!(size_of::<AweIpcRequest>(), 256);
        assert_eq!(size_of::<AweIpcResponse>(), 32);
        assert_eq!(ADM_DYNAMIC_ID_BASE, 256);
        assert_eq!(AWE_SERVICE_NAME, "abanto.web_engine");

        let create = AweIpcRequest::create_session(7, 1280, 720);
        assert_eq!(create.abi_version, AWE_IPC_ABI_VERSION);
        assert_eq!(create.op, AweIpcOp::CreateSession as u32);
        assert_eq!(create.owner_domain_id, 7);
        assert_eq!(create.as_ipc_bytes().len(), 256);

        let nav = AweIpcRequest::navigate(7, 1, "https://m.youtube.com/").unwrap();
        assert_eq!(nav.op, AweIpcOp::Navigate as u32);
        assert_eq!(&nav.url[..nav.url_len as usize], b"https://m.youtube.com/");
        let roundtrip = AweIpcRequest::from_ipc_bytes(nav.as_ipc_bytes()).unwrap();
        assert_eq!(roundtrip.session_id, 1);

        let bind_fb = AweIpcRequest::bind_framebuffer(7, 1, 0xCAFE_BABE_1234, 800, 600);
        assert_eq!(bind_fb.framebuffer_grant_id(), 0xCAFE_BABE_1234);

        assert!(AweIpcRequest::navigate(7, 1, "").is_err());

        // Ensure dirty AweIpcResponse is zeroed cleanly on failed/missing IPC send_and_recv
        let ipc = AbantoIpcSurface::from_cap(OptionalCapStatus::Missing);
        let mut resp = AweIpcResponse {
            status: -1,
            session_id: 99,
            http_status: 161,
            tls_verified: 1,
            audio_active: 1,
            root_ca_count: 14,
            active_sessions: 3,
            rendered_frames: 768,
            framebuffer_grant_id: 42,
        };
        let ex = send_and_recv_awe_ipc(&ipc, &create, &mut resp);
        assert!(!ex.send_ok);
        assert!(!ex.reply_received);
        assert_eq!(resp, AweIpcResponse::zeroed());
    }
}
