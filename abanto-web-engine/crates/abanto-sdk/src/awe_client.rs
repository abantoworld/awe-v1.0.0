//! Pure `#![no_std]` IPC Client Contract for thin `*.aep` apps talking to `awe.adm`.
//!
//! Keeps `abanto-web-engine` independent from `abanto-kernel-v8.1` internals:
//! any lightweight browser or video app (e.g. `youtube.aep`, `browser.aep`) uses
//! these fixed `#[repr(C)]` request/response structs to open isolated sessions
//! inside the shared `awe.adm` driver (`ADM_ID_AWE = 218`).

/// Canonical module ID registered by `awe.adm` (`200, 210..=215, 217` are reserved in Kernel V8.1).
pub const ADM_ID_AWE: u16 = 218;
pub const AWE_IPC_ABI_VERSION: u32 = 1;
pub const AWE_MAX_URL_BYTES: usize = 256;

#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AweIpcOp {
    CreateSession = 1,
    Navigate = 2,
    DispatchInput = 3,
    DestroySession = 4,
    QueryStatus = 5,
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

    pub fn destroy_session(owner_domain_id: u32, session_id: u32) -> Self {
        let mut r = Self::EMPTY;
        r.op = AweIpcOp::DestroySession as u32;
        r.owner_domain_id = owner_domain_id;
        r.session_id = session_id;
        r
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AweIpcResponse {
    pub status: i32,
    pub session_id: u32,
    pub http_status: u16,
    pub tls_verified: u8,
    pub _pad: u8,
    pub root_ca_count: u32,
    pub active_sessions: u32,
}

impl AweIpcResponse {
    pub const EMPTY: Self = Self {
        status: 0,
        session_id: 0,
        http_status: 0,
        tls_verified: 0,
        _pad: 0,
        root_ca_count: 0,
        active_sessions: 0,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_awe_ipc_requests() {
        let create = AweIpcRequest::create_session(7, 1280, 720);
        assert_eq!(create.abi_version, AWE_IPC_ABI_VERSION);
        assert_eq!(create.op, AweIpcOp::CreateSession as u32);
        assert_eq!(create.owner_domain_id, 7);

        let nav = AweIpcRequest::navigate(7, 1, "https://m.youtube.com/").unwrap();
        assert_eq!(nav.op, AweIpcOp::Navigate as u32);
        assert_eq!(&nav.url[..nav.url_len as usize], b"https://m.youtube.com/");
        assert!(AweIpcRequest::navigate(7, 1, "").is_err());
    }
}
