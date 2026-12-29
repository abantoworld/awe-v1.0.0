//! ABANTO Kernel ABI v8.3 Integration Readiness Contract & Host Compatibility Suite
//!
//! Preserves existing v8.2 `AppContext` (280 bytes) unchanged and models the reviewed
//! `AppContextV2Tail` (232 bytes, offset 280..512), `net_sock_cap` mapping, safe
//! Ring-3 `ipc_cap`/`input_cap` guards, and `AsutraAudioRing` (`UNSUPPORTED` in V8.1).
//!
//! Strictly `#![no_std]` (core only) with zero upstream kernel modifications.

use core::mem::{align_of, size_of};

pub const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241; // "ABNT80\0\0"
pub const APP_CONTEXT_V2_MAGIC: u64 = 0x3256_5045_4154_4E41; // "ANTAEPV2"
pub const AEP_CONTEXT_VA: u64 = 0x0000_0019_0000_0000;
pub const AEP_INPUT_RING_VA: u64 = 0x0000_0030_0000_0000;
pub const AEP_AUDIO_RING_VA: u64 = 0x0000_0038_0000_0000;
pub const PAGE_SIZE_4K: usize = 4096;
pub const USER_CANONICAL_LIMIT: u64 = 0x0000_8000_0000_0000;
pub const IPC_MSG_MAX: usize = 256;
pub const ADM_NET_DATA_MAX: usize = 16 * 1024;
pub const MAX_AUDIO_RING_BYTES: u64 = 64 * 1024;
pub const ASUTRA_INPUT_RING_MAGIC: u64 = 0x474E_5249_5453_5541;
pub const ASUTRA_INPUT_RING_CAPACITY: u32 = 128;
pub const ASUTRA_AUDIO_RING_MAGIC: u32 = 0x4455_4141; // "AAUD"

pub const CAP_BIT_NET_SOCK: u32 = 1 << 0;
pub const CAP_BIT_IPC: u32 = 1 << 1;
pub const CAP_BIT_INPUT: u32 = 1 << 2;
pub const CAP_BIT_AUDIO: u32 = 1 << 3;

pub const RIGHT_READ: u64 = 1 << 0;
pub const RIGHT_WRITE: u64 = 1 << 1;
pub const RIGHT_IPC_SEND: u64 = 1 << 6;
pub const RIGHT_IPC_RECV: u64 = 1 << 7;
pub const RIGHT_INPUT_READ: u64 = 1 << 11;
pub const RIGHT_NET_SOCKET: u64 = 1 << 18;
pub const RIGHT_AUDIO_PCM_IO: u64 = 1 << 20;

pub const KIND_INVALID: u32 = 0;
pub const KIND_IPC_ENDPOINT: u32 = 5;
pub const KIND_INPUT_EVENT_RING: u32 = 8;
pub const KIND_NET_SOCKET_ENDPOINT: u32 = 15;
pub const KIND_AUDIO_PCM_RING: u32 = 19;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapabilityTokenContract {
    pub handle: u64,
    pub kind: u32,
    pub _pad: u32,
    pub rights: u64,
    pub base_vaddr: u64,
    pub byte_len: u64,
    pub kernel_seal: u64,
}

impl CapabilityTokenContract {
    pub const EMPTY: Self = Self {
        handle: 0,
        kind: KIND_INVALID,
        _pad: 0,
        rights: 0,
        base_vaddr: 0,
        byte_len: 0,
        kernel_seal: 0,
    };

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.handle == 0 && self.kind == KIND_INVALID && self.rights == 0 && self.kernel_seal == 0
    }
}

/// Binary-identical mirror of v8.2 `abanto_abi::module_lifecycle::AppContext` (280 bytes, align 8).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AppContextV82Prefix {
    pub abi_magic: u64,
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub _pad: u16,
    pub window_x: i32,
    pub window_y: i32,
    pub window_w: u32,
    pub window_h: u32,
    pub status_flags: u32,
    pub frame_counter: u32,
    pub user_heap_vaddr: u64,
    pub user_heap_bytes: u64,
    pub gpu_ring_cap: CapabilityTokenContract,
    pub afs_file_cap: CapabilityTokenContract,
    pub console_cap: CapabilityTokenContract,
    pub app_name: [u8; 32],
    pub window_title: [u8; 48],
}

impl AppContextV82Prefix {
    pub const EMPTY: Self = Self {
        abi_magic: ABANTO_ABI_MAGIC,
        app_id: 0x00A1,
        app_rev: 1,
        window_flags: 1,
        _pad: 0,
        window_x: 340,
        window_y: 140,
        window_w: 440,
        window_h: 260,
        status_flags: 0,
        frame_counter: 0,
        user_heap_vaddr: 0x0000_0028_0000_0000,
        user_heap_bytes: 32 * 1024,
        gpu_ring_cap: CapabilityTokenContract::EMPTY,
        afs_file_cap: CapabilityTokenContract::EMPTY,
        console_cap: CapabilityTokenContract::EMPTY,
        app_name: [0; 32],
        window_title: [0; 48],
    };
}

/// Reviewed ABI v8.3 tail placed at offset 280 inside the 4 KiB `AEP_CONTEXT_VA` page.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AppContextV2Tail {
    pub context_magic_v2: u64,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub tail_size: u32,
    pub total_context_bytes: u32,
    pub granted_mask: u32,
    pub domain_id: u64,
    pub generation: u64,
    pub net_sock_cap: CapabilityTokenContract,
    pub ipc_cap: CapabilityTokenContract,
    pub input_cap: CapabilityTokenContract,
    pub audio_cap: CapabilityTokenContract,
}

impl AppContextV2Tail {
    pub const EMPTY: Self = Self {
        context_magic_v2: 0,
        abi_major: 0,
        abi_minor: 0,
        tail_size: 0,
        total_context_bytes: 0,
        granted_mask: 0,
        domain_id: 0,
        generation: 0,
        net_sock_cap: CapabilityTokenContract::EMPTY,
        ipc_cap: CapabilityTokenContract::EMPTY,
        input_cap: CapabilityTokenContract::EMPTY,
        audio_cap: CapabilityTokenContract::EMPTY,
    };

    pub const fn new_v83(domain_id: u64, generation: u64) -> Self {
        Self {
            context_magic_v2: APP_CONTEXT_V2_MAGIC,
            abi_major: 8,
            abi_minor: 3,
            tail_size: size_of::<Self>() as u32,
            total_context_bytes: (size_of::<AppContextV82Prefix>() + size_of::<Self>()) as u32,
            granted_mask: 0,
            domain_id,
            generation,
            net_sock_cap: CapabilityTokenContract::EMPTY,
            ipc_cap: CapabilityTokenContract::EMPTY,
            input_cap: CapabilityTokenContract::EMPTY,
            audio_cap: CapabilityTokenContract::EMPTY,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AppContextV2 {
    pub v82: AppContextV82Prefix,
    pub tail: AppContextV2Tail,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AbiTier {
    LegacyV82,
    NegotiatedV83,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum OptionalCapStatus {
    Granted(CapabilityTokenContract),
    Missing,
}

impl OptionalCapStatus {
    pub const fn is_granted(&self) -> bool {
        matches!(self, Self::Granted(_))
    }

    pub const fn token(&self) -> Option<&CapabilityTokenContract> {
        match self {
            Self::Granted(t) => Some(t),
            Self::Missing => None,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AbiV83Error {
    ContextPageTooSmall,
    UnalignedContextPage,
    InvalidLegacyAbiMagic,
    InvalidTailMagic,
    UnsupportedAbiVersion,
    InvalidStructureSize,
    InvalidOwnerDomain,
    CapabilityRevoked,
    InvalidCapabilityHandle,
    CapabilityKindMismatch,
    InsufficientRights,
    PermissionEscalationDenied,
    UnexpectedUnmarkedCapability,
    SentinelRestricted,
    InvalidUserPointer,
    BufferOutOfBounds,
    MalformedInputEvent,
    UnsupportedAudioFormat,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RevocationWatermark {
    pub domain_id: u64,
    pub min_valid_generation: u64,
    pub revoked_handle: u64,
}

impl RevocationWatermark {
    pub const NONE: Self = Self {
        domain_id: 0,
        min_valid_generation: 0,
        revoked_handle: 0,
    };
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NegotiatedContextV83 {
    pub tier: AbiTier,
    pub domain_id: u64,
    pub generation: u64,
    pub net_sock_cap: OptionalCapStatus,
    pub ipc_cap: OptionalCapStatus,
    pub input_cap: OptionalCapStatus,
    pub audio_cap: OptionalCapStatus,
}

fn validate_optional_token(
    granted: bool,
    tok: &CapabilityTokenContract,
    expected_kind: u32,
    required_rights: u64,
    forbidden_rights: u64,
    expected_vaddr: Option<u64>,
    max_len: Option<u64>,
    revoked_handle: u64,
) -> Result<OptionalCapStatus, AbiV83Error> {
    if !granted {
        if !tok.is_empty() {
            return Err(AbiV83Error::UnexpectedUnmarkedCapability);
        }
        return Ok(OptionalCapStatus::Missing);
    }

    if tok.handle == 0 || tok.kernel_seal == 0 {
        return Err(AbiV83Error::InvalidCapabilityHandle);
    }
    if revoked_handle != 0 && tok.handle == revoked_handle {
        return Err(AbiV83Error::CapabilityRevoked);
    }
    if tok.kind != expected_kind {
        return Err(AbiV83Error::CapabilityKindMismatch);
    }
    if (tok.rights & forbidden_rights) != 0 {
        return Err(AbiV83Error::PermissionEscalationDenied);
    }
    if (tok.rights & required_rights) != required_rights {
        return Err(AbiV83Error::InsufficientRights);
    }
    if let Some(vaddr) = expected_vaddr {
        if tok.base_vaddr != vaddr || tok.byte_len == 0 {
            return Err(AbiV83Error::BufferOutOfBounds);
        }
    }
    if let Some(limit) = max_len {
        if tok.byte_len > limit {
            return Err(AbiV83Error::BufferOutOfBounds);
        }
    }
    Ok(OptionalCapStatus::Granted(*tok))
}

/// Validates a mapped `AEP_CONTEXT_VA` 4 KiB page and negotiates either Legacy v8.2
/// (`AppContext` only) or ABI v8.3 (`AppContextV2Tail`) with strict size, version,
/// ownership, generation-revocation, and non-escalation invariants.
pub fn negotiate_app_context(
    raw_page: &[u8],
    expected_domain_id: u64,
    revocation: RevocationWatermark,
) -> Result<NegotiatedContextV83, AbiV83Error> {
    if raw_page.len() < PAGE_SIZE_4K {
        return Err(AbiV83Error::ContextPageTooSmall);
    }
    if (raw_page.as_ptr() as usize) % align_of::<AppContextV82Prefix>() != 0 {
        return Err(AbiV83Error::UnalignedContextPage);
    }

    let prefix = unsafe { core::ptr::read_unaligned(raw_page.as_ptr() as *const AppContextV82Prefix) };
    if prefix.abi_magic != ABANTO_ABI_MAGIC {
        return Err(AbiV83Error::InvalidLegacyAbiMagic);
    }

    let tail_offset = size_of::<AppContextV82Prefix>();
    let tail = unsafe {
        core::ptr::read_unaligned(raw_page.as_ptr().add(tail_offset) as *const AppContextV2Tail)
    };

    if tail.context_magic_v2 == 0 {
        return Ok(NegotiatedContextV83 {
            tier: AbiTier::LegacyV82,
            domain_id: expected_domain_id,
            generation: 0,
            net_sock_cap: OptionalCapStatus::Missing,
            ipc_cap: OptionalCapStatus::Missing,
            input_cap: OptionalCapStatus::Missing,
            audio_cap: OptionalCapStatus::Missing,
        });
    }

    if tail.context_magic_v2 != APP_CONTEXT_V2_MAGIC {
        return Err(AbiV83Error::InvalidTailMagic);
    }
    if tail.abi_major != 8 || tail.abi_minor < 3 {
        return Err(AbiV83Error::UnsupportedAbiVersion);
    }
    if (tail.tail_size as usize) < size_of::<AppContextV2Tail>() {
        return Err(AbiV83Error::InvalidStructureSize);
    }
    let expected_total = tail_offset
        .checked_add(tail.tail_size as usize)
        .ok_or(AbiV83Error::InvalidStructureSize)?;
    if (tail.total_context_bytes as usize) != expected_total || expected_total > PAGE_SIZE_4K {
        return Err(AbiV83Error::InvalidStructureSize);
    }
    if expected_domain_id == 0 || tail.domain_id != expected_domain_id {
        return Err(AbiV83Error::InvalidOwnerDomain);
    }
    if tail.generation == 0
        || (revocation.domain_id == tail.domain_id
            && tail.generation < revocation.min_valid_generation)
    {
        return Err(AbiV83Error::CapabilityRevoked);
    }

    let revoked_h = if revocation.domain_id == tail.domain_id {
        revocation.revoked_handle
    } else {
        0
    };

    let net_sock_cap = validate_optional_token(
        (tail.granted_mask & CAP_BIT_NET_SOCK) != 0,
        &tail.net_sock_cap,
        KIND_NET_SOCKET_ENDPOINT,
        RIGHT_READ | RIGHT_WRITE | RIGHT_NET_SOCKET,
        0,
        None,
        None,
        revoked_h,
    )?;

    let ipc_cap = validate_optional_token(
        (tail.granted_mask & CAP_BIT_IPC) != 0,
        &tail.ipc_cap,
        KIND_IPC_ENDPOINT,
        RIGHT_IPC_SEND | RIGHT_IPC_RECV,
        0,
        None,
        None,
        revoked_h,
    )?;

    // SECURITY INVARIANT: `input_cap` MUST NEVER carry `RIGHT_WRITE` (prevents InjectKeyEvent).
    let input_cap = validate_optional_token(
        (tail.granted_mask & CAP_BIT_INPUT) != 0,
        &tail.input_cap,
        KIND_INPUT_EVENT_RING,
        RIGHT_INPUT_READ,
        RIGHT_WRITE,
        Some(AEP_INPUT_RING_VA),
        Some(PAGE_SIZE_4K as u64),
        revoked_h,
    )?;

    let audio_cap = validate_optional_token(
        (tail.granted_mask & CAP_BIT_AUDIO) != 0,
        &tail.audio_cap,
        KIND_AUDIO_PCM_RING,
        RIGHT_READ | RIGHT_WRITE | RIGHT_AUDIO_PCM_IO,
        0,
        Some(AEP_AUDIO_RING_VA),
        Some(MAX_AUDIO_RING_BYTES),
        revoked_h,
    )?;

    Ok(NegotiatedContextV83 {
        tier: AbiTier::NegotiatedV83,
        domain_id: tail.domain_id,
        generation: tail.generation,
        net_sock_cap,
        ipc_cap,
        input_cap,
        audio_cap,
    })
}

/// Validates a Ring-3 IPC request without kernel bypasses.
pub fn validate_ipc_request(
    cap: &OptionalCapStatus,
    user_ptr: u64,
    payload_len: usize,
) -> Result<(), AbiV83Error> {
    let tok = cap.token().ok_or(AbiV83Error::InvalidCapabilityHandle)?;
    if tok.kind != KIND_IPC_ENDPOINT || tok.handle == 0 || tok.kernel_seal == 0 {
        return Err(AbiV83Error::InvalidCapabilityHandle);
    }
    if payload_len == 0 || payload_len > IPC_MSG_MAX {
        return Err(AbiV83Error::BufferOutOfBounds);
    }
    if user_ptr == 0 || user_ptr >= USER_CANONICAL_LIMIT {
        return Err(AbiV83Error::InvalidUserPointer);
    }
    let end = user_ptr
        .checked_add(payload_len as u64)
        .ok_or(AbiV83Error::InvalidUserPointer)?;
    if end > USER_CANONICAL_LIMIT {
        return Err(AbiV83Error::InvalidUserPointer);
    }
    Ok(())
}

/// Validates a Ring-3 read-only `AsutraInputRing` header and consumer event bounds.
pub fn validate_input_event_read(
    cap: &OptionalCapStatus,
    ring_magic: u64,
    capacity: u32,
    tail: u32,
    local_head: u32,
    event_kind: u16,
    ascii: u8,
    writable_mapping: bool,
) -> Result<(), AbiV83Error> {
    let tok = cap.token().ok_or(AbiV83Error::InvalidCapabilityHandle)?;
    if writable_mapping || (tok.rights & RIGHT_WRITE) != 0 {
        return Err(AbiV83Error::PermissionEscalationDenied);
    }
    if tok.kind != KIND_INPUT_EVENT_RING || (tok.rights & RIGHT_INPUT_READ) == 0 {
        return Err(AbiV83Error::InsufficientRights);
    }
    if ring_magic != ASUTRA_INPUT_RING_MAGIC || capacity != ASUTRA_INPUT_RING_CAPACITY {
        return Err(AbiV83Error::MalformedInputEvent);
    }
    if tail.wrapping_sub(local_head) > capacity {
        return Err(AbiV83Error::BufferOutOfBounds);
    }
    if event_kind > 5 {
        return Err(AbiV83Error::MalformedInputEvent);
    }
    let valid_ascii = ascii == 0
        || matches!(ascii, b'\n' | b'\r' | 0x08 | 0x7F | b'\t' | 0x1B)
        || (0x20..=0x7E).contains(&ascii);
    if !valid_ascii {
        return Err(AbiV83Error::MalformedInputEvent);
    }
    Ok(())
}

/// Validates `net_sock_cap` dispatch rules matching `domain.rs:1600-1664`.
/// Strictly rejects `ADM_SANDBOX_SENTINEL` without bypassing kernel restrictions.
pub fn validate_net_socket_dispatch(
    cap: &OptionalCapStatus,
    in_adm_sandbox_sentinel: bool,
    host_len: usize,
    data_ptr: u64,
    data_len: usize,
) -> Result<(), AbiV83Error> {
    if in_adm_sandbox_sentinel {
        return Err(AbiV83Error::SentinelRestricted);
    }
    let tok = cap.token().ok_or(AbiV83Error::InvalidCapabilityHandle)?;
    if tok.kind != KIND_NET_SOCKET_ENDPOINT
        || (tok.rights & (RIGHT_READ | RIGHT_WRITE | RIGHT_NET_SOCKET))
            != (RIGHT_READ | RIGHT_WRITE | RIGHT_NET_SOCKET)
    {
        return Err(AbiV83Error::InsufficientRights);
    }
    if host_len > 96 || data_len > ADM_NET_DATA_MAX {
        return Err(AbiV83Error::BufferOutOfBounds);
    }
    if data_len > 0 && (data_ptr == 0 || data_ptr >= USER_CANONICAL_LIMIT) {
        return Err(AbiV83Error::InvalidUserPointer);
    }
    Ok(())
}

/// Validates RFC v8.3 Audio PCM ring negotiation and submission bounds (`UNSUPPORTED` in V8.1).
pub fn validate_audio_submission(
    cap: &OptionalCapStatus,
    ring_magic: u32,
    format: u16,
    sample_rate_hz: u32,
    channels: u16,
    capacity_frames: u32,
    tail: u32,
    head: u32,
    submit_frames: u32,
) -> Result<(), AbiV83Error> {
    let tok = cap.token().ok_or(AbiV83Error::InvalidCapabilityHandle)?;
    if tok.kind != KIND_AUDIO_PCM_RING || (tok.rights & RIGHT_AUDIO_PCM_IO) == 0 {
        return Err(AbiV83Error::InsufficientRights);
    }
    if tok.byte_len > MAX_AUDIO_RING_BYTES {
        return Err(AbiV83Error::BufferOutOfBounds);
    }
    if ring_magic != ASUTRA_AUDIO_RING_MAGIC {
        return Err(AbiV83Error::UnsupportedAudioFormat);
    }
    if !matches!(format, 1 | 2) || !(8_000..=192_000).contains(&sample_rate_hz) || !matches!(channels, 1 | 2) {
        return Err(AbiV83Error::UnsupportedAudioFormat);
    }
    if capacity_frames == 0 || !capacity_frames.is_power_of_two() {
        return Err(AbiV83Error::InvalidStructureSize);
    }
    let used = tail.wrapping_sub(head);
    if used > capacity_frames || submit_frames > (capacity_frames - used) {
        return Err(AbiV83Error::BufferOutOfBounds);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[repr(C, align(8))]
    struct AlignedContextPage([u8; PAGE_SIZE_4K]);

    fn make_token(handle: u64, kind: u32, rights: u64, base_vaddr: u64, byte_len: u64) -> CapabilityTokenContract {
        CapabilityTokenContract {
            handle,
            kind,
            _pad: 0,
            rights,
            base_vaddr,
            byte_len,
            kernel_seal: 0xABCD_0000_0000_0000 | handle,
        }
    }

    fn write_page(prefix: &AppContextV82Prefix, tail: Option<&AppContextV2Tail>) -> AlignedContextPage {
        let mut page = AlignedContextPage([0u8; PAGE_SIZE_4K]);
        unsafe {
            core::ptr::write_unaligned(page.0.as_mut_ptr() as *mut AppContextV82Prefix, *prefix);
            if let Some(t) = tail {
                core::ptr::write_unaligned(
                    page.0.as_mut_ptr().add(size_of::<AppContextV82Prefix>()) as *mut AppContextV2Tail,
                    *t,
                );
            }
        }
        page
    }

    #[test]
    fn app_context_v2_layout_and_alignment_invariants() {
        assert_eq!(size_of::<CapabilityTokenContract>(), 48);
        assert_eq!(size_of::<AppContextV82Prefix>(), 280);
        assert_eq!(align_of::<AppContextV82Prefix>(), 8);
        assert_eq!(size_of::<AppContextV2Tail>(), 232);
        assert_eq!(align_of::<AppContextV2Tail>(), 8);
        assert_eq!(size_of::<AppContextV2>(), 512);
        assert!(size_of::<AppContextV2>() <= PAGE_SIZE_4K);
    }

    #[cfg(feature = "abanto-kernel-v8-1")]
    #[test]
    fn upstream_v8_1_app_context_binary_match() {
        use abanto_abi::capability::CapabilityToken;
        use abanto_abi::module_lifecycle::AppContext;
        assert_eq!(size_of::<AppContextV82Prefix>(), size_of::<AppContext>());
        assert_eq!(align_of::<AppContextV82Prefix>(), align_of::<AppContext>());
        assert_eq!(size_of::<CapabilityTokenContract>(), size_of::<CapabilityToken>());
    }

    #[test]
    fn legacy_app_context_v82_negotiates_cleanly_without_tail() {
        let page = write_page(&AppContextV82Prefix::EMPTY, None);
        let negotiated = negotiate_app_context(&page.0, 42, RevocationWatermark::NONE)
            .expect("legacy v8.2 context must negotiate cleanly");
        assert_eq!(negotiated.tier, AbiTier::LegacyV82);
        assert!(!negotiated.net_sock_cap.is_granted());
        assert!(!negotiated.ipc_cap.is_granted());
        assert!(!negotiated.input_cap.is_granted());
        assert!(!negotiated.audio_cap.is_granted());
    }

    #[test]
    fn app_context_v2_tail_full_negotiation_and_missing_optional_caps() {
        // Optional audio_cap omitted while net/ipc/input are granted
        let mut tail = AppContextV2Tail::new_v83(77, 1);
        tail.granted_mask = CAP_BIT_NET_SOCK | CAP_BIT_IPC | CAP_BIT_INPUT;
        tail.net_sock_cap = make_token(101, KIND_NET_SOCKET_ENDPOINT, RIGHT_READ | RIGHT_WRITE | RIGHT_NET_SOCKET, 0, 0);
        tail.ipc_cap = make_token(102, KIND_IPC_ENDPOINT, RIGHT_IPC_SEND | RIGHT_IPC_RECV, 0, 0);
        tail.input_cap = make_token(103, KIND_INPUT_EVENT_RING, RIGHT_INPUT_READ, AEP_INPUT_RING_VA, PAGE_SIZE_4K as u64);

        let page = write_page(&AppContextV82Prefix::EMPTY, Some(&tail));
        let neg = negotiate_app_context(&page.0, 77, RevocationWatermark::NONE)
            .expect("valid v8.3 tail must negotiate");
        assert_eq!(neg.tier, AbiTier::NegotiatedV83);
        assert!(neg.net_sock_cap.is_granted());
        assert!(neg.ipc_cap.is_granted());
        assert!(neg.input_cap.is_granted());
        assert_eq!(neg.audio_cap, OptionalCapStatus::Missing);

        // Enforce ADM_SANDBOX_SENTINEL denial without bypassing it
        assert_eq!(
            validate_net_socket_dispatch(&neg.net_sock_cap, true, 11, 0x2000, 128),
            Err(AbiV83Error::SentinelRestricted)
        );
        assert!(validate_net_socket_dispatch(&neg.net_sock_cap, false, 11, 0x2000, 128).is_ok());
    }

    #[test]
    fn invalid_structure_sizes_and_versions_are_rejected() {
        // Small context page
        let tiny = [0u8; 256];
        assert_eq!(
            negotiate_app_context(&tiny, 1, RevocationWatermark::NONE),
            Err(AbiV83Error::ContextPageTooSmall)
        );

        // Bad tail magic (e.g., stale unzeroed physical frame data)
        let mut stale_tail = AppContextV2Tail::new_v83(1, 1);
        stale_tail.context_magic_v2 = 0xDEAD_BEEF_CAFE_BABE;
        let stale_page = write_page(&AppContextV82Prefix::EMPTY, Some(&stale_tail));
        assert_eq!(
            negotiate_app_context(&stale_page.0, 1, RevocationWatermark::NONE),
            Err(AbiV83Error::InvalidTailMagic)
        );

        // Truncated tail_size
        let mut trunc = AppContextV2Tail::new_v83(1, 1);
        trunc.tail_size = 64;
        let trunc_page = write_page(&AppContextV82Prefix::EMPTY, Some(&trunc));
        assert_eq!(
            negotiate_app_context(&trunc_page.0, 1, RevocationWatermark::NONE),
            Err(AbiV83Error::InvalidStructureSize)
        );

        // total_context_bytes > 4096 page bound
        let mut overflow = AppContextV2Tail::new_v83(1, 1);
        overflow.tail_size = 4096;
        overflow.total_context_bytes = 280 + 4096;
        let overflow_page = write_page(&AppContextV82Prefix::EMPTY, Some(&overflow));
        assert_eq!(
            negotiate_app_context(&overflow_page.0, 1, RevocationWatermark::NONE),
            Err(AbiV83Error::InvalidStructureSize)
        );
    }

    #[test]
    fn invalid_capability_handles_ownership_and_revocation() {
        // Forged zero kernel_seal on ipc_cap
        let mut bad_seal = AppContextV2Tail::new_v83(55, 2);
        bad_seal.granted_mask = CAP_BIT_IPC;
        bad_seal.ipc_cap = make_token(201, KIND_IPC_ENDPOINT, RIGHT_IPC_SEND | RIGHT_IPC_RECV, 0, 0);
        bad_seal.ipc_cap.kernel_seal = 0;
        let bad_seal_page = write_page(&AppContextV82Prefix::EMPTY, Some(&bad_seal));
        assert_eq!(
            negotiate_app_context(&bad_seal_page.0, 55, RevocationWatermark::NONE),
            Err(AbiV83Error::InvalidCapabilityHandle)
        );

        // Wrong domain ownership
        let mut valid_tail = AppContextV2Tail::new_v83(55, 2);
        valid_tail.granted_mask = CAP_BIT_IPC;
        valid_tail.ipc_cap = make_token(202, KIND_IPC_ENDPOINT, RIGHT_IPC_SEND | RIGHT_IPC_RECV, 0, 0);
        let page = write_page(&AppContextV82Prefix::EMPTY, Some(&valid_tail));
        assert_eq!(
            negotiate_app_context(&page.0, 99, RevocationWatermark::NONE),
            Err(AbiV83Error::InvalidOwnerDomain)
        );

        // Generation-based revocation & per-handle revocation
        let gen_revoked = RevocationWatermark {
            domain_id: 55,
            min_valid_generation: 3,
            revoked_handle: 0,
        };
        assert_eq!(
            negotiate_app_context(&page.0, 55, gen_revoked),
            Err(AbiV83Error::CapabilityRevoked)
        );
        let handle_revoked = RevocationWatermark {
            domain_id: 55,
            min_valid_generation: 1,
            revoked_handle: 202,
        };
        assert_eq!(
            negotiate_app_context(&page.0, 55, handle_revoked),
            Err(AbiV83Error::CapabilityRevoked)
        );
    }

    #[test]
    fn malformed_ipc_input_and_audio_bounds_checks() {
        let ipc_cap = OptionalCapStatus::Granted(make_token(
            301,
            KIND_IPC_ENDPOINT,
            RIGHT_IPC_SEND | RIGHT_IPC_RECV,
            0,
            0,
        ));
        assert!(validate_ipc_request(&ipc_cap, 0x0000_0028_0000_1000, 64).is_ok());
        assert_eq!(
            validate_ipc_request(&ipc_cap, 0xFFFF_8000_0000_0000, 64),
            Err(AbiV83Error::InvalidUserPointer)
        );
        assert_eq!(
            validate_ipc_request(&ipc_cap, 0x0000_0028_0000_1000, 257),
            Err(AbiV83Error::BufferOutOfBounds)
        );

        // Input cap with forbidden WRITE escalation must fail at negotiation
        let mut escalated = AppContextV2Tail::new_v83(12, 1);
        escalated.granted_mask = CAP_BIT_INPUT;
        escalated.input_cap = make_token(
            302,
            KIND_INPUT_EVENT_RING,
            RIGHT_INPUT_READ | RIGHT_WRITE,
            AEP_INPUT_RING_VA,
            PAGE_SIZE_4K as u64,
        );
        let esc_page = write_page(&AppContextV82Prefix::EMPTY, Some(&escalated));
        assert_eq!(
            negotiate_app_context(&esc_page.0, 12, RevocationWatermark::NONE),
            Err(AbiV83Error::PermissionEscalationDenied)
        );

        // Valid RO input ring checks
        let ro_input = OptionalCapStatus::Granted(make_token(
            303,
            KIND_INPUT_EVENT_RING,
            RIGHT_INPUT_READ,
            AEP_INPUT_RING_VA,
            PAGE_SIZE_4K as u64,
        ));
        assert!(validate_input_event_read(
            &ro_input,
            ASUTRA_INPUT_RING_MAGIC,
            128,
            4,
            0,
            1,
            b'a',
            false
        )
        .is_ok());
        assert_eq!(
            validate_input_event_read(&ro_input, 0xDEAD, 128, 4, 0, 1, b'a', false),
            Err(AbiV83Error::MalformedInputEvent)
        );
        assert_eq!(
            validate_input_event_read(&ro_input, ASUTRA_INPUT_RING_MAGIC, 128, 200, 0, 1, b'a', false),
            Err(AbiV83Error::BufferOutOfBounds)
        );

        // Audio RFC contract bounds (remains UNSUPPORTED in Kernel V8.1 runtime)
        let audio_cap = OptionalCapStatus::Granted(make_token(
            304,
            KIND_AUDIO_PCM_RING,
            RIGHT_READ | RIGHT_WRITE | RIGHT_AUDIO_PCM_IO,
            AEP_AUDIO_RING_VA,
            16 * 1024,
        ));
        assert!(validate_audio_submission(&audio_cap, ASUTRA_AUDIO_RING_MAGIC, 1, 48_000, 2, 4096, 1024, 512, 256).is_ok());
        assert_eq!(
            validate_audio_submission(&audio_cap, ASUTRA_AUDIO_RING_MAGIC, 9, 48_000, 2, 4096, 0, 0, 64),
            Err(AbiV83Error::UnsupportedAudioFormat)
        );
    }
}
