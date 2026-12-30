//! Live ABANTO Kernel ABI v8.3 Bindings (`#![no_std]`, zero dynamic heap).
//!
//! Connects Ring-3 `.aep` / `.adm` binaries to Kernel ABI v8.3 runtime interfaces:
//!   - `AppContextV2Tail` reader (`net_sock_cap`, `ipc_cap`, `input_cap`, `audio_cap`)
//!   - `AsutraAudioRing` (`magic = 0x4455_4141`, 48 kHz `PCM_S16LE`, <= 64 KiB RW+NX at `0x0038_0000_0000`)
//!   - `SyscallNumber::AudioSubmit = 37` (`sys_audio_submit`)
//!   - `NetDevice` & `FramebufferDevice` IPC/zero-copy surface bindings targeting
//!     `netstack.adm` (212), `asutra_gpu.adm` (217), and dynamically registered
//!     `awe.adm` (`>= ADM_DYNAMIC_ID_BASE = 256`, service `"abanto.web_engine"`)
//!   - Dynamic Service Registry lookup via `SyscallNumber::LookupService = 38` (`ServiceLookupResult`).

use alloc::vec::Vec;
use core::mem::{align_of, size_of};
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use crate::abi_v8_3_readiness::{
    negotiate_app_context, validate_audio_submission, validate_ipc_request, AbiV83Error,
    AppContextV2Tail, AppContextV82Prefix, CapabilityTokenContract, NegotiatedContextV83,
    OptionalCapStatus, RevocationWatermark, ABANTO_ABI_MAGIC, AEP_AUDIO_RING_VA, AEP_CONTEXT_VA,
    AEP_CONTEXT_V2_TAIL_MAGIC, AEP_CONTEXT_V2_TAIL_OFFSET, AEP_CONTEXT_V2_TAIL_VERSION,
    APP_CONTEXT_V2_MAGIC, ASUTRA_AUDIO_RING_MAGIC, CAP_BIT_AUDIO, CAP_BIT_INPUT, CAP_BIT_IPC,
    CAP_BIT_NET_SOCK, IPC_MSG_MAX, KIND_AUDIO_PCM_RING, KIND_IPC_ENDPOINT,
    KIND_NET_SOCKET_ENDPOINT, MAX_AUDIO_RING_BYTES, PAGE_SIZE_4K, RIGHT_AUDIO_PCM_IO, RIGHT_READ,
    RIGHT_WRITE,
};
#[cfg(feature = "abanto-kernel-v8-1")]
pub use abanto_abi::grant::GrantCreateRequest;
#[cfg(feature = "abanto-kernel-v8-1")]
pub use abanto_abi::syscall::{sys_grant_create, sys_ipc_recv, sys_ipc_send};
use crate::memory_budget::validate_ring3_user_ptr;
use crate::{
    AudioSink, DirtyRect, FramebufferDevice, HalError, IpcChannel, KernelHal, NetDevice,
    PlatformClock,
};

/// Canonical built-in driver IDs and dynamic service registry constants in ABANTO Kernel v8.3.
pub const ADM_ID_NETSTACK: u16 = 212;
pub const ADM_ID_ASUTRA_GPU: u16 = 217;
/// Base ID assigned dynamically by the kernel service registry (no hardcoded slot for `awe.adm`).
pub const ADM_DYNAMIC_ID_BASE: u16 = 256;
pub const AWE_SERVICE_NAME: &str = "abanto.web_engine";
pub const AWE_SERVICE_NAME_BYTES: &[u8; 17] = b"abanto.web_engine";
pub const AWE_SERVICE_NAME_CSTR: &[u8; 18] = b"abanto.web_engine\0";

/// Kernel ABI v8.3 audio capability, virtual address, and syscall numbers.
pub const AUDIO_RING_VA: u64 = AEP_AUDIO_RING_VA; // 0x0000_0038_0000_0000
pub const AUDIO_RING_MAX_BYTES: usize = MAX_AUDIO_RING_BYTES as usize; // 64 KiB
pub const CAP_KIND_AUDIO_PCM_RING: u32 = KIND_AUDIO_PCM_RING; // 19
pub const CAP_RIGHT_AUDIO_PCM_IO: u64 = RIGHT_AUDIO_PCM_IO; // 1 << 20
pub const ASUTRA_AUDIO_RING_VERSION: u16 = 1;
pub const AUDIO_FORMAT_PCM_S16LE: u16 = 1;
pub const AUDIO_FORMAT_PCM_F32LE: u16 = 2;
pub const AUDIO_SAMPLE_RATE_48KHZ: u32 = 48_000;
pub const AUDIO_CHANNELS_STEREO: u16 = 2;

/// ABANTO Kernel ABI v8.3 `SyscallNumber` slots.
pub const SYS_CONSOLE_WRITE: u64 = 1;
pub const SYS_YIELD: u64 = 2;
pub const SYS_GPU_SUBMIT: u64 = 3;
pub const SYS_IPC_SEND: u64 = 5;
pub const SYS_IPC_RECV: u64 = 6;
pub const SYS_QUERY_CLOCK: u64 = 7;
pub const SYS_NET_SOCKET_OPEN: u64 = 18;
pub const SYS_NET_CONNECT: u64 = 19;
pub const SYS_NET_SEND: u64 = 21;
pub const SYS_NET_RECV: u64 = 22;
pub const SYS_NET_POLL: u64 = 23;
pub const SYS_NET_CLOSE: u64 = 24;
pub const SYS_GDI_DISPATCH: u64 = 26;
pub const SYS_GRANT_CREATE: u64 = 27;
pub const SYS_GRANT_MAP: u64 = 28;
pub const SYS_GRANT_REVOKE: u64 = 29;
pub const SYS_DOORBELL_REGISTER: u64 = 30;
pub const SYS_DOORBELL_RING: u64 = 31;
pub const SYS_MMAP: u64 = 33;
pub const SYS_MUNMAP: u64 = 34;
pub const SYS_AUDIO_SUBMIT: u64 = 37;
pub const SYS_LOOKUP_SERVICE: u64 = 38;

/// `sys_mmap` protection and mapping flags (W^X enforced: never `PROT_WRITE | PROT_EXEC`).
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_ANONYMOUS: u64 = 0x20;

/// Dynamic browser arena targets backed by `sys_mmap` (128 MiB default, 512 MiB ceiling).
pub const DYNAMIC_ARENA_DEFAULT_BYTES: usize = 128 * 1024 * 1024;
pub const DYNAMIC_ARENA_MAX_BYTES: usize = 512 * 1024 * 1024;
pub const DYNAMIC_ARENA_CHUNK_BYTES: usize = 4 * 1024 * 1024; // 4 MiB growth increments

pub const AUDIO_FLAG_DRAIN: u64 = 1 << 0;
pub const AUDIO_FLAG_WAIT: u64 = 1 << 1;

pub const GRANT_MAGIC: u32 = 0x4752_5438; // "GRT8"
pub const GRANT_PERM_RW: u32 = 3;
pub const GRANT_FLAG_2M_HUGE: u32 = 1 << 1;
pub const GRANT_PEER_ANY_ADM: u64 = 0;
pub const GRANT_MAX_PAGES_4K: usize = 64;
pub const GRANT_MAX_4K_BYTES: usize = GRANT_MAX_PAGES_4K * PAGE_SIZE_4K; // 262_144
pub const GRANT_HUGE_2M_ALIGN: u64 = 2 * 1024 * 1024;
pub const GRANT_RIGHT_READ: u64 = 1 << 0;
pub const GRANT_RIGHT_WRITE: u64 = 1 << 1;

/// Official 48-byte zero-copy grant creation request (`SyscallNumber::GrantCreate = 27`).
#[cfg(not(feature = "abanto-kernel-v8-1"))]
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GrantCreateRequest {
    pub magic: u32,
    pub perms: u32,
    pub flags: u32,
    pub _pad: u32,
    pub owner_va: u64,
    pub byte_len: u64,
    pub peer_domain: u64,
    pub out_grant_id: u64,
}

const HOST_ENOSYS: i64 = -38;

// ============================================================================
// Raw x86_64 Syscall Boundary (Ring-3 `syscall` on target_os = "none")
// ============================================================================

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
unsafe fn raw_syscall1(num: u64, arg0: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") num,
            in("rdi") arg0,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
unsafe fn raw_syscall1(_num: u64, _arg0: u64) -> i64 {
    HOST_ENOSYS
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
unsafe fn raw_syscall2(num: u64, arg0: u64, arg1: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") num,
            in("rdi") arg0,
            in("rsi") arg1,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
unsafe fn raw_syscall2(_num: u64, _arg0: u64, _arg1: u64) -> i64 {
    HOST_ENOSYS
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
unsafe fn raw_syscall3(num: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") num,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
unsafe fn raw_syscall3(_num: u64, _arg0: u64, _arg1: u64, _arg2: u64) -> i64 {
    HOST_ENOSYS
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
unsafe fn raw_syscall4(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") num,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
unsafe fn raw_syscall4(_num: u64, _arg0: u64, _arg1: u64, _arg2: u64, _arg3: u64) -> i64 {
    HOST_ENOSYS
}

/// Requests anonymous RW+NX Ring-3 pages from `abanto-kernel-v8.1` (`SyscallNumber::Mmap = 33`).
#[inline]
pub fn sys_mmap_v83(addr_hint: u64, length: u64, prot: u64, flags: u64) -> i64 {
    if length == 0 || (length as usize) > DYNAMIC_ARENA_MAX_BYTES {
        return -22; // EINVAL
    }
    // Enforce strict W^X: reject executable+writable mappings.
    if (prot & 0x4) != 0 && (prot & PROT_WRITE) != 0 {
        return -13; // EACCES
    }
    unsafe { raw_syscall4(SYS_MMAP, addr_hint, length, prot, flags) }
}

/// Releases previously mapped Ring-3 pages (`SyscallNumber::Munmap = 34`).
#[inline]
pub fn sys_munmap_v83(addr: u64, length: u64) -> i64 {
    if addr == 0 || length == 0 {
        return -22;
    }
    unsafe { raw_syscall2(SYS_MUNMAP, addr, length) }
}

/// Allocates page-aligned RW+NX memory from the kernel via `sys_mmap_v83`.
/// Safe wrapper returning `(*mut u8, actual_bytes)` after Ring-3 canonical pointer validation.
pub fn request_kernel_pages(requested_bytes: usize) -> Result<(*mut u8, usize), HalError> {
    if requested_bytes == 0 || requested_bytes > DYNAMIC_ARENA_MAX_BYTES {
        return Err(HalError::OutOfMemory);
    }
    let page_mask = PAGE_SIZE_4K - 1;
    let len = requested_bytes
        .checked_add(page_mask)
        .map(|v| v & !page_mask)
        .ok_or(HalError::OutOfMemory)?;
    let va = sys_mmap_v83(0, len as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    if va <= 0 {
        return Err(HalError::OutOfMemory);
    }
    let addr = va as u64;
    validate_ring3_user_ptr(addr, len, PAGE_SIZE_4K).map_err(|_| HalError::CapabilityDenied)?;
    Ok((addr as *mut u8, len))
}

#[inline]
pub fn sys_audio_submit(cap_handle: u64, submitted_frames: u64, flags: u64) -> i64 {
    unsafe { raw_syscall3(SYS_AUDIO_SUBMIT, cap_handle, submitted_frames, flags) }
}

#[inline]
pub fn sys_ipc_send_v83(cap_handle: u64, payload: &[u8]) -> i64 {
    if cap_handle == 0 || payload.is_empty() || payload.len() > IPC_MSG_MAX {
        return -22; // EINVAL
    }
    #[cfg(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none"))]
    {
        sys_ipc_send(cap_handle, payload)
    }
    #[cfg(not(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none")))]
    unsafe {
        raw_syscall3(
            SYS_IPC_SEND,
            cap_handle,
            payload.as_ptr() as u64,
            payload.len() as u64,
        )
    }
}

#[inline]
pub fn sys_ipc_recv_v83(cap_handle: u64, out: &mut [u8]) -> i64 {
    out.fill(0);
    if cap_handle == 0 || out.is_empty() {
        return -22;
    }
    #[cfg(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none"))]
    {
        sys_ipc_recv(cap_handle, out)
    }
    #[cfg(not(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none")))]
    unsafe {
        raw_syscall3(
            SYS_IPC_RECV,
            cap_handle,
            out.as_mut_ptr() as u64,
            out.len() as u64,
        )
    }
}

#[inline]
pub fn sys_gpu_submit_v83(cap_handle: u64) -> i64 {
    unsafe { raw_syscall1(SYS_GPU_SUBMIT, cap_handle) }
}

#[inline]
pub fn sys_gdi_dispatch_v83(cap_handle: u64, cmd_ptr: u64, cmd_len: u64) -> i64 {
    unsafe { raw_syscall3(SYS_GDI_DISPATCH, cap_handle, cmd_ptr, cmd_len) }
}

/// Creates a zero-copy grant (`SyscallNumber::GrantCreate = 27`).
/// Official ABI v8.3 signature passes `(req_ptr, size_of::<GrantCreateRequest>(), 0)` with `GRANT_MAGIC`.
/// Enforces 4096-byte page alignment on `owner_va` and `byte_len` and `<= 64` 4K pages (`262_144` bytes)
/// unless `GRANT_FLAG_2M_HUGE` is set with a 2 MiB-aligned buffer.
#[inline]
pub fn sys_grant_create_v83(req: &mut GrantCreateRequest) -> i64 {
    let page_mask = (PAGE_SIZE_4K as u64) - 1;
    if req.magic != GRANT_MAGIC
        || req.owner_va == 0
        || req.byte_len == 0
        || (req.owner_va & page_mask) != 0
        || (req.byte_len & page_mask) != 0
    {
        return -22; // EINVAL
    }
    if (req.flags & GRANT_FLAG_2M_HUGE) == 0 {
        if req.byte_len > GRANT_MAX_4K_BYTES as u64 {
            return -22;
        }
    } else if (req.owner_va & (GRANT_HUGE_2M_ALIGN - 1)) != 0 {
        return -22;
    }

    req.out_grant_id = 0;
    let rc = {
        #[cfg(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none"))]
        {
            sys_grant_create(req)
        }
        #[cfg(not(all(feature = "abanto-kernel-v8-1", target_arch = "x86_64", target_os = "none")))]
        unsafe {
            raw_syscall3(
                SYS_GRANT_CREATE,
                req as *mut GrantCreateRequest as u64,
                size_of::<GrantCreateRequest>() as u64,
                0,
            )
        }
    };
    if rc >= 0 && req.out_grant_id == 0 && rc > 0 {
        req.out_grant_id = rc as u64;
    }
    rc
}

/// Allocates a GrantCreate entry for a page-aligned Ring-3 surface and returns `(rc, out_grant_id)`.
pub fn grant_create_surface_v83(
    owner_va: u64,
    raw_byte_len: usize,
    peer_domain: u64,
    perms: u32,
) -> (i64, u64) {
    let page_mask = PAGE_SIZE_4K - 1;
    if owner_va == 0 || raw_byte_len == 0 || (owner_va & page_mask as u64) != 0 {
        return (-22, 0);
    }
    let Some(aligned_len) = raw_byte_len.checked_add(page_mask).map(|v| v & !page_mask) else {
        return (-22, 0);
    };
    let flags = if aligned_len > GRANT_MAX_4K_BYTES {
        if (owner_va & (GRANT_HUGE_2M_ALIGN - 1)) != 0 {
            return (-22, 0);
        }
        GRANT_FLAG_2M_HUGE
    } else {
        0
    };
    let mut req = GrantCreateRequest {
        magic: GRANT_MAGIC,
        perms,
        flags,
        _pad: 0,
        owner_va,
        byte_len: aligned_len as u64,
        peer_domain,
        out_grant_id: 0,
    };
    let rc = sys_grant_create_v83(&mut req);
    let grant_id = if rc >= 0 { req.out_grant_id } else { 0 };
    (rc, grant_id)
}

#[inline]
pub fn sys_grant_map_v83(grant_id: u64, target_vaddr: u64, rights: u64) -> i64 {
    unsafe { raw_syscall3(SYS_GRANT_MAP, grant_id, target_vaddr, rights) }
}

#[inline]
pub fn sys_grant_revoke_v83(grant_id: u64) -> i64 {
    unsafe { raw_syscall1(SYS_GRANT_REVOKE, grant_id) }
}

#[inline]
pub fn sys_doorbell_ring_v83(doorbell_handle: u64) -> i64 {
    unsafe { raw_syscall1(SYS_DOORBELL_RING, doorbell_handle) }
}

#[inline]
pub fn sys_query_clock_v83() -> u64 {
    let v = unsafe { raw_syscall1(SYS_QUERY_CLOCK, 0) };
    if v < 0 { 0 } else { v as u64 }
}

#[inline]
pub fn sys_yield_v83() -> i64 {
    unsafe { raw_syscall1(SYS_YIELD, 0) }
}

/// Official result envelope populated by `SyscallNumber::LookupService = 38` (88 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ServiceLookupResult {
    pub service_id: u16,
    pub slot_id: u16,
    pub pkg_kind: u8,
    pub flags: u8,
    pub name_len: u8,
    pub _pad: u8,
    pub ipc_cap: CapabilityTokenContract,
    pub service_name: [u8; 32],
}

impl ServiceLookupResult {
    pub const EMPTY: Self = Self {
        service_id: 0,
        slot_id: 0,
        pkg_kind: 0,
        flags: 0,
        name_len: 0,
        _pad: 0,
        ipc_cap: CapabilityTokenContract::EMPTY,
        service_name: [0u8; 32],
    };

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.service_id >= ADM_DYNAMIC_ID_BASE
            && self.ipc_cap.kind == KIND_IPC_ENDPOINT
            && self.ipc_cap.handle != 0
            && self.ipc_cap.kernel_seal != 0
    }
}

/// Resolves a dynamically registered OS service name (e.g. `"abanto.web_engine"`)
/// via `SyscallNumber::LookupService = 38` into its dynamic `service_id` (`>= 256`)
/// and attenuated `IpcEndpoint` capability token.
/// Official kernel Syscall 38 takes `(name_ptr, name_len, out_ptr)` and returns `service_id as i64 >= 1`.
#[inline]
pub fn sys_lookup_service(service_name: &str, out: &mut ServiceLookupResult) -> i64 {
    *out = ServiceLookupResult::EMPTY;
    let bytes = service_name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return -22; // EINVAL
    }
    let rc = unsafe {
        raw_syscall3(
            SYS_LOOKUP_SERVICE,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            out as *mut ServiceLookupResult as u64,
        )
    };
    if rc >= 1 && out.service_id == 0 && rc <= u16::MAX as i64 {
        out.service_id = rc as u16;
    }
    rc
}

// ============================================================================
// AppContextV2Tail Live Capability Extraction
// ============================================================================

/// Reads and validates `AppContextV2Tail` from a mapped `AEP_CONTEXT_VA` (4 KiB page)
/// at byte offset `512` (`0x200`) with an explicit expected `domain_id` and revocation watermark.
///
/// # Safety
/// `ctx_vaddr` must point to a readable 4 KiB mapped `AppContext` page in Ring-3.
pub unsafe fn read_app_context_v2_tail(
    ctx_vaddr: u64,
    expected_domain_id: u64,
    revocation: RevocationWatermark,
) -> Result<NegotiatedContextV83, AbiV83Error> {
    if validate_ring3_user_ptr(ctx_vaddr, PAGE_SIZE_4K, align_of::<AppContextV82Prefix>()).is_err()
    {
        return Err(AbiV83Error::InvalidUserPointer);
    }
    let page = unsafe { core::slice::from_raw_parts(ctx_vaddr as *const u8, PAGE_SIZE_4K) };
    negotiate_app_context(page, expected_domain_id, revocation)
}

/// Reads and validates `AppContextV2Tail` from `ctx_vaddr` (or default `AEP_CONTEXT_VA` when `0`)
/// at official byte offset `512` (`AEP_CONTEXT_V2_TAIL_OFFSET`) and enforces v8.3 capability
/// non-escalation invariants (`net_sock_cap`, `ipc_cap`, `input_cap` RO+NX, `audio_cap`).
///
/// Falls back cleanly to `AbiTier::LegacyV82` when `tail.magic == 0`.
///
/// # Safety
/// `ctx_vaddr` (or `AEP_CONTEXT_VA` if `ctx_vaddr == 0`) must point to a mapped 4 KiB context page.
pub unsafe fn read_app_context_v2_tail_from_ctx_ptr(
    ctx_vaddr: u64,
) -> Result<(AppContextV82Prefix, AppContextV2Tail, NegotiatedContextV83), AbiV83Error> {
    let addr = if ctx_vaddr == 0 { AEP_CONTEXT_VA } else { ctx_vaddr };
    if validate_ring3_user_ptr(addr, PAGE_SIZE_4K, align_of::<AppContextV82Prefix>()).is_err() {
        return Err(AbiV83Error::InvalidUserPointer);
    }
    let page = unsafe { core::slice::from_raw_parts(addr as *const u8, PAGE_SIZE_4K) };
    let prefix = unsafe { core::ptr::read_unaligned(page.as_ptr() as *const AppContextV82Prefix) };
    if prefix.abi_magic != ABANTO_ABI_MAGIC {
        return Err(AbiV83Error::InvalidLegacyAbiMagic);
    }
    let tail = unsafe {
        core::ptr::read_unaligned(
            page.as_ptr().add(AEP_CONTEXT_V2_TAIL_OFFSET) as *const AppContextV2Tail
        )
    };
    let domain_hint = (prefix.app_id as u64).max(1);
    let negotiated = negotiate_app_context(page, domain_hint, RevocationWatermark::NONE)?;
    Ok((prefix, tail, negotiated))
}

/// Helper converting optional token into raw capability mask bit summary.
#[inline]
pub const fn granted_mask_from_negotiated(neg: &NegotiatedContextV83) -> u32 {
    let mut m = 0u32;
    if neg.net_sock_cap.is_granted() {
        m |= CAP_BIT_NET_SOCK;
    }
    if neg.ipc_cap.is_granted() {
        m |= CAP_BIT_IPC;
    }
    if neg.input_cap.is_granted() {
        m |= CAP_BIT_INPUT;
    }
    if neg.audio_cap.is_granted() {
        m |= CAP_BIT_AUDIO;
    }
    m
}

// ============================================================================
// Live AsutraAudioRing (`magic = 0x4455_4141`, 48 kHz PCM_S16LE, <= 64 KiB RW+NX)
// ============================================================================

/// 64-byte cacheline-aligned SPSC ring cursor preventing false sharing.
#[repr(C, align(64))]
pub struct AudioRingCursor {
    pub index: AtomicU32,
    pub _pad: [u8; 60],
}

impl AudioRingCursor {
    pub const fn zero() -> Self {
        Self {
            index: AtomicU32::new(0),
            _pad: [0u8; 60],
        }
    }
}

/// Live ABANTO Kernel ABI v8.3 shared PCM audio ring header (`AsutraAudioRing`).
/// Mapped 64 KiB RW+NX at `AUDIO_RING_VA = 0x0000_0038_0000_0000`.
/// Immediately followed at `+size_of::<AsutraAudioRing>()` (4096 bytes) by
/// `capacity_frames * channels` interleaved `i16` (`PCM_S16LE`) samples.
#[repr(C, align(4096))]
pub struct AsutraAudioRing {
    pub magic: u32,                    // 0x4455_4141 ("AAUD")
    pub version: u16,                  // 1
    pub format: u16,                   // 1 = PCM_S16LE
    pub sample_rate_hz: u32,           // 48_000
    pub channels: u16,                 // 1 or 2
    pub _hdr_pad0: u16,
    pub capacity_frames: u32,          // non-zero power of two (e.g. 4096)
    pub watermark_frames: u32,         // consumer wakeup watermark (e.g. 512)
    pub completed_frames: AtomicU64,
    pub underrun_count: AtomicU64,
    pub presentation_pts_us: AtomicU64,
    pub _hdr_pad1: [u8; 16],
    pub tail: AudioRingCursor,         // producer cursor (Ring-3 writes with Release)
    pub head: AudioRingCursor,         // consumer cursor (kernel/audio.adm writes with Release)
}

impl AsutraAudioRing {
    pub fn init_pcm_s16le(
        &mut self,
        sample_rate_hz: u32,
        channels: u16,
        capacity_frames: u32,
        watermark_frames: u32,
    ) {
        self.magic = ASUTRA_AUDIO_RING_MAGIC;
        self.version = ASUTRA_AUDIO_RING_VERSION;
        self.format = AUDIO_FORMAT_PCM_S16LE;
        self.sample_rate_hz = sample_rate_hz;
        self.channels = channels;
        self._hdr_pad0 = 0;
        self.capacity_frames = capacity_frames;
        self.watermark_frames = watermark_frames;
        self.completed_frames.store(0, Ordering::Relaxed);
        self.underrun_count.store(0, Ordering::Relaxed);
        self.presentation_pts_us.store(0, Ordering::Relaxed);
        self._hdr_pad1 = [0u8; 16];
        self.tail.index.store(0, Ordering::Release);
        self.head.index.store(0, Ordering::Release);
    }

    #[inline]
    pub fn validate_header(&self, mapped_byte_len: usize) -> Result<(), HalError> {
        if self.magic != ASUTRA_AUDIO_RING_MAGIC {
            return Err(HalError::InvalidArgument);
        }
        if self.version != ASUTRA_AUDIO_RING_VERSION || self.format != AUDIO_FORMAT_PCM_S16LE {
            return Err(HalError::InvalidArgument);
        }
        if !(8_000..=192_000).contains(&self.sample_rate_hz) || !matches!(self.channels, 1 | 2) {
            return Err(HalError::InvalidArgument);
        }
        if self.capacity_frames == 0 || !self.capacity_frames.is_power_of_two() {
            return Err(HalError::InvalidArgument);
        }
        let sample_bytes = (self.capacity_frames as usize)
            .checked_mul(self.channels as usize)
            .and_then(|n| n.checked_mul(size_of::<i16>()))
            .ok_or(HalError::InvalidArgument)?;
        let total_bytes = size_of::<Self>()
            .checked_add(sample_bytes)
            .ok_or(HalError::InvalidArgument)?;
        if total_bytes > mapped_byte_len || mapped_byte_len > AUDIO_RING_MAX_BYTES {
            return Err(HalError::OutOfMemory);
        }
        Ok(())
    }

    #[inline]
    pub fn free_frames(&self) -> u32 {
        let tail = self.tail.index.load(Ordering::Acquire);
        let head = self.head.index.load(Ordering::Acquire);
        let used = tail.wrapping_sub(head);
        self.capacity_frames.saturating_sub(used)
    }

    #[inline]
    unsafe fn samples_base_mut(&mut self) -> *mut i16 {
        unsafe { (self as *mut Self as *mut u8).add(size_of::<Self>()) as *mut i16 }
    }
}

/// Live `AudioSink` backed by Kernel ABI v8.3 `AsutraAudioRing` + `SyscallNumber::AudioSubmit (37)`.
pub struct AbantoAudioRingSink {
    pub audio_cap: OptionalCapStatus,
    pub ring_vaddr: u64,
    pub submit_fn: fn(u64, u64, u64) -> i64,
    pub submitted_frames_total: u64,
    pub require_canonical_ring_va: bool,
}

impl AbantoAudioRingSink {
    pub fn ungranted() -> Self {
        Self {
            audio_cap: OptionalCapStatus::Missing,
            ring_vaddr: 0,
            submit_fn: sys_audio_submit,
            submitted_frames_total: 0,
            require_canonical_ring_va: true,
        }
    }

    pub fn from_cap(audio_cap: OptionalCapStatus) -> Self {
        let ring_vaddr = match audio_cap {
            OptionalCapStatus::Granted(tok) => tok.base_vaddr,
            OptionalCapStatus::Missing => 0,
        };
        Self {
            audio_cap,
            ring_vaddr,
            submit_fn: sys_audio_submit,
            submitted_frames_total: 0,
            require_canonical_ring_va: true,
        }
    }

    /// Host/unit-test constructor permitting custom aligned `AsutraAudioRing` storage & submit hook.
    pub fn with_ring_and_submit(
        audio_cap: CapabilityTokenContract,
        ring_vaddr: u64,
        submit_fn: fn(u64, u64, u64) -> i64,
    ) -> Self {
        Self {
            audio_cap: OptionalCapStatus::Granted(audio_cap),
            ring_vaddr,
            submit_fn,
            submitted_frames_total: 0,
            require_canonical_ring_va: false,
        }
    }

    pub fn drain(&mut self) -> Result<(), HalError> {
        let tok = self.audio_cap.token().ok_or(HalError::CapabilityDenied)?;
        let rc = (self.submit_fn)(tok.handle, 0, AUDIO_FLAG_DRAIN);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(())
        }
    }
}

impl AudioSink for AbantoAudioRingSink {
    fn sample_rate_hz(&self) -> u32 {
        let Some(tok) = self.audio_cap.token() else {
            return AUDIO_SAMPLE_RATE_48KHZ;
        };
        if self.ring_vaddr == 0
            || validate_ring3_user_ptr(self.ring_vaddr, size_of::<AsutraAudioRing>(), 4096).is_err()
        {
            return AUDIO_SAMPLE_RATE_48KHZ;
        }
        if tok.byte_len < size_of::<AsutraAudioRing>() as u64 {
            return AUDIO_SAMPLE_RATE_48KHZ;
        }
        let ring = unsafe { &*(self.ring_vaddr as *const AsutraAudioRing) };
        if ring.magic == ASUTRA_AUDIO_RING_MAGIC && ring.sample_rate_hz != 0 {
            ring.sample_rate_hz
        } else {
            AUDIO_SAMPLE_RATE_48KHZ
        }
    }

    fn write_pcm_s16le(&mut self, samples: &[i16]) -> Result<usize, HalError> {
        let tok = *self.audio_cap.token().ok_or(HalError::CapabilityDenied)?;
        if tok.kind != CAP_KIND_AUDIO_PCM_RING
            || (tok.rights & (RIGHT_READ | RIGHT_WRITE | CAP_RIGHT_AUDIO_PCM_IO))
                != (RIGHT_READ | RIGHT_WRITE | CAP_RIGHT_AUDIO_PCM_IO)
            || tok.handle == 0
            || tok.kernel_seal == 0
        {
            return Err(HalError::CapabilityDenied);
        }
        if self.require_canonical_ring_va && tok.base_vaddr == 0 {
            return Err(HalError::CapabilityDenied);
        }
        let mapped_len = tok.byte_len as usize;
        if mapped_len == 0 || mapped_len > AUDIO_RING_MAX_BYTES {
            return Err(HalError::OutOfMemory);
        }
        if self.ring_vaddr == 0
            || validate_ring3_user_ptr(self.ring_vaddr, mapped_len, 4096).is_err()
        {
            return Err(HalError::InvalidArgument);
        }

        let ring = unsafe { &mut *(self.ring_vaddr as *mut AsutraAudioRing) };
        ring.validate_header(mapped_len)?;

        let ch = ring.channels as usize;
        if samples.is_empty() || samples.len() % ch != 0 {
            return Err(HalError::InvalidArgument);
        }

        let requested_frames = samples.len() / ch;
        let tail = ring.tail.index.load(Ordering::Acquire);
        let head = ring.head.index.load(Ordering::Acquire);
        let used = tail.wrapping_sub(head);
        if used > ring.capacity_frames {
            return Err(HalError::IoFailure(-5));
        }
        let free_frames = (ring.capacity_frames - used) as usize;
        let submit_frames = requested_frames.min(free_frames);
        if submit_frames == 0 {
            return Err(HalError::WouldBlock);
        }

        validate_audio_submission(
            &self.audio_cap,
            ring.magic,
            ring.format,
            ring.sample_rate_hz,
            ring.channels,
            ring.capacity_frames,
            tail,
            head,
            submit_frames as u32,
        )
        .map_err(|_| HalError::InvalidArgument)?;

        let mask = (ring.capacity_frames - 1) as usize;
        let dst_base = unsafe { ring.samples_base_mut() };
        for f in 0..submit_frames {
            let slot = (tail as usize + f) & mask;
            let dst_off = slot * ch;
            let src_off = f * ch;
            for c in 0..ch {
                unsafe {
                    core::ptr::write_volatile(dst_base.add(dst_off + c), samples[src_off + c]);
                }
            }
        }

        fence(Ordering::Release);
        let new_tail = tail.wrapping_add(submit_frames as u32);
        ring.tail.index.store(new_tail, Ordering::Release);

        let accepted = (self.submit_fn)(tok.handle, submit_frames as u64, 0);
        if accepted < 0 {
            return Err(match accepted {
                -11 => HalError::WouldBlock,
                -1 | -13 => HalError::CapabilityDenied,
                -38 => HalError::Unimplemented,
                other => HalError::IoFailure(other as i32),
            });
        }
        let accepted_frames = (accepted as usize).min(submit_frames);
        self.submitted_frames_total = self.submitted_frames_total.saturating_add(accepted_frames as u64);
        Ok(accepted_frames * ch)
    }
}

// ============================================================================
// IPC Channel, NetDevice (netstack.adm 212 / dynamic awe.adm >=256), FramebufferDevice (asutra_gpu.adm 217)
// ============================================================================

/// Live `IpcChannel` backed by `ipc_cap` and `SyscallNumber::IpcSend (5) / IpcRecv (6)`.
pub struct AbantoIpcSurface {
    pub ipc_cap: OptionalCapStatus,
}

impl AbantoIpcSurface {
    pub const fn from_cap(ipc_cap: OptionalCapStatus) -> Self {
        Self { ipc_cap }
    }

    pub fn send_frame(&self, bytes: &[u8]) -> Result<(), HalError> {
        validate_ipc_request(&self.ipc_cap, bytes.as_ptr() as u64, bytes.len())
            .map_err(|_| HalError::CapabilityDenied)?;
        let tok = self.ipc_cap.token().ok_or(HalError::CapabilityDenied)?;
        let rc = sys_ipc_send_v83(tok.handle, bytes);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(())
        }
    }

    pub fn try_recv_into(&self, buf: &mut [u8]) -> Result<usize, HalError> {
        let rc = self.try_recv_with_rc(buf)?;
        if rc <= 0 {
            Ok(0)
        } else {
            Ok((rc as usize).min(buf.len()))
        }
    }

    pub fn try_recv_with_rc(&self, buf: &mut [u8]) -> Result<i64, HalError> {
        buf.fill(0);
        let tok = self.ipc_cap.token().ok_or(HalError::CapabilityDenied)?;
        if buf.is_empty() || validate_ring3_user_ptr(buf.as_mut_ptr() as u64, buf.len(), 1).is_err()
        {
            return Err(HalError::InvalidArgument);
        }
        Ok(sys_ipc_recv_v83(tok.handle, buf))
    }
}

impl IpcChannel for AbantoIpcSurface {
    fn send_message(&mut self, payload: &[u8]) -> Result<(), HalError> {
        self.send_frame(payload)
    }

    fn try_recv_message(&mut self, out: &mut Vec<u8>) -> Result<bool, HalError> {
        let mut buf = [0u8; IPC_MSG_MAX];
        let n = self.try_recv_into(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        out.extend_from_slice(&buf[..n]);
        Ok(true)
    }
}

/// Zero-heap wire packet for `NetDevice` requests routed over `ipc_cap` to `netstack.adm (212)` or dynamic `awe.adm (>= 256)`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct IpcNetMsg {
    pub magic: u32,       // 0x4E45_5433 ("NET3")
    pub target_adm: u16,  // ADM_ID_NETSTACK (212) or dynamically assigned awe.adm (>= ADM_DYNAMIC_ID_BASE)
    pub op: u16,          // 1=OpenConnect, 2=Send, 3=Recv, 4=Close, 5=DnsResolve, 6=UdpExchange
    pub stream_id: i32,
    pub port: u16,
    pub payload_len: u16,
    pub peer_ip: [u8; 4],
    pub status: i32,
    pub payload: [u8; 224], // 24 + 224 = 248B <= IPC_MSG_MAX (256B)
}

impl IpcNetMsg {
    pub const MAGIC: u32 = 0x4E45_5433;
    pub const EMPTY: Self = Self {
        magic: Self::MAGIC,
        target_adm: ADM_ID_NETSTACK,
        op: 0,
        stream_id: -1,
        port: 0,
        payload_len: 0,
        peer_ip: [0; 4],
        status: 0,
        payload: [0; 224],
    };
}

/// Mirror of `abanto_abi::net_socket::NetSocketRequest` (stable `#[repr(C)]` layout across v8.2 & v8.3).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct RawNetSocketRequest {
    pub op: u32,
    pub proto: u8,
    pub _pad0: [u8; 3],
    pub conduit_slot: i32,
    pub status_code: i32,
    pub peer_ip: [u8; 4],
    pub port: u16,
    pub host_len: u16,
    pub host: [u8; 96],
    pub data_ptr: u64,
    pub data_len: u32,
    pub data_cap: u32,
    pub bytes_transferred: u32,
    pub _reserved: u32,
}

impl RawNetSocketRequest {
    pub const EMPTY: Self = Self {
        op: 0,
        proto: 1, // TCP
        _pad0: [0; 3],
        conduit_slot: -1,
        status_code: 0,
        peer_ip: [0; 4],
        port: 0,
        host_len: 0,
        host: [0; 96],
        data_ptr: 0,
        data_len: 0,
        data_cap: 0,
        bytes_transferred: 0,
        _reserved: 0,
    };
}

/// Live ABI v8.3 `NetDevice` bound to `netstack.adm` (212) via `net_sock_cap` syscalls (18..24)
/// or `ipc_cap` (`IpcSend`/`IpcRecv`) routed to `netstack.adm` (212) / dynamic `awe.adm` (`>= 256`).
pub struct AbantoIpcNetDevice {
    pub net_sock_cap: OptionalCapStatus,
    pub ipc_cap: OptionalCapStatus,
    pub target_adm: u16,
}

impl AbantoIpcNetDevice {
    pub const fn new(net_sock_cap: OptionalCapStatus, ipc_cap: OptionalCapStatus) -> Self {
        Self {
            net_sock_cap,
            ipc_cap,
            target_adm: ADM_ID_NETSTACK,
        }
    }

    pub const fn targeting_awe(
        net_sock_cap: OptionalCapStatus,
        ipc_cap: OptionalCapStatus,
        dynamic_module_id: u16,
    ) -> Self {
        Self {
            net_sock_cap,
            ipc_cap,
            target_adm: dynamic_module_id,
        }
    }

    fn ipc_roundtrip(&self, req: &IpcNetMsg) -> Result<IpcNetMsg, HalError> {
        let tok = self.ipc_cap.token().ok_or(HalError::CapabilityDenied)?;
        let tx_bytes = unsafe {
            core::slice::from_raw_parts(req as *const IpcNetMsg as *const u8, size_of::<IpcNetMsg>())
        };
        if sys_ipc_send_v83(tok.handle, tx_bytes) < 0 {
            return Err(HalError::IoFailure(-5));
        }
        let mut rx_msg = IpcNetMsg::EMPTY;
        let rx_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                &mut rx_msg as *mut IpcNetMsg as *mut u8,
                size_of::<IpcNetMsg>(),
            )
        };
        let n = sys_ipc_recv_v83(tok.handle, rx_bytes);
        if n < size_of::<IpcNetMsg>() as i64 || rx_msg.magic != IpcNetMsg::MAGIC {
            return Err(HalError::WouldBlock);
        }
        if rx_msg.status < 0 {
            return Err(HalError::IoFailure(rx_msg.status));
        }
        Ok(rx_msg)
    }
}

impl NetDevice for AbantoIpcNetDevice {
    type StreamId = i32;

    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<Self::StreamId, HalError> {
        if let Some(tok) = self.net_sock_cap.token() {
            if tok.kind == KIND_NET_SOCKET_ENDPOINT {
                let mut req = RawNetSocketRequest::EMPTY;
                req.op = 1; // Open
                if unsafe { raw_syscall2(SYS_NET_SOCKET_OPEN, tok.handle, &mut req as *mut _ as u64) } < 0 {
                    return Err(HalError::IoFailure(-5));
                }
                let copy_len = host.len().min(req.host.len());
                req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
                req.host_len = copy_len as u16;
                req.port = port;
                req.op = 2; // Connect
                if unsafe { raw_syscall2(SYS_NET_CONNECT, tok.handle, &mut req as *mut _ as u64) } < 0 {
                    return Err(HalError::ConnectionRefused);
                }
                return Ok(req.conduit_slot);
            }
        }

        let mut msg = IpcNetMsg::EMPTY;
        msg.target_adm = self.target_adm;
        msg.op = 1;
        msg.port = port;
        let len = host.len().min(msg.payload.len());
        msg.payload[..len].copy_from_slice(&host.as_bytes()[..len]);
        msg.payload_len = len as u16;
        let resp = self.ipc_roundtrip(&msg)?;
        Ok(resp.stream_id)
    }

    fn tcp_send(&mut self, stream: Self::StreamId, data: &[u8]) -> Result<usize, HalError> {
        if let Some(tok) = self.net_sock_cap.token() {
            if tok.kind == KIND_NET_SOCKET_ENDPOINT {
                let mut req = RawNetSocketRequest::EMPTY;
                req.op = 4; // Send
                req.conduit_slot = stream;
                req.data_ptr = data.as_ptr() as u64;
                req.data_len = data.len() as u32;
                let rc = unsafe { raw_syscall2(SYS_NET_SEND, tok.handle, &mut req as *mut _ as u64) };
                return if rc < 0 {
                    Err(HalError::IoFailure(rc as i32))
                } else {
                    Ok(req.bytes_transferred as usize)
                };
            }
        }

        let chunk = data.len().min(224);
        let mut msg = IpcNetMsg::EMPTY;
        msg.target_adm = self.target_adm;
        msg.op = 2;
        msg.stream_id = stream;
        msg.payload_len = chunk as u16;
        msg.payload[..chunk].copy_from_slice(&data[..chunk]);
        let resp = self.ipc_roundtrip(&msg)?;
        Ok(resp.payload_len as usize)
    }

    fn tcp_recv(&mut self, stream: Self::StreamId, out: &mut [u8]) -> Result<usize, HalError> {
        if let Some(tok) = self.net_sock_cap.token() {
            if tok.kind == KIND_NET_SOCKET_ENDPOINT {
                let mut req = RawNetSocketRequest::EMPTY;
                req.op = 5; // Recv
                req.conduit_slot = stream;
                req.data_ptr = out.as_mut_ptr() as u64;
                req.data_cap = out.len() as u32;
                let rc = unsafe { raw_syscall2(SYS_NET_RECV, tok.handle, &mut req as *mut _ as u64) };
                return if rc < 0 {
                    Err(HalError::IoFailure(rc as i32))
                } else {
                    Ok(req.bytes_transferred as usize)
                };
            }
        }

        let mut msg = IpcNetMsg::EMPTY;
        msg.target_adm = self.target_adm;
        msg.op = 3;
        msg.stream_id = stream;
        msg.payload_len = out.len().min(224) as u16;
        let resp = self.ipc_roundtrip(&msg)?;
        let n = (resp.payload_len as usize).min(out.len()).min(resp.payload.len());
        out[..n].copy_from_slice(&resp.payload[..n]);
        Ok(n)
    }

    fn tcp_close(&mut self, stream: Self::StreamId) -> Result<(), HalError> {
        if let Some(tok) = self.net_sock_cap.token() {
            if tok.kind == KIND_NET_SOCKET_ENDPOINT {
                let mut req = RawNetSocketRequest::EMPTY;
                req.op = 7; // Close
                req.conduit_slot = stream;
                let rc = unsafe { raw_syscall2(SYS_NET_CLOSE, tok.handle, &mut req as *mut _ as u64) };
                return if rc < 0 { Err(HalError::IoFailure(rc as i32)) } else { Ok(()) };
            }
        }
        let mut msg = IpcNetMsg::EMPTY;
        msg.target_adm = self.target_adm;
        msg.op = 4;
        msg.stream_id = stream;
        let _ = self.ipc_roundtrip(&msg)?;
        Ok(())
    }

    fn dns_resolve(&mut self, host: &str) -> Result<[u8; 4], HalError> {
        if let Some(tok) = self.net_sock_cap.token() {
            if tok.kind == KIND_NET_SOCKET_ENDPOINT {
                let mut req = RawNetSocketRequest::EMPTY;
                req.op = 8; // DnsResolve
                let copy_len = host.len().min(req.host.len());
                req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
                req.host_len = copy_len as u16;
                let rc = unsafe { raw_syscall2(SYS_NET_POLL, tok.handle, &mut req as *mut _ as u64) };
                if rc < 0 || req.status_code < 0 || req.peer_ip == [0, 0, 0, 0] {
                    return Err(HalError::DnsFailed);
                }
                return Ok(req.peer_ip);
            }
        }
        let mut msg = IpcNetMsg::EMPTY;
        msg.target_adm = self.target_adm;
        msg.op = 5;
        let copy_len = host.len().min(msg.payload.len());
        msg.payload[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        msg.payload_len = copy_len as u16;
        let resp = self.ipc_roundtrip(&msg)?;
        if resp.peer_ip == [0, 0, 0, 0] {
            Err(HalError::DnsFailed)
        } else {
            Ok(resp.peer_ip)
        }
    }
}

/// Zero-copy shared framebuffer surface message dispatched to `asutra_gpu.adm` (217) / dynamic `awe.adm` (`>= 256`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ZeroCopyPresentMsg {
    pub magic: u32,       // 0x4750_5533 ("GPU3")
    pub target_adm: u16,  // ADM_ID_ASUTRA_GPU (217) or dynamically assigned awe.adm (>= ADM_DYNAMIC_ID_BASE)
    pub _pad: u16,
    pub grant_id: u64,    // GrantCreate ID of shared ARGB8888 surface
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub dirty_x: u32,
    pub dirty_y: u32,
    pub dirty_w: u32,
    pub dirty_h: u32,
    pub frame_seq: u32,
}

impl ZeroCopyPresentMsg {
    pub const MAGIC: u32 = 0x4750_5533;
}

/// Live `FramebufferDevice` bound to a zero-copy ARGB8888 surface (`GrantCreate` -> `asutra_gpu.adm` 217)
/// plus `gpu_ring_cap` / `ipc_cap` submission.
pub struct AbantoAweFramebuffer {
    pub surface_ptr: *mut u32,
    pub surface_len_pixels: usize,
    pub width: u32,
    pub height: u32,
    pub grant_id: u64,
    pub grant_rc: i64,
    pub gpu_ring_handle: u64,
    pub ipc_cap: OptionalCapStatus,
    pub target_adm: u16,
    pub frame_seq: u32,
}

impl AbantoAweFramebuffer {
    pub fn from_static_surface(
        surface: &mut [u32],
        width: u32,
        height: u32,
        gpu_ring_handle: u64,
        ipc_cap: OptionalCapStatus,
    ) -> Self {
        let surface_bytes = core::mem::size_of_val(surface);
        let req_bytes = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        let grant_len = req_bytes.min(surface_bytes);
        let (grant_rc, grant_id) = grant_create_surface_v83(
            surface.as_ptr() as u64,
            grant_len,
            GRANT_PEER_ANY_ADM,
            GRANT_PERM_RW,
        );
        Self::from_static_surface_with_grant(
            surface,
            width,
            height,
            grant_rc,
            grant_id,
            gpu_ring_handle,
            ipc_cap,
        )
    }

    pub fn from_static_surface_with_grant(
        surface: &mut [u32],
        width: u32,
        height: u32,
        grant_rc: i64,
        grant_id: u64,
        gpu_ring_handle: u64,
        ipc_cap: OptionalCapStatus,
    ) -> Self {
        Self {
            surface_ptr: surface.as_mut_ptr(),
            surface_len_pixels: surface.len(),
            width,
            height,
            grant_id: if grant_rc >= 0 { grant_id } else { 0 },
            grant_rc,
            gpu_ring_handle,
            ipc_cap,
            target_adm: ADM_ID_ASUTRA_GPU,
            frame_seq: 0,
        }
    }

    pub const fn headless(width: u32, height: u32, gpu_ring_handle: u64, ipc_cap: OptionalCapStatus) -> Self {
        Self {
            surface_ptr: core::ptr::null_mut(),
            surface_len_pixels: 0,
            width,
            height,
            grant_id: 0,
            grant_rc: 0,
            gpu_ring_handle,
            ipc_cap,
            target_adm: ADM_ID_ASUTRA_GPU,
            frame_seq: 0,
        }
    }
}

impl FramebufferDevice for AbantoAweFramebuffer {
    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn stride_pixels(&self) -> u32 {
        self.width
    }

    fn present_argb8888(&mut self, pixels: &[u32], dirty: &[DirtyRect]) -> Result<(), HalError> {
        if !self.surface_ptr.is_null()
            && self.surface_len_pixels > 0
            && pixels.as_ptr() != self.surface_ptr as *const u32
        {
            let max_copy = pixels.len().min(self.surface_len_pixels);
            unsafe {
                core::ptr::copy_nonoverlapping(pixels.as_ptr(), self.surface_ptr, max_copy);
            }
        }
        self.frame_seq = self.frame_seq.wrapping_add(1);

        let d = dirty.first().copied().unwrap_or(DirtyRect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        });
        let msg = ZeroCopyPresentMsg {
            magic: ZeroCopyPresentMsg::MAGIC,
            target_adm: self.target_adm,
            _pad: 0,
            grant_id: self.grant_id,
            width: self.width,
            height: self.height,
            stride_pixels: self.width,
            dirty_x: d.x,
            dirty_y: d.y,
            dirty_w: d.width,
            dirty_h: d.height,
            frame_seq: self.frame_seq,
        };

        if let Some(tok) = self.ipc_cap.token() {
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    &msg as *const ZeroCopyPresentMsg as *const u8,
                    size_of::<ZeroCopyPresentMsg>(),
                )
            };
            let _ = sys_ipc_send_v83(tok.handle, bytes);
        }
        if self.gpu_ring_handle != 0 {
            let _ = sys_gpu_submit_v83(self.gpu_ring_handle);
        }
        Ok(())
    }
}

pub struct AbantoClockV83;

impl PlatformClock for AbantoClockV83 {
    fn monotonic_micros(&self) -> u64 {
        sys_query_clock_v83()
    }

    fn sleep_micros(&self, micros: u64) {
        let start = sys_query_clock_v83();
        while sys_query_clock_v83().saturating_sub(start) < micros {
            if sys_yield_v83() < 0 {
                break;
            }
        }
    }
}

/// Complete live ABI v8.3 `KernelHal` implementation bound from `AppContextV2Tail`.
pub struct AbantoKernelV83Hal {
    pub negotiated: NegotiatedContextV83,
    pub net_dev: AbantoIpcNetDevice,
    pub gpu_dev: AbantoAweFramebuffer,
    pub ipc_dev: AbantoIpcSurface,
    pub clock_dev: AbantoClockV83,
    pub audio_dev: AbantoAudioRingSink,
}

impl AbantoKernelV83Hal {
    /// Reads live `AppContextV2Tail` at `ctx_vaddr` and wires all 5 Kernel HAL subsystems.
    ///
    /// # Safety
    /// `ctx_vaddr` must point to a mapped 4 KiB `AppContext` page.
    pub unsafe fn from_context_vaddr(ctx_vaddr: u64) -> Result<Self, AbiV83Error> {
        let (prefix, _tail, negotiated) =
            unsafe { read_app_context_v2_tail_from_ctx_ptr(ctx_vaddr)? };
        Ok(Self {
            net_dev: AbantoIpcNetDevice::new(negotiated.net_sock_cap, negotiated.ipc_cap),
            gpu_dev: AbantoAweFramebuffer::headless(
                prefix.window_w.max(64),
                prefix.window_h.max(64),
                prefix.gpu_ring_cap.handle,
                negotiated.ipc_cap,
            ),
            ipc_dev: AbantoIpcSurface::from_cap(negotiated.ipc_cap),
            clock_dev: AbantoClockV83,
            audio_dev: AbantoAudioRingSink::from_cap(negotiated.audio_cap),
            negotiated,
        })
    }
}

impl KernelHal for AbantoKernelV83Hal {
    type Net = AbantoIpcNetDevice;
    type Gpu = AbantoAweFramebuffer;
    type Ipc = AbantoIpcSurface;
    type Clock = AbantoClockV83;
    type Audio = AbantoAudioRingSink;

    fn net(&mut self) -> &mut Self::Net {
        &mut self.net_dev
    }
    fn gpu(&mut self) -> &mut Self::Gpu {
        &mut self.gpu_dev
    }
    fn ipc(&mut self) -> &mut Self::Ipc {
        &mut self.ipc_dev
    }
    fn clock(&self) -> &Self::Clock {
        &self.clock_dev
    }
    fn audio(&mut self) -> &mut Self::Audio {
        &mut self.audio_dev
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    static MOCK_LAST_HANDLE: AtomicU64 = AtomicU64::new(0);
    static MOCK_LAST_FRAMES: AtomicU64 = AtomicU64::new(0);

    fn mock_audio_submit(handle: u64, frames: u64, _flags: u64) -> i64 {
        MOCK_LAST_HANDLE.store(handle, Ordering::SeqCst);
        MOCK_LAST_FRAMES.store(frames, Ordering::SeqCst);
        frames as i64
    }

    #[repr(C, align(4096))]
    struct SimulatedAudioRingPage {
        ring: AsutraAudioRing,
        pcm: [i16; 256], // 128 stereo frames
    }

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

    #[test]
    fn read_app_context_v2_tail_extracts_all_four_v83_caps() {
        let mut page = AlignedContextPage([0u8; PAGE_SIZE_4K]);
        let mut tail = AppContextV2Tail::new_v83(1, CAP_BIT_NET_SOCK | CAP_BIT_IPC | CAP_BIT_INPUT | CAP_BIT_AUDIO);
        tail.net_sock_cap = make_token(11, KIND_NET_SOCKET_ENDPOINT, RIGHT_READ | RIGHT_WRITE | crate::abi_v8_3_readiness::RIGHT_NET_SOCKET, 0, 0);
        tail.ipc_cap = make_token(12, KIND_IPC_ENDPOINT, crate::abi_v8_3_readiness::RIGHT_IPC_SEND | crate::abi_v8_3_readiness::RIGHT_IPC_RECV, 0, 0);
        tail.input_cap = make_token(13, crate::abi_v8_3_readiness::KIND_INPUT_EVENT_RING, crate::abi_v8_3_readiness::RIGHT_INPUT_READ, crate::abi_v8_3_readiness::AEP_INPUT_RING_VA, PAGE_SIZE_4K as u64);
        tail.audio_cap = make_token(14, CAP_KIND_AUDIO_PCM_RING, RIGHT_READ | RIGHT_WRITE | CAP_RIGHT_AUDIO_PCM_IO, AUDIO_RING_VA, AUDIO_RING_MAX_BYTES as u64);

        unsafe {
            core::ptr::write_unaligned(page.0.as_mut_ptr() as *mut AppContextV82Prefix, AppContextV82Prefix::EMPTY);
            core::ptr::write_unaligned(page.0.as_mut_ptr().add(AEP_CONTEXT_V2_TAIL_OFFSET) as *mut AppContextV2Tail, tail);
        }

        let (parsed_prefix, parsed_tail, neg) =
            unsafe { read_app_context_v2_tail_from_ctx_ptr(page.0.as_ptr() as u64) }
                .expect("live AppContextV2Tail at offset 512 must parse");
        assert_eq!(parsed_prefix.app_id, 0x00A1);
        assert_eq!(parsed_tail.magic, AEP_CONTEXT_V2_TAIL_MAGIC);
        assert_eq!(parsed_tail.version, AEP_CONTEXT_V2_TAIL_VERSION);
        assert_eq!(parsed_tail.dynamic_service_count, 1);
        assert_eq!(neg.net_sock_cap.token().unwrap().handle, 11);
        assert_eq!(neg.ipc_cap.token().unwrap().handle, 12);
        assert_eq!(neg.input_cap.token().unwrap().handle, 13);
        assert_eq!(neg.audio_cap.token().unwrap().handle, 14);
        assert_eq!(
            granted_mask_from_negotiated(&neg),
            CAP_BIT_NET_SOCK | CAP_BIT_IPC | CAP_BIT_INPUT | CAP_BIT_AUDIO
        );
    }

    #[test]
    fn audio_ring_sink_writes_s16le_frames_and_calls_audio_submit() {
        let mut mem = SimulatedAudioRingPage {
            ring: AsutraAudioRing {
                magic: 0,
                version: 0,
                format: 0,
                sample_rate_hz: 0,
                channels: 0,
                _hdr_pad0: 0,
                capacity_frames: 0,
                watermark_frames: 0,
                completed_frames: AtomicU64::new(0),
                underrun_count: AtomicU64::new(0),
                presentation_pts_us: AtomicU64::new(0),
                _hdr_pad1: [0; 16],
                tail: AudioRingCursor::zero(),
                head: AudioRingCursor::zero(),
            },
            pcm: [0i16; 256],
        };
        mem.ring.init_pcm_s16le(AUDIO_SAMPLE_RATE_48KHZ, AUDIO_CHANNELS_STEREO, 128, 32);

        let ring_addr = &mem as *const SimulatedAudioRingPage as u64;
        let audio_cap = make_token(
            77,
            CAP_KIND_AUDIO_PCM_RING,
            RIGHT_READ | RIGHT_WRITE | CAP_RIGHT_AUDIO_PCM_IO,
            ring_addr,
            size_of::<SimulatedAudioRingPage>() as u64,
        );

        let mut sink = AbantoAudioRingSink::with_ring_and_submit(audio_cap, ring_addr, mock_audio_submit);
        assert_eq!(sink.sample_rate_hz(), 48_000);

        let samples = [100i16, -100, 200, -200, 300, -300];
        let written = sink.write_pcm_s16le(&samples).expect("PCM write must succeed");
        assert_eq!(written, 6);
        assert_eq!(mem.ring.tail.index.load(Ordering::Acquire), 3);
        assert_eq!(&mem.pcm[..6], &samples);
        assert_eq!(MOCK_LAST_HANDLE.load(Ordering::SeqCst), 77);
        assert_eq!(MOCK_LAST_FRAMES.load(Ordering::SeqCst), 3);
        assert_eq!(sink.submitted_frames_total, 3);
    }

    #[test]
    fn dynamic_service_registry_and_audio_ring_constants_match_abi_v83_spec() {
        assert_eq!(ADM_DYNAMIC_ID_BASE, 256);
        assert_eq!(ADM_ID_NETSTACK, 212);
        assert_eq!(ADM_ID_ASUTRA_GPU, 217);
        assert_eq!(AWE_SERVICE_NAME, "abanto.web_engine");
        assert_eq!(SYS_AUDIO_SUBMIT, 37);
        assert_eq!(SYS_LOOKUP_SERVICE, 38);
        assert_eq!(CAP_KIND_AUDIO_PCM_RING, 19);
        assert_eq!(AUDIO_RING_VA, 0x0000_0038_0000_0000);
        assert_eq!(ASUTRA_AUDIO_RING_MAGIC, 0x4455_4141);
        assert_eq!(AEP_CONTEXT_V2_TAIL_OFFSET, 512);
        assert_eq!(AEP_CONTEXT_V2_TAIL_MAGIC, 0x4145_5056_3254_4149);
        assert_eq!(AEP_CONTEXT_V2_TAIL_VERSION, 2);
        assert_eq!(size_of::<AsutraAudioRing>(), 4096);
        assert_eq!(size_of::<AppContextV2Tail>(), 208);
        assert_eq!(size_of::<ServiceLookupResult>(), 88);
        assert_eq!(size_of::<GrantCreateRequest>(), 48);
        assert_eq!(GRANT_MAGIC, 0x4752_5438);
        assert_eq!(GRANT_MAX_PAGES_4K, 64);
        assert_eq!(GRANT_MAX_4K_BYTES, 262_144);

        let mut res = ServiceLookupResult::EMPTY;
        assert!(!res.is_valid());
        res.service_id = 255; // below ADM_DYNAMIC_ID_BASE must fail
        res.slot_id = 8;
        res.ipc_cap = make_token(
            88,
            KIND_IPC_ENDPOINT,
            crate::abi_v8_3_readiness::RIGHT_IPC_SEND | crate::abi_v8_3_readiness::RIGHT_IPC_RECV,
            0,
            0,
        );
        assert!(!res.is_valid());
        res.service_id = ADM_DYNAMIC_ID_BASE;
        assert!(res.is_valid());

        // Host stub must return -38 (ENOSYS) cleanly without executing raw Linux syscall 38
        assert!(sys_lookup_service(AWE_SERVICE_NAME, &mut res) < 0);
        assert!(!res.is_valid());

        // GrantCreate validation & host ENOSYS stub checks
        let mut req = GrantCreateRequest {
            magic: 0,
            perms: GRANT_PERM_RW,
            flags: 0,
            _pad: 0,
            owner_va: 0x0300_0000,
            byte_len: 320 * 200 * 4, // non-page-aligned
            peer_domain: GRANT_PEER_ANY_ADM,
            out_grant_id: 0,
        };
        assert_eq!(sys_grant_create_v83(&mut req), -22);
        req.magic = GRANT_MAGIC;
        assert_eq!(sys_grant_create_v83(&mut req), -22); // unaligned byte_len
        req.byte_len = 63 * 4096; // 258_048 <= 262_144
        assert_eq!(sys_grant_create_v83(&mut req), HOST_ENOSYS);
        req.byte_len = 65 * 4096; // > 64 4K pages without GRANT_FLAG_2M_HUGE
        assert_eq!(sys_grant_create_v83(&mut req), -22);

        // sys_ipc_recv_v83 always zeroes buffer before returning
        let mut rx_buf = [0xA1u8; 32];
        assert_eq!(sys_ipc_recv_v83(1, &mut rx_buf), HOST_ENOSYS);
        assert!(rx_buf.iter().all(|&b| b == 0));
    }
}
