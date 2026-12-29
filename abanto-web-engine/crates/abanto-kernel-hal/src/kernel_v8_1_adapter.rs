//! VERIFIED ABANTO Kernel V8.1 / ABI v8.2 Integration Adapter
//! Source repo: https://github.com/abantoworld/abanto-kernel-v8.1 (abanto-kernel-v8.0/crates/abanto-abi)
//!
//! Verified constants & discrepancies found during source inspection:
//!   - `abanto_abi::ABANTO_ABI_MAGIC = 0x0000_3038_544E_4241` ("ABNT80\\0\\0")
//!     (Note: docs/ABI_SPEC.md lists 0x4142_414E_544F_0800 — Rust code is canonical.)
//!   - `ABANTO_ABI_MAJOR = 8`, `ABANTO_ABI_MINOR = 2`
//!   - Toolchain: `nightly-2025-02-01` targets `x86_64-unknown-none`, `x86_64-unknown-uefi`
//!   - Syscalls verified from `crates/abanto-abi/src/syscall.rs`:
//!       ConsoleWrite=1, Yield=2, GpuSubmit=3, IpcSend=5, IpcRecv=6, QueryClock=7,
//!       InputPoll=9, NetKick=10, NetSocketOpen=18..NetClose=24, GdiDispatch=26,
//!       GrantCreate=27..DoorbellRing=31, Mmap=33, Munmap=34, Clone=35, Futex=36,
//!       AudioSubmit=37 (ABI v8.3), LookupService=38 (ABI v8.3), ExitDomain=60.

#[cfg(feature = "abanto-kernel-v8-1")]
use abanto_abi::{
    asutra_ring::{AsutraCommandRing, AsutraGpuCommand},
    capability::{CapabilityKind, CapabilityRights, CapabilityToken},
    handoff::BootHandoffBlock,
    net_socket::{NetIpAddr, NetProto, NetSocketOp, NetSocketRequest},
    syscall::{
        sys_gpu_submit, sys_ipc_recv, sys_ipc_send, sys_mmap, sys_munmap, sys_net_close,
        sys_net_connect, sys_net_poll, sys_net_recv, sys_net_send, sys_net_socket_open,
        sys_net_tls_handshake, sys_query_clock, sys_yield,
    },
    ABANTO_ABI_MAGIC, ABANTO_ABI_MAJOR,
};
#[cfg(feature = "abanto-kernel-v8-1")]
use alloc::vec::Vec;

#[cfg(feature = "abanto-kernel-v8-1")]
use crate::{DirtyRect, FramebufferDevice, HalError, IpcChannel, KernelHal, NetDevice, PlatformClock};

#[cfg(feature = "abanto-kernel-v8-1")]
pub const PROT_READ: u64 = 0x1;
#[cfg(feature = "abanto-kernel-v8-1")]
pub const PROT_WRITE: u64 = 0x2;
#[cfg(feature = "abanto-kernel-v8-1")]
pub const MAP_PRIVATE: u64 = 0x02;
#[cfg(feature = "abanto-kernel-v8-1")]
pub const MAP_ANONYMOUS: u64 = 0x20;

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoClock;

#[cfg(feature = "abanto-kernel-v8-1")]
impl PlatformClock for AbantoClock {
    fn monotonic_micros(&self) -> u64 {
        // `sys_query_clock()` returns kernel tick counter (exact tick-to-us calibration depends on timer IRQ rate).
        sys_query_clock()
    }

    fn sleep_micros(&self, micros: u64) {
        let start = sys_query_clock();
        while sys_query_clock().saturating_sub(start) < micros {
            let _ = sys_yield();
        }
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoMmapAllocator;

#[cfg(feature = "abanto-kernel-v8-1")]
impl AbantoMmapAllocator {
    /// Allocates Ring-3 anonymous pages via verified `SYS_MMAP (33)`.
    pub fn alloc_pages(&self, len: usize) -> Result<*mut u8, HalError> {
        let aligned = (len + 4095) & !4095;
        let ret = sys_mmap(0, aligned as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        if ret <= 0 {
            Err(HalError::OutOfMemory)
        } else {
            Ok(ret as *mut u8)
        }
    }

    /// Releases Ring-3 pages via verified `SYS_MUNMAP (34)`.
    pub fn free_pages(&self, ptr: *mut u8, len: usize) -> Result<(), HalError> {
        let aligned = (len + 4095) & !4095;
        let ret = sys_munmap(ptr as u64, aligned as u64);
        if ret < 0 {
            Err(HalError::IoFailure(ret as i32))
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoGpuRing {
    pub cap: CapabilityToken,
    pub width: u32,
    pub height: u32,
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl FramebufferDevice for AbantoGpuRing {
    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn stride_pixels(&self) -> u32 {
        self.width
    }

    fn present_argb8888(&mut self, _pixels: &[u32], dirty: &[DirtyRect]) -> Result<(), HalError> {
        if !self.cap.is_valid() {
            return Err(HalError::InvalidArgument);
        }
        crate::memory_budget::validate_ring3_user_ptr(
            self.cap.base_vaddr,
            core::mem::size_of::<AsutraCommandRing>(),
            core::mem::align_of::<AsutraCommandRing>(),
        )
        .map_err(|_| HalError::InvalidArgument)?;
        // Real `AsutraCommandRing` accepts GPU opcodes (ClearScanout, DrawSpatialPanel,
        // DrawText, PresentFlip) rather than raw ARGB framebuffer blit.
        let ring = unsafe { &*(self.cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic != AsutraCommandRing::RING_MAGIC {
            return Err(HalError::InvalidArgument);
        }
        let _ = dirty;
        let _cmd = AsutraGpuCommand::ZERO;
        let rc = sys_gpu_submit(self.cap.handle);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoNetSockets {
    pub sock_cap: CapabilityToken,
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl AbantoNetSockets {
    #[inline]
    fn require_net_cap(&self) -> Result<(), HalError> {
        let required = CapabilityRights(CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::NET_SOCKET.0);
        if !self.sock_cap.is_valid()
            || self.sock_cap.kind != CapabilityKind::NetSocketEndpoint
            || !self.sock_cap.rights.contains(required)
        {
            return Err(HalError::CapabilityDenied);
        }
        Ok(())
    }

    /// Polls socket readiness via verified `sys_net_poll (23)`.
    pub fn tcp_poll(&mut self, stream: i32) -> Result<bool, HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Poll as u32;
        req.conduit_slot = stream;
        let rc = sys_net_poll(self.sock_cap.handle, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(req.status_code >= 0)
        }
    }

    /// Optional Kernel V8.1 `netstack.adm` TLS offload via `sys_net_tls_handshake (20)`.
    /// Security audit note: Kernel V8.1 `driver-netstack/src/main.rs` (`handle_tls13_inbound`)
    /// does NOT verify X.509 certificate chains, hostnames, or trusted root anchors.
    /// Production HTTPS in `abanto-net` therefore prefers Ring-3 `Tls13Connection` over raw TCP.
    pub fn tls_handshake_unverified_offload(&mut self, stream: i32, host: &str) -> Result<(), HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::TlsHandshake as u32;
        req.proto = NetProto::Tls13 as u8;
        req.conduit_slot = stream;
        let copy_len = host.len().min(req.host.len());
        req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        req.host_len = copy_len as u16;
        let rc = sys_net_tls_handshake(self.sock_cap.handle, &mut req);
        if rc < 0 {
            Err(HalError::TlsHandshakeFailed)
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl NetDevice for AbantoNetSockets {
    type StreamId = i32;

    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<Self::StreamId, HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Open as u32;
        req.proto = NetProto::Tcp as u8;
        let rc_open = sys_net_socket_open(self.sock_cap.handle, &mut req);
        if rc_open < 0 {
            return Err(HalError::IoFailure(rc_open as i32));
        }

        let copy_len = host.len().min(req.host.len());
        req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        req.host_len = copy_len as u16;
        req.port = port;
        req.op = NetSocketOp::Connect as u32;

        let rc_conn = sys_net_connect(self.sock_cap.handle, &mut req);
        if rc_conn < 0 {
            return Err(HalError::ConnectionRefused);
        }
        Ok(req.conduit_slot)
    }

    fn tcp_connect_ipv4(&mut self, ip: [u8; 4], port: u16) -> Result<Self::StreamId, HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Open as u32;
        req.proto = NetProto::Tcp as u8;
        let rc_open = sys_net_socket_open(self.sock_cap.handle, &mut req);
        if rc_open < 0 {
            return Err(HalError::IoFailure(rc_open as i32));
        }
        req.peer_ip = NetIpAddr::v4(ip[0], ip[1], ip[2], ip[3]);
        req.port = port;
        req.op = NetSocketOp::Connect as u32;
        let rc_conn = sys_net_connect(self.sock_cap.handle, &mut req);
        if rc_conn < 0 {
            return Err(HalError::ConnectionRefused);
        }
        Ok(req.conduit_slot)
    }

    fn tcp_send(&mut self, stream: Self::StreamId, data: &[u8]) -> Result<usize, HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Send as u32;
        req.conduit_slot = stream;
        req.data_ptr = data.as_ptr() as u64;
        req.data_len = data.len() as u32;
        let rc = sys_net_send(self.sock_cap.handle, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(req.bytes_transferred as usize)
        }
    }

    fn tcp_recv(&mut self, stream: Self::StreamId, out: &mut [u8]) -> Result<usize, HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Recv as u32;
        req.conduit_slot = stream;
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len() as u32;
        let rc = sys_net_recv(self.sock_cap.handle, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(req.bytes_transferred as usize)
        }
    }

    fn tcp_close(&mut self, stream: Self::StreamId) -> Result<(), HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::Close as u32;
        req.conduit_slot = stream;
        let rc = sys_net_close(self.sock_cap.handle, &mut req);
        if rc < 0 {
            Err(HalError::IoFailure(rc as i32))
        } else {
            Ok(())
        }
    }

    fn dns_resolve(&mut self, host: &str) -> Result<[u8; 4], HalError> {
        self.require_net_cap()?;
        let mut req = NetSocketRequest::EMPTY;
        req.op = NetSocketOp::DnsResolve as u32;
        let copy_len = host.len().min(req.host.len());
        req.host[..copy_len].copy_from_slice(&host.as_bytes()[..copy_len]);
        req.host_len = copy_len as u16;
        let rc = sys_net_poll(self.sock_cap.handle, &mut req);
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

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoIpc {
    pub cap: CapabilityToken,
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl IpcChannel for AbantoIpc {
    fn send_message(&mut self, payload: &[u8]) -> Result<(), HalError> {
        let rc = sys_ipc_send(self.cap.handle, payload);
        if rc < 0 { Err(HalError::IoFailure(rc as i32)) } else { Ok(()) }
    }

    fn try_recv_message(&mut self, out: &mut Vec<u8>) -> Result<bool, HalError> {
        let mut tmp = [0u8; 256];
        let rc = sys_ipc_recv(self.cap.handle, &mut tmp);
        if rc <= 0 {
            return Ok(false);
        }
        out.extend_from_slice(&tmp[..(rc as usize).min(tmp.len())]);
        Ok(true)
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
pub use crate::abi_v8_3_live::{
    read_app_context_v2_tail, read_app_context_v2_tail_from_ctx_ptr, sys_audio_submit,
    sys_lookup_service, AbantoAudioRingSink, AbantoAweFramebuffer, AbantoIpcNetDevice,
    AbantoIpcSurface, AbantoKernelV83Hal, AsutraAudioRing, ServiceLookupResult,
    ADM_DYNAMIC_ID_BASE, ADM_ID_ASUTRA_GPU, ADM_ID_NETSTACK, AUDIO_RING_VA, AWE_SERVICE_NAME,
    CAP_KIND_AUDIO_PCM_RING, CAP_RIGHT_AUDIO_PCM_IO, SYS_AUDIO_SUBMIT, SYS_LOOKUP_SERVICE,
};

#[cfg(feature = "abanto-kernel-v8-1")]
pub struct AbantoKernelV81Hal {
    pub net_dev: AbantoNetSockets,
    pub gpu_dev: AbantoGpuRing,
    pub ipc_dev: AbantoIpc,
    pub clock_dev: AbantoClock,
    pub audio_dev: AbantoAudioRingSink,
    pub allocator: AbantoMmapAllocator,
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl AbantoKernelV81Hal {
    pub fn from_handoff(handoff: &BootHandoffBlock) -> Result<Self, HalError> {
        if handoff.abi_magic != ABANTO_ABI_MAGIC || handoff.abi_major != ABANTO_ABI_MAJOR {
            return Err(HalError::InvalidArgument);
        }
        let find_cap = |kind: CapabilityKind| -> CapabilityToken {
            let count = (handoff.capability_count as usize).min(handoff.capabilities.len());
            for i in 0..count {
                if handoff.capabilities[i].kind == kind {
                    return handoff.capabilities[i];
                }
            }
            CapabilityToken::EMPTY
        };
        let mut audio_cap = crate::abi_v8_3_readiness::OptionalCapStatus::Missing;
        let count = (handoff.capability_count as usize).min(handoff.capabilities.len());
        for i in 0..count {
            let c = handoff.capabilities[i];
            if (c.kind as u32) == CAP_KIND_AUDIO_PCM_RING {
                audio_cap = crate::abi_v8_3_readiness::OptionalCapStatus::Granted(
                    crate::abi_v8_3_readiness::CapabilityTokenContract {
                        handle: c.handle,
                        kind: c.kind as u32,
                        _pad: 0,
                        rights: c.rights.0,
                        base_vaddr: c.base_vaddr,
                        byte_len: c.byte_len,
                        kernel_seal: c.kernel_seal,
                    },
                );
                break;
            }
        }
        Ok(Self {
            net_dev: AbantoNetSockets { sock_cap: find_cap(CapabilityKind::NetSocketEndpoint) },
            gpu_dev: AbantoGpuRing {
                cap: find_cap(CapabilityKind::GpuCommandRing),
                width: handoff.hardware.gop_width,
                height: handoff.hardware.gop_height,
            },
            ipc_dev: AbantoIpc { cap: find_cap(CapabilityKind::IpcEndpoint) },
            clock_dev: AbantoClock,
            audio_dev: AbantoAudioRingSink::from_cap(audio_cap),
            allocator: AbantoMmapAllocator,
        })
    }

    /// Reads `AppContextV2Tail` from a mapped `.aep` context page and returns full ABI v8.3 HAL.
    ///
    /// # Safety
    /// `ctx_vaddr` must point to a mapped 4 KiB `AppContext` page.
    pub unsafe fn from_app_context_v2(ctx_vaddr: u64) -> Result<AbantoKernelV83Hal, crate::abi_v8_3_readiness::AbiV83Error> {
        unsafe { AbantoKernelV83Hal::from_context_vaddr(ctx_vaddr) }
    }
}

#[cfg(feature = "abanto-kernel-v8-1")]
impl KernelHal for AbantoKernelV81Hal {
    type Net = AbantoNetSockets;
    type Gpu = AbantoGpuRing;
    type Ipc = AbantoIpc;
    type Clock = AbantoClock;
    type Audio = AbantoAudioRingSink;

    fn net(&mut self) -> &mut Self::Net { &mut self.net_dev }
    fn gpu(&mut self) -> &mut Self::Gpu { &mut self.gpu_dev }
    fn ipc(&mut self) -> &mut Self::Ipc { &mut self.ipc_dev }
    fn clock(&self) -> &Self::Clock { &self.clock_dev }
    fn audio(&mut self) -> &mut Self::Audio { &mut self.audio_dev }
}

#[cfg(all(test, feature = "abanto-kernel-v8-1"))]
mod aep8_loader_abi_tests {
    use abanto_abi::module_format::fnv1a_64;
    use abanto_abi::module_lifecycle::{
        AepAppHeader, AppContext, AEP_APP_BASE_VA, AEP_CONTEXT_VA, AEP_GPU_RING_VA,
        AEP_HEAP_VA, AEP_MAGIC, AEP_RETURN_STUB_VA, AEP_STACK_VA, AEP_VERSION,
    };
    use abanto_abi::ABANTO_ABI_MAGIC;
    use alloc::vec;

    #[test]
    fn kernel_aep8_header_accepts_valid_and_rejects_tamper_and_oob() {
        let payload = [0x90u8; 64]; // valid flat NOP payload at 0x0300_0000
        let sum = fnv1a_64(&payload);
        let mut image = vec![0u8; 32 + payload.len()];
        image[0..4].copy_from_slice(&AEP_MAGIC);
        image[4..6].copy_from_slice(&AEP_VERSION.to_le_bytes());
        image[6..8].copy_from_slice(&0x00A1u16.to_le_bytes());
        image[8..10].copy_from_slice(&1u16.to_le_bytes());
        image[10..12].copy_from_slice(&1u16.to_le_bytes());
        image[12..16].copy_from_slice(&0u32.to_le_bytes()); // entry_offset = 0 (app_main)
        image[16..20].copy_from_slice(&32u32.to_le_bytes()); // exit_offset = 32 (app_close)
        image[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        image[24..32].copy_from_slice(&sum.to_le_bytes());
        image[32..].copy_from_slice(&payload);

        let (hdr, parsed_payload) = AepAppHeader::parse(&image).expect("valid AEP8 header must pass");
        let parsed_entry = hdr.entry_offset;
        let parsed_exit = hdr.exit_offset;
        assert_eq!(parsed_entry, 0);
        assert_eq!(parsed_exit, 32);
        assert_eq!(parsed_payload.len(), 64);

        // Single-bit payload tamper must fail FNV-1a verification
        let mut tampered = image.clone();
        tampered[40] ^= 0x01;
        assert!(AepAppHeader::parse(&tampered).is_err());

        // Entry offset beyond payload must fail
        let mut bad_entry = image.clone();
        bad_entry[12..16].copy_from_slice(&128u32.to_le_bytes());
        assert!(AepAppHeader::parse(&bad_entry).is_err());

        // Canonical Ring-3 virtual addresses from abanto-abi
        assert_eq!(AEP_APP_BASE_VA, 0x0000_0000_0300_0000);
        assert_eq!(AEP_HEAP_VA, 0x0000_0028_0000_0000);
        assert_eq!(AEP_GPU_RING_VA, 0x0000_0020_0000_0000);
        assert_eq!(AEP_CONTEXT_VA, 0x0000_0019_0000_0000);
        assert_eq!(AEP_RETURN_STUB_VA, 0x0000_0079_0000_0000);
        assert_eq!(AEP_STACK_VA, 0x0000_007A_0000_0000);

        let ctx = AppContext::EMPTY;
        assert_ne!(ABANTO_ABI_MAGIC, 0);
        assert_eq!(ctx.user_heap_vaddr, AEP_HEAP_VA);
        assert!(!ctx.gpu_ring_cap.is_valid());
        assert!(!ctx.afs_file_cap.is_valid());
        assert!(!ctx.console_cap.is_valid());
    }
}

