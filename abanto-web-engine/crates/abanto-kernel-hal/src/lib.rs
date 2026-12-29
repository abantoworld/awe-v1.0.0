#![no_std]
//! ABANTO Kernel Hardware Abstraction Layer (HAL)
//!
//! Verified against https://github.com/abantoworld/abanto-kernel-v8.1
//! (`abanto-kernel-v8.0/crates/abanto-abi`). Enable feature `abanto-kernel-v8-1`
//! to bind `kernel_v8_1_adapter::AbantoKernelV81Hal` directly to `abanto_abi`.

extern crate alloc;
use alloc::vec::Vec;

pub mod kernel_v8_1_adapter;
pub mod abi_v8_3_readiness;
pub mod abi_v8_3_live;
pub mod memory_budget;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalError {
    Unimplemented,
    InvalidArgument,
    OutOfMemory,
    WouldBlock,
    ConnectionRefused,
    ConnectionClosed,
    DrmLicenseRequired,
    CapabilityDenied,
    DnsFailed,
    TlsVerificationFailed,
    TlsHandshakeFailed,
    Timeout,
    IoFailure(i32),
}

/// Capability policy governing Ring-3 network socket, DNS, and origin isolation limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetCapabilityPolicy {
    pub allow_network: bool,
    pub allow_plain_http: bool,
    pub allow_tls_https: bool,
    pub allow_loopback: bool,
    pub max_redirects: u8,
    pub max_response_bytes: usize,
    pub max_subresources: usize,
    pub unix_time_secs: u64,
}

impl Default for NetCapabilityPolicy {
    fn default() -> Self {
        Self {
            allow_network: true,
            allow_plain_http: true,
            allow_tls_https: true,
            allow_loopback: true,
            max_redirects: 5,
            max_response_bytes: 2 * 1024 * 1024,
            max_subresources: 32,
            // 2026-12-29T00:00:00Z baseline when hardware RTC is unavailable
            unix_time_secs: 1_798_502_400,
        }
    }
}

impl NetCapabilityPolicy {
    pub const fn sandboxed_denied() -> Self {
        Self {
            allow_network: false,
            allow_plain_http: false,
            allow_tls_https: false,
            allow_loopback: false,
            max_redirects: 0,
            max_response_bytes: 0,
            max_subresources: 0,
            unix_time_secs: 1_798_502_400,
        }
    }

    pub const fn strict_https_only(unix_time_secs: u64) -> Self {
        Self {
            allow_network: true,
            allow_plain_http: false,
            allow_tls_https: true,
            allow_loopback: false,
            max_redirects: 5,
            max_response_bytes: 2 * 1024 * 1024,
            max_subresources: 32,
            unix_time_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

pub trait FramebufferDevice {
    fn dimensions(&self) -> (u32, u32);
    fn stride_pixels(&self) -> u32;
    fn present_argb8888(&mut self, pixels: &[u32], dirty: &[DirtyRect]) -> Result<(), HalError>;
}

pub trait NetDevice {
    type StreamId: Copy + Eq;
    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<Self::StreamId, HalError>;
    fn tcp_send(&mut self, stream: Self::StreamId, data: &[u8]) -> Result<usize, HalError>;
    fn tcp_recv(&mut self, stream: Self::StreamId, out: &mut [u8]) -> Result<usize, HalError>;
    fn tcp_close(&mut self, stream: Self::StreamId) -> Result<(), HalError>;
    fn dns_resolve(&mut self, host: &str) -> Result<[u8; 4], HalError>;

    /// Optional raw UDP datagram exchange (used by Ring-3 RFC 1035 DNS resolver when supported by HAL).
    fn udp_exchange(
        &mut self,
        _server_ip: [u8; 4],
        _port: u16,
        _tx: &[u8],
        _rx: &mut [u8],
    ) -> Result<usize, HalError> {
        Err(HalError::Unimplemented)
    }

    /// Optional direct IPv4 connect after Ring-3 RFC 1035 DNS resolution.
    fn tcp_connect_ipv4(&mut self, ip: [u8; 4], port: u16) -> Result<Self::StreamId, HalError> {
        let mut buf = [0u8; 16];
        let mut n = 0usize;
        for (idx, octet) in ip.iter().enumerate() {
            if idx > 0 {
                buf[n] = b'.';
                n += 1;
            }
            let v = *octet;
            if v >= 100 {
                buf[n] = b'0' + (v / 100);
                n += 1;
            }
            if v >= 10 {
                buf[n] = b'0' + ((v / 10) % 10);
                n += 1;
            }
            buf[n] = b'0' + (v % 10);
            n += 1;
        }
        let host = core::str::from_utf8(&buf[..n]).map_err(|_| HalError::InvalidArgument)?;
        self.tcp_connect(host, port)
    }

    /// Optional current wall-clock UTC timestamp in Unix seconds for X.509 certificate validity checks.
    fn unix_time_secs(&self) -> Option<u64> {
        None
    }
}

pub trait IpcChannel {
    fn send_message(&mut self, payload: &[u8]) -> Result<(), HalError>;
    fn try_recv_message(&mut self, out: &mut Vec<u8>) -> Result<bool, HalError>;
}

pub trait PlatformClock {
    fn monotonic_micros(&self) -> u64;
    fn sleep_micros(&self, micros: u64);
}

pub trait AudioSink {
    fn sample_rate_hz(&self) -> u32;
    fn write_pcm_s16le(&mut self, samples: &[i16]) -> Result<usize, HalError>;
}

/// Optional EME/CDM licensing boundary.
/// Proprietary key systems (Widevine, PlayReady, FairPlay) require commercial vendor
/// licensing and signed CDM modules; ABANTO never fakes or bypasses DRM.
pub trait DrmCdmProvider {
    fn key_system(&self) -> &str;
    fn create_session(&mut self, init_data: &[u8]) -> Result<u64, HalError>;
    fn update_license(&mut self, session: u64, response: &[u8]) -> Result<(), HalError>;
}

pub trait KernelHal {
    type Net: NetDevice;
    type Gpu: FramebufferDevice;
    type Ipc: IpcChannel;
    type Clock: PlatformClock;
    type Audio: AudioSink;

    fn net(&mut self) -> &mut Self::Net;
    fn gpu(&mut self) -> &mut Self::Gpu;
    fn ipc(&mut self) -> &mut Self::Ipc;
    fn clock(&self) -> &Self::Clock;
    fn audio(&mut self) -> &mut Self::Audio;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hal_error_equality() {
        assert_eq!(HalError::DrmLicenseRequired, HalError::DrmLicenseRequired);
        assert_ne!(HalError::Unimplemented, HalError::OutOfMemory);
    }
}
