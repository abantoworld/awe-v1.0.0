#![no_std]
//! Pure no_std Networking Layer:
//! - RFC 3986 URL parser
//! - HTTP/1.1 builder & chunked transfer decoder
//! - HTTP/2 (RFC 9113) 9-byte frame header codec
//! - HTTP/3 / QUIC (RFC 9000) variable-length integer codec
//! - TLS 1.3 record header + TlsTransport trait (verified crypto/X.509 required for live CA)
//! - RFC 6455 WebSocket frame encoder & unmasker
//! - CookieJar & CORS origin policy checker

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::{HalError, NetDevice};

pub mod phase3_net;
pub mod tls_h2_codec;
pub mod crypto_pk;
pub mod x509;
pub mod root_ca_bundle;
pub mod tls13;
pub mod dns;
pub mod inflate;
pub mod http;

pub trait TlsTransport {
    fn handshake(&mut self, server_name: &str) -> Result<(), HalError>;
    fn write_encrypted(&mut self, plain: &[u8]) -> Result<usize, HalError>;
    fn read_decrypted(&mut self, out: &mut [u8]) -> Result<usize, HalError>;
}

/// TLS 1.3 Record Layer Header (RFC 8446 §5.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordHeader {
    pub content_type: u8, // 22=handshake, 23=application_data
    pub legacy_version: u16, // 0x0303
    pub length: u16,
}

impl TlsRecordHeader {
    pub fn encode(&self) -> [u8; 5] {
        let v = self.legacy_version.to_be_bytes();
        let l = self.length.to_be_bytes();
        [self.content_type, v[0], v[1], l[0], l[1]]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5 {
            return None;
        }
        Some(Self {
            content_type: bytes[0],
            legacy_version: u16::from_be_bytes([bytes[1], bytes[2]]),
            length: u16::from_be_bytes([bytes[3], bytes[4]]),
        })
    }
}

/// HTTP/2 Frame Header (RFC 9113 §4.1) — 9-byte wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http2FrameHeader {
    pub length: u32, // 24-bit
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32, // 31-bit
}

impl Http2FrameHeader {
    pub const TYPE_DATA: u8 = 0x0;
    pub const TYPE_HEADERS: u8 = 0x1;
    pub const TYPE_SETTINGS: u8 = 0x4;
    pub const TYPE_PING: u8 = 0x6;
    pub const TYPE_GOAWAY: u8 = 0x7;
    pub const TYPE_WINDOW_UPDATE: u8 = 0x8;

    pub fn encode(&self) -> [u8; 9] {
        let l = self.length.to_be_bytes();
        let s = (self.stream_id & 0x7FFF_FFFF).to_be_bytes();
        [l[1], l[2], l[3], self.frame_type, self.flags, s[0], s[1], s[2], s[3]]
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 9 {
            return None;
        }
        let length = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let stream_id = u32::from_be_bytes([b[5] & 0x7F, b[6], b[7], b[8]]);
        Some(Self { length, frame_type: b[3], flags: b[4], stream_id })
    }
}

/// QUIC / HTTP/3 Variable-Length Integer codec (RFC 9000 §16).
pub fn encode_quic_varint(val: u64) -> Result<Vec<u8>, &'static str> {
    if val <= 63 {
        Ok(vec![val as u8])
    } else if val <= 16_383 {
        let b = ((val as u16) | 0x4000).to_be_bytes();
        Ok(b.to_vec())
    } else if val <= 1_073_741_823 {
        let b = ((val as u32) | 0x8000_0000).to_be_bytes();
        Ok(b.to_vec())
    } else if val <= 4_611_686_018_427_387_903 {
        let b = (val | 0xC000_0000_0000_0000).to_be_bytes();
        Ok(b.to_vec())
    } else {
        Err("QUIC varint out of range")
    }
}

pub fn decode_quic_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if bytes.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &bytes[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
}

pub struct CookieJar {
    pub cookies: Vec<Cookie>,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

pub const MAX_COOKIES: usize = 256;
pub const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

impl CookieJar {
    pub fn new() -> Self {
        Self { cookies: Vec::new() }
    }

    pub fn try_set_from_header(&mut self, domain: &str, header: &str) -> Result<(), &'static str> {
        let mut parts = header.split(';');
        let Some(pair) = parts.next() else { return Ok(()) };
        let Some((name, value)) = pair.split_once('=') else { return Ok(()) };
        let mut secure = false;
        let mut http_only = false;
        let mut path = "/".to_string();
        for attr in parts {
            let t = attr.trim();
            if t.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if t.eq_ignore_ascii_case("httponly") {
                http_only = true;
            } else if let Some((k, v)) = t.split_once('=') {
                if k.trim().eq_ignore_ascii_case("path") {
                    path = v.trim().to_string();
                }
            }
        }
        let n = name.trim().to_string();
        self.cookies.retain(|c| !(c.domain == domain && c.name == n));
        if self.cookies.len() >= MAX_COOKIES {
            return Err("CookieJar quota exceeded");
        }
        self.cookies.push(Cookie {
            domain: domain.to_string(),
            path,
            name: n,
            value: value.trim().to_string(),
            secure,
            http_only,
        });
        Ok(())
    }

    pub fn set_from_header(&mut self, domain: &str, header: &str) {
        let _ = self.try_set_from_header(domain, header);
    }

    pub fn cookie_header(&self, domain: &str, path: &str, is_https: bool) -> String {
        let mut pairs = Vec::new();
        for c in &self.cookies {
            if c.domain == domain && path.starts_with(&c.path) && (!c.secure || is_https) {
                pairs.push(format!("{}={}", c.name, c.value));
            }
        }
        pairs.join("; ")
    }
}

pub fn check_cors_allowed(origin: &str, allow_origin_header: Option<&str>) -> bool {
    match allow_origin_header {
        Some("*") => true,
        Some(allowed) => allowed.trim() == origin.trim(),
        None => false,
    }
}

pub fn build_http_get(host: &str, path: &str, extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let mut req = format!("GET {} HTTP/1.1\r\nHost: {}\r\n", path, host);
    for (k, v) in extra_headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.into_bytes()
}

pub fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(rel) = raw[cursor..].find("\r\n") else { break };
        let Ok(size) = usize::from_str_radix(raw[cursor..cursor + rel].trim(), 16) else { break };
        if size == 0 {
            break;
        }
        let start = cursor + rel + 2;
        let end = (start + size).min(raw.len());
        out.push_str(&raw[start..end]);
        cursor = (end + 2).min(raw.len());
    }
    out
}

pub fn encode_ws_text_frame(payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81);
    if payload.len() <= 125 {
        frame.push(0x80 | payload.len() as u8);
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask_key[i & 3]);
    }
    frame
}

pub fn decode_ws_frame(bytes: &[u8]) -> Result<(u8, Vec<u8>), &'static str> {
    if bytes.len() < 2 {
        return Err("WS frame too short");
    }
    let opcode = bytes[0] & 0x0F;
    let masked = (bytes[1] & 0x80) != 0;
    let mut len = (bytes[1] & 0x7F) as usize;
    let mut pos = 2usize;
    if len == 126 {
        if bytes.len() < 4 {
            return Err("WS extended length truncated");
        }
        len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        pos = 4;
    }
    let mask = if masked {
        if bytes.len() < pos + 4 {
            return Err("WS mask truncated");
        }
        let m = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };
    let raw = bytes.get(pos..pos + len).ok_or("WS payload truncated")?;
    let mut payload = Vec::with_capacity(len);
    for (i, &b) in raw.iter().enumerate() {
        payload.push(if let Some(m) = mask { b ^ m[i & 3] } else { b });
    }
    Ok((opcode, payload))
}

pub fn fetch_plain_http_bounded<N: NetDevice>(
    net: &mut N,
    host: &str,
    port: u16,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, HalError> {
    let stream = net.tcp_connect(host, port)?;
    let req = build_http_get(host, path, &[("User-Agent", "ABANTO-WebEngine/0.2")]);
    net.tcp_send(stream, &req)?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = net.tcp_recv(stream, &mut buf)?;
        if n == 0 {
            break;
        }
        if resp.len().saturating_add(n) > max_bytes {
            let _ = net.tcp_close(stream);
            return Err(HalError::OutOfMemory);
        }
        resp.extend_from_slice(&buf[..n]);
    }
    net.tcp_close(stream)?;
    Ok(resp)
}

pub fn fetch_plain_http<N: NetDevice>(
    net: &mut N,
    host: &str,
    port: u16,
    path: &str,
) -> Result<Vec<u8>, HalError> {
    fetch_plain_http_bounded(net, host, port, path, MAX_HTTP_RESPONSE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_http2_quic_ws_and_cookies() {
        let h2 = Http2FrameHeader { length: 128, frame_type: Http2FrameHeader::TYPE_HEADERS, flags: 0x4, stream_id: 3 };
        assert_eq!(Http2FrameHeader::decode(&h2.encode()), Some(h2));

        let q = encode_quic_varint(15_293).unwrap();
        assert_eq!(decode_quic_varint(&q), Some((15_293, 2)));

        let ws = encode_ws_text_frame(b"abanto", [1, 2, 3, 4]);
        let (op, data) = decode_ws_frame(&ws).unwrap();
        assert_eq!(op, 1);
        assert_eq!(data, b"abanto");

        let mut jar = CookieJar::new();
        jar.set_from_header("example.com", "sid=abc123; Path=/; Secure; HttpOnly");
        assert_eq!(jar.cookie_header("example.com", "/home", true), "sid=abc123");
        assert_eq!(jar.cookie_header("example.com", "/home", false), "");
    }
}
