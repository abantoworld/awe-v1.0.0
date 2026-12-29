//! Phase 3 Network Protocol Modules (`#![no_std]` + `alloc`):
//! - HTTP redirect resolution (301/302/303/307/308 + loop guard)
//! - RFC 7541 HPACK integer decoding (for HTTP/2 header compression)
//! - TLS 1.3 handshake state machine + X.509 ASN.1 DER TLV parser
//! - RFC 1951 Inflate stored-block (`BTYPE=00`) decoder
//! Note: Full TLS 1.3 AEAD/ECDSA/X.509 signature validation requires an audited crypto crate.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13State {
    Start,
    ClientHelloSent,
    ServerHelloReceived,
    EncryptedExtensions,
    CertificateVerified,
    Connected,
    Failed,
}

impl Tls13State {
    pub fn is_established(&self) -> bool {
        matches!(self, Tls13State::Connected)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerTlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub total_len: usize,
}

/// Minimal ASN.1 DER TLV parser for inspecting X.509 certificate structures.
pub fn parse_der_tlv(bytes: &[u8]) -> Option<DerTlv<'_>> {
    let tag = *bytes.first()?;
    let len_byte = *bytes.get(1)?;
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &bytes[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (2 + count, l)
    };
    let end = header_len.checked_add(value_len)?;
    let value = bytes.get(header_len..end)?;
    Some(DerTlv { tag, value, total_len: end })
}

/// Resolves HTTP redirect target URLs (301/302/303/307/308) with redirect-limit protection.
pub fn resolve_redirect(status: u16, base_origin: &str, location: &str, hops: u8, max_hops: u8) -> Result<Option<String>, &'static str> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    if hops >= max_hops {
        return Err("too many HTTP redirects");
    }
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(Some(loc.to_string()));
    }
    if loc.starts_with('/') {
        return Ok(Some(format!("{}{}", base_origin.trim_end_matches('/'), loc)));
    }
    Ok(Some(format!("{}/{}", base_origin.trim_end_matches('/'), loc)))
}

/// RFC 7541 §5.1 HPACK prefix integer decoder (used by HTTP/2 HEADERS frames).
pub fn decode_hpack_int(bytes: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    if prefix_bits == 0 || prefix_bits > 8 {
        return None;
    }
    let first = *bytes.first()?;
    let max_prefix = (1u64 << prefix_bits) - 1;
    let mut val = u64::from(first) & max_prefix;
    if val < max_prefix {
        return Some((val, 1));
    }
    let mut m = 0u32;
    let mut pos = 1usize;
    loop {
        let b = *bytes.get(pos)?;
        pos += 1;
        val = val.checked_add(u64::from(b & 0x7F) << m)?;
        m += 7;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        if m > 63 {
            return None;
        }
    }
}

/// Decodes RFC 1951 DEFLATE stored (uncompressed `BTYPE=00`) blocks.
/// Huffman-compressed blocks (`BTYPE=01`/`10`) return an explicit error honestly.
pub fn inflate_stored_blocks(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let hdr = data[pos];
        pos += 1;
        let bfinal = (hdr & 1) != 0;
        let btype = (hdr >> 1) & 0b11;
        if btype != 0 {
            return Err("Huffman DEFLATE blocks not yet implemented");
        }
        if pos + 4 > data.len() {
            return Err("truncated DEFLATE stored block header");
        }
        let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        let nlen = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if (len ^ 0xFFFF) != nlen {
            return Err("invalid DEFLATE stored block LEN/NLEN check");
        }
        if pos + len > data.len() {
            return Err("truncated DEFLATE stored block payload");
        }
        out.extend_from_slice(&data[pos..pos + len]);
        pos += len;
        if bfinal {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_redirect_hpack_and_inflate_stored() {
        let tlv = parse_der_tlv(&[0x30, 0x03, 0x01, 0x01, 0xFF]).unwrap();
        assert_eq!(tlv.tag, 0x30);
        assert_eq!(tlv.value.len(), 3);

        assert_eq!(
            resolve_redirect(302, "https://example.com", "/login", 0, 5).unwrap(),
            Some("https://example.com/login".to_string())
        );
        assert!(resolve_redirect(302, "https://example.com", "/loop", 5, 5).is_err());
        assert_eq!(decode_hpack_int(&[0x1F, 0x9A, 0x0A], 5), Some((1337, 3)));

        let stored = [0x01, 0x02, 0x00, 0xFD, 0xFF, b'o', b'k'];
        assert_eq!(inflate_stored_blocks(&stored).unwrap(), b"ok");
    }
}
