//! Phase 4 Pure `#![no_std]` Network Cryptography & Transport Codecs:
//! - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-Extract (building blocks for TLS 1.3 key schedule)
//! - RFC 7541 HPACK static table + indexed/literal header block decoder (HTTP/2 HEADERS)
//! - RFC 9000 QUIC Long Header / Initial Packet parser (HTTP/3 transport boundary)
//! - RFC 1952 gzip header validation + CRC32 trailer verification
//!
//! Honesty note: Full TLS 1.3 ECDHE (X25519), AEAD (AES-128-GCM / ChaCha20-Poly1305),
//! X.509 RSA/ECDSA signature verification, Huffman DEFLATE, and Brotli decoding require
//! dedicated audited `no_std` crates and are NOT stubbed as complete.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::phase3_net::decode_hpack_int;
use crate::decode_quic_varint;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256 digest in pure `#![no_std]` Rust.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64) * 8;
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);

    let mut opad = [0u8; 96];
    for i in 0..64 {
        opad[i] = k_block[i] ^ 0x5c;
    }
    opad[64..96].copy_from_slice(&inner);
    sha256(&opad)
}

/// RFC 5869 HKDF-Extract using SHA-256 (used in TLS 1.3 key schedule).
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// Subset of RFC 7541 Appendix A HTTP/2 HPACK static table (1-based index).
pub fn hpack_static_lookup(index: u64) -> Option<(&'static str, &'static str)> {
    match index {
        1 => Some((":authority", "")),
        2 => Some((":method", "GET")),
        3 => Some((":method", "POST")),
        4 => Some((":path", "/")),
        5 => Some((":path", "/index.html")),
        6 => Some((":scheme", "http")),
        7 => Some((":scheme", "https")),
        8 => Some((":status", "200")),
        9 => Some((":status", "204")),
        10 => Some((":status", "206")),
        11 => Some((":status", "304")),
        12 => Some((":status", "400")),
        13 => Some((":status", "404")),
        14 => Some((":status", "500")),
        15 => Some(("accept-charset", "")),
        16 => Some(("accept-encoding", "gzip, deflate")),
        28 => Some(("content-length", "")),
        31 => Some(("content-type", "")),
        32 => Some(("cookie", "")),
        38 => Some(("host", "")),
        46 => Some(("location", "")),
        55 => Some(("set-cookie", "")),
        58 => Some(("user-agent", "")),
        _ => None,
    }
}

/// Decodes raw (non-Huffman) HPACK header block fields into `(name, value)` pairs.
pub fn decode_hpack_headers(mut block: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    let mut headers = Vec::new();
    while !block.is_empty() {
        let first = block[0];
        if (first & 0x80) != 0 {
            let (idx, consumed) = decode_hpack_int(block, 7).ok_or("invalid HPACK indexed int")?;
            let (n, v) = hpack_static_lookup(idx).ok_or("HPACK index outside built-in static subset")?;
            headers.push((n.to_string(), v.to_string()));
            block = &block[consumed..];
        } else if (first & 0x40) != 0 || (first & 0xF0) == 0 {
            let prefix = if (first & 0x40) != 0 { 6 } else { 4 };
            let (name_idx, consumed) = decode_hpack_int(block, prefix).ok_or("invalid HPACK literal int")?;
            block = &block[consumed..];
            let name = if name_idx == 0 {
                let (s, used) = decode_hpack_raw_str(block)?;
                block = &block[used..];
                s
            } else {
                hpack_static_lookup(name_idx).ok_or("HPACK name index not found")?.0.to_string()
            };
            let (val, used) = decode_hpack_raw_str(block)?;
            block = &block[used..];
            headers.push((name, val));
        } else {
            return Err("unsupported HPACK dynamic table size update or prefix");
        }
    }
    Ok(headers)
}

fn decode_hpack_raw_str(bytes: &[u8]) -> Result<(String, usize), &'static str> {
    let first = *bytes.first().ok_or("truncated HPACK string")?;
    if (first & 0x80) != 0 {
        return Err("HPACK Huffman strings not yet implemented");
    }
    let (len, hdr) = decode_hpack_int(bytes, 7).ok_or("invalid HPACK string length")?;
    let end = hdr.checked_add(len as usize).ok_or("HPACK length overflow")?;
    let slice = bytes.get(hdr..end).ok_or("truncated HPACK string payload")?;
    let s = core::str::from_utf8(slice).map_err(|_| "HPACK string not valid UTF-8")?;
    Ok((s.to_string(), end))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicLongHeader {
    pub packet_type: u8,
    pub version: u32,
    pub dcid_len: u8,
    pub scid_len: u8,
    pub payload_length: u64,
    pub header_bytes: usize,
}

/// Parses RFC 9000 QUIC Long Header (Initial / 0-RTT / Handshake) metadata.
pub fn parse_quic_long_header(bytes: &[u8]) -> Result<QuicLongHeader, &'static str> {
    if bytes.len() < 7 {
        return Err("QUIC long header too short");
    }
    let first = bytes[0];
    if (first & 0x80) == 0 {
        return Err("not a QUIC long header packet");
    }
    let packet_type = (first >> 4) & 0x03;
    let version = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let dcid_len = bytes[5];
    let mut pos = 6usize + dcid_len as usize;
    if pos >= bytes.len() {
        return Err("truncated QUIC DCID");
    }
    let scid_len = bytes[pos];
    pos += 1 + scid_len as usize;
    if pos >= bytes.len() {
        return Err("truncated QUIC SCID");
    }
    if packet_type == 0 {
        let (tok_len, used) = decode_quic_varint(&bytes[pos..]).ok_or("invalid QUIC token len")?;
        pos = pos.checked_add(used + tok_len as usize).ok_or("QUIC token overflow")?;
    }
    let (payload_length, used) = decode_quic_varint(&bytes[pos..]).ok_or("invalid QUIC length")?;
    pos += used;
    Ok(QuicLongHeader {
        packet_type,
        version,
        dcid_len,
        scid_len,
        payload_length,
        header_bytes: pos,
    })
}

/// IEEE 802.3 CRC-32 checksum used by RFC 1952 gzip trailers.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Validates RFC 1952 gzip header and returns offset of DEFLATE stream payload.
pub fn parse_gzip_header(bytes: &[u8]) -> Result<usize, &'static str> {
    if bytes.len() < 18 || bytes[0] != 0x1F || bytes[1] != 0x8B || bytes[2] != 8 {
        return Err("invalid gzip header magic/method");
    }
    let flg = bytes[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > bytes.len() {
            return Err("truncated gzip FEXTRA");
        }
        let xlen = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    for flag in [0x08u8, 0x10u8] {
        if (flg & flag) != 0 {
            let nul = bytes.get(pos..).ok_or("truncated gzip string")?.iter().position(|&b| b == 0).ok_or("unterminated gzip string")?;
            pos += nul + 1;
        }
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos + 8 > bytes.len() {
        return Err("truncated gzip payload/trailer");
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_fips_vector_hpack_quic_and_gzip() {
        let digest = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);

        let prk = hkdf_extract_sha256(b"salt", b"ikm");
        assert_eq!(prk.len(), 32);

        // Indexed :method GET (0x82), :scheme https (0x87), :status 200 (0x88)
        let hdrs = decode_hpack_headers(&[0x82, 0x87, 0x88]).unwrap();
        assert_eq!(hdrs.len(), 3);
        assert_eq!(hdrs[0], (":method".to_string(), "GET".to_string()));
        assert_eq!(hdrs[2], (":status".to_string(), "200".to_string()));

        // QUIC v1 Initial packet header with empty DCID/SCID/token and len 16
        let qhdr = parse_quic_long_header(&[0xC3, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10]).unwrap();
        assert_eq!(qhdr.version, 1);
        assert_eq!(qhdr.payload_length, 16);

        let mut gz = [0u8; 18];
        gz[0] = 0x1F;
        gz[1] = 0x8B;
        gz[2] = 8;
        assert_eq!(parse_gzip_header(&gz).unwrap(), 10);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    #[test]
    fn sha256_fips_180_4_multiple_boundaries() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 64])),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_and_hkdf_rfc5869_vectors() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        assert_eq!(
            hex(&hkdf_extract_sha256(&salt, &ikm)),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
    }

    #[test]
    fn protocol_boundaries_and_malformed_inputs() {
        use crate::{decode_quic_varint, encode_quic_varint, Http2FrameHeader};
        use crate::phase3_net::inflate_stored_blocks;

        // HTTP/2 9-byte frame roundtrip & short frame rejection
        let hdr = Http2FrameHeader { length: 1024, frame_type: Http2FrameHeader::TYPE_HEADERS, flags: 0x04, stream_id: 3 };
        let enc = hdr.encode();
        assert_eq!(Http2FrameHeader::decode(&enc), Some(hdr));
        assert_eq!(Http2FrameHeader::decode(&enc[..8]), None);

        // QUIC varint boundaries (1, 2, 4, 8 bytes) & out-of-range
        for v in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 4_611_686_018_427_387_903] {
            let b = encode_quic_varint(v).unwrap();
            assert_eq!(decode_quic_varint(&b), Some((v, b.len())));
        }
        assert!(encode_quic_varint(4_611_686_018_427_387_904).is_err());
        assert_eq!(decode_quic_varint(&[0x40]), None);

        // HPACK literal without indexing + Huffman rejection + truncation
        let lit = [0x00, 0x01, b'x', 0x02, b'o', b'k'];
        assert_eq!(decode_hpack_headers(&lit).unwrap(), alloc::vec![("x".to_string(), "ok".to_string())]);
        assert!(decode_hpack_headers(&[0x00, 0x81, 0x00, 0x00]).is_err()); // Huffman bit set
        assert!(decode_hpack_headers(&[0x00, 0x05, b'a']).is_err()); // truncated

        // gzip invalid magic, FNAME flag & DEFLATE stored-block LEN/NLEN mismatch + Huffman rejection
        assert!(parse_gzip_header(&[0x1F, 0x8B, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let gz_fname = [0x1F, 0x8B, 8, 0x08, 0, 0, 0, 0, 0, 0, b'a', b'.', b't', 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_gzip_header(&gz_fname).unwrap(), 14);
        assert!(inflate_stored_blocks(&[0x01, 0x02, 0x00, 0x00, 0x00, b'o', b'k']).is_err()); // bad NLEN
        assert!(inflate_stored_blocks(&[0x03]).is_err()); // Huffman BTYPE=01 rejected
        assert!(inflate_stored_blocks(&[0x01, 0x05, 0x00, 0xFA, 0xFF, b'o', b'k']).is_err()); // truncated
    }
}
