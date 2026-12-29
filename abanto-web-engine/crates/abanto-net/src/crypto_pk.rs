//! Pure `#![no_std]` Public-Key & AEAD Cryptography for TLS 1.3 and X.509 Verification:
//! - FIPS 180-4 SHA-384 & SHA-512
//! - RFC 5869 HKDF-Expand & RFC 8446 HKDF-Expand-Label
//! - RFC 7748 X25519 ECDHE key agreement
//! - RFC 8439 ChaCha20-Poly1305 AEAD
//! - FIPS 197 + SP 800-38D AES-128-GCM AEAD
//! - Arbitrary-precision BigUint (`mod_pow`, `mod_mul`, `mod_inv`)
//! - RFC 8017 RSA PKCS#1 v1.5 & RSA-PSS verification (SHA-256/384/512)
//! - FIPS 186-4 ECDSA verification over NIST P-256 (`secp256r1`) & P-384 (`secp384r1`)

use alloc::vec;
use alloc::vec::Vec;
use crate::tls_h2_codec::{hmac_sha256, sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha384(data).to_vec(),
            HashAlg::Sha512 => sha512(data).to_vec(),
        }
    }
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512_core(iv: [u64; 8], data: &[u8]) -> [u64; 8] {
    let mut h = iv;
    let total_blocks = (data.len() + 17 + 127) / 128;
    let mut msg = Vec::with_capacity(total_blocks * 128);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    let bit_len = (data.len() as u128) * 8;
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[8 * i],
                chunk[8 * i + 1],
                chunk[8 * i + 2],
                chunk[8 * i + 3],
                chunk[8 * i + 4],
                chunk[8 * i + 5],
                chunk[8 * i + 6],
                chunk[8 * i + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
    h
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let h = sha512_core(
        [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ],
        data,
    );
    let mut out = [0u8; 64];
    for (i, w) in h.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&w.to_be_bytes());
    }
    out
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let h = sha512_core(
        [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
        data,
    );
    let mut out = [0u8; 48];
    for (i, w) in h[..6].iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// RFC 5869 HKDF-Expand using SHA-256.
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut okm = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256(prk, &msg);
        let take = (len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        prev.clear();
        prev.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm
}

/// RFC 8446 §7.1 TLS 1.3 `HKDF-Expand-Label` for SHA-256.
pub fn hkdf_expand_label_sha256(secret: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(length as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_expand_sha256(secret, &hkdf_label, length)
}

pub fn derive_secret_sha256(secret: &[u8], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let v = hkdf_expand_label_sha256(secret, label, transcript_hash, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

// ============================================================================
// RFC 7748 X25519 Scalar Multiplication over Curve25519
// ============================================================================

type Gf = [i64; 16];

fn gf_carry(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        o[(i + 1) & 15] += c - 1 + 37 * ((i == 15) as i64) * (c - 1);
        o[i] -= c << 16;
    }
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    gf_carry(&mut o);
    gf_carry(&mut o);
    o
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_mul(&c, &c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_unpack(n: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7FFF;
    o
}

fn gf_pack(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    gf_carry(&mut t);
    gf_carry(&mut t);
    gf_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xFFED;
        for i in 1..15 {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        let c = 1 - b;
        for i in 0..16 {
            let diff = t[i] ^ m[i];
            t[i] ^= diff & (!c + 1);
        }
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xFF) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xFF) as u8;
    }
    o
}

fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

/// RFC 7748 X25519 scalar multiplication: `u_out = scalar * u_point`.
pub fn x25519(scalar: &[u8; 32], u_point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = gf_unpack(u_point);
    let mut a: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut b = x;
    let mut c: Gf = [0; 16];
    let mut d: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut c121665: Gf = [0; 16];
    c121665[0] = 0xDB41;
    c121665[1] = 1;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = gf_add(&a, &c);
        a = gf_sub(&a, &c);
        c = gf_add(&b, &d);
        b = gf_sub(&b, &d);
        d = gf_mul(&e, &e);
        let f = gf_mul(&a, &a);
        a = gf_mul(&c, &a);
        c = gf_mul(&b, &e);
        let e2 = gf_add(&a, &c);
        a = gf_sub(&a, &c);
        b = gf_mul(&a, &a);
        c = gf_sub(&d, &f);
        a = gf_mul(&c, &c121665);
        a = gf_add(&a, &d);
        c = gf_mul(&c, &a);
        a = gf_mul(&d, &f);
        d = gf_mul(&b, &x);
        b = gf_mul(&e2, &e2);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }
    let inv = gf_inv(&c);
    let res = gf_mul(&a, &inv);
    gf_pack(&res)
}

pub fn x25519_public(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ============================================================================
// RFC 8439 ChaCha20-Poly1305 AEAD
// ============================================================================

#[inline]
fn chacha_quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0] = 0x6170_7865;
    st[1] = 0x3320_646e;
    st[2] = 0x7962_2d32;
    st[3] = 0x6b20_6574;
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    st[12] = counter;
    st[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    st[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    st[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut w = st;
    for _ in 0..10 {
        chacha_quarter(&mut w, 0, 4, 8, 12);
        chacha_quarter(&mut w, 1, 5, 9, 13);
        chacha_quarter(&mut w, 2, 6, 10, 14);
        chacha_quarter(&mut w, 3, 7, 11, 15);
        chacha_quarter(&mut w, 0, 5, 10, 15);
        chacha_quarter(&mut w, 1, 6, 11, 12);
        chacha_quarter(&mut w, 2, 7, 8, 13);
        chacha_quarter(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = w[i].wrapping_add(st[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = counter;
    for chunk in data.chunks(64) {
        let ks = chacha20_block(key, ctr, nonce);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// Computes Poly1305 16-byte MAC using exact 5×26-bit limb arithmetic (RFC 8439 §2.5).
fn poly1305_mac(key32: &[u8], msg: &[u8]) -> [u8; 16] {
    let r0 = u32::from_le_bytes([key32[0], key32[1], key32[2], key32[3]]) & 0x0FFF_FFFF;
    let r1 = u32::from_le_bytes([key32[4], key32[5], key32[6], key32[7]]) & 0x0FFF_FFFC;
    let r2 = u32::from_le_bytes([key32[8], key32[9], key32[10], key32[11]]) & 0x0FFF_FFFC;
    let r3 = u32::from_le_bytes([key32[12], key32[13], key32[14], key32[15]]) & 0x0FFF_FFFC;

    let t0 = (r0 & 0x03FF_FFFF) as u64;
    let t1 = (((r0 >> 26) | (r1 << 6)) & 0x03FF_FFFF) as u64;
    let t2 = (((r1 >> 20) | (r2 << 12)) & 0x03FF_FFFF) as u64;
    let t3 = (((r2 >> 14) | (r3 << 18)) & 0x03FF_FFFF) as u64;
    let t4 = (r3 >> 8) as u64;

    let s1 = t1 * 5;
    let s2 = t2 * 5;
    let s3 = t3 * 5;
    let s4 = t4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;
        let w0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
        let w1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]);
        let w2 = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]);
        let w3 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]);
        let hibit = u64::from(blk[16]);

        h0 += u64::from(w0 & 0x03FF_FFFF);
        h1 += u64::from(((w0 >> 26) | (w1 << 6)) & 0x03FF_FFFF);
        h2 += u64::from(((w1 >> 20) | (w2 << 12)) & 0x03FF_FFFF);
        h3 += u64::from(((w2 >> 14) | (w3 << 18)) & 0x03FF_FFFF);
        h4 += u64::from(w3 >> 8) | (hibit << 24);

        let d0 = (h0 as u128) * (t0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (t1 as u128)
            + (h1 as u128) * (t0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (t2 as u128)
            + (h1 as u128) * (t1 as u128)
            + (h2 as u128) * (t0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (t3 as u128)
            + (h1 as u128) * (t2 as u128)
            + (h2 as u128) * (t1 as u128)
            + (h3 as u128) * (t0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (t4 as u128)
            + (h1 as u128) * (t3 as u128)
            + (h2 as u128) * (t2 as u128)
            + (h3 as u128) * (t1 as u128)
            + (h4 as u128) * (t0 as u128);

        let c0 = d0 >> 26;
        h0 = (d0 as u64) & 0x03FF_FFFF;
        let d1 = d1 + c0;
        let c1 = d1 >> 26;
        h1 = (d1 as u64) & 0x03FF_FFFF;
        let d2 = d2 + c1;
        let c2 = d2 >> 26;
        h2 = (d2 as u64) & 0x03FF_FFFF;
        let d3 = d3 + c2;
        let c3 = d3 >> 26;
        h3 = (d3 as u64) & 0x03FF_FFFF;
        let d4 = d4 + c3;
        let c4 = d4 >> 26;
        h4 = (d4 as u64) & 0x03FF_FFFF;
        h0 += (c4 as u64) * 5;
        let c0b = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c0b;
    }

    let c1 = h1 >> 26; h1 &= 0x03FF_FFFF; h2 += c1;
    let c2 = h2 >> 26; h2 &= 0x03FF_FFFF; h3 += c2;
    let c3 = h3 >> 26; h3 &= 0x03FF_FFFF; h4 += c3;
    let c4 = h4 >> 26; h4 &= 0x03FF_FFFF; h0 += c4 * 5;
    let c0 = h0 >> 26; h0 &= 0x03FF_FFFF; h1 += c0;

    let mut g0 = h0 + 5;
    let c = g0 >> 26; g0 &= 0x03FF_FFFF;
    let mut g1 = h1 + c;
    let c = g1 >> 26; g1 &= 0x03FF_FFFF;
    let mut g2 = h2 + c;
    let c = g2 >> 26; g2 &= 0x03FF_FFFF;
    let mut g3 = h3 + c;
    let c = g3 >> 26; g3 &= 0x03FF_FFFF;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = ((g4 >> 63) & 1).wrapping_sub(1);
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; let g4m = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4m;

    let mut f0 = (h0 | (h1 << 26)) as u32;
    let mut f1 = ((h1 >> 6) | (h2 << 20)) as u32;
    let mut f2 = ((h2 >> 12) | (h3 << 14)) as u32;
    let mut f3 = ((h3 >> 18) | (h4 << 8)) as u32;

    let k0 = u32::from_le_bytes([key32[16], key32[17], key32[18], key32[19]]);
    let k1 = u32::from_le_bytes([key32[20], key32[21], key32[22], key32[23]]);
    let k2 = u32::from_le_bytes([key32[24], key32[25], key32[26], key32[27]]);
    let k3 = u32::from_le_bytes([key32[28], key32[29], key32[30], key32[31]]);

    let mut acc = u64::from(f0) + u64::from(k0);
    f0 = acc as u32; acc >>= 32;
    acc += u64::from(f1) + u64::from(k1);
    f1 = acc as u32; acc >>= 32;
    acc += u64::from(f2) + u64::from(k2);
    f2 = acc as u32; acc >>= 32;
    acc += u64::from(f3) + u64::from(k3);
    f3 = acc as u32;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&f0.to_le_bytes());
    out[4..8].copy_from_slice(&f1.to_le_bytes());
    out[8..12].copy_from_slice(&f2.to_le_bytes());
    out[12..16].copy_from_slice(&f3.to_le_bytes());
    out
}

fn poly1305_aead_input(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ct.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ct.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ct);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    mac_data
}

pub fn chacha20_poly1305_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let otk = chacha20_block(key, 0, nonce);
    let mut ct = chacha20_xor(key, 1, nonce, plain);
    let mac_input = poly1305_aead_input(aad, &ct);
    let tag = poly1305_mac(&otk[..32], &mac_input);
    ct.extend_from_slice(&tag);
    ct
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct_and_tag.len() < 16 {
        return Err("AEAD ciphertext missing 16-byte tag");
    }
    let split = ct_and_tag.len() - 16;
    let (ct, tag) = (&ct_and_tag[..split], &ct_and_tag[split..]);
    let otk = chacha20_block(key, 0, nonce);
    let mac_input = poly1305_aead_input(aad, ct);
    let expected = poly1305_mac(&otk[..32], &mac_input);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= tag[i] ^ expected[i];
    }
    if diff != 0 {
        return Err("ChaCha20-Poly1305 authentication tag mismatch");
    }
    Ok(chacha20_xor(key, 1, nonce, ct))
}

// ============================================================================
// FIPS 197 + NIST SP 800-38D AES-128-GCM AEAD
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes128_key_expand(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 0..10 {
        let prev = rk[r];
        let mut next = [0u8; 16];
        next[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[r];
        next[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
        next[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
        next[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[r + 1] = next;
    }
    rk
}

fn aes128_encrypt_block(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for r in 1..=10 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major)
        let t1 = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t1;
        let t2a = s[2]; let t2b = s[6]; s[2] = s[10]; s[6] = s[14]; s[10] = t2a; s[14] = t2b;
        let t3 = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t3;
        if r < 10 {
            for col in 0..4 {
                let c = col * 4;
                let a = s[c];
                let b = s[c + 1];
                let d = s[c + 2];
                let e = s[c + 3];
                let t = a ^ b ^ d ^ e;
                s[c] ^= t ^ xtime(a ^ b);
                s[c + 1] ^= t ^ xtime(b ^ d);
                s[c + 2] ^= t ^ xtime(d ^ e);
                s[c + 3] ^= t ^ xtime(e ^ a);
            }
        }
        for i in 0..16 {
            s[i] ^= rk[r][i];
        }
    }
    s
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = x;
    let r = 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
    for i in 0..128 {
        if ((y >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= r;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }
    for chunk in ct.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

pub fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let rk = aes128_key_expand(key);
    let h = u128::from_be_bytes(aes128_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let tag_mask = aes128_encrypt_block(&rk, &j0);

    let mut ct = Vec::with_capacity(plain.len() + 16);
    let mut ctr = 2u32;
    for chunk in plain.chunks(16) {
        let mut cb = j0;
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes128_encrypt_block(&rk, &cb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    let g = ghash(h, aad, &ct);
    for i in 0..16 {
        ct.push(g[i] ^ tag_mask[i]);
    }
    ct
}

pub fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct_and_tag.len() < 16 {
        return Err("AES-GCM ciphertext missing 16-byte tag");
    }
    let split = ct_and_tag.len() - 16;
    let (ct, tag) = (&ct_and_tag[..split], &ct_and_tag[split..]);
    let rk = aes128_key_expand(key);
    let h = u128::from_be_bytes(aes128_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let tag_mask = aes128_encrypt_block(&rk, &j0);
    let g = ghash(h, aad, ct);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= tag[i] ^ (g[i] ^ tag_mask[i]);
    }
    if diff != 0 {
        return Err("AES-128-GCM authentication tag mismatch");
    }
    let mut plain = Vec::with_capacity(ct.len());
    let mut ctr = 2u32;
    for chunk in ct.chunks(16) {
        let mut cb = j0;
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes128_encrypt_block(&rk, &cb);
        for (i, &b) in chunk.iter().enumerate() {
            plain.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    Ok(plain)
}

// ============================================================================
// Arbitrary-Precision Unsigned Integer (RSA 2048/4096 + ECDSA P-256 / P-384)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    /// Little-endian base-2^32 limbs (no leading zero limbs).
    pub limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else if v <= u32::MAX as u64 {
            Self { limbs: vec![v as u32] }
        } else {
            Self { limbs: vec![v as u32, (v >> 32) as u32] }
        }
    }

    pub fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut i = 0;
        while i < bytes.len() && bytes[i] == 0 {
            i += 1;
        }
        let sig = &bytes[i..];
        if sig.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity((sig.len() + 3) / 4);
        let mut pos = sig.len();
        while pos > 0 {
            let start = pos.saturating_sub(4);
            let mut w = 0u32;
            for &b in &sig[start..pos] {
                w = (w << 8) | u32::from(b);
            }
            limbs.push(w);
            pos = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    pub fn to_be_bytes(&self, min_len: usize) -> Vec<u8> {
        let mut raw = Vec::with_capacity(self.limbs.len() * 4);
        for &w in self.limbs.iter().rev() {
            raw.extend_from_slice(&w.to_be_bytes());
        }
        let mut first_nz = 0usize;
        while first_nz < raw.len() && raw[first_nz] == 0 {
            first_nz += 1;
        }
        let trimmed = &raw[first_nz..];
        if trimmed.len() >= min_len {
            trimmed.to_vec()
        } else {
            let mut out = vec![0u8; min_len - trimmed.len()];
            out.extend_from_slice(trimmed);
            out
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    pub fn get_bit(&self, bit: usize) -> bool {
        let word = bit / 32;
        if word >= self.limbs.len() {
            false
        } else {
            ((self.limbs[word] >> (bit % 32)) & 1) != 0
        }
    }

    pub fn cmp_ref(&self, other: &Self) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        core::cmp::Ordering::Equal
    }

    pub fn add(&self, other: &Self) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u64;
        for i in 0..len {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    /// Computes `self - other` assuming `self >= other`.
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for i in 0..self.limbs.len() {
            let a = u64::from(self.limbs[i]);
            let mut carry = 0u64;
            for j in 0..other.limbs.len() {
                let b = u64::from(other.limbs[j]);
                let prod = a * b + u64::from(out[i + j]) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = out[i + other.limbs.len()].wrapping_add(carry as u32);
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    pub fn shl1(&mut self) {
        let mut carry = 0u32;
        for w in &mut self.limbs {
            let next_carry = *w >> 31;
            *w = (*w << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    pub fn rem(&self, modulus: &Self) -> Self {
        if modulus.is_zero() || self.cmp_ref(modulus) == core::cmp::Ordering::Less {
            return self.clone();
        }
        let mut rem = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            rem.shl1();
            if self.get_bit(bit) {
                if rem.limbs.is_empty() {
                    rem.limbs.push(1);
                } else {
                    rem.limbs[0] |= 1;
                }
            }
            if rem.cmp_ref(modulus) != core::cmp::Ordering::Less {
                rem = rem.sub(modulus);
            }
        }
        rem
    }

    pub fn mod_mul(&self, other: &Self, modulus: &Self) -> Self {
        self.mul(other).rem(modulus)
    }

    pub fn mod_add(&self, other: &Self, modulus: &Self) -> Self {
        let s = self.add(other);
        if s.cmp_ref(modulus) != core::cmp::Ordering::Less {
            s.sub(modulus)
        } else {
            s
        }
    }

    pub fn mod_sub(&self, other: &Self, modulus: &Self) -> Self {
        if self.cmp_ref(other) != core::cmp::Ordering::Less {
            self.sub(other)
        } else {
            self.add(modulus).sub(other)
        }
    }

    pub fn mod_pow(&self, exp: &Self, modulus: &Self) -> Self {
        if modulus == &Self::one() {
            return Self::zero();
        }
        let mut res = Self::one();
        let mut base = self.rem(modulus);
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                res = res.mod_mul(&base, modulus);
            }
            base = base.mod_mul(&base, modulus);
        }
        res
    }

    /// Computes modular inverse mod prime `p` via Fermat's Little Theorem `a^(p-2) mod p`.
    pub fn mod_inv_prime(&self, p: &Self) -> Self {
        let two = Self::from_u64(2);
        let exp = p.sub(&two);
        self.mod_pow(&exp, p)
    }
}

// ============================================================================
// RFC 8017 RSA PKCS#1 v1.5 & RSA-PSS Verification
// ============================================================================

fn pkcs1_digest_info_prefix(alg: HashAlg) -> &'static [u8] {
    match alg {
        HashAlg::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlg::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        HashAlg::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    }
}

fn rsa_raw_verify(n_be: &[u8], e_be: &[u8], sig: &[u8]) -> Result<(Vec<u8>, usize), &'static str> {
    let n = BigUint::from_be_bytes(n_be);
    let e = BigUint::from_be_bytes(e_be);
    if n.bit_len() < 1024 || e.cmp_ref(&BigUint::from_u64(3)) == core::cmp::Ordering::Less {
        return Err("RSA key size or exponent too weak");
    }
    let k = (n.bit_len() + 7) / 8;
    if sig.len() != k {
        return Err("RSA signature length mismatch");
    }
    let s = BigUint::from_be_bytes(sig);
    if s.cmp_ref(&n) != core::cmp::Ordering::Less {
        return Err("RSA signature out of modulus range");
    }
    let m = s.mod_pow(&e, &n);
    Ok((m.to_be_bytes(k), n.bit_len()))
}

pub fn verify_rsa_pkcs1_v15(
    n_be: &[u8],
    e_be: &[u8],
    alg: HashAlg,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), &'static str> {
    let (em, _bits) = rsa_raw_verify(n_be, e_be, sig)?;
    let prefix = pkcs1_digest_info_prefix(alg);
    let digest = alg.hash(msg);
    let t_len = prefix.len() + digest.len();
    if em.len() < t_len + 11 || em[0] != 0x00 || em[1] != 0x01 {
        return Err("RSA PKCS#1 v1.5 header invalid");
    }
    let ps_end = em.len() - t_len - 1;
    if em[2..ps_end].iter().any(|&b| b != 0xFF) || em[ps_end] != 0x00 {
        return Err("RSA PKCS#1 v1.5 padding invalid");
    }
    let t = &em[ps_end + 1..];
    if &t[..prefix.len()] != prefix || &t[prefix.len()..] != digest.as_slice() {
        return Err("RSA PKCS#1 v1.5 digest mismatch");
    }
    Ok(())
}

fn mgf1(alg: HashAlg, seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(mask_len);
    let mut counter = 0u32;
    while out.len() < mask_len {
        let mut inp = Vec::with_capacity(seed.len() + 4);
        inp.extend_from_slice(seed);
        inp.extend_from_slice(&counter.to_be_bytes());
        let h = alg.hash(&inp);
        let take = (mask_len - out.len()).min(h.len());
        out.extend_from_slice(&h[..take]);
        counter += 1;
    }
    out
}

pub fn verify_rsa_pss(
    n_be: &[u8],
    e_be: &[u8],
    alg: HashAlg,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), &'static str> {
    let (em_full, mod_bits) = rsa_raw_verify(n_be, e_be, sig)?;
    let em_bits = mod_bits - 1;
    let em_len = (em_bits + 7) / 8;
    let em = if em_full.len() > em_len {
        if em_full[..em_full.len() - em_len].iter().any(|&b| b != 0) {
            return Err("RSA-PSS leading padding invalid");
        }
        &em_full[em_full.len() - em_len..]
    } else {
        &em_full[..]
    };

    let h_len = alg.digest_len();
    let s_len = h_len; // TLS 1.3 specifies saltLen == hashLen
    if em.len() < h_len + s_len + 2 || em[em.len() - 1] != 0xBC {
        return Err("RSA-PSS trailer/length invalid");
    }
    let m_hash = alg.hash(msg);
    let masked_db_len = em.len() - h_len - 1;
    let masked_db = &em[..masked_db_len];
    let h = &em[masked_db_len..masked_db_len + h_len];

    let unused_top_bits = 8 * em.len() - em_bits;
    let top_mask = if unused_top_bits == 0 { 0 } else { 0xFFu8 << (8 - unused_top_bits) };
    if (masked_db[0] & top_mask) != 0 {
        return Err("RSA-PSS top bit non-zero");
    }

    let db_mask = mgf1(alg, h, masked_db_len);
    let mut db = Vec::with_capacity(masked_db_len);
    for i in 0..masked_db_len {
        db.push(masked_db[i] ^ db_mask[i]);
    }
    db[0] &= !top_mask;

    let zero_prefix = masked_db_len - s_len - 1;
    if db[..zero_prefix].iter().any(|&b| b != 0) || db[zero_prefix] != 0x01 {
        return Err("RSA-PSS DB padding invalid");
    }
    let salt = &db[zero_prefix + 1..];
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h_prime = alg.hash(&m_prime);
    if h_prime.as_slice() != h {
        return Err("RSA-PSS hash mismatch");
    }
    Ok(())
}

// ============================================================================
// NIST P-256 (secp256r1) & P-384 (secp384r1) ECDSA Verification
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

struct CurveParams {
    coord_len: usize,
    p: BigUint,
    n: BigUint,
    gx: BigUint,
    gy: BigUint,
}

impl EcCurve {
    fn params(self) -> CurveParams {
        match self {
            EcCurve::P256 => CurveParams {
                coord_len: 32,
                p: BigUint::from_be_bytes(&[
                    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                    0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                ]),
                n: BigUint::from_be_bytes(&[
                    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                    0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51,
                ]),
                gx: BigUint::from_be_bytes(&[
                    0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,0xF8,0xBC,0xE6,0xE5,0x63,0xA4,0x40,0xF2,
                    0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96,
                ]),
                gy: BigUint::from_be_bytes(&[
                    0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,0x8E,0xE7,0xEB,0x4A,0x7C,0x0F,0x9E,0x16,
                    0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5,
                ]),
            },
            EcCurve::P384 => CurveParams {
                coord_len: 48,
                p: BigUint::from_be_bytes(&[
                    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
                    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
                ]),
                n: BigUint::from_be_bytes(&[
                    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC7,0x63,0x4D,0x81,0xF4,0x37,0x2D,0xDF,
                    0x58,0x1A,0x0D,0xB2,0x48,0xB0,0xA7,0x7A,0xEC,0xEC,0x19,0x6A,0xCC,0xC5,0x29,0x73,
                ]),
                gx: BigUint::from_be_bytes(&[
                    0xAA,0x87,0xCA,0x22,0xBE,0x8B,0x05,0x37,0x8E,0xB1,0xC7,0x1E,0xF3,0x20,0xAD,0x74,
                    0x6E,0x1D,0x3B,0x62,0x8B,0xA7,0x9B,0x98,0x59,0xF7,0x41,0xE0,0x82,0x54,0x2A,0x38,
                    0x55,0x02,0xF2,0x5D,0xBF,0x55,0x29,0x6C,0x3A,0x54,0x5E,0x38,0x72,0x76,0x0A,0xB7,
                ]),
                gy: BigUint::from_be_bytes(&[
                    0x36,0x17,0xDE,0x4A,0x96,0x26,0x2C,0x6F,0x5D,0x9E,0x98,0xBF,0x92,0x92,0xDC,0x29,
                    0xF8,0xF4,0x1D,0xBD,0x28,0x9A,0x14,0x7C,0xE9,0xDA,0x31,0x13,0xB5,0xF0,0xB8,0xC0,
                    0x0A,0x60,0xB1,0xCE,0x1D,0x7E,0x81,0x9D,0x7A,0x43,0x1D,0x7C,0x90,0xEA,0x0E,0x5F,
                ]),
            },
        }
    }
}

#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint, // Z == 0 represents point at infinity
}

impl JacPoint {
    fn infinity() -> Self {
        Self { x: BigUint::one(), y: BigUint::one(), z: BigUint::zero() }
    }

    fn from_affine(x: BigUint, y: BigUint) -> Self {
        Self { x, y, z: BigUint::one() }
    }

    fn double(&self, p: &BigUint) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::infinity();
        }
        // Standard Jacobian doubling for curves with a = -3 (P-256 and P-384)
        let two = BigUint::from_u64(2);
        let three = BigUint::from_u64(3);
        let four = BigUint::from_u64(4);
        let eight = BigUint::from_u64(8);

        let z2 = self.z.mod_mul(&self.z, p);
        let x_sub_z2 = self.x.mod_sub(&z2, p);
        let x_add_z2 = self.x.mod_add(&z2, p);
        let m = three.mod_mul(&x_sub_z2.mod_mul(&x_add_z2, p), p);

        let y2 = self.y.mod_mul(&self.y, p);
        let s = four.mod_mul(&self.x, p).mod_mul(&y2, p);
        let x3 = m.mod_mul(&m, p).mod_sub(&two.mod_mul(&s, p), p);
        let y4 = y2.mod_mul(&y2, p);
        let y3 = m.mod_mul(&s.mod_sub(&x3, p), p).mod_sub(&eight.mod_mul(&y4, p), p);
        let z3 = two.mod_mul(&self.y, p).mod_mul(&self.z, p);
        Self { x: x3, y: y3, z: z3 }
    }

    fn add(&self, other: &Self, p: &BigUint) -> Self {
        if self.z.is_zero() {
            return other.clone();
        }
        if other.z.is_zero() {
            return self.clone();
        }
        let z1z1 = self.z.mod_mul(&self.z, p);
        let z2z2 = other.z.mod_mul(&other.z, p);
        let u1 = self.x.mod_mul(&z2z2, p);
        let u2 = other.x.mod_mul(&z1z1, p);
        let s1 = self.y.mod_mul(&other.z, p).mod_mul(&z2z2, p);
        let s2 = other.y.mod_mul(&self.z, p).mod_mul(&z1z1, p);

        if u1 == u2 {
            if s1 == s2 {
                return self.double(p);
            } else {
                return Self::infinity();
            }
        }
        let h = u2.mod_sub(&u1, p);
        let r = s2.mod_sub(&s1, p);
        let h2 = h.mod_mul(&h, p);
        let h3 = h2.mod_mul(&h, p);
        let v = u1.mod_mul(&h2, p);
        let two = BigUint::from_u64(2);
        let x3 = r.mod_mul(&r, p).mod_sub(&h3, p).mod_sub(&two.mod_mul(&v, p), p);
        let y3 = r.mod_mul(&v.mod_sub(&x3, p), p).mod_sub(&s1.mod_mul(&h3, p), p);
        let z3 = self.z.mod_mul(&other.z, p).mod_mul(&h, p);
        Self { x: x3, y: y3, z: z3 }
    }
}

/// Shamir's trick simultaneous scalar multiplication `u1 * G + u2 * Q`.
fn ec_shamir_mul(
    p: &BigUint,
    g: &JacPoint,
    q: &JacPoint,
    u1: &BigUint,
    u2: &BigUint,
) -> JacPoint {
    let bits = u1.bit_len().max(u2.bit_len());
    let gq = g.add(q, p);
    let mut r = JacPoint::infinity();
    for i in (0..bits).rev() {
        r = r.double(p);
        let b1 = u1.get_bit(i);
        let b2 = u2.get_bit(i);
        match (b1, b2) {
            (true, true) => r = r.add(&gq, p),
            (true, false) => r = r.add(g, p),
            (false, true) => r = r.add(q, p),
            (false, false) => {}
        }
    }
    r
}

/// Verifies a DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// against an uncompressed `0x04 || X || Y` public key over P-256 or P-384.
pub fn verify_ecdsa_der(
    curve: EcCurve,
    pubkey_uncompressed: &[u8],
    alg: HashAlg,
    msg: &[u8],
    sig_der: &[u8],
) -> Result<(), &'static str> {
    let params = curve.params();
    if pubkey_uncompressed.len() != 1 + 2 * params.coord_len || pubkey_uncompressed[0] != 0x04 {
        return Err("unsupported EC public key format (expected uncompressed 0x04)");
    }
    let qx = BigUint::from_be_bytes(&pubkey_uncompressed[1..1 + params.coord_len]);
    let qy = BigUint::from_be_bytes(&pubkey_uncompressed[1 + params.coord_len..]);
    if qx.cmp_ref(&params.p) != core::cmp::Ordering::Less
        || qy.cmp_ref(&params.p) != core::cmp::Ordering::Less
    {
        return Err("EC public key coordinates out of field range");
    }

    let (r, s) = parse_ecdsa_sig_der(sig_der)?;
    if r.is_zero()
        || s.is_zero()
        || r.cmp_ref(&params.n) != core::cmp::Ordering::Less
        || s.cmp_ref(&params.n) != core::cmp::Ordering::Less
    {
        return Err("ECDSA signature (r, s) out of order range");
    }

    let digest = alg.hash(msg);
    let take = digest.len().min(params.coord_len);
    let z = BigUint::from_be_bytes(&digest[..take]).rem(&params.n);

    let w = s.mod_inv_prime(&params.n);
    let u1 = z.mod_mul(&w, &params.n);
    let u2 = r.mod_mul(&w, &params.n);

    let g = JacPoint::from_affine(params.gx, params.gy);
    let q = JacPoint::from_affine(qx, qy);
    let pt = ec_shamir_mul(&params.p, &g, &q, &u1, &u2);
    if pt.z.is_zero() {
        return Err("ECDSA point resolved to infinity");
    }
    let z_inv = pt.z.mod_inv_prime(&params.p);
    let z_inv2 = z_inv.mod_mul(&z_inv, &params.p);
    let x_aff = pt.x.mod_mul(&z_inv2, &params.p);
    let v = x_aff.rem(&params.n);
    if v != r {
        return Err("ECDSA signature verification failed");
    }
    Ok(())
}

fn parse_ecdsa_sig_der(der: &[u8]) -> Result<(BigUint, BigUint), &'static str> {
    let seq = crate::phase3_net::parse_der_tlv(der).ok_or("invalid ECDSA DER signature")?;
    if seq.tag != 0x30 || seq.total_len != der.len() {
        return Err("ECDSA signature not a SEQUENCE");
    }
    let r_tlv = crate::phase3_net::parse_der_tlv(seq.value).ok_or("missing ECDSA r INTEGER")?;
    if r_tlv.tag != 0x02 {
        return Err("ECDSA r is not INTEGER");
    }
    let rest = &seq.value[r_tlv.total_len..];
    let s_tlv = crate::phase3_net::parse_der_tlv(rest).ok_or("missing ECDSA s INTEGER")?;
    if s_tlv.tag != 0x02 {
        return Err("ECDSA s is not INTEGER");
    }
    Ok((
        BigUint::from_be_bytes(r_tlv.value),
        BigUint::from_be_bytes(s_tlv.value),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_str(bytes: &[u8]) -> alloc::string::String {
        let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    #[test]
    fn sha384_and_sha512_fips_vectors() {
        assert_eq!(
            hex_str(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex_str(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn hkdf_expand_rfc5869_and_x25519_rfc7748() {
        let prk: [u8; 32] = [
            0x07,0x77,0x09,0x36,0x2c,0x2e,0x32,0xdf,0x0d,0xdc,0x3f,0x0d,0xc4,0x7b,0xba,0x63,
            0x90,0xb6,0xc7,0x3b,0xb5,0x0f,0x9c,0x31,0x22,0xec,0x84,0x4a,0xd7,0xc2,0xb3,0xe5,
        ];
        let info = [0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9];
        let okm = hkdf_expand_sha256(&prk, &info, 42);
        assert_eq!(
            hex_str(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 7748 Section 6.1 vector
        let alice_priv: [u8; 32] = [
            0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
            0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a,
        ];
        let alice_pub = x25519_public(&alice_priv);
        assert_eq!(
            hex_str(&alice_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn chacha20_poly1305_rfc8439_and_aes128_gcm_roundtrip() {
        let key: [u8; 32] = [
            0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
            0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,
        ];
        let nonce: [u8; 12] = [0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47];
        let aad = [0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let ct = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(
            hex_str(&ct[ct.len() - 16..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        let dec = chacha20_poly1305_open(&key, &nonce, &aad, &ct).unwrap();
        assert_eq!(dec, pt);

        // AES-128-GCM NIST SP 800-38D Case 2 empty plain -> known tag, and roundtrip with plaintext
        let aes_key = [0u8; 16];
        let aes_nonce = [0u8; 12];
        let gcm_ct = aes128_gcm_seal(&aes_key, &aes_nonce, b"", b"");
        assert_eq!(hex_str(&gcm_ct), "58e2fccefa7e3061367f1d57a4e7455a");
        let gcm_msg = aes128_gcm_seal(&aes_key, &aes_nonce, b"aad", b"hello abanto");
        assert_eq!(aes128_gcm_open(&aes_key, &aes_nonce, b"aad", &gcm_msg).unwrap(), b"hello abanto");
        let mut tampered = gcm_msg.clone();
        tampered[0] ^= 0x01;
        assert!(aes128_gcm_open(&aes_key, &aes_nonce, b"aad", &tampered).is_err());
    }
}
