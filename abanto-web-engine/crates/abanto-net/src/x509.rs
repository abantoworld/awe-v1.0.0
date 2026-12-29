//! Pure `#![no_std]` X.509 ASN.1 DER Parser, Trusted Root Store & Certificate Chain Verifier:
//! - Parses X.509 v1/v3 DER (`tbsCertificate`, `Validity`, `SubjectPublicKeyInfo`, `BasicConstraints`, `KeyUsage`, `SAN`)
//! - Converts UTCTime / GeneralizedTime to Unix timestamps for expiration checks
//! - Enforces RFC 6125 SAN dNSName/wildcard & IPv4 matching
//! - Verifies RSA PKCS#1 v1.5, RSA-PSS, and ECDSA (P-256 / P-384) signatures cleanly
//! - Preloads real Mozilla/Debian Trusted Root CA anchors + allows runtime `add_der`

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::crypto_pk::{verify_ecdsa_der, verify_rsa_pkcs1_v15, verify_rsa_pss, EcCurve, HashAlg};
use crate::root_ca_bundle::SYSTEM_TRUSTED_ROOTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asn1Element<'a> {
    pub tag: u8,
    pub header_and_body: &'a [u8],
    pub body: &'a [u8],
    pub total_len: usize,
}

pub fn parse_asn1(bytes: &[u8]) -> Result<Asn1Element<'_>, &'static str> {
    if bytes.len() < 2 {
        return Err("ASN.1 DER truncated");
    }
    let tag = bytes[0];
    let l0 = bytes[1];
    let (hdr_len, body_len) = if (l0 & 0x80) == 0 {
        (2usize, l0 as usize)
    } else {
        let count = (l0 & 0x7F) as usize;
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return Err("invalid ASN.1 DER length");
        }
        let mut l = 0usize;
        for &b in &bytes[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (2 + count, l)
    };
    let total_len = hdr_len.checked_add(body_len).ok_or("ASN.1 length overflow")?;
    if total_len > bytes.len() {
        return Err("ASN.1 element exceeds buffer");
    }
    Ok(Asn1Element {
        tag,
        header_and_body: &bytes[..total_len],
        body: &bytes[hdr_len..total_len],
        total_len,
    })
}

fn expect_tag(bytes: &[u8], expected_tag: u8) -> Result<Asn1Element<'_>, &'static str> {
    let el = parse_asn1(bytes)?;
    if el.tag != expected_tag {
        return Err("unexpected ASN.1 tag");
    }
    Ok(el)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectPublicKey {
    Rsa { n_be: Vec<u8>, e_be: Vec<u8> },
    Ec { curve: EcCurve, uncompressed_xy: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    RsaPkcs1(HashAlg),
    RsaPss(HashAlg),
    Ecdsa(HashAlg),
}

#[derive(Debug, Clone)]
pub struct ParsedCertificate {
    pub raw_der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub sig_alg: SigAlg,
    pub sig_bytes: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub common_name: Option<String>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub spki: SubjectPublicKey,
    pub is_ca: bool,
    pub path_len: Option<usize>,
    pub key_cert_sign: Option<bool>,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<[u8; 4]>,
    pub has_san_ext: bool,
}

fn oid_eq(body: &[u8], target: &[u8]) -> bool {
    body == target
}

// Well-known DER OID encodings (body bytes after 0x06 <len>):
const OID_SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
#[allow(dead_code)]
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_EXT_KEY_USAGE_BITSTR: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15 KeyUsage
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11];              // 2.5.29.17 SubjectAltName
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19 BasicConstraints

fn parse_sig_alg(seq_body: &[u8]) -> Result<SigAlg, &'static str> {
    let oid = expect_tag(seq_body, 0x06)?;
    let rest = &seq_body[oid.total_len..];
    if oid_eq(oid.body, OID_SHA256_RSA) {
        Ok(SigAlg::RsaPkcs1(HashAlg::Sha256))
    } else if oid_eq(oid.body, OID_SHA384_RSA) {
        Ok(SigAlg::RsaPkcs1(HashAlg::Sha384))
    } else if oid_eq(oid.body, OID_SHA512_RSA) {
        Ok(SigAlg::RsaPkcs1(HashAlg::Sha512))
    } else if oid_eq(oid.body, OID_ECDSA_SHA256) {
        Ok(SigAlg::Ecdsa(HashAlg::Sha256))
    } else if oid_eq(oid.body, OID_ECDSA_SHA384) {
        Ok(SigAlg::Ecdsa(HashAlg::Sha384))
    } else if oid_eq(oid.body, OID_ECDSA_SHA512) {
        Ok(SigAlg::Ecdsa(HashAlg::Sha512))
    } else if oid_eq(oid.body, OID_RSA_PSS) {
        let mut alg = HashAlg::Sha256;
        if let Ok(params) = expect_tag(rest, 0x30) {
            if let Ok(ctx0) = parse_asn1(params.body) {
                if ctx0.tag == 0xA0 {
                    if let Ok(hash_seq) = expect_tag(ctx0.body, 0x30) {
                        if let Ok(h_oid) = expect_tag(hash_seq.body, 0x06) {
                            if oid_eq(h_oid.body, OID_SHA384) {
                                alg = HashAlg::Sha384;
                            } else if oid_eq(h_oid.body, OID_SHA512) {
                                alg = HashAlg::Sha512;
                            }
                        }
                    }
                }
            }
        }
        Ok(SigAlg::RsaPss(alg))
    } else {
        Err("unsupported X.509 signature algorithm")
    }
}

fn is_leap(y: u64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn ymdhms_to_unix(year: u64, month: u64, day: u64, hour: u64, min: u64, sec: u64) -> Result<u64, &'static str> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err("invalid X.509 timestamp field");
    }
    let mut days = 0u64;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    const MDAYS: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..month {
        days += MDAYS[(m - 1) as usize];
        if m == 2 && is_leap(year) {
            days += 1;
        }
    }
    days += day - 1;
    Ok(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn parse_two_digits(b: &[u8]) -> Result<u64, &'static str> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err("invalid ASN.1 time digits");
    }
    Ok(u64::from((b[0] - b'0') * 10 + (b[1] - b'0')))
}

fn parse_asn1_time(el: Asn1Element<'_>) -> Result<u64, &'static str> {
    let b = el.body;
    match el.tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if b.len() < 13 || *b.last().unwrap_or(&0) != b'Z' {
                return Err("unsupported UTCTime format");
            }
            let yy = parse_two_digits(&b[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mon = parse_two_digits(&b[2..4])?;
            let day = parse_two_digits(&b[4..6])?;
            let hh = parse_two_digits(&b[6..8])?;
            let mm = parse_two_digits(&b[8..10])?;
            let ss = parse_two_digits(&b[10..12])?;
            ymdhms_to_unix(year, mon, day, hh, mm, ss)
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if b.len() < 15 || *b.last().unwrap_or(&0) != b'Z' {
                return Err("unsupported GeneralizedTime format");
            }
            let y_hi = parse_two_digits(&b[0..2])?;
            let y_lo = parse_two_digits(&b[2..4])?;
            let year = y_hi * 100 + y_lo;
            let mon = parse_two_digits(&b[4..6])?;
            let day = parse_two_digits(&b[6..8])?;
            let hh = parse_two_digits(&b[8..10])?;
            let mm = parse_two_digits(&b[10..12])?;
            let ss = parse_two_digits(&b[12..14])?;
            ymdhms_to_unix(year, mon, day, hh, mm, ss)
        }
        _ => Err("expected UTCTime or GeneralizedTime"),
    }
}

fn extract_cn(name_seq_body: &[u8]) -> Option<String> {
    let mut rest = name_seq_body;
    while !rest.is_empty() {
        let Ok(set_el) = expect_tag(rest, 0x31) else { break };
        rest = &rest[set_el.total_len..];
        let mut s_rest = set_el.body;
        while !s_rest.is_empty() {
            let Ok(atv) = expect_tag(s_rest, 0x30) else { break };
            s_rest = &s_rest[atv.total_len..];
            if let Ok(oid) = expect_tag(atv.body, 0x06) {
                if oid_eq(oid.body, OID_CN) {
                    if let Ok(val) = parse_asn1(&atv.body[oid.total_len..]) {
                        if let Ok(s) = core::str::from_utf8(val.body) {
                            return Some(s.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_spki(spki_body: &[u8]) -> Result<SubjectPublicKey, &'static str> {
    let alg_seq = expect_tag(spki_body, 0x30)?;
    let oid = expect_tag(alg_seq.body, 0x06)?;
    let alg_params = &alg_seq.body[oid.total_len..];
    let pk_bitstr = expect_tag(&spki_body[alg_seq.total_len..], 0x03)?;
    if pk_bitstr.body.is_empty() || pk_bitstr.body[0] != 0 {
        return Err("invalid SPKI BIT STRING padding");
    }
    let pk_bytes = &pk_bitstr.body[1..];

    if oid_eq(oid.body, OID_RSA_ENCRYPTION) {
        let rsa_seq = expect_tag(pk_bytes, 0x30)?;
        let n_int = expect_tag(rsa_seq.body, 0x02)?;
        let e_int = expect_tag(&rsa_seq.body[n_int.total_len..], 0x02)?;
        Ok(SubjectPublicKey::Rsa {
            n_be: n_int.body.to_vec(),
            e_be: e_int.body.to_vec(),
        })
    } else if oid_eq(oid.body, OID_EC_PUBLIC_KEY) {
        let curve_oid = expect_tag(alg_params, 0x06)?;
        let curve = if oid_eq(curve_oid.body, OID_PRIME256V1) {
            EcCurve::P256
        } else if oid_eq(curve_oid.body, OID_SECP384R1) {
            EcCurve::P384
        } else {
            return Err("unsupported EC curve OID in X.509 certificate");
        };
        Ok(SubjectPublicKey::Ec {
            curve,
            uncompressed_xy: pk_bytes.to_vec(),
        })
    } else {
        Err("unsupported SubjectPublicKeyInfo algorithm")
    }
}

pub fn parse_x509(der: &[u8]) -> Result<ParsedCertificate, &'static str> {
    let cert_seq = expect_tag(der, 0x30)?;
    if cert_seq.total_len != der.len() {
        return Err("trailing bytes after X.509 Certificate SEQUENCE");
    }
    let tbs = expect_tag(cert_seq.body, 0x30)?;
    let tbs_raw = tbs.header_and_body.to_vec();

    let after_tbs = &cert_seq.body[tbs.total_len..];
    let outer_sig_alg = expect_tag(after_tbs, 0x30)?;
    let sig_alg = parse_sig_alg(outer_sig_alg.body)?;

    let sig_bitstr = expect_tag(&after_tbs[outer_sig_alg.total_len..], 0x03)?;
    if sig_bitstr.body.is_empty() || sig_bitstr.body[0] != 0 {
        return Err("invalid certificate signature BIT STRING");
    }
    let sig_bytes = sig_bitstr.body[1..].to_vec();

    // Parse tbsCertificate fields
    let mut cur = tbs.body;
    // Optional [0] EXPLICIT version
    if let Ok(first) = parse_asn1(cur) {
        if first.tag == 0xA0 {
            cur = &cur[first.total_len..];
        }
    }
    let serial = expect_tag(cur, 0x02)?;
    cur = &cur[serial.total_len..];
    let inner_sig_alg = expect_tag(cur, 0x30)?;
    cur = &cur[inner_sig_alg.total_len..];

    let issuer = expect_tag(cur, 0x30)?;
    let issuer_der = issuer.header_and_body.to_vec();
    cur = &cur[issuer.total_len..];

    let validity = expect_tag(cur, 0x30)?;
    let nb_el = parse_asn1(validity.body)?;
    let na_el = parse_asn1(&validity.body[nb_el.total_len..])?;
    let not_before_unix = parse_asn1_time(nb_el)?;
    let not_after_unix = parse_asn1_time(na_el)?;
    cur = &cur[validity.total_len..];

    let subject = expect_tag(cur, 0x30)?;
    let subject_der = subject.header_and_body.to_vec();
    let common_name = extract_cn(subject.body);
    cur = &cur[subject.total_len..];

    let spki_el = expect_tag(cur, 0x30)?;
    let spki = parse_spki(spki_el.body)?;
    cur = &cur[spki_el.total_len..];

    let mut is_ca = false;
    let mut path_len = None;
    let mut key_cert_sign = None;
    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();
    let mut has_san_ext = false;

    while !cur.is_empty() {
        let opt = parse_asn1(cur)?;
        cur = &cur[opt.total_len..];
        if opt.tag == 0xA3 {
            let exts_seq = expect_tag(opt.body, 0x30)?;
            let mut erest = exts_seq.body;
            while !erest.is_empty() {
                let ext = expect_tag(erest, 0x30)?;
                erest = &erest[ext.total_len..];
                let oid = expect_tag(ext.body, 0x06)?;
                let mut f = &ext.body[oid.total_len..];
                let next = parse_asn1(f)?;
                if next.tag == 0x01 {
                    // optional BOOLEAN critical
                    f = &f[next.total_len..];
                }
                let extn_val = expect_tag(f, 0x04)?;
                if oid_eq(oid.body, OID_EXT_BASIC_CONSTRAINTS) {
                    if let Ok(bc_seq) = expect_tag(extn_val.body, 0x30) {
                        let mut bcur = bc_seq.body;
                        if let Ok(b_el) = parse_asn1(bcur) {
                            if b_el.tag == 0x01 && !b_el.body.is_empty() {
                                is_ca = b_el.body[0] != 0;
                                bcur = &bcur[b_el.total_len..];
                            }
                        }
                        if let Ok(pl_el) = parse_asn1(bcur) {
                            if pl_el.tag == 0x02 && !pl_el.body.is_empty() {
                                path_len = Some(pl_el.body[pl_el.body.len() - 1] as usize);
                            }
                        }
                    }
                } else if oid_eq(oid.body, OID_EXT_KEY_USAGE_BITSTR) {
                    if let Ok(ku_bs) = expect_tag(extn_val.body, 0x03) {
                        if ku_bs.body.len() >= 2 {
                            // Bit 5 (0x04 in MSB-first octet 1) is keyCertSign
                            key_cert_sign = Some((ku_bs.body[1] & 0x04) != 0);
                        }
                    }
                } else if oid_eq(oid.body, OID_EXT_SAN) {
                    has_san_ext = true;
                    if let Ok(san_seq) = expect_tag(extn_val.body, 0x30) {
                        let mut scur = san_seq.body;
                        while !scur.is_empty() {
                            let gn = parse_asn1(scur)?;
                            scur = &scur[gn.total_len..];
                            if gn.tag == 0x82 {
                                // dNSName
                                if let Ok(s) = core::str::from_utf8(gn.body) {
                                    san_dns.push(s.to_ascii_lowercase());
                                }
                            } else if gn.tag == 0x87 && gn.body.len() == 4 {
                                san_ips.push([gn.body[0], gn.body[1], gn.body[2], gn.body[3]]);
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedCertificate {
        raw_der: der.to_vec(),
        tbs_der: tbs_raw,
        sig_alg,
        sig_bytes,
        issuer_der,
        subject_der,
        common_name,
        not_before_unix,
        not_after_unix,
        spki,
        is_ca,
        path_len,
        key_cert_sign,
        san_dns,
        san_ips,
        has_san_ext,
    })
}

pub fn verify_cert_signature(cert: &ParsedCertificate, issuer_spki: &SubjectPublicKey) -> Result<(), &'static str> {
    verify_raw_signature(issuer_spki, cert.sig_alg, &cert.tbs_der, &cert.sig_bytes)
}

pub fn verify_raw_signature(
    spki: &SubjectPublicKey,
    alg: SigAlg,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), &'static str> {
    match (spki, alg) {
        (SubjectPublicKey::Rsa { n_be, e_be }, SigAlg::RsaPkcs1(hash)) => {
            verify_rsa_pkcs1_v15(n_be, e_be, hash, msg, sig)
        }
        (SubjectPublicKey::Rsa { n_be, e_be }, SigAlg::RsaPss(hash)) => {
            verify_rsa_pss(n_be, e_be, hash, msg, sig)
        }
        (SubjectPublicKey::Ec { curve, uncompressed_xy }, SigAlg::Ecdsa(hash)) => {
            verify_ecdsa_der(*curve, uncompressed_xy, hash, msg, sig)
        }
        _ => Err("certificate signature algorithm does not match issuer public key type"),
    }
}

fn parse_ipv4_literal(host: &str) -> Option<[u8; 4]> {
    let mut parts = host.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn wildcard_dns_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat == h {
        return true;
    }
    if let Some(rest_pat) = pat.strip_prefix("*.") {
        // Wildcard must cover at least a 2-label suffix and match exactly one leftmost label.
        if !rest_pat.contains('.') || rest_pat.contains('*') {
            return false;
        }
        if let Some((_, host_rest)) = h.split_once('.') {
            return host_rest == rest_pat;
        }
    }
    false
}

pub fn certificate_matches_host(cert: &ParsedCertificate, host: &str) -> bool {
    if let Some(ip) = parse_ipv4_literal(host) {
        return cert.san_ips.iter().any(|&p| p == ip);
    }
    if cert.has_san_ext {
        return cert.san_dns.iter().any(|pat| wildcard_dns_matches(pat, host));
    }
    // RFC 6125 legacy CN fallback only when SAN extension is completely absent.
    if let Some(ref cn) = cert.common_name {
        return wildcard_dns_matches(cn, host);
    }
    false
}

#[derive(Debug, Clone)]
pub struct TrustedRootStore {
    pub roots: Vec<(String, ParsedCertificate)>,
}

impl TrustedRootStore {
    pub fn empty() -> Self {
        Self { roots: Vec::new() }
    }

    pub fn with_system_roots() -> Self {
        let mut store = Self::empty();
        for &(name, der) in SYSTEM_TRUSTED_ROOTS {
            if let Ok(parsed) = parse_x509(der) {
                store.roots.push((name.to_string(), parsed));
            }
        }
        store
    }

    pub fn add_der(&mut self, label: &str, der: &[u8]) -> Result<(), &'static str> {
        let parsed = parse_x509(der)?;
        self.roots.push((label.to_string(), parsed));
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedChainInfo {
    pub matched_root_label: String,
    pub leaf_cn: Option<String>,
    pub leaf_spki: SubjectPublicKey,
    pub chain_len: usize,
}

/// Verifies a TLS server X.509 certificate chain (`leaf` first) against `store`,
/// checking RFC 6125 hostname, validity time window, CA/KeyUsage constraints, and
/// cryptographic signatures at every step to a trusted root anchor.
pub fn verify_certificate_chain(
    chain_der: &[&[u8]],
    hostname: &str,
    store: &TrustedRootStore,
    now_unix_secs: u64,
) -> Result<VerifiedChainInfo, &'static str> {
    if chain_der.is_empty() {
        return Err("server sent empty X.509 certificate chain");
    }
    let mut certs = Vec::with_capacity(chain_der.len());
    for der in chain_der {
        let c = parse_x509(der)?;
        if now_unix_secs < c.not_before_unix || now_unix_secs > c.not_after_unix {
            return Err("X.509 certificate expired or not yet valid");
        }
        certs.push(c);
    }

    if !certificate_matches_host(&certs[0], hostname) {
        return Err("X.509 certificate hostname/SAN mismatch");
    }

    // Helper: check if a parsed cert itself equals one of the trusted root anchors.
    let find_matching_root_self = |c: &ParsedCertificate| -> Option<&str> {
        store.roots.iter().find(|(_, r)| r.raw_der == c.raw_der).map(|(l, _)| l.as_str())
    };

    // Leaf itself pinned as a trusted root (rare, but valid for explicitly trusted self-signed root).
    if let Some(label) = find_matching_root_self(&certs[0]) {
        return Ok(VerifiedChainInfo {
            matched_root_label: label.to_string(),
            leaf_cn: certs[0].common_name.clone(),
            leaf_spki: certs[0].spki.clone(),
            chain_len: 1,
        });
    }

    // Walk up the chain: verify each child against either the next cert in chain OR a trusted root in store.
    for i in 0..certs.len() {
        let child = &certs[i];

        // First check if any trusted root in `store` directly issued `child`.
        for (label, root) in &store.roots {
            if root.subject_der == child.issuer_der
                && now_unix_secs >= root.not_before_unix
                && now_unix_secs <= root.not_after_unix
                && root.is_ca
                && root.key_cert_sign != Some(false)
            {
                if verify_cert_signature(child, &root.spki).is_ok() {
                    if let Some(pl) = root.path_len {
                        if i > pl {
                            return Err("X.509 pathLenConstraint exceeded");
                        }
                    }
                    return Ok(VerifiedChainInfo {
                        matched_root_label: format!("{} (via chain depth {})", label, i + 1),
                        leaf_cn: certs[0].common_name.clone(),
                        leaf_spki: certs[0].spki.clone(),
                        chain_len: i + 1,
                    });
                }
            }
        }

        // Otherwise, verify against next intermediate CA presented by the peer.
        let Some(issuer) = certs.get(i + 1) else {
            return Err("X.509 certificate issuer not found in TrustedRootStore");
        };
        if issuer.subject_der != child.issuer_der {
            return Err("X.509 chain broken: issuer DN does not match next certificate");
        }
        if !issuer.is_ca || issuer.key_cert_sign == Some(false) {
            return Err("X.509 intermediate certificate lacks CA/keyCertSign constraint");
        }
        if let Some(pl) = issuer.path_len {
            if i > pl {
                return Err("X.509 intermediate pathLenConstraint exceeded");
            }
        }
        verify_cert_signature(child, &issuer.spki)?;

        if let Some(label) = find_matching_root_self(issuer) {
            return Ok(VerifiedChainInfo {
                matched_root_label: label.to_string(),
                leaf_cn: certs[0].common_name.clone(),
                leaf_spki: certs[0].spki.clone(),
                chain_len: i + 2,
            });
        }
    }

    Err("X.509 chain does not terminate at any trusted root CA")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root_ca_bundle::{ROOT_CA_02, ROOT_CA_08};

    #[test]
    fn loads_real_system_root_cas_and_verifies_self_signatures() {
        let store = TrustedRootStore::with_system_roots();
        assert!(store.roots.len() >= 10);

        // Verify DigiCert Global Root G2 (RSA SHA-256) & ISRG Root X1 (RSA SHA-256) self-signatures
        let c1 = parse_x509(ROOT_CA_02).unwrap();
        assert!(c1.is_ca);
        verify_cert_signature(&c1, &c1.spki).unwrap();

        let c2 = parse_x509(ROOT_CA_08).unwrap();
        assert!(c2.is_ca);
        verify_cert_signature(&c2, &c2.spki).unwrap();
    }

    #[test]
    fn wildcard_hostname_matching_rules() {
        assert!(wildcard_dns_matches("example.com", "EXAMPLE.COM"));
        assert!(wildcard_dns_matches("*.example.com", "www.example.com"));
        assert!(!wildcard_dns_matches("*.example.com", "a.b.example.com"));
        assert!(!wildcard_dns_matches("*.com", "example.com"));
    }
}
