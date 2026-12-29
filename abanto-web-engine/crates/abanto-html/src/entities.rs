//! HTML5 Character Reference Decoder (`#![no_std]`, `core` + `alloc`)
//!
//! Implements WHATWG §13.2.5.73 numeric reference replacement rules (Windows-1252
//! C1 mappings, null/surrogate/out-of-range U+FFFD replacement) and a core
//! table of common HTML5 named character references.
//!
//! Note: The full WHATWG ~2,231-entry named entity trie is marked PARTIAL;
//! ~65 frequently used named entities are covered natively here.

use alloc::string::String;

const WIN1252_REPLACEMENTS: [u32; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

/// Applies WHATWG §13.2.5.80 numeric character reference code point mapping.
pub fn map_numeric_codepoint(cp: u32) -> (char, bool) {
    if cp == 0x00 || cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
        return ('\u{FFFD}', true);
    }
    if (0x80..=0x9F).contains(&cp) {
        let mapped = WIN1252_REPLACEMENTS[(cp - 0x80) as usize];
        return (char::from_u32(mapped).unwrap_or('\u{FFFD}'), true);
    }
    // Disallowed noncharacters / controls produce parse error flag, keep valid scalar
    let err = (0x01..=0x08).contains(&cp)
        || cp == 0x0B
        || (0x0E..=0x1F).contains(&cp)
        || (0x7F..=0x9F).contains(&cp)
        || (0xFDD0..=0xFDEF).contains(&cp)
        || (cp & 0xFFFE) == 0xFFFE;
    (char::from_u32(cp).unwrap_or('\u{FFFD}'), err)
}

/// Looks up named HTML5 entities (case-sensitive per WHATWG specification).
pub fn lookup_named_entity(name: &str) -> Option<&'static str> {
    match name {
        "amp" | "AMP" => Some("&"),
        "lt" | "LT" => Some("<"),
        "gt" | "GT" => Some(">"),
        "quot" | "QUOT" => Some("\""),
        "apos" => Some("'"),
        "nbsp" => Some("\u{00A0}"),
        "iexcl" => Some("\u{00A1}"),
        "cent" => Some("\u{00A2}"),
        "pound" => Some("\u{00A3}"),
        "curren" => Some("\u{00A4}"),
        "yen" => Some("\u{00A5}"),
        "brvbar" => Some("\u{00A6}"),
        "sect" => Some("\u{00A7}"),
        "copy" | "COPY" => Some("\u{00A9}"),
        "ordf" => Some("\u{00AA}"),
        "laquo" => Some("\u{00AB}"),
        "not" => Some("\u{00AC}"),
        "shy" => Some("\u{00AD}"),
        "reg" | "REG" => Some("\u{00AE}"),
        "deg" => Some("\u{00B0}"),
        "plusmn" => Some("\u{00B1}"),
        "sup2" => Some("\u{00B2}"),
        "sup3" => Some("\u{00B3}"),
        "micro" => Some("\u{00B5}"),
        "para" => Some("\u{00B6}"),
        "middot" => Some("\u{00B7}"),
        "sup1" => Some("\u{00B9}"),
        "raquo" => Some("\u{00BB}"),
        "frac14" => Some("\u{00BC}"),
        "frac12" => Some("\u{00BD}"),
        "frac34" => Some("\u{00BE}"),
        "iquest" => Some("\u{00BF}"),
        "times" => Some("\u{00D7}"),
        "divide" => Some("\u{00F7}"),
        "zwnj" => Some("\u{200C}"),
        "zwj" => Some("\u{200D}"),
        "lrm" => Some("\u{200E}"),
        "rlm" => Some("\u{200F}"),
        "ndash" => Some("\u{2013}"),
        "mdash" => Some("\u{2014}"),
        "lsquo" => Some("\u{2018}"),
        "rsquo" => Some("\u{2019}"),
        "sbquo" => Some("\u{201A}"),
        "ldquo" => Some("\u{201C}"),
        "rdquo" => Some("\u{201D}"),
        "bdquo" => Some("\u{201E}"),
        "dagger" => Some("\u{2020}"),
        "Dagger" => Some("\u{2021}"),
        "bull" => Some("\u{2022}"),
        "hellip" => Some("\u{2026}"),
        "permil" => Some("\u{2030}"),
        "lsaquo" => Some("\u{2039}"),
        "rsaquo" => Some("\u{203A}"),
        "euro" => Some("\u{20AC}"),
        "trade" | "TRADE" => Some("\u{2122}"),
        "larr" => Some("\u{2190}"),
        "uarr" => Some("\u{2191}"),
        "rarr" => Some("\u{2192}"),
        "darr" => Some("\u{2193}"),
        "harr" => Some("\u{2194}"),
        "crarr" => Some("\u{21B5}"),
        "forall" => Some("\u{2200}"),
        "exist" => Some("\u{2203}"),
        "empty" => Some("\u{2205}"),
        "nabla" => Some("\u{2207}"),
        "isin" => Some("\u{2208}"),
        "notin" => Some("\u{2209}"),
        "sum" => Some("\u{2211}"),
        "minus" => Some("\u{2212}"),
        "infin" => Some("\u{221E}"),
        "ne" => Some("\u{2260}"),
        "le" => Some("\u{2264}"),
        "ge" => Some("\u{2265}"),
        "alpha" => Some("\u{03B1}"),
        "beta" => Some("\u{03B2}"),
        "gamma" => Some("\u{03B3}"),
        "delta" => Some("\u{03B4}"),
        "pi" => Some("\u{03C0}"),
        "omega" => Some("\u{03C9}"),
        _ => None,
    }
}

/// Legacy semicolon-less entities allowed for backwards compatibility in text/attributes.
fn legacy_no_semicolon_entity(name: &str) -> Option<&'static str> {
    match name {
        "amp" | "AMP" => Some("&"),
        "lt" | "LT" => Some("<"),
        "gt" | "GT" => Some(">"),
        "quot" | "QUOT" => Some("\""),
        "nbsp" => Some("\u{00A0}"),
        "copy" | "COPY" => Some("\u{00A9}"),
        "reg" | "REG" => Some("\u{00AE}"),
        _ => None,
    }
}

/// Consumes a character reference starting AFTER the `'&'` byte at `rest[0..]`.
/// Returns `Some((decoded, bytes_consumed_after_amp, parse_error))` if matched.
pub fn consume_char_ref(rest: &str, in_attribute: bool) -> Option<(String, usize, bool)> {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    // Numeric character reference: &#... or &#x...
    if bytes[0] == b'#' {
        if bytes.len() < 2 {
            return None;
        }
        let is_hex = bytes[1] == b'x' || bytes[1] == b'X';
        let mut idx = if is_hex { 2 } else { 1 };
        let digit_start = idx;
        let mut value: u32 = 0;
        let mut overflow = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            let d = if is_hex {
                match b {
                    b'0'..=b'9' => Some((b - b'0') as u32),
                    b'a'..=b'f' => Some((b - b'a' + 10) as u32),
                    b'A'..=b'F' => Some((b - b'A' + 10) as u32),
                    _ => None,
                }
            } else if b.is_ascii_digit() {
                Some((b - b'0') as u32)
            } else {
                None
            };
            let Some(digit) = d else { break };
            let radix = if is_hex { 16 } else { 10 };
            if !overflow {
                if let Some(next) = value.checked_mul(radix).and_then(|v| v.checked_add(digit)) {
                    if next > 0x10_FFFF {
                        overflow = true;
                        value = 0x11_0000;
                    } else {
                        value = next;
                    }
                } else {
                    overflow = true;
                    value = 0x11_0000;
                }
            }
            idx += 1;
        }
        if idx == digit_start {
            return None;
        }
        let missing_semi = idx >= bytes.len() || bytes[idx] != b';';
        let consumed = if !missing_semi { idx + 1 } else { idx };
        let (ch, cp_err) = map_numeric_codepoint(value);
        let mut s = String::with_capacity(4);
        s.push(ch);
        return Some((s, consumed, missing_semi || cp_err || overflow));
    }

    // Named character reference
    let mut len = 0usize;
    while len < bytes.len() && len < 16 && bytes[len].is_ascii_alphanumeric() {
        len += 1;
    }
    if len == 0 {
        return None;
    }
    let candidate = &rest[..len];
    if len < bytes.len() && bytes[len] == b';' {
        if let Some(decoded) = lookup_named_entity(candidate) {
            return Some((String::from(decoded), len + 1, false));
        }
        return None;
    }

    // Legacy match without semicolon (if not inside attribute followed by = / alnum)
    if let Some(decoded) = legacy_no_semicolon_entity(candidate) {
        if in_attribute {
            if let Some(&next_b) = bytes.get(len) {
                if next_b == b'=' || next_b.is_ascii_alphanumeric() {
                    return None;
                }
            }
        }
        return Some((String::from(decoded), len, true));
    }
    None
}

/// Decodes HTML character references in text content.
pub fn decode_entities(input: &str) -> String {
    decode_entities_ctx(input, false)
}

/// Decodes HTML character references with attribute context flag.
pub fn decode_entities_ctx(input: &str, in_attribute: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some((decoded, consumed, _err)) = consume_char_ref(&input[i + 1..], in_attribute) {
                out.push_str(&decoded);
                i += 1 + consumed;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
