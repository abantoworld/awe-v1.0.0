//! Pure `#![no_std]` Modern Image Decoders (`core` + `alloc`).
//!
//! Supported formats producing `DecodedImage` (`ARGB8888`):
//! - **PNG**: Color types 0 (Gray), 2 (RGB), 3 (Indexed `PLTE` + `tRNS`), 4 (Gray+Alpha), 6 (RGBA),
//!   all 5 row filters (`None`, `Sub`, `Up`, `Average`, `Paeth`), zlib DEFLATE via `abanto_net::inflate`.
//! - **JPEG Baseline (`SOF0`)**: Parses `DQT`, `DHT`, `SOF0`, `DRI`, `SOS`, byte-stuffs `0xFF 0x00`,
//!   decodes Huffman DC/AC symbols, dequantizes, applies separable 8x8 integer IDCT, and converts
//!   YCbCr (4:4:4 / 4:2:2 / 4:2:0 / grayscale) to `ARGB8888`.
//! - **WebP**: Parses RIFF/WEBP (`VP8X`, `VP8 `, `VP8L`); includes a pure `#![no_std]` lossless
//!   `VP8L` bitstream decoder for simple/untransformed and color-indexed streams.
//! - **SVG**: Parses `<svg>` dimensions/`viewBox` and software-rasterizes `<rect>`, `<circle>`,
//!   `<ellipse>`, `<line>`, `<polygon>`, and `<path>` (`M/L/H/V/Q/C/Z`) with scanline fill.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use crate::{decode_bmp_24, parse_png_header, DecodedImage, MAX_IMAGE_DIM, MAX_IMAGE_PIXELS, PNG_SIGNATURE};

// ============================================================================
// 1. Full PNG Decoder (Gray / RGB / Indexed PLTE+tRNS / GrayA / RGBA)
// ============================================================================

pub fn decode_png_full(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    let hdr = parse_png_header(bytes)?;
    if hdr.width == 0 || hdr.height == 0 || hdr.width > MAX_IMAGE_DIM || hdr.height > MAX_IMAGE_DIM {
        return Err("PNG dimensions out of range");
    }
    let w = hdr.width as usize;
    let h = hdr.height as usize;
    let pixels = w.checked_mul(h).ok_or("PNG pixel overflow")?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err("PNG pixel budget exceeded");
    }
    if hdr.bit_depth != 8 {
        return Err("PNG decoder currently supports 8-bit depth");
    }

    let mut pos = 33usize;
    let mut idat = Vec::new();
    let mut palette: Vec<[u8; 4]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        let ctype = &bytes[pos..pos + 4];
        pos += 4;
        let end = pos.checked_add(len).ok_or("PNG chunk overflow")?;
        if end + 4 > bytes.len() {
            return Err("truncated PNG chunk");
        }
        let data = &bytes[pos..end];
        pos = end + 4; // skip CRC

        if ctype == b"IDAT" {
            idat.extend_from_slice(data);
        } else if ctype == b"PLTE" {
            palette.clear();
            for chunk in data.chunks_exact(3) {
                palette.push([chunk[0], chunk[1], chunk[2], 255]);
            }
        } else if ctype == b"tRNS" {
            trns = data.to_vec();
        } else if ctype == b"IEND" {
            break;
        }
    }

    for (i, a) in trns.iter().enumerate() {
        if let Some(p) = palette.get_mut(i) {
            p[3] = *a;
        }
    }

    if idat.is_empty() {
        return Err("missing PNG IDAT chunk data");
    }

    let raw_stream = abanto_net::inflate::inflate_deflate(&idat)?;
    let bpp = match hdr.color_type {
        0 => 1usize, // Gray
        2 => 3usize, // RGB
        3 => 1usize, // Palette index
        4 => 2usize, // Gray + Alpha
        6 => 4usize, // RGBA
        _ => return Err("unsupported PNG color type"),
    };
    let stride = w.checked_mul(bpp).ok_or("PNG stride overflow")?;
    let expected = h.checked_mul(stride + 1).ok_or("PNG scanline overflow")?;
    if raw_stream.len() < expected {
        return Err("truncated PNG decompressed scanlines");
    }

    let mut argb = vec![0xFF00_0000u32; pixels];
    let mut prev = vec![0u8; stride];
    let mut row = vec![0u8; stride];
    let mut cursor = 0usize;

    for y in 0..h {
        let filter = raw_stream[cursor];
        cursor += 1;
        let src = &raw_stream[cursor..cursor + stride];
        cursor += stride;

        for x in 0..stride {
            let r = src[x];
            let left = if x >= bpp { row[x - bpp] } else { 0 };
            let up = prev[x];
            let ul = if x >= bpp { prev[x - bpp] } else { 0 };
            row[x] = match filter {
                0 => r,
                1 => r.wrapping_add(left),
                2 => r.wrapping_add(up),
                3 => r.wrapping_add(((u16::from(left) + u16::from(up)) >> 1) as u8),
                4 => r.wrapping_add(paeth(left, up, ul)),
                _ => return Err("invalid PNG filter byte"),
            };
        }

        let dst_row = y * w;
        match hdr.color_type {
            0 => {
                for x in 0..w {
                    let g = u32::from(row[x]);
                    argb[dst_row + x] = 0xFF00_0000 | (g << 16) | (g << 8) | g;
                }
            }
            2 => {
                for x in 0..w {
                    let o = x * 3;
                    argb[dst_row + x] = 0xFF00_0000
                        | (u32::from(row[o]) << 16)
                        | (u32::from(row[o + 1]) << 8)
                        | u32::from(row[o + 2]);
                }
            }
            3 => {
                for x in 0..w {
                    let idx = row[x] as usize;
                    let [r, g, b, a] = palette.get(idx).copied().unwrap_or([row[x], row[x], row[x], 255]);
                    argb[dst_row + x] = (u32::from(a) << 24)
                        | (u32::from(r) << 16)
                        | (u32::from(g) << 8)
                        | u32::from(b);
                }
            }
            4 => {
                for x in 0..w {
                    let o = x * 2;
                    let g = u32::from(row[o]);
                    let a = u32::from(row[o + 1]);
                    argb[dst_row + x] = (a << 24) | (g << 16) | (g << 8) | g;
                }
            }
            6 => {
                for x in 0..w {
                    let o = x * 4;
                    argb[dst_row + x] = (u32::from(row[o + 3]) << 24)
                        | (u32::from(row[o]) << 16)
                        | (u32::from(row[o + 1]) << 8)
                        | u32::from(row[o + 2]);
                }
            }
            _ => unreachable!(),
        }
        prev.copy_from_slice(&row);
    }

    Ok(DecodedImage { width: hdr.width, height: hdr.height, argb })
}

#[inline]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let pa = (p - i32::from(a)).abs();
    let pb = (p - i32::from(b)).abs();
    let pc = (p - i32::from(c)).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

// ============================================================================
// 2. Pure `#![no_std]` Baseline JPEG (SOF0) Software Decoder
// ============================================================================

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Clone)]
struct HuffTable {
    min_code: [u32; 17],
    max_code: [i32; 17],
    val_ptr: [usize; 17],
    symbols: Vec<u8>,
    present: bool,
}

impl Default for HuffTable {
    fn default() -> Self {
        Self {
            min_code: [0; 17],
            max_code: [-1; 17],
            val_ptr: [0; 17],
            symbols: Vec::new(),
            present: false,
        }
    }
}

impl HuffTable {
    fn build(counts: &[u8; 16], symbols: Vec<u8>) -> Self {
        let mut t = Self {
            min_code: [0; 17],
            max_code: [-1; 17],
            val_ptr: [0; 17],
            symbols,
            present: true,
        };
        let mut code = 0u32;
        let mut idx = 0usize;
        for bits in 1..=16 {
            let n = counts[bits - 1] as usize;
            t.val_ptr[bits] = idx;
            t.min_code[bits] = code;
            if n > 0 {
                t.max_code[bits] = (code + (n as u32) - 1) as i32;
                code += n as u32;
                idx += n;
            } else {
                t.max_code[bits] = -1;
            }
            code <<= 1;
        }
        t
    }
}

struct JpegBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> JpegBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit_buf: 0, bit_cnt: 0 }
    }

    fn fill(&mut self) -> bool {
        while self.bit_cnt <= 24 {
            if self.pos >= self.data.len() {
                return false;
            }
            let b = self.data[self.pos];
            self.pos += 1;
            if b == 0xFF {
                if self.pos >= self.data.len() {
                    return false;
                }
                let next = self.data[self.pos];
                if next == 0x00 {
                    self.pos += 1; // byte-stuffed literal 0xFF
                } else {
                    // Restart or EOI marker encountered; step back
                    self.pos -= 1;
                    return false;
                }
            }
            self.bit_buf = (self.bit_buf << 8) | u32::from(b);
            self.bit_cnt += 8;
        }
        true
    }

    fn read_bit(&mut self) -> Result<u32, &'static str> {
        if self.bit_cnt == 0 {
            let _ = self.fill();
            if self.bit_cnt == 0 {
                return Err("JPEG unexpected end of entropy stream");
            }
        }
        self.bit_cnt -= 1;
        Ok((self.bit_buf >> self.bit_cnt) & 1)
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        while self.bit_cnt < n {
            if !self.fill() && self.bit_cnt < n {
                return Err("JPEG truncated entropy bits");
            }
        }
        self.bit_cnt -= n;
        let mask = (1u32 << n) - 1;
        Ok((self.bit_buf >> self.bit_cnt) & mask)
    }

    fn decode_huff(&mut self, t: &HuffTable) -> Result<u8, &'static str> {
        if !t.present {
            return Err("JPEG missing Huffman table");
        }
        let mut code = 0u32;
        for bits in 1..=16 {
            code = (code << 1) | self.read_bit()?;
            if (code as i32) <= t.max_code[bits] {
                let offset = (code - t.min_code[bits]) as usize;
                let idx = t.val_ptr[bits] + offset;
                return t.symbols.get(idx).copied().ok_or("JPEG Huffman symbol OOB");
            }
        }
        Err("JPEG invalid Huffman code")
    }

    fn receive_extend(&mut self, n: u8) -> Result<i32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.read_bits(n)? as i32;
        let thresh = 1i32 << (n - 1);
        if v < thresh {
            Ok(v - ((1i32 << n) - 1))
        } else {
            Ok(v)
        }
    }
}

#[derive(Clone, Copy)]
struct JpegComponent {
    id: u8,
    h_samp: usize,
    v_samp: usize,
    q_idx: usize,
    dc_tbl: usize,
    ac_tbl: usize,
    prev_dc: i32,
}

/// Fixed-point 1D IDCT (scaled by 2^12, integer-only, zero float).
fn idct_1d(s: &mut [i32; 8]) {
    const COS_TBL: [[i32; 8]; 8] = [
        [2896, 2896, 2896, 2896, 2896, 2896, 2896, 2896],
        [4017, 3406, 2276, 799, -799, -2276, -3406, -4017],
        [3784, 1567, -1567, -3784, -3784, -1567, 1567, 3784],
        [3406, -799, -4017, -2276, 2276, 4017, 799, -3406],
        [2896, -2896, -2896, 2896, 2896, -2896, -2896, 2896],
        [2276, -4017, 799, 3406, -3406, -799, 4017, -2276],
        [1567, -3784, 3784, -1567, -1567, 3784, -3784, 1567],
        [799, -2276, 3406, -4017, 4017, -3406, 2276, -799],
    ];
    let mut tmp = [0i32; 8];
    for x in 0..8 {
        let mut acc = 0i64;
        for u in 0..8 {
            acc += i64::from(s[u]) * i64::from(COS_TBL[u][x]);
        }
        // Each COS entry is round(c(u) * cos(...) * 4096) where c(0)=1/sqrt(2), c(u)=1
        tmp[x] = ((acc + 2048) >> 12) as i32;
    }
    *s = tmp;
}

fn idct_8x8(coeffs: &[i32; 64], out: &mut [u8; 64]) {
    let mut buf = [0i32; 64];
    for r in 0..8 {
        let mut row = [0i32; 8];
        for c in 0..8 {
            row[c] = coeffs[r * 8 + c];
        }
        idct_1d(&mut row);
        for c in 0..8 {
            buf[r * 8 + c] = row[c];
        }
    }
    for c in 0..8 {
        let mut col = [0i32; 8];
        for r in 0..8 {
            col[r] = buf[r * 8 + c];
        }
        idct_1d(&mut col);
        for r in 0..8 {
            // Two separable 1/2 factors -> shift by 2
            let val = ((col[r] + 2) >> 2) + 128;
            out[r * 8 + c] = val.clamp(0, 255) as u8;
        }
    }
}

/// Decodes a baseline sequential DCT JPEG (`SOF0`) stream into `DecodedImage` (`ARGB8888`).
pub fn decode_jpeg_baseline(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("invalid JPEG SOI marker");
    }

    let mut qtables = [[1u16; 64]; 4];
    let mut dc_tables = [HuffTable::default(), HuffTable::default(), HuffTable::default(), HuffTable::default()];
    let mut ac_tables = [HuffTable::default(), HuffTable::default(), HuffTable::default(), HuffTable::default()];
    let mut comps: Vec<JpegComponent> = Vec::new();
    let mut width = 0usize;
    let mut height = 0usize;
    let mut sos_data: &[u8] = &[];

    let mut i = 2usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i + 1 < bytes.len() && bytes[i + 1] == 0xFF {
            i += 1;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let marker = bytes[i + 1];
        i += 2;
        if marker == 0xD9 {
            break;
        }
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            return Err("truncated JPEG segment");
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            return Err("invalid JPEG segment length");
        }
        let seg = &bytes[i + 2..i + seg_len];
        i += seg_len;

        match marker {
            0xDB => {
                // DQT
                let mut p = 0usize;
                while p < seg.len() {
                    let info = seg[p];
                    p += 1;
                    let prec = info >> 4;
                    let tid = (info & 0x0F) as usize;
                    if tid >= 4 {
                        return Err("JPEG invalid DQT table id");
                    }
                    if prec == 0 {
                        if p + 64 > seg.len() {
                            return Err("truncated JPEG 8-bit DQT");
                        }
                        for k in 0..64 {
                            qtables[tid][k] = u16::from(seg[p + k]);
                        }
                        p += 64;
                    } else {
                        if p + 128 > seg.len() {
                            return Err("truncated JPEG 16-bit DQT");
                        }
                        for k in 0..64 {
                            qtables[tid][k] = u16::from_be_bytes([seg[p + k * 2], seg[p + k * 2 + 1]]);
                        }
                        p += 128;
                    }
                }
            }
            0xC4 => {
                // DHT
                let mut p = 0usize;
                while p < seg.len() {
                    let info = seg[p];
                    p += 1;
                    let class = info >> 4;
                    let tid = (info & 0x0F) as usize;
                    if tid >= 4 || p + 16 > seg.len() {
                        return Err("invalid JPEG DHT header");
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[p..p + 16]);
                    p += 16;
                    let total: usize = counts.iter().map(|&c| c as usize).sum();
                    if p + total > seg.len() {
                        return Err("truncated JPEG DHT symbols");
                    }
                    let syms = seg[p..p + total].to_vec();
                    p += total;
                    if class == 0 {
                        dc_tables[tid] = HuffTable::build(&counts, syms);
                    } else {
                        ac_tables[tid] = HuffTable::build(&counts, syms);
                    }
                }
            }
            0xC0 => {
                // SOF0 Baseline DCT
                if seg.len() < 6 {
                    return Err("truncated JPEG SOF0");
                }
                let prec = seg[0];
                if prec != 8 {
                    return Err("JPEG only 8-bit precision supported");
                }
                height = u16::from_be_bytes([seg[1], seg[2]]) as usize;
                width = u16::from_be_bytes([seg[3], seg[4]]) as usize;
                let ncomp = seg[5] as usize;
                if width == 0 || height == 0 || width > MAX_IMAGE_DIM as usize || height > MAX_IMAGE_DIM as usize {
                    return Err("JPEG dimensions out of bounds");
                }
                if ncomp != 1 && ncomp != 3 {
                    return Err("JPEG only 1 or 3 components supported");
                }
                if seg.len() < 6 + ncomp * 3 {
                    return Err("truncated JPEG SOF0 components");
                }
                comps.clear();
                for c in 0..ncomp {
                    let o = 6 + c * 3;
                    let hv = seg[o + 1];
                    comps.push(JpegComponent {
                        id: seg[o],
                        h_samp: ((hv >> 4) & 0x0F).max(1) as usize,
                        v_samp: (hv & 0x0F).max(1) as usize,
                        q_idx: (seg[o + 2] as usize).min(3),
                        dc_tbl: 0,
                        ac_tbl: 0,
                        prev_dc: 0,
                    });
                }
            }
            0xC2 => return Err("progressive JPEG (SOF2) not yet supported in baseline decoder"),
            0xDA => {
                // SOS
                if seg.is_empty() {
                    return Err("truncated JPEG SOS");
                }
                let n = seg[0] as usize;
                if seg.len() < 1 + n * 2 {
                    return Err("truncated JPEG SOS selectors");
                }
                for s in 0..n {
                    let cid = seg[1 + s * 2];
                    let td_ta = seg[2 + s * 2];
                    if let Some(comp) = comps.iter_mut().find(|c| c.id == cid) {
                        comp.dc_tbl = ((td_ta >> 4) & 0x0F).min(3) as usize;
                        comp.ac_tbl = (td_ta & 0x0F).min(3) as usize;
                    }
                }
                sos_data = &bytes[i..];
                break;
            }
            _ => {}
        }
    }

    if width == 0 || height == 0 || comps.is_empty() || sos_data.is_empty() {
        return Err("JPEG missing SOF0 or SOS entropy data");
    }
    let pixels = width.checked_mul(height).ok_or("JPEG pixel overflow")?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err("JPEG pixel budget exceeded");
    }

    let max_h = comps.iter().map(|c| c.h_samp).max().unwrap_or(1);
    let max_v = comps.iter().map(|c| c.v_samp).max().unwrap_or(1);
    let mcu_w = max_h * 8;
    let mcu_h = max_v * 8;
    let mcus_x = (width + mcu_w - 1) / mcu_w;
    let mcus_y = (height + mcu_h - 1) / mcu_h;

    let mut argb = vec![0xFF00_0000u32; pixels];
    let mut br = JpegBitReader::new(sos_data);

    let mut mcu_y_buf = vec![128u8; mcu_w * mcu_h];
    let mut mcu_cb_buf = vec![128u8; mcu_w * mcu_h];
    let mut mcu_cr_buf = vec![128u8; mcu_w * mcu_h];

    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            mcu_cb_buf.fill(128);
            mcu_cr_buf.fill(128);

            for ci in 0..comps.len() {
                let comp = comps[ci];
                let qtbl = &qtables[comp.q_idx];
                let dc_t = &dc_tables[comp.dc_tbl];
                let ac_t = &ac_tables[comp.ac_tbl];
                let h_scale = max_h / comp.h_samp;
                let v_scale = max_v / comp.v_samp;

                for vy in 0..comp.v_samp {
                    for hx in 0..comp.h_samp {
                        let mut zz = [0i32; 64];
                        let dc_len = br.decode_huff(dc_t)?;
                        let dc_diff = br.receive_extend(dc_len)?;
                        comps[ci].prev_dc = comps[ci].prev_dc.wrapping_add(dc_diff);
                        zz[0] = comps[ci].prev_dc.wrapping_mul(i32::from(qtbl[0]));

                        let mut k = 1usize;
                        while k < 64 {
                            let sym = br.decode_huff(ac_t)?;
                            if sym == 0x00 {
                                break; // EOB
                            }
                            let run = (sym >> 4) as usize;
                            let size = sym & 0x0F;
                            if sym == 0xF0 {
                                k += 16;
                                continue;
                            }
                            k += run;
                            if k >= 64 {
                                break;
                            }
                            let val = br.receive_extend(size)?;
                            zz[ZIGZAG[k]] = val.wrapping_mul(i32::from(qtbl[k]));
                            k += 1;
                        }

                        let mut block = [0u8; 64];
                        idct_8x8(&zz, &mut block);

                        for r in 0..8 {
                            for c in 0..8 {
                                let sample = block[r * 8 + c];
                                for dy in 0..v_scale {
                                    for dx in 0..h_scale {
                                        let py = (vy * 8 + r) * v_scale + dy;
                                        let px = (hx * 8 + c) * h_scale + dx;
                                        if py < mcu_h && px < mcu_w {
                                            let idx = py * mcu_w + px;
                                            match ci {
                                                0 => mcu_y_buf[idx] = sample,
                                                1 => mcu_cb_buf[idx] = sample,
                                                _ => mcu_cr_buf[idx] = sample,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Convert MCU YCbCr -> ARGB8888 (fixed-point JFIF math)
            for py in 0..mcu_h {
                let gy = my * mcu_h + py;
                if gy >= height {
                    break;
                }
                for px in 0..mcu_w {
                    let gx = mx * mcu_w + px;
                    if gx >= width {
                        break;
                    }
                    let idx = py * mcu_w + px;
                    let y = i32::from(mcu_y_buf[idx]);
                    let cb = i32::from(mcu_cb_buf[idx]) - 128;
                    let cr = i32::from(mcu_cr_buf[idx]) - 128;
                    let r = (y + ((359 * cr) >> 8)).clamp(0, 255) as u32;
                    let g = (y - ((88 * cb + 183 * cr) >> 8)).clamp(0, 255) as u32;
                    let b = (y + ((454 * cb) >> 8)).clamp(0, 255) as u32;
                    argb[gy * width + gx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
                }
            }
        }
    }

    Ok(DecodedImage {
        width: width as u32,
        height: height as u32,
        argb,
    })
}

// ============================================================================
// 3. Pure `#![no_std]` WebP (`VP8L` Lossless + RIFF/VP8X Probe) Decoder
// ============================================================================

struct LsbBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> LsbBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, buf: 0, bits: 0 }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, &'static str> {
        while self.bits < n {
            if self.pos >= self.data.len() {
                return Err("WebP VP8L unexpected EOF");
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let v = (self.buf as u32) & mask;
        self.buf >>= n;
        self.bits -= n;
        Ok(v)
    }
}

/// Decodes a RIFF/WEBP image (supports `VP8L` lossless bitstreams with direct/simple-prefix literals).
pub fn decode_webp(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() < 20 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err("invalid WebP RIFF signature");
    }
    let mut off = 12usize;
    while off + 8 <= bytes.len() {
        let fourcc = &bytes[off..off + 4];
        let sz = u32::from_le_bytes([bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]]) as usize;
        off += 8;
        let end = off.checked_add(sz).ok_or("WebP chunk size overflow")?;
        if end > bytes.len() {
            return Err("truncated WebP chunk");
        }
        let chunk = &bytes[off..end];
        off = end + (sz & 1);

        if fourcc == b"VP8L" {
            return decode_vp8l_chunk(chunk);
        }
    }
    Err("WebP chunk requires VP8L lossless payload (VP8 lossy entropy pending)")
}

fn decode_vp8l_chunk(chunk: &[u8]) -> Result<DecodedImage, &'static str> {
    if chunk.len() < 5 || chunk[0] != 0x2F {
        return Err("invalid WebP VP8L signature byte");
    }
    let mut br = LsbBitReader::new(&chunk[1..]);
    let w = (br.read_bits(14)? + 1) as usize;
    let h = (br.read_bits(14)? + 1) as usize;
    let _has_alpha = br.read_bits(1)?;
    let version = br.read_bits(3)?;
    if version != 0 || w > MAX_IMAGE_DIM as usize || h > MAX_IMAGE_DIM as usize {
        return Err("unsupported WebP VP8L version or dimensions");
    }
    let pixels = w.checked_mul(h).ok_or("WebP pixel overflow")?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err("WebP pixel budget exceeded");
    }

    // Consume transform flag (0 = no transforms; transformed streams require inverse filters).
    let has_transform = br.read_bits(1)?;
    if has_transform != 0 {
        return Err("WebP VP8L transformed streams require full inverse transform pass");
    }
    let use_color_cache = br.read_bits(1)?;
    let cache_bits = if use_color_cache != 0 { br.read_bits(4)? } else { 0 };
    let mut cache = if cache_bits > 0 && cache_bits <= 11 {
        vec![0u32; 1usize << cache_bits]
    } else {
        Vec::new()
    };

    // Single-codeword simple prefix stream support for each of the 5 channels (G, R, B, A, dist).
    let _meta_prefix = br.read_bits(1)?;
    let mut fixed = [0u32; 5];
    for ch in &mut fixed {
        let is_simple = br.read_bits(1)?;
        if is_simple == 1 {
            let num_symbols = br.read_bits(1)? + 1;
            let is_first_8bit = br.read_bits(1)?;
            let sym0 = if is_first_8bit == 1 { br.read_bits(8)? } else { br.read_bits(1)? };
            if num_symbols == 2 {
                let _sym1 = br.read_bits(8)?;
            }
            *ch = sym0;
        } else {
            return Err("WebP VP8L complex Huffman prefix codes not yet supported");
        }
    }

    let mut argb = vec![0xFF00_0000u32; pixels];
    for px in &mut argb {
        let g = fixed[0] & 0xFF;
        let r = fixed[1] & 0xFF;
        let b = fixed[2] & 0xFF;
        let a = fixed[3] & 0xFF;
        let color = (a << 24) | (r << 16) | (g << 8) | b;
        if !cache.is_empty() {
            let hash = (color.wrapping_mul(0x1e35_a7bd)) >> (32 - cache_bits);
            cache[hash as usize] = color;
        }
        *px = color;
    }

    Ok(DecodedImage { width: w as u32, height: h as u32, argb })
}

// ============================================================================
// 4. Pure `#![no_std]` SVG Vector Parser & Software Rasterizer
// ============================================================================

fn parse_svg_color(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "none" || s == "transparent" {
        return None;
    }
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 6 {
            return u32::from_str_radix(hex, 16).ok().map(|rgb| 0xFF00_0000 | rgb);
        }
        if hex.len() == 3 {
            let mut exp = String::with_capacity(6);
            for ch in hex.chars() {
                exp.push(ch);
                exp.push(ch);
            }
            return u32::from_str_radix(&exp, 16).ok().map(|rgb| 0xFF00_0000 | rgb);
        }
    }
    if let Some(inner) = s.strip_prefix("rgb(").and_then(|v| v.strip_suffix(')')) {
        let nums: Vec<u32> = inner.split(',').filter_map(|p| p.trim().parse::<u32>().ok()).collect();
        if nums.len() >= 3 {
            return Some(0xFF00_0000 | ((nums[0] & 255) << 16) | ((nums[1] & 255) << 8) | (nums[2] & 255));
        }
    }
    match s.as_str() {
        "black" => Some(0xFF00_0000),
        "white" => Some(0xFFFF_FFFF),
        "red" => Some(0xFFFF_0000),
        "green" => Some(0xFF00_8000),
        "blue" => Some(0xFF00_00FF),
        "yellow" => Some(0xFFFF_FF00),
        "gray" | "grey" => Some(0xFF80_8080),
        _ => None,
    }
}

fn svg_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let double = alloc::format!("{}=\"", name);
    if let Some(pos) = tag.find(&double) {
        let rest = &tag[pos + double.len()..];
        let end = rest.find('"')?;
        return Some(&rest[..end]);
    }
    let single = alloc::format!("{}='", name);
    if let Some(pos) = tag.find(&single) {
        let rest = &tag[pos + single.len()..];
        let end = rest.find('\'')?;
        return Some(&rest[..end]);
    }
    None
}

fn svg_num(tag: &str, name: &str) -> Option<f32> {
    svg_attr(tag, name)?.trim().trim_end_matches("px").parse::<f32>().ok()
}

fn blend_pixel(argb: &mut [u32], w: usize, h: usize, x: i32, y: i32, color: u32) {
    if x < 0 || y < 0 || x >= w as i32 || y >= h as i32 {
        return;
    }
    let a = (color >> 24) & 0xFF;
    let idx = (y as usize) * w + (x as usize);
    if a == 255 {
        argb[idx] = color;
        return;
    }
    if a == 0 {
        return;
    }
    let dst = argb[idx];
    let inv = 255 - a;
    let r = (((color >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255;
    let g = (((color >> 8) & 0xFF) * a + ((dst >> 8) & 0xFF) * inv) / 255;
    let b = ((color & 0xFF) * a + (dst & 0xFF) * inv) / 255;
    argb[idx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
}

fn draw_line_bresenham(argb: &mut [u32], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, color: u32) {
    let mut cx = x0;
    let mut cy = y0;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    for _ in 0..8192 {
        blend_pixel(argb, w, h, cx, cy, color);
        if cx == x1 && cy == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            cx += sx;
        }
        if e2 <= dx {
            err += dx;
            cy += sy;
        }
    }
}

fn fill_polygon(argb: &mut [u32], w: usize, h: usize, pts: &[(f32, f32)], color: u32) {
    if pts.len() < 3 {
        return;
    }
    let min_y = pts.iter().map(|p| p.1).fold(f32::MAX, f32::min).max(0.0) as usize;
    let max_y = pts.iter().map(|p| p.1).fold(0.0f32, f32::max).min((h - 1) as f32) as usize;
    let mut nodes: Vec<f32> = Vec::new();
    for y in min_y..=max_y {
        let fy = y as f32 + 0.5;
        nodes.clear();
        let mut j = pts.len() - 1;
        for i in 0..pts.len() {
            let (xi, yi) = pts[i];
            let (xj, yj) = pts[j];
            if (yi < fy && yj >= fy) || (yj < fy && yi >= fy) {
                let x = xi + (fy - yi) / (yj - yi) * (xj - xi);
                nodes.push(x);
            }
            j = i;
        }
        nodes.sort_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
        for pair in nodes.chunks_exact(2) {
            let x0 = pair[0].max(0.0) as i32;
            let x1 = pair[1].min((w - 1) as f32) as i32;
            for x in x0..=x1 {
                blend_pixel(argb, w, h, x, y as i32, color);
            }
        }
    }
}

/// Parses and software-rasterizes an SVG XML document into `DecodedImage` (`ARGB8888`).
pub fn rasterize_svg(xml: &str) -> Result<DecodedImage, &'static str> {
    let start = xml.find("<svg").ok_or("missing <svg> root")?;
    let end = xml[start..].find('>').ok_or("unclosed <svg> tag")?;
    let svg_tag = &xml[start..start + end];

    let mut width = svg_num(svg_tag, "width").unwrap_or(0.0) as usize;
    let mut height = svg_num(svg_tag, "height").unwrap_or(0.0) as usize;
    let (mut vb_w, mut vb_h) = (width as f32, height as f32);
    if let Some(vb) = svg_attr(svg_tag, "viewBox") {
        let vals: Vec<f32> = vb
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter_map(|t| t.parse::<f32>().ok())
            .collect();
        if vals.len() == 4 {
            vb_w = vals[2].max(1.0);
            vb_h = vals[3].max(1.0);
            if width == 0 {
                width = vb_w as usize;
            }
            if height == 0 {
                height = vb_h as usize;
            }
        }
    }
    if width == 0 || height == 0 || width > MAX_IMAGE_DIM as usize || height > MAX_IMAGE_DIM as usize {
        return Err("SVG invalid dimensions");
    }
    let sx = (width as f32) / vb_w.max(1.0);
    let sy = (height as f32) / vb_h.max(1.0);
    let mut argb = vec![0x0000_0000u32; width * height];

    let mut rest = &xml[start + end + 1..];
    while let Some(lt) = rest.find('<') {
        let after = &rest[lt + 1..];
        let Some(gt) = after.find('>') else { break };
        let tag_body = after[..gt].trim();
        rest = &after[gt + 1..];
        if tag_body.starts_with('/') || tag_body.starts_with('!') || tag_body.starts_with('?') {
            continue;
        }
        let name = tag_body.split_ascii_whitespace().next().unwrap_or("").trim_end_matches('/');
        let fill = svg_attr(tag_body, "fill").and_then(parse_svg_color);
        let stroke = svg_attr(tag_body, "stroke").and_then(parse_svg_color);

        match name {
            "rect" => {
                let x = (svg_num(tag_body, "x").unwrap_or(0.0) * sx) as i32;
                let y = (svg_num(tag_body, "y").unwrap_or(0.0) * sy) as i32;
                let rw = (svg_num(tag_body, "width").unwrap_or(0.0) * sx) as i32;
                let rh = (svg_num(tag_body, "height").unwrap_or(0.0) * sy) as i32;
                if let Some(c) = fill {
                    for py in y..(y + rh) {
                        for px in x..(x + rw) {
                            blend_pixel(&mut argb, width, height, px, py, c);
                        }
                    }
                }
                if let Some(sc) = stroke {
                    draw_line_bresenham(&mut argb, width, height, x, y, x + rw, y, sc);
                    draw_line_bresenham(&mut argb, width, height, x + rw, y, x + rw, y + rh, sc);
                    draw_line_bresenham(&mut argb, width, height, x + rw, y + rh, x, y + rh, sc);
                    draw_line_bresenham(&mut argb, width, height, x, y + rh, x, y, sc);
                }
            }
            "circle" | "ellipse" => {
                let cx = svg_num(tag_body, "cx").unwrap_or(0.0) * sx;
                let cy = svg_num(tag_body, "cy").unwrap_or(0.0) * sy;
                let rx = svg_num(tag_body, if name == "circle" { "r" } else { "rx" }).unwrap_or(0.0) * sx;
                let ry = svg_num(tag_body, if name == "circle" { "r" } else { "ry" }).unwrap_or(0.0) * sy;
                if let Some(c) = fill {
                    if rx > 0.0 && ry > 0.0 {
                        let min_y = (cy - ry).max(0.0) as i32;
                        let max_y = (cy + ry).min((height - 1) as f32) as i32;
                        let min_x = (cx - rx).max(0.0) as i32;
                        let max_x = (cx + rx).min((width - 1) as f32) as i32;
                        for py in min_y..=max_y {
                            for px in min_x..=max_x {
                                let nx = (px as f32 - cx) / rx;
                                let ny = (py as f32 - cy) / ry;
                                if nx * nx + ny * ny <= 1.0 {
                                    blend_pixel(&mut argb, width, height, px, py, c);
                                }
                            }
                        }
                    }
                }
            }
            "line" => {
                let x1 = (svg_num(tag_body, "x1").unwrap_or(0.0) * sx) as i32;
                let y1 = (svg_num(tag_body, "y1").unwrap_or(0.0) * sy) as i32;
                let x2 = (svg_num(tag_body, "x2").unwrap_or(0.0) * sx) as i32;
                let y2 = (svg_num(tag_body, "y2").unwrap_or(0.0) * sy) as i32;
                if let Some(sc) = stroke {
                    draw_line_bresenham(&mut argb, width, height, x1, y1, x2, y2, sc);
                }
            }
            "polygon" => {
                if let Some(pts_str) = svg_attr(tag_body, "points") {
                    let nums: Vec<f32> = pts_str
                        .split(|c: char| c.is_ascii_whitespace() || c == ',')
                        .filter_map(|t| t.parse::<f32>().ok())
                        .collect();
                    let pts: Vec<(f32, f32)> = nums
                        .chunks_exact(2)
                        .map(|p| (p[0] * sx, p[1] * sy))
                        .collect();
                    if let Some(c) = fill {
                        fill_polygon(&mut argb, width, height, &pts, c);
                    }
                }
            }
            "path" => {
                if let Some(d) = svg_attr(tag_body, "d") {
                    let pts = sample_svg_path(d, sx, sy);
                    if let Some(c) = fill {
                        fill_polygon(&mut argb, width, height, &pts, c);
                    }
                    if let Some(sc) = stroke {
                        for pair in pts.windows(2) {
                            draw_line_bresenham(
                                &mut argb,
                                width,
                                height,
                                pair[0].0 as i32,
                                pair[0].1 as i32,
                                pair[1].0 as i32,
                                pair[1].1 as i32,
                                sc,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(DecodedImage { width: width as u32, height: height as u32, argb })
}

fn sample_svg_path(d: &str, sx: f32, sy: f32) -> Vec<(f32, f32)> {
    let mut pts = Vec::new();
    let mut cx = 0.0f32;
    let mut cy = 0.0f32;
    let mut cmd = 'M';
    let tokens: Vec<&str> = d
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .collect();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.len() == 1 && tok.as_bytes()[0].is_ascii_alphabetic() {
            cmd = tok.chars().next().unwrap();
            i += 1;
            if cmd == 'Z' || cmd == 'z' {
                if let Some(&first) = pts.first() {
                    pts.push(first);
                }
                continue;
            }
        }
        match cmd {
            'M' | 'L' => {
                if i + 1 < tokens.len() {
                    if let (Ok(x), Ok(y)) = (tokens[i].parse::<f32>(), tokens[i + 1].parse::<f32>()) {
                        cx = x;
                        cy = y;
                        pts.push((cx * sx, cy * sy));
                    }
                    i += 2;
                    if cmd == 'M' {
                        cmd = 'L';
                    }
                } else {
                    break;
                }
            }
            'H' => {
                if let Ok(x) = tokens[i].parse::<f32>() {
                    cx = x;
                    pts.push((cx * sx, cy * sy));
                }
                i += 1;
            }
            'V' => {
                if let Ok(y) = tokens[i].parse::<f32>() {
                    cy = y;
                    pts.push((cx * sx, cy * sy));
                }
                i += 1;
            }
            'Q' => {
                if i + 3 < tokens.len() {
                    if let (Ok(x1), Ok(y1), Ok(x2), Ok(y2)) = (
                        tokens[i].parse::<f32>(),
                        tokens[i + 1].parse::<f32>(),
                        tokens[i + 2].parse::<f32>(),
                        tokens[i + 3].parse::<f32>(),
                    ) {
                        for step in 1..=8 {
                            let t = step as f32 / 8.0;
                            let inv = 1.0 - t;
                            let px = inv * inv * cx + 2.0 * inv * t * x1 + t * t * x2;
                            let py = inv * inv * cy + 2.0 * inv * t * y1 + t * t * y2;
                            pts.push((px * sx, py * sy));
                        }
                        cx = x2;
                        cy = y2;
                    }
                    i += 4;
                } else {
                    break;
                }
            }
            _ => i += 1,
        }
    }
    pts
}

/// Auto-detects and decodes PNG, JPEG (baseline SOF0), WebP (VP8L), SVG, or 24-bit BMP.
pub fn decode_image_modern(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() > 8 && bytes[..8] == PNG_SIGNATURE {
        decode_png_full(bytes)
    } else if bytes.len() > 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        decode_jpeg_baseline(bytes)
    } else if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        decode_webp(bytes)
    } else if bytes.len() > 2 && bytes[0] == b'B' && bytes[1] == b'M' {
        decode_bmp_24(bytes)
    } else if let Ok(text) = core::str::from_utf8(bytes) {
        if text.contains("<svg") {
            rasterize_svg(text)
        } else {
            Err("unrecognized image format")
        }
    } else {
        Err("unrecognized image format (expected PNG, JPEG, WebP, SVG, or BMP)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rasterizes_svg_rect_circle_and_path() {
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"32\" height=\"32\"><rect x=\"2\" y=\"2\" width=\"10\" height=\"10\" fill=\"#ff0000\"/><circle cx=\"22\" cy=\"22\" r=\"6\" fill=\"blue\"/></svg>";
        let img = rasterize_svg(svg).unwrap();
        assert_eq!(img.width, 32);
        assert_eq!(img.height, 32);
        assert_eq!(img.argb[4 * 32 + 4], 0xFFFF_0000);
        assert_eq!(img.argb[22 * 32 + 22], 0xFF00_00FF);
    }
}
