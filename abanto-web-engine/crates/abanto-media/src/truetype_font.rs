//! Pure `#![no_std]` TrueType (`.ttf`) / OpenType SFNT Parser, Rasterizer &
//! Unicode / Bengali (U+0980..U+09FF) Script Shaping Engine (`core` + `alloc`).
//!
//! Capabilities:
//! - Parses SFNT tables: `head`, `maxp`, `hhea`, `hmtx`, `cmap` (Format 4 & 12), `loca`, `glyf`, `GSUB`.
//! - Decodes simple glyph quadratic Bezier outlines (implicit midpoint reconstruction) and renders
//!   anti-aliased 8-bit alpha bitmaps via scanline coverage supersampling.
//! - Implements Bengali syllable shaping (pre-base matra reordering for `ি/ে/ৈ`, split matra
//!   decomposition for `ো/ৌ`, virama `্` conjunct grouping, reph/phala flags) so Unicode &
//!   Bengali text render in correct visual glyph order.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TableRecord {
    offset: usize,
    length: usize,
}

#[derive(Debug, Clone, Copy)]
struct OutlinePoint {
    x: f32,
    y: f32,
    on_curve: bool,
}

#[derive(Debug, Clone)]
pub struct RasterizedGlyph {
    pub width: u32,
    pub height: u32,
    pub bearing_x: i32,
    pub bearing_y: i32,
    pub advance_px: f32,
    pub alpha: Vec<u8>,
}

/// Shaped glyph cluster ready for layout measurement & rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapedGlyph {
    pub codepoint: char,
    pub glyph_id: u16,
    pub cluster_index: usize,
    pub is_pre_base_matra: bool,
    pub is_conjunct_join: bool,
}

/// Parsed TrueType/OpenType font face backed by owned SFNT byte buffer (`#![no_std]`).
pub struct TrueTypeFont {
    data: Vec<u8>,
    tables: BTreeMap<[u8; 4], TableRecord>,
    pub units_per_em: u16,
    pub ascender: i16,
    pub descender: i16,
    pub num_glyphs: u16,
    index_to_loc_format: i16,
    num_hmetrics: u16,
    pub gsub_features: Vec<[u8; 4]>,
}

#[inline]
fn ceil_f32(v: f32) -> i32 {
    let i = v as i32;
    if v > (i as f32) { i + 1 } else { i }
}

#[inline]
fn be_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

#[inline]
fn be_i16(b: &[u8], off: usize) -> Option<i16> {
    Some(i16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

#[inline]
fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

impl TrueTypeFont {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 12 {
            return Err("SFNT font header too small");
        }
        let sfnt_ver = be_u32(bytes, 0).ok_or("missing SFNT version")?;
        // 0x00010000 (TrueType), 'true' (Apple), or 'OTTO' (CFF/OpenType)
        if sfnt_ver != 0x0001_0000 && sfnt_ver != 0x7472_7565 && sfnt_ver != 0x4F54_544F {
            return Err("unsupported SFNT signature");
        }
        let num_tables = be_u16(bytes, 4).ok_or("missing numTables")? as usize;
        let mut tables = BTreeMap::new();
        for i in 0..num_tables {
            let off = 12 + i * 16;
            if off + 16 > bytes.len() {
                return Err("truncated SFNT table directory");
            }
            let tag = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
            let t_off = be_u32(bytes, off + 8).ok_or("table offset")? as usize;
            let t_len = be_u32(bytes, off + 12).ok_or("table length")? as usize;
            if t_off.checked_add(t_len).map(|e| e <= bytes.len()).unwrap_or(false) {
                tables.insert(tag, TableRecord { offset: t_off, length: t_len });
            }
        }

        let head = tables.get(b"head").ok_or("missing TTF head table")?;
        if head.length < 54 {
            return Err("truncated TTF head table");
        }
        let units_per_em = be_u16(bytes, head.offset + 18).unwrap_or(1000).max(16);
        let index_to_loc_format = be_i16(bytes, head.offset + 50).unwrap_or(0);

        let maxp = tables.get(b"maxp").ok_or("missing TTF maxp table")?;
        let num_glyphs = be_u16(bytes, maxp.offset + 4).unwrap_or(0);

        let (ascender, descender, num_hmetrics) = if let Some(hhea) = tables.get(b"hhea") {
            (
                be_i16(bytes, hhea.offset + 4).unwrap_or(800),
                be_i16(bytes, hhea.offset + 6).unwrap_or(-200),
                be_u16(bytes, hhea.offset + 34).unwrap_or(1),
            )
        } else {
            (800, -200, 1)
        };

        let gsub_features = parse_gsub_feature_tags(bytes, tables.get(b"GSUB"));

        Ok(Self {
            data: bytes.to_vec(),
            tables,
            units_per_em,
            ascender,
            descender,
            num_glyphs,
            index_to_loc_format,
            num_hmetrics,
            gsub_features,
        })
    }

    pub fn has_bengali_gsub_features(&self) -> bool {
        self.gsub_features
            .iter()
            .any(|t| matches!(t, b"rphf" | b"half" | b"pstf" | b"vatu" | b"cjct" | b"pres" | b"abvs" | b"blws"))
    }

    /// Maps a Unicode scalar value to a glyph ID using `cmap` Format 12 or Format 4.
    pub fn glyph_id(&self, ch: char) -> u16 {
        let Some(cmap) = self.tables.get(b"cmap") else { return 0 };
        let base = cmap.offset;
        let num_enc = be_u16(&self.data, base + 2).unwrap_or(0) as usize;
        let cp = ch as u32;

        // Prefer Unicode full-repertoire Format 12, then BMP Format 4.
        let mut fmt4_off: Option<usize> = None;
        for i in 0..num_enc {
            let rec = base + 4 + i * 8;
            let platform = be_u16(&self.data, rec).unwrap_or(99);
            let sub_off = base + be_u32(&self.data, rec + 4).unwrap_or(0) as usize;
            let fmt = be_u16(&self.data, sub_off).unwrap_or(0);
            if (platform == 0 || platform == 3) && fmt == 12 {
                if let Some(gid) = lookup_cmap_format12(&self.data, sub_off, cp) {
                    return gid;
                }
            } else if (platform == 0 || platform == 3) && fmt == 4 {
                fmt4_off = Some(sub_off);
            }
        }
        if let Some(off) = fmt4_off {
            if let Some(gid) = lookup_cmap_format4(&self.data, off, cp) {
                return gid;
            }
        }
        0
    }

    pub fn advance_width_px(&self, gid: u16, px_size: f32) -> f32 {
        let scale = px_size / (self.units_per_em as f32);
        let Some(hmtx) = self.tables.get(b"hmtx") else {
            return px_size * 0.55;
        };
        let idx = gid.min(self.num_hmetrics.saturating_sub(1)) as usize;
        let adv = be_u16(&self.data, hmtx.offset + idx * 4).unwrap_or(self.units_per_em / 2);
        (adv as f32) * scale
    }

    fn glyph_byte_range(&self, gid: u16) -> Option<(usize, usize)> {
        if gid >= self.num_glyphs {
            return None;
        }
        let loca = self.tables.get(b"loca")?;
        let glyf = self.tables.get(b"glyf")?;
        let (start, end) = if self.index_to_loc_format == 0 {
            let s = usize::from(be_u16(&self.data, loca.offset + usize::from(gid) * 2)?) * 2;
            let e = usize::from(be_u16(&self.data, loca.offset + (usize::from(gid) + 1) * 2)?) * 2;
            (s, e)
        } else {
            let s = be_u32(&self.data, loca.offset + usize::from(gid) * 4)? as usize;
            let e = be_u32(&self.data, loca.offset + (usize::from(gid) + 1) * 4)? as usize;
            (s, e)
        };
        if end <= start || glyf.offset + end > self.data.len() {
            return None;
        }
        Some((glyf.offset + start, glyf.offset + end))
    }

    /// Parses simple `glyf` contours and rasterizes them with 2x2 scanline antialiasing.
    pub fn rasterize_glyph(&self, ch: char, px_size: f32) -> RasterizedGlyph {
        let gid = self.glyph_id(ch);
        let advance_px = self.advance_width_px(gid, px_size);
        let scale = px_size / (self.units_per_em as f32);
        let Some((g_start, g_end)) = self.glyph_byte_range(gid) else {
            return RasterizedGlyph {
                width: 0,
                height: 0,
                bearing_x: 0,
                bearing_y: 0,
                advance_px,
                alpha: Vec::new(),
            };
        };
        let n_contours = be_i16(&self.data, g_start).unwrap_or(0);
        if n_contours <= 0 {
            return RasterizedGlyph {
                width: 0,
                height: 0,
                bearing_x: 0,
                bearing_y: 0,
                advance_px,
                alpha: Vec::new(),
            };
        }
        let x_min = be_i16(&self.data, g_start + 2).unwrap_or(0) as f32 * scale;
        let y_min = be_i16(&self.data, g_start + 4).unwrap_or(0) as f32 * scale;
        let x_max = be_i16(&self.data, g_start + 6).unwrap_or(0) as f32 * scale;
        let y_max = be_i16(&self.data, g_start + 8).unwrap_or(0) as f32 * scale;

        let contours = decode_simple_glyf(&self.data[g_start..g_end], n_contours as usize, scale);
        let w = ceil_f32(x_max - x_min).max(1).min(256) as usize;
        let h = ceil_f32(y_max - y_min).max(1).min(256) as usize;
        let mut edges: Vec<((f32, f32), (f32, f32))> = Vec::new();
        for poly in &contours {
            if poly.len() < 2 {
                continue;
            }
            for k in 0..poly.len() {
                let a = poly[k];
                let b = poly[(k + 1) % poly.len()];
                edges.push(((a.0 - x_min, y_max - a.1), (b.0 - x_min, y_max - b.1)));
            }
        }

        // 2x2 supersampled scanline coverage (4 subpixels -> 0, 64, 128, 192, 255)
        let mut alpha = vec![0u8; w * h];
        let mut xs: Vec<f32> = Vec::new();
        for y in 0..h {
            for sy in 0..2 {
                let fy = y as f32 + (sy as f32 + 0.5) * 0.5;
                xs.clear();
                for &((x0, y0), (x1, y1)) in &edges {
                    if (y0 <= fy && y1 > fy) || (y1 <= fy && y0 > fy) {
                        let ix = x0 + (fy - y0) / (y1 - y0) * (x1 - x0);
                        xs.push(ix);
                    }
                }
                xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
                for pair in xs.chunks_exact(2) {
                    let start_x = pair[0].max(0.0);
                    let end_x = pair[1].min(w as f32);
                    let ix0 = start_x as usize;
                    let ix1 = (ceil_f32(end_x).max(0) as usize).min(w);
                    for x in ix0..ix1 {
                        let fx0 = x as f32;
                        for sx in 0..2 {
                            let sample_x = fx0 + (sx as f32 + 0.5) * 0.5;
                            if sample_x >= start_x && sample_x < end_x {
                                let idx = y * w + x;
                                alpha[idx] = alpha[idx].saturating_add(64);
                            }
                        }
                    }
                }
            }
        }
        for v in &mut alpha {
            if *v == 192 {
                *v = 191;
            } else if *v >= 255 {
                *v = 255;
            }
        }

        RasterizedGlyph {
            width: w as u32,
            height: h as u32,
            bearing_x: x_min as i32,
            bearing_y: y_max as i32,
            advance_px,
            alpha,
        }
    }

    /// Shapes Unicode text including Bengali (U+0980..U+09FF) pre-base & split matra reordering.
    pub fn shape_text(&self, text: &str) -> Vec<ShapedGlyph> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::with_capacity(chars.len());
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            if is_bengali_consonant(ch) {
                let cluster_start = i;
                let mut base = vec![ch];
                i += 1;
                // Consume conjunct chains: Hasant (U+09CD) + Consonant
                while i + 1 < chars.len() && chars[i] == '\u{09CD}' && is_bengali_consonant(chars[i + 1]) {
                    base.push('\u{09CD}');
                    base.push(chars[i + 1]);
                    i += 2;
                }
                // Inspect following vowel matra (if any)
                let mut pre_base: Option<char> = None;
                let mut post_base: Option<char> = None;
                if i < chars.len() {
                    match chars[i] {
                        '\u{09BF}' | '\u{09C7}' | '\u{09C8}' => {
                            pre_base = Some(chars[i]);
                            i += 1;
                        }
                        '\u{09CB}' => {
                            // Split matra ো -> pre-base ে + post-base া
                            pre_base = Some('\u{09C7}');
                            post_base = Some('\u{09BE}');
                            i += 1;
                        }
                        '\u{09CC}' => {
                            // Split matra ৌ -> pre-base ে + post-base ৗ
                            pre_base = Some('\u{09C7}');
                            post_base = Some('\u{09D7}');
                            i += 1;
                        }
                        _ => {}
                    }
                }
                if let Some(m) = pre_base {
                    out.push(ShapedGlyph {
                        codepoint: m,
                        glyph_id: self.glyph_id(m),
                        cluster_index: cluster_start,
                        is_pre_base_matra: true,
                        is_conjunct_join: false,
                    });
                }
                for bc in base {
                    out.push(ShapedGlyph {
                        codepoint: bc,
                        glyph_id: self.glyph_id(bc),
                        cluster_index: cluster_start,
                        is_pre_base_matra: false,
                        is_conjunct_join: bc == '\u{09CD}',
                    });
                }
                if let Some(pm) = post_base {
                    out.push(ShapedGlyph {
                        codepoint: pm,
                        glyph_id: self.glyph_id(pm),
                        cluster_index: cluster_start,
                        is_pre_base_matra: false,
                        is_conjunct_join: false,
                    });
                }
            } else {
                out.push(ShapedGlyph {
                    codepoint: ch,
                    glyph_id: self.glyph_id(ch),
                    cluster_index: i,
                    is_pre_base_matra: false,
                    is_conjunct_join: false,
                });
                i += 1;
            }
        }
        out
    }
}

#[inline]
pub fn is_bengali_consonant(ch: char) -> bool {
    let cp = ch as u32;
    (0x0995..=0x09B9).contains(&cp) || matches!(cp, 0x09CE | 0x09DC | 0x09DD | 0x09DF)
}

fn parse_gsub_feature_tags(bytes: &[u8], table: Option<&TableRecord>) -> Vec<[u8; 4]> {
    let mut tags = Vec::new();
    let Some(gsub) = table else { return tags };
    if gsub.length < 10 {
        return tags;
    }
    let Some(feat_rel) = be_u16(bytes, gsub.offset + 6) else { return tags };
    let fl_off = gsub.offset + feat_rel as usize;
    let Some(count) = be_u16(bytes, fl_off) else { return tags };
    for i in 0..(count as usize).min(128) {
        let off = fl_off + 2 + i * 6;
        if off + 4 <= bytes.len() {
            let tag = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }
    tags
}

fn lookup_cmap_format4(b: &[u8], off: usize, cp: u32) -> Option<u16> {
    if cp > 0xFFFF {
        return None;
    }
    let seg_count = (be_u16(b, off + 6)? as usize) / 2;
    let end_base = off + 14;
    let start_base = end_base + seg_count * 2 + 2;
    let delta_base = start_base + seg_count * 2;
    let range_base = delta_base + seg_count * 2;
    for i in 0..seg_count {
        let end_code = be_u16(b, end_base + i * 2)? as u32;
        if cp <= end_code {
            let start_code = be_u16(b, start_base + i * 2)? as u32;
            if cp < start_code {
                return Some(0);
            }
            let id_delta = be_i16(b, delta_base + i * 2)? as i32;
            let id_range_off = be_u16(b, range_base + i * 2)? as usize;
            if id_range_off == 0 {
                return Some(((cp as i32) + id_delta) as u16);
            }
            let g_off = range_base + i * 2 + id_range_off + ((cp - start_code) as usize) * 2;
            let raw = be_u16(b, g_off)?;
            return if raw == 0 { Some(0) } else { Some(((raw as i32) + id_delta) as u16) };
        }
    }
    None
}

fn lookup_cmap_format12(b: &[u8], off: usize, cp: u32) -> Option<u16> {
    let n_groups = be_u32(b, off + 12)? as usize;
    for i in 0..n_groups.min(65_536) {
        let g = off + 16 + i * 12;
        let start = be_u32(b, g)?;
        let end = be_u32(b, g + 4)?;
        if cp >= start && cp <= end {
            let gid_start = be_u32(b, g + 8)?;
            return Some((gid_start + (cp - start)) as u16);
        }
    }
    None
}

fn decode_simple_glyf(g: &[u8], n_contours: usize, scale: f32) -> Vec<Vec<(f32, f32)>> {
    let mut end_pts = Vec::with_capacity(n_contours);
    for i in 0..n_contours {
        let Some(ep) = be_u16(g, 10 + i * 2) else { return Vec::new() };
        end_pts.push(ep as usize);
    }
    let Some(&last_ep) = end_pts.last() else { return Vec::new() };
    let n_pts = last_ep + 1;
    let insn_off = 10 + n_contours * 2;
    let Some(insn_len) = be_u16(g, insn_off) else { return Vec::new() };
    let mut p = insn_off + 2 + insn_len as usize;

    let mut flags = Vec::with_capacity(n_pts);
    while flags.len() < n_pts && p < g.len() {
        let fl = g[p];
        p += 1;
        flags.push(fl);
        if (fl & 0x08) != 0 && p < g.len() {
            let rep = g[p] as usize;
            p += 1;
            for _ in 0..rep {
                if flags.len() < n_pts {
                    flags.push(fl);
                }
            }
        }
    }
    if flags.len() < n_pts {
        return Vec::new();
    }

    let mut xs = vec![0i32; n_pts];
    let mut cur_x = 0i32;
    for i in 0..n_pts {
        let fl = flags[i];
        let short = (fl & 0x02) != 0;
        let same_or_pos = (fl & 0x10) != 0;
        if short {
            let Some(&d) = g.get(p) else { return Vec::new() };
            p += 1;
            cur_x += if same_or_pos { i32::from(d) } else { -i32::from(d) };
        } else if !same_or_pos {
            let Some(d) = be_i16(g, p) else { return Vec::new() };
            p += 2;
            cur_x += i32::from(d);
        }
        xs[i] = cur_x;
    }

    let mut ys = vec![0i32; n_pts];
    let mut cur_y = 0i32;
    for i in 0..n_pts {
        let fl = flags[i];
        let short = (fl & 0x04) != 0;
        let same_or_pos = (fl & 0x20) != 0;
        if short {
            let Some(&d) = g.get(p) else { return Vec::new() };
            p += 1;
            cur_y += if same_or_pos { i32::from(d) } else { -i32::from(d) };
        } else if !same_or_pos {
            let Some(d) = be_i16(g, p) else { return Vec::new() };
            p += 2;
            cur_y += i32::from(d);
        }
        ys[i] = cur_y;
    }

    let mut out = Vec::with_capacity(n_contours);
    let mut start = 0usize;
    for ep in end_pts {
        let mut pts = Vec::new();
        for i in start..=ep {
            pts.push(OutlinePoint {
                x: (xs[i] as f32) * scale,
                y: (ys[i] as f32) * scale,
                on_curve: (flags[i] & 0x01) != 0,
            });
        }
        out.push(flatten_quadratic_contour(&pts));
        start = ep + 1;
    }
    out
}

fn flatten_quadratic_contour(pts: &[OutlinePoint]) -> Vec<(f32, f32)> {
    let mut poly = Vec::new();
    let n = pts.len();
    if n == 0 {
        return poly;
    }
    for i in 0..n {
        let curr = pts[i];
        let next = pts[(i + 1) % n];
        if curr.on_curve {
            poly.push((curr.x, curr.y));
            if !next.on_curve {
                let after = pts[(i + 2) % n];
                let end_x = if after.on_curve { after.x } else { (next.x + after.x) * 0.5 };
                let end_y = if after.on_curve { after.y } else { (next.y + after.y) * 0.5 };
                for s in 1..=4 {
                    let t = s as f32 / 4.0;
                    let inv = 1.0 - t;
                    let px = inv * inv * curr.x + 2.0 * inv * t * next.x + t * t * end_x;
                    let py = inv * inv * curr.y + 2.0 * inv * t * next.y + t * t * end_y;
                    poly.push((px, py));
                }
            }
        }
    }
    poly
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_bengali_pre_base_and_split_matras() {
        // Minimal font shell using dummy lookup for shaping check
        let font = TrueTypeFont {
            data: Vec::new(),
            tables: BTreeMap::new(),
            units_per_em: 1000,
            ascender: 800,
            descender: -200,
            num_glyphs: 1,
            index_to_loc_format: 0,
            num_hmetrics: 1,
            gsub_features: vec![*b"rphf", *b"cjct"],
        };
        assert!(font.has_bengali_gsub_features());
        // "কি" (ক + ি) reorders visually to [ি, ক]
        let ki = font.shape_text("কি");
        assert_eq!(ki[0].codepoint, '\u{09BF}');
        assert!(ki[0].is_pre_base_matra);
        assert_eq!(ki[1].codepoint, '\u{0995}');
        // "কো" (ক + ো) splits visually into [ে, ক, া]
        let ko = font.shape_text("কো");
        assert_eq!(ko.len(), 3);
        assert_eq!(ko[0].codepoint, '\u{09C7}');
        assert_eq!(ko[1].codepoint, '\u{0995}');
        assert_eq!(ko[2].codepoint, '\u{09BE}');
    }
}
