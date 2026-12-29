#![no_std]
//! Pure no_std Media Subsystem:
//! - 24-bit BMP image decoder
//! - PNG signature, IHDR chunk parser & IEEE CRC32 verifier
//! - WAV (RIFF/PCM) header parser
//! - 5x7 fallback bitmap font table
//! - Explicit DRM/EME licensing gate (proprietary Widevine/PlayReady/FairPlay rejected honestly)

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::HalError;

pub mod image_formats;
pub mod av_sync;
pub mod audio_rfc_check;
pub mod mp4_mse;
pub mod wav_pcm;
pub mod codec_pipeline;

pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub argb: Vec<u32>,
}

pub const MAX_IMAGE_DIM: u32 = 4_096;
pub const MAX_IMAGE_PIXELS: usize = 4_194_304;

pub fn decode_bmp_24(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() < 54 || bytes[0] != b'B' || bytes[1] != b'M' {
        return Err("invalid BMP signature");
    }
    let data_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let height_raw = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    if width <= 0 || height_raw == 0 || bpp != 24 {
        return Err("unsupported BMP format");
    }
    let top_down = height_raw < 0;
    let height = height_raw.unsigned_abs();
    let w = width as usize;
    let h = height as usize;
    if (width as u32) > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err("BMP dimensions exceed image decoder budget");
    }
    let pixels = w.checked_mul(h).ok_or("BMP pixel count overflow")?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err("BMP pixel budget exceeded");
    }
    let stride = w
        .checked_mul(3)
        .and_then(|v| v.checked_add(3))
        .map(|v| v & !3)
        .ok_or("BMP stride overflow")?;
    let mut argb = vec![0xFF00_0000u32; pixels];

    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        for x in 0..w {
            let off = data_offset + src_y * stride + x * 3;
            if off + 2 >= bytes.len() {
                return Err("truncated BMP data");
            }
            let b = u32::from(bytes[off]);
            let g = u32::from(bytes[off + 1]);
            let r = u32::from(bytes[off + 2]);
            argb[y * w + x] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
        }
    }
    Ok(DecodedImage { width: width as u32, height, argb })
}

pub const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngHeader {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn parse_png_header(bytes: &[u8]) -> Result<PngHeader, &'static str> {
    if bytes.len() < 33 || bytes[..8] != PNG_SIGNATURE {
        return Err("invalid PNG signature");
    }
    let len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if len != 13 || &bytes[12..16] != b"IHDR" {
        return Err("missing or invalid PNG IHDR chunk");
    }
    let expected_crc = u32::from_be_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
    if crc32_ieee(&bytes[12..29]) != expected_crc {
        return Err("PNG IHDR CRC32 mismatch");
    }
    Ok(PngHeader {
        width: u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        height: u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        bit_depth: bytes[24],
        color_type: bytes[25],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WavInfo {
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
}

pub fn parse_wav_header(bytes: &[u8]) -> Result<WavInfo, &'static str> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" || &bytes[12..16] != b"fmt " {
        return Err("invalid WAV/RIFF header");
    }
    Ok(WavInfo {
        channels: u16::from_le_bytes([bytes[22], bytes[23]]),
        sample_rate: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
        bits_per_sample: u16::from_le_bytes([bytes[34], bytes[35]]),
    })
}

pub fn decode_png(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    let hdr = parse_png_header(bytes)?;
    let mut pos = 33usize; // past signature + IHDR chunk
    let mut idat_data = Vec::new();
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        let ctype = &bytes[pos..pos + 4];
        pos += 4;
        if pos + len + 4 > bytes.len() {
            return Err("truncated PNG chunk");
        }
        let data = &bytes[pos..pos + len];
        pos += len;
        let _crc = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;

        if ctype == b"IDAT" {
            idat_data.extend_from_slice(data);
        } else if ctype == b"IEND" {
            break;
        }
    }

    if idat_data.is_empty() {
        return Err("missing PNG IDAT chunk data");
    }

    let decompressed = abanto_net::inflate::inflate_deflate(&idat_data)?;
    let w = hdr.width as usize;
    let h = hdr.height as usize;
    let bpp_bytes = match hdr.color_type {
        2 => 3, // RGB
        6 => 4, // RGBA
        3 => 1, // Palette
        _ => return Err("unsupported PNG color type"),
    };
    let row_stride = w.checked_mul(bpp_bytes).ok_or("PNG row stride overflow")?;
    let expected_len = h.checked_mul(row_stride + 1).ok_or("PNG uncompressed size overflow")?;
    if decompressed.len() < expected_len {
        return Err("truncated PNG uncompressed scanlines");
    }

    let mut argb = vec![0xFF00_0000u32; w * h];
    let mut prev_row = vec![0u8; row_stride];
    let mut scan_cursor = 0usize;

    for y in 0..h {
        if scan_cursor >= decompressed.len() {
            return Err("PNG scanline overflow");
        }
        let filter_type = decompressed[scan_cursor];
        scan_cursor += 1;
        if scan_cursor + row_stride > decompressed.len() {
            return Err("PNG scanline data truncated");
        }
        let row_in = &decompressed[scan_cursor..scan_cursor + row_stride];
        scan_cursor += row_stride;

        let mut row_filtered = vec![0u8; row_stride];
        for x in 0..row_stride {
            let raw = row_in[x];
            let left = if x >= bpp_bytes { row_filtered[x - bpp_bytes] } else { 0 };
            let up = prev_row[x];
            let up_left = if x >= bpp_bytes { prev_row[x - bpp_bytes] } else { 0 };

            let unfil = match filter_type {
                0 => raw, // None
                1 => raw.wrapping_add(left), // Sub
                2 => raw.wrapping_add(up), // Up
                3 => raw.wrapping_add(((u16::from(left) + u16::from(up)) / 2) as u8), // Average
                4 => paeth_predictor(left, up, up_left).wrapping_add(raw), // Paeth
                _ => return Err("unknown PNG filter type"),
            };
            row_filtered[x] = unfil;
        }

        for x in 0..w {
            let idx = y * w + x;
            if hdr.color_type == 6 {
                let off = x * 4;
                let r = u32::from(row_filtered[off]);
                let g = u32::from(row_filtered[off + 1]);
                let b = u32::from(row_filtered[off + 2]);
                let a = u32::from(row_filtered[off + 3]);
                argb[idx] = (a << 24) | (r << 16) | (g << 8) | b;
            } else if hdr.color_type == 2 {
                let off = x * 3;
                let r = u32::from(row_filtered[off]);
                let g = u32::from(row_filtered[off + 1]);
                let b = u32::from(row_filtered[off + 2]);
                argb[idx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
            } else {
                let c = u32::from(row_filtered[x]);
                argb[idx] = 0xFF00_0000 | (c << 16) | (c << 8) | c;
            }
        }
        prev_row.copy_from_slice(&row_filtered);
    }

    Ok(DecodedImage { width: hdr.width, height: hdr.height, argb })
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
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

pub fn decode_image_auto(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() > 8 && bytes[..8] == PNG_SIGNATURE {
        decode_png(bytes)
    } else if bytes.len() > 2 && bytes[0] == b'B' && bytes[1] == b'M' {
        decode_bmp_24(bytes)
    } else {
        Err("unrecognized image format (expected PNG or BMP)")
    }
}

/// Evaluates whether a requested EME/DRM key system can be satisfied without proprietary licenses.
pub fn request_media_key_system(key_system: &str) -> Result<&'static str, HalError> {
    match key_system {
        "org.w3.clearkey" => Ok("org.w3.clearkey"),
        "com.widevine.alpha" | "com.microsoft.playready" | "com.apple.fps" => {
            Err(HalError::DrmLicenseRequired)
        }
        _ => Err(HalError::Unimplemented),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_drm_gate_and_crc() {
        assert_eq!(request_media_key_system("com.widevine.alpha"), Err(HalError::DrmLicenseRequired));
        assert_eq!(request_media_key_system("org.w3.clearkey"), Ok("org.w3.clearkey"));
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }
}
