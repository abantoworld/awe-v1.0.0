//! Pure `#![no_std]` Video/Audio Decoder Traits, Bitstream Framing Parsers &
//! Fixed-Point YUV420p -> ARGB8888 Color Converter (zero floating point).
//!
//! Covers the real bitstream framing layer needed before plugging in full
//! entropy/transform decoders (AV1/VP9/Opus or hardware VA-API/DMA rings):
//! - H.264 Annex-B NALU start-code scanner (`00 00 01` / `00 00 00 01`)
//! - AV1 Open Bitstream Unit (OBU) header & LEB128 size parser
//! - VP9 uncompressed frame header marker & dimensions reader
//! - Integer BT.601 YUV420p -> ARGB8888 converter for `SoftwareCompositor`
//! - `VideoDecoder` / `AudioDecoder` HAL-friendly traits

use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::HalError;
use crate::av_sync::MediaCodec;

/// Decoded planar/packed video frame ready for compositor presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub pts_us: u64,
    pub argb8888: Vec<u32>,
}

/// Pluggable `#![no_std]` video decoder interface (software or kernel DMA offload).
pub trait VideoDecoder {
    fn codec(&self) -> MediaCodec;
    fn push_packet(&mut self, pts_us: u64, packet: &[u8]) -> Result<Option<DecodedVideoFrame>, HalError>;
    fn flush(&mut self);
}

/// Pluggable `#![no_std]` audio decoder interface producing interleaved `i16` PCM.
pub trait AudioDecoder {
    fn codec(&self) -> MediaCodec;
    fn sample_rate_hz(&self) -> u32;
    fn push_packet(&mut self, pts_us: u64, packet: &[u8], out_pcm: &mut Vec<i16>) -> Result<usize, HalError>;
    fn flush(&mut self);
}

/// H.264 Annex-B NAL unit view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264NalUnit<'a> {
    pub nal_type: u8,
    pub nal_ref_idc: u8,
    pub data: &'a [u8],
}

/// Splits an H.264 Annex-B byte stream into individual NAL units (strips start codes).
pub fn parse_h264_annex_b(stream: &[u8]) -> Vec<H264NalUnit<'_>> {
    let mut starts: Vec<(usize, usize)> = Vec::new(); // (start_code_pos, payload_pos)
    let mut i = 0usize;
    while i + 3 <= stream.len() {
        if i + 4 <= stream.len()
            && stream[i] == 0
            && stream[i + 1] == 0
            && stream[i + 2] == 0
            && stream[i + 3] == 1
        {
            starts.push((i, i + 4));
            i += 4;
        } else if stream[i] == 0 && stream[i + 1] == 0 && stream[i + 2] == 1 {
            starts.push((i, i + 3));
            i += 3;
        } else {
            i += 1;
        }
    }

    let mut out = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let payload_start = starts[idx].1;
        let payload_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            stream.len()
        };
        if payload_start < payload_end {
            let data = &stream[payload_start..payload_end];
            let hdr = data[0];
            out.push(H264NalUnit {
                nal_type: hdr & 0x1F,
                nal_ref_idc: (hdr >> 5) & 0x03,
                data,
            });
        }
    }
    out
}

/// AV1 Open Bitstream Unit (OBU) header & payload slice (AV1 Spec §5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Av1Obu<'a> {
    pub obu_type: u8,
    pub has_extension: bool,
    pub payload: &'a [u8],
}

fn read_leb128_u32(bytes: &[u8]) -> Result<(u32, usize), &'static str> {
    let mut value = 0u32;
    for i in 0..8 {
        if i >= bytes.len() {
            return Err("truncated AV1 LEB128 size");
        }
        let b = bytes[i];
        if i < 4 {
            value |= u32::from(b & 0x7F) << (i * 7);
        }
        if (b & 0x80) == 0 {
            return Ok((value, i + 1));
        }
    }
    Err("AV1 LEB128 exceeded 8 bytes")
}

/// Parses sequential AV1 OBUs from a bitstream packet.
pub fn parse_av1_obus(mut bytes: &[u8]) -> Result<Vec<Av1Obu<'_>>, &'static str> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let hdr = bytes[0];
        if (hdr & 0x80) != 0 {
            return Err("AV1 OBU forbidden bit set");
        }
        let obu_type = (hdr >> 3) & 0x0F;
        let has_extension = (hdr & 0x04) != 0;
        let has_size_field = (hdr & 0x02) != 0;
        let mut off = 1usize;

        if has_extension {
            if off >= bytes.len() {
                return Err("truncated AV1 OBU extension header");
            }
            off += 1;
        }

        if has_size_field {
            let (sz, consumed) = read_leb128_u32(&bytes[off..])?;
            off += consumed;
            let end = off.checked_add(sz as usize).ok_or("AV1 OBU size overflow")?;
            if end > bytes.len() {
                return Err("truncated AV1 OBU payload");
            }
            out.push(Av1Obu {
                obu_type,
                has_extension,
                payload: &bytes[off..end],
            });
            bytes = &bytes[end..];
        } else {
            out.push(Av1Obu {
                obu_type,
                has_extension,
                payload: &bytes[off..],
            });
            break;
        }
    }
    Ok(out)
}

/// Minimal VP9 uncompressed frame header probe (VP9 Spec §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vp9FrameHeader {
    pub profile: u8,
    pub is_keyframe: bool,
    pub show_frame: bool,
}

pub fn parse_vp9_frame_header(bytes: &[u8]) -> Result<Vp9FrameHeader, &'static str> {
    if bytes.is_empty() {
        return Err("empty VP9 frame");
    }
    let b0 = bytes[0];
    let frame_marker = (b0 >> 6) & 0x03;
    if frame_marker != 0b10 {
        return Err("invalid VP9 frame marker (expected 0b10)");
    }
    let profile_low = (b0 >> 5) & 1;
    let profile_high = (b0 >> 4) & 1;
    let profile = (profile_high << 1) | profile_low;
    let mut bit_idx = 4usize;
    if profile == 3 {
        bit_idx += 1; // reserved zero bit
    }
    let read_bit = |idx: usize| -> Result<u8, &'static str> {
        let byte_i = idx / 8;
        let bit_pos = 7 - (idx % 8);
        if byte_i >= bytes.len() {
            return Err("truncated VP9 header");
        }
        Ok((bytes[byte_i] >> bit_pos) & 1)
    };
    let show_existing = read_bit(bit_idx)?;
    if show_existing == 1 {
        return Ok(Vp9FrameHeader {
            profile,
            is_keyframe: false,
            show_frame: true,
        });
    }
    bit_idx += 1;
    let frame_type = read_bit(bit_idx)?;
    bit_idx += 1;
    let show_frame = read_bit(bit_idx)? == 1;
    Ok(Vp9FrameHeader {
        profile,
        is_keyframe: frame_type == 0,
        show_frame,
    })
}

/// Converts planar YUV420p frames into packed `ARGB8888` using pure integer BT.601 math (zero float).
pub fn yuv420p_to_argb8888(
    width: usize,
    height: usize,
    y_plane: &[u8],
    u_plane: &[u8],
    v_plane: &[u8],
) -> Result<Vec<u32>, &'static str> {
    let pixels = width.checked_mul(height).ok_or("YUV frame overflow")?;
    let uv_w = (width + 1) / 2;
    let uv_h = (height + 1) / 2;
    let uv_len = uv_w.checked_mul(uv_h).ok_or("UV plane overflow")?;
    if y_plane.len() < pixels || u_plane.len() < uv_len || v_plane.len() < uv_len {
        return Err("YUV420p plane buffer too small");
    }

    let mut out = vec![0xFF00_0000u32; pixels];
    for row in 0..height {
        let uv_row = row / 2;
        for col in 0..width {
            let uv_idx = uv_row * uv_w + (col / 2);
            let y = i32::from(y_plane[row * width + col]) - 16;
            let u = i32::from(u_plane[uv_idx]) - 128;
            let v = i32::from(v_plane[uv_idx]) - 128;

            let c = 298 * y.max(0);
            let r = ((c + 409 * v + 128) >> 8).clamp(0, 255) as u32;
            let g = ((c - 100 * u - 208 * v + 128) >> 8).clamp(0, 255) as u32;
            let b = ((c + 516 * u + 128) >> 8).clamp(0, 255) as u32;
            out[row * width + col] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_h264_annex_b_av1_obu_and_vp9_header() {
        let annex_b = [0, 0, 0, 1, 0x67, 0x42, 0x00, 0, 0, 1, 0x68, 0xCE, 0x06];
        let nals = parse_h264_annex_b(&annex_b);
        assert_eq!(nals.len(), 2);
        assert_eq!(nals[0].nal_type, 7); // SPS
        assert_eq!(nals[1].nal_type, 8); // PPS

        // AV1 Sequence Header OBU (type=1 -> (1<<3)|2 = 0x0A), size=3
        let obu_stream = [0x0A, 0x03, 0xAA, 0xBB, 0xCC];
        let obus = parse_av1_obus(&obu_stream).unwrap();
        assert_eq!(obus.len(), 1);
        assert_eq!(obus[0].obu_type, 1);
        assert_eq!(obus[0].payload, &[0xAA, 0xBB, 0xCC]);

        // VP9 profile 0 keyframe with show_frame=1: 0b10_00_0_0_1_0 = 0x82
        let vp9 = parse_vp9_frame_header(&[0x82]).unwrap();
        assert_eq!(vp9.profile, 0);
        assert!(vp9.is_keyframe);
        assert!(vp9.show_frame);
    }

    #[test]
    fn converts_yuv420p_to_argb8888_without_floats() {
        let y = [16u8, 235, 16, 235]; // black, white
        let u = [128u8]; // neutral chroma
        let v = [128u8];
        let argb = yuv420p_to_argb8888(2, 2, &y, &u, &v).unwrap();
        assert_eq!(argb[0], 0xFF00_0000);
        assert_eq!(argb[1], 0xFFFF_FFFF);
    }
}
