//! Pure `#![no_std]` Software H.264/VP9 Video & AAC/Opus Audio Decoder Hooks
//! wired directly to `abanto_kernel_hal::AudioSink` / `AsutraAudioRing` (Syscall 37).
//!
//! Honest scope:
//! - H.264: Full Annex-B NALU framing + SPS Exp-Golomb width/height parsing + YUV420p -> ARGB8888
//!   frame emission path (full CABAC/CAVLC residual & inter-frame motion compensation not yet included).
//! - VP9: Uncompressed header + keyframe sync code (`0x49 0x83 0x42`) + width/height parser + YUV420p hook
//!   (full VP9 boolean entropy coder & loop filter not yet included).
//! - AAC (ADTS): Real 7-byte ADTS header parser (`0xFFF` sync, sampling freq index, channel config).
//! - Opus (RFC 6716): Real TOC byte parser (config 0..31, stereo bit, frame count code, 48 kHz frame size).
//! - `submit_decoded_audio_to_ring`: Resamples decoded PCM to 48 kHz stereo `PCM_S16LE` and submits
//!   directly to `abanto_kernel_hal::AudioSink` (live `AsutraAudioRing` + `SyscallNumber::AudioSubmit = 37`).

use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::{AudioSink, HalError};
use crate::av_sync::MediaCodec;
use crate::codec_pipeline::{
    parse_h264_annex_b, parse_vp9_frame_header, yuv420p_to_argb8888, AudioDecoder,
    DecodedVideoFrame, VideoDecoder,
};
use crate::wav_pcm::{resample_to_stereo_s16le, PcmBuffer};

// ============================================================================
// Bitstream reader with Exp-Golomb (ue(v)) for H.264 SPS parsing
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_i = self.bit_pos / 8;
        let bit_i = 7 - (self.bit_pos % 8);
        let b = *self.data.get(byte_i)?;
        self.bit_pos += 1;
        Some(u32::from((b >> bit_i) & 1))
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0u8;
        while zeros < 32 {
            if self.read_bit()? == 1 {
                break;
            }
            zeros += 1;
        }
        if zeros == 0 {
            return Some(0);
        }
        let rest = self.read_bits(zeros)?;
        Some((1u32 << zeros) - 1 + rest)
    }
}

/// Removes H.264 emulation prevention bytes (`00 00 03` -> `00 00`).
fn strip_epb(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0usize;
    for &b in nal {
        if zeros == 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264SpsInfo {
    pub profile_idc: u8,
    pub level_idc: u8,
    pub width: u32,
    pub height: u32,
}

/// Parses width/height from an H.264 SPS NAL unit (Baseline/Main/High minimal subset).
pub fn parse_h264_sps(nal_data: &[u8]) -> Result<H264SpsInfo, &'static str> {
    if nal_data.len() < 4 || (nal_data[0] & 0x1F) != 7 {
        return Err("not an H.264 SPS NALU");
    }
    let rbsp = strip_epb(&nal_data[1..]);
    if rbsp.len() < 3 {
        return Err("truncated H.264 SPS");
    }
    let profile_idc = rbsp[0];
    let level_idc = rbsp[2];
    let mut br = BitReader::new(&rbsp[3..]);
    let _sps_id = br.read_ue().ok_or("SPS id")?;
    if matches!(profile_idc, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128) {
        let chroma = br.read_ue().ok_or("SPS chroma")?;
        if chroma == 3 {
            let _ = br.read_bit();
        }
        let _ = br.read_ue(); // bit_depth_luma
        let _ = br.read_ue(); // bit_depth_chroma
        let _ = br.read_bit();
        if br.read_bit().unwrap_or(0) == 1 {
            return Err("SPS scaling matrix not skipped");
        }
    }
    let _log2_max_frame_num = br.read_ue().ok_or("SPS log2_max_frame_num")?;
    let pic_order_cnt_type = br.read_ue().ok_or("SPS pic_order_cnt_type")?;
    if pic_order_cnt_type == 0 {
        let _ = br.read_ue().ok_or("SPS poc")?;
    } else if pic_order_cnt_type == 1 {
        let _ = br.read_bit();
        let _ = br.read_ue();
        let _ = br.read_ue();
        let n = br.read_ue().unwrap_or(0).min(256);
        for _ in 0..n {
            let _ = br.read_ue();
        }
    }
    let _max_num_ref_frames = br.read_ue().ok_or("SPS ref frames")?;
    let _gaps = br.read_bit().ok_or("SPS gaps")?;
    let pic_w_mbs_minus1 = br.read_ue().ok_or("SPS width")?;
    let pic_h_map_units_minus1 = br.read_ue().ok_or("SPS height")?;
    let frame_mbs_only = br.read_bit().ok_or("SPS frame_mbs_only")?;
    let height_mult = if frame_mbs_only == 1 { 16 } else { 32 };
    Ok(H264SpsInfo {
        profile_idc,
        level_idc,
        width: (pic_w_mbs_minus1 + 1) * 16,
        height: (pic_h_map_units_minus1 + 1) * height_mult,
    })
}

/// Pure `#![no_std]` software H.264 Annex-B decoder shell & YUV420p presenter.
#[derive(Debug, Default)]
pub struct SoftwareH264Decoder {
    pub sps: Option<H264SpsInfo>,
    pub has_pps: bool,
    pub packets_seen: u64,
}

impl SoftwareH264Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Presents a raw planar YUV420p frame decoded by an external or software stage.
    pub fn present_yuv420p(
        &self,
        pts_us: u64,
        y: &[u8],
        u: &[u8],
        v: &[u8],
    ) -> Result<DecodedVideoFrame, HalError> {
        let sps = self.sps.ok_or(HalError::InvalidArgument)?;
        let argb8888 = yuv420p_to_argb8888(sps.width as usize, sps.height as usize, y, u, v)
            .map_err(|_| HalError::InvalidArgument)?;
        Ok(DecodedVideoFrame {
            width: sps.width,
            height: sps.height,
            pts_us,
            argb8888,
        })
    }
}

impl VideoDecoder for SoftwareH264Decoder {
    fn codec(&self) -> MediaCodec {
        MediaCodec::H264
    }

    fn push_packet(&mut self, pts_us: u64, packet: &[u8]) -> Result<Option<DecodedVideoFrame>, HalError> {
        self.packets_seen = self.packets_seen.saturating_add(1);
        let nals = parse_h264_annex_b(packet);
        if nals.is_empty() {
            return Err(HalError::InvalidArgument);
        }
        let mut saw_idr = false;
        for nal in nals {
            match nal.nal_type {
                7 => {
                    if let Ok(info) = parse_h264_sps(nal.data) {
                        self.sps = Some(info);
                    }
                }
                8 => self.has_pps = true,
                5 => saw_idr = true,
                _ => {}
            }
        }
        let _ = pts_us;
        if saw_idr && self.sps.is_some() && self.has_pps {
            // Full CABAC/CAVLC residual & loop-filter decode pending; report honestly.
            Err(HalError::Unimplemented)
        } else {
            Ok(None)
        }
    }

    fn flush(&mut self) {
        self.sps = None;
        self.has_pps = false;
    }
}

// ============================================================================
// VP9 Keyframe Probe & Software Decoder Shell
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vp9KeyframeDims {
    pub width: u32,
    pub height: u32,
}

/// Extracts VP9 keyframe dimensions from sync code `0x49 0x83 0x42` (VP9 Spec §6.2.2).
pub fn parse_vp9_keyframe_dims(packet: &[u8]) -> Result<Vp9KeyframeDims, &'static str> {
    let hdr = parse_vp9_frame_header(packet)?;
    if !hdr.is_keyframe {
        return Err("not a VP9 keyframe");
    }
    // Locate VP9 frame sync code 0x49 0x83 0x42 within the first few bytes.
    let sync_pos = packet
        .windows(3)
        .take(4)
        .position(|w| w == [0x49, 0x83, 0x42])
        .ok_or("missing VP9 keyframe sync code")?;
    let p = sync_pos + 3;
    if p + 4 > packet.len() {
        return Err("truncated VP9 keyframe dimensions");
    }
    // color_config byte varies for profile >= 2; baseline profile 0/1 uses 16-bit LE width-1 / height-1.
    let w_off = p + 1;
    if w_off + 4 > packet.len() {
        return Err("truncated VP9 frame size");
    }
    let width = u32::from(u16::from_le_bytes([packet[w_off], packet[w_off + 1]])) + 1;
    let height = u32::from(u16::from_le_bytes([packet[w_off + 2], packet[w_off + 3]])) + 1;
    Ok(Vp9KeyframeDims { width, height })
}

#[derive(Debug, Default)]
pub struct SoftwareVp9Decoder {
    pub dims: Option<Vp9KeyframeDims>,
    pub packets_seen: u64,
}

impl SoftwareVp9Decoder {
    pub fn new() -> Self {
        Self::default()
    }
}

impl VideoDecoder for SoftwareVp9Decoder {
    fn codec(&self) -> MediaCodec {
        MediaCodec::Vp9
    }

    fn push_packet(&mut self, _pts_us: u64, packet: &[u8]) -> Result<Option<DecodedVideoFrame>, HalError> {
        self.packets_seen = self.packets_seen.saturating_add(1);
        let hdr = parse_vp9_frame_header(packet).map_err(|_| HalError::InvalidArgument)?;
        if hdr.is_keyframe {
            if let Ok(d) = parse_vp9_keyframe_dims(packet) {
                self.dims = Some(d);
            }
            Err(HalError::Unimplemented)
        } else {
            Ok(None)
        }
    }

    fn flush(&mut self) {
        self.dims = None;
    }
}

// ============================================================================
// AAC (ADTS) & Opus (RFC 6716) Header Parsers & Audio Ring Bridge
// ============================================================================

const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000, 7_350,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdtsHeader {
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub frame_len_bytes: usize,
    pub has_crc: bool,
}

pub fn parse_aac_adts_header(bytes: &[u8]) -> Result<AdtsHeader, &'static str> {
    if bytes.len() < 7 {
        return Err("ADTS frame shorter than 7 bytes");
    }
    if bytes[0] != 0xFF || (bytes[1] & 0xF0) != 0xF0 {
        return Err("invalid ADTS syncword");
    }
    let has_crc = (bytes[1] & 0x01) == 0;
    let sr_idx = ((bytes[2] >> 2) & 0x0F) as usize;
    let sample_rate_hz = *AAC_SAMPLE_RATES.get(sr_idx).ok_or("invalid ADTS sample rate index")?;
    let channels = u16::from(((bytes[2] & 0x01) << 2) | ((bytes[3] >> 6) & 0x03));
    let frame_len_bytes = ((usize::from(bytes[3] & 0x03)) << 11)
        | (usize::from(bytes[4]) << 3)
        | (usize::from(bytes[5] >> 5) & 0x07);
    Ok(AdtsHeader {
        sample_rate_hz,
        channels: channels.max(1),
        frame_len_bytes,
        has_crc,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusTocInfo {
    pub config: u8,
    pub stereo: bool,
    pub frame_code: u8,
    pub frame_samples_48k: usize,
}

/// Parses an RFC 6716 Opus TOC byte (config 0..31, stereo bit, frame count code).
pub fn parse_opus_toc(byte0: u8) -> OpusTocInfo {
    let config = (byte0 >> 3) & 0x1F;
    let stereo = ((byte0 >> 2) & 0x01) == 1;
    let frame_code = byte0 & 0x03;
    // Frame duration in 48 kHz samples per RFC 6716 Table 2.
    let frame_samples_48k = match config {
        0 | 4 | 8 | 12 | 14 => 480,      // 10 ms
        1 | 5 | 9 | 13 | 15 => 960,      // 20 ms
        2 | 6 | 10 => 1920,              // 40 ms
        3 | 7 | 11 => 2880,              // 60 ms
        16 | 20 | 24 | 28 => 120,        // 2.5 ms
        17 | 21 | 25 | 29 => 240,        // 5 ms
        18 | 22 | 26 | 30 => 480,        // 10 ms
        19 | 23 | 27 | 31 => 960,        // 20 ms
        _ => 960,
    };
    OpusTocInfo {
        config,
        stereo,
        frame_code,
        frame_samples_48k,
    }
}

#[derive(Debug, Default)]
pub struct SoftwareAacDecoder {
    pub last_header: Option<AdtsHeader>,
}

impl AudioDecoder for SoftwareAacDecoder {
    fn codec(&self) -> MediaCodec {
        MediaCodec::Aac
    }

    fn sample_rate_hz(&self) -> u32 {
        self.last_header.map(|h| h.sample_rate_hz).unwrap_or(48_000)
    }

    fn push_packet(&mut self, _pts_us: u64, packet: &[u8], _out_pcm: &mut Vec<i16>) -> Result<usize, HalError> {
        let hdr = parse_aac_adts_header(packet).map_err(|_| HalError::InvalidArgument)?;
        self.last_header = Some(hdr);
        // Full AAC-LC spectral/IMDCT entropy decode pending; header verified.
        Err(HalError::Unimplemented)
    }

    fn flush(&mut self) {
        self.last_header = None;
    }
}

#[derive(Debug, Default)]
pub struct SoftwareOpusDecoder {
    pub last_toc: Option<OpusTocInfo>,
}

impl AudioDecoder for SoftwareOpusDecoder {
    fn codec(&self) -> MediaCodec {
        MediaCodec::Opus
    }

    fn sample_rate_hz(&self) -> u32 {
        48_000
    }

    fn push_packet(&mut self, _pts_us: u64, packet: &[u8], _out_pcm: &mut Vec<i16>) -> Result<usize, HalError> {
        if packet.is_empty() {
            return Err(HalError::InvalidArgument);
        }
        self.last_toc = Some(parse_opus_toc(packet[0]));
        // Full SILK/CELT range decoder pending; TOC verified.
        Err(HalError::Unimplemented)
    }

    fn flush(&mut self) {
        self.last_toc = None;
    }
}

/// Resamples any decoded `PcmBuffer` to 48 kHz stereo `PCM_S16LE` and submits it directly
/// into `abanto_kernel_hal::AudioSink` (`AsutraAudioRing` + `SyscallNumber::AudioSubmit = 37`).
pub fn submit_pcm_to_audio_ring<S: AudioSink>(
    pcm: &PcmBuffer,
    sink: &mut S,
) -> Result<usize, HalError> {
    let target_rate = sink.sample_rate_hz().max(48_000);
    let stereo_48k = if pcm.sample_rate_hz == target_rate && pcm.channels == 2 {
        pcm.samples.clone()
    } else {
        resample_to_stereo_s16le(pcm, target_rate).map_err(|_| HalError::InvalidArgument)?
    };
    if stereo_48k.is_empty() {
        return Ok(0);
    }
    sink.write_pcm_s16le(&stereo_48k)
}

/// Helper that drains an `AudioDecoder` packet directly into `AudioSink` (`AsutraAudioRing`).
pub fn decode_and_submit_audio<D: AudioDecoder, S: AudioSink>(
    decoder: &mut D,
    pts_us: u64,
    packet: &[u8],
    sink: &mut S,
) -> Result<usize, HalError> {
    let mut pcm_samples = vec![];
    let n = decoder.push_packet(pts_us, packet, &mut pcm_samples)?;
    if n == 0 || pcm_samples.is_empty() {
        return Ok(0);
    }
    let buf = PcmBuffer {
        sample_rate_hz: decoder.sample_rate_hz(),
        channels: 2,
        samples: pcm_samples,
    };
    submit_pcm_to_audio_ring(&buf, sink)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CaptureSink {
        frames: Vec<i16>,
    }

    impl AudioSink for CaptureSink {
        fn sample_rate_hz(&self) -> u32 {
            48_000
        }
        fn write_pcm_s16le(&mut self, samples: &[i16]) -> Result<usize, HalError> {
            self.frames.extend_from_slice(samples);
            Ok(samples.len() / 2)
        }
    }

    #[test]
    fn parses_aac_adts_opus_toc_and_submits_pcm_to_sink() {
        // ADTS: 0xFF 0xF1 (no CRC), sr_idx=3 (48kHz), ch=2
        let adts = [0xFF, 0xF1, 0x4C, 0x80, 0x00, 0xE0, 0xFC];
        let hdr = parse_aac_adts_header(&adts).unwrap();
        assert_eq!(hdr.sample_rate_hz, 48_000);
        assert_eq!(hdr.channels, 2);
        assert!(!hdr.has_crc);

        // Opus TOC: config=12 (SILK+CELT/hybrid 10ms), stereo=1, code=0
        let toc = parse_opus_toc((12 << 3) | (1 << 2));
        assert_eq!(toc.config, 12);
        assert!(toc.stereo);
        assert_eq!(toc.frame_samples_48k, 480);

        let mut sink = CaptureSink { frames: Vec::new() };
        let pcm = PcmBuffer {
            sample_rate_hz: 24_000,
            channels: 1,
            samples: vec![100, 200, 300, 400],
        };
        let submitted = submit_pcm_to_audio_ring(&pcm, &mut sink).unwrap();
        assert_eq!(submitted, 8);
        assert_eq!(sink.frames.len(), 16);
    }
}
