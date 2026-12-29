//! Pure `#![no_std]` WAV/PCM Audio Decoder, Mixer & 48 kHz Linear Resampler.
//!
//! Converts real RIFF/WAVE PCM streams (8-bit unsigned, 16-bit signed LE,
//! 24-bit signed LE, mono or stereo) into interleaved stereo `i16` frames
//! ready for a Kernel V8.3 `AudioSink` / `AsutraAudioRing` (48 kHz s16le).

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcmBuffer {
    pub sample_rate_hz: u32,
    pub channels: u16,
    /// Interleaved signed 16-bit PCM samples.
    pub samples: Vec<i16>,
}

/// Decodes a RIFF/WAVE uncompressed PCM buffer (audioFormat == 1).
pub fn decode_wav_pcm(bytes: &[u8]) -> Result<PcmBuffer, &'static str> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("invalid RIFF/WAVE header");
    }

    let mut off = 12usize;
    let mut audio_format = 0u16;
    let mut channels = 0u16;
    let mut sample_rate = 0u32;
    let mut bits_per_sample = 0u16;
    let mut data_slice: Option<&[u8]> = None;

    while off + 8 <= bytes.len() {
        let id = &bytes[off..off + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        off += 8;
        let end = off.checked_add(chunk_size).ok_or("WAV chunk size overflow")?;
        if end > bytes.len() {
            return Err("truncated WAV chunk");
        }
        let payload = &bytes[off..end];

        if id == b"fmt " {
            if payload.len() < 16 {
                return Err("WAV fmt chunk too short");
            }
            audio_format = u16::from_le_bytes([payload[0], payload[1]]);
            channels = u16::from_le_bytes([payload[2], payload[3]]);
            sample_rate = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            bits_per_sample = u16::from_le_bytes([payload[14], payload[15]]);
        } else if id == b"data" {
            data_slice = Some(payload);
        }

        // RIFF chunks are padded to even byte boundaries.
        off = end + (chunk_size & 1);
    }

    if audio_format != 1 {
        return Err("only uncompressed PCM WAV (format 1) is supported");
    }
    if channels == 0 || channels > 2 || sample_rate == 0 {
        return Err("unsupported WAV channel count or sample rate");
    }
    let data = data_slice.ok_or("missing WAV data chunk")?;

    let mut samples = Vec::new();
    match bits_per_sample {
        8 => {
            samples.reserve(data.len());
            for &b in data {
                let s = (i16::from(b) - 128) * 256;
                samples.push(s);
            }
        }
        16 => {
            samples.reserve(data.len() / 2);
            for chunk in data.chunks_exact(2) {
                samples.push(i16::from_le_bytes([chunk[0], chunk[1]]));
            }
        }
        24 => {
            samples.reserve(data.len() / 3);
            for chunk in data.chunks_exact(3) {
                let val = (i32::from(chunk[2] as i8) << 16)
                    | (i32::from(chunk[1]) << 8)
                    | i32::from(chunk[0]);
                samples.push((val >> 8) as i16);
            }
        }
        _ => return Err("unsupported WAV bit depth (expected 8, 16, or 24)"),
    }

    Ok(PcmBuffer {
        sample_rate_hz: sample_rate,
        channels,
        samples,
    })
}

/// Converts mono or stereo PCM to stereo interleaved `i16` and resamples with fixed-point linear interpolation.
pub fn resample_to_stereo_s16le(src: &PcmBuffer, target_rate_hz: u32) -> Result<Vec<i16>, &'static str> {
    if src.sample_rate_hz == 0 || target_rate_hz == 0 || src.channels == 0 {
        return Err("invalid resample parameters");
    }
    let src_frames = src.samples.len() / usize::from(src.channels);
    if src_frames == 0 {
        return Ok(Vec::new());
    }
    let out_frames_u64 = (src_frames as u64)
        .checked_mul(u64::from(target_rate_hz))
        .ok_or("resample frame count overflow")?
        / u64::from(src.sample_rate_hz);
    let out_frames = usize::try_from(out_frames_u64).map_err(|_| "resample length overflow")?;

    let mut out = Vec::with_capacity(out_frames * 2);
    let step_q16 = ((u64::from(src.sample_rate_hz)) << 16) / u64::from(target_rate_hz);
    let mut pos_q16 = 0u64;

    for _ in 0..out_frames {
        let idx = (pos_q16 >> 16) as usize;
        let frac = (pos_q16 & 0xFFFF) as i64;
        let idx0 = idx.min(src_frames - 1);
        let idx1 = (idx + 1).min(src_frames - 1);

        let (l0, r0) = frame_lr(src, idx0);
        let (l1, r1) = frame_lr(src, idx1);
        let l = i64::from(l0) + (((i64::from(l1) - i64::from(l0)) * frac) >> 16);
        let r = i64::from(r0) + (((i64::from(r1) - i64::from(r0)) * frac) >> 16);
        out.push(l.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16);
        out.push(r.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16);

        pos_q16 = pos_q16.saturating_add(step_q16);
    }

    Ok(out)
}

#[inline]
fn frame_lr(src: &PcmBuffer, frame_idx: usize) -> (i16, i16) {
    if src.channels == 1 {
        let s = src.samples[frame_idx];
        (s, s)
    } else {
        let base = frame_idx * 2;
        (src.samples[base], src.samples[base + 1])
    }
}

/// Saturating PCM software mixer (adds `src` scaled by `gain_q8 / 256` into `dst`).
pub fn mix_pcm_s16le(dst: &mut [i16], src: &[i16], gain_q8: u16) {
    let n = dst.len().min(src.len());
    for i in 0..n {
        let scaled = (i32::from(src[i]) * i32::from(gain_q8)) >> 8;
        let mixed = i32::from(dst[i]) + scaled;
        dst[i] = mixed.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_wav_16_mono(sample_rate: u32, samples: &[i16]) -> Vec<u8> {
        let data_len = (samples.len() * 2) as u32;
        let riff_len = 36 + data_len;
        let mut out = Vec::with_capacity((44 + data_len) as usize);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_len.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // PCM
        out.extend_from_slice(&1u16.to_le_bytes()); // mono
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&data_len.to_le_bytes());
        for &s in samples {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    #[test]
    fn decodes_resamples_and_mixes_wav_pcm() {
        let wav = make_wav_16_mono(24_000, &[0, 1000, 2000, 3000]);
        let pcm = decode_wav_pcm(&wav).unwrap();
        assert_eq!(pcm.sample_rate_hz, 24_000);
        assert_eq!(pcm.channels, 1);
        assert_eq!(pcm.samples.len(), 4);

        let stereo_48k = resample_to_stereo_s16le(&pcm, 48_000).unwrap();
        assert_eq!(stereo_48k.len(), 16); // 8 stereo frames
        assert_eq!(stereo_48k[0], stereo_48k[1]); // mono duplicated L=R

        let mut mix = vec![30_000i16; 4];
        mix_pcm_s16le(&mut mix, &[10_000, -10_000, 1_000, 0], 256);
        assert_eq!(mix[0], i16::MAX); // clamped safely
        assert_eq!(mix[1], 20_000);
    }
}
