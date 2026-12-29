//! Phase 3 Audio/Video Synchronization Clock, Streaming Buffer & Codec Registry.
//! Note: H.264/VP9/AV1/AAC/Opus bitstream decoders are explicitly marked as external/pending;
//! proprietary codecs and DRM CDMs require licensing review before bundling.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaCodec {
    H264,
    Vp9,
    Av1,
    Aac,
    Opus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecStatus {
    ExternalDecoderRequired,
    RoyaltyFreePendingPort,
}

pub fn codec_status(codec: MediaCodec) -> CodecStatus {
    match codec {
        MediaCodec::H264 | MediaCodec::Aac => CodecStatus::ExternalDecoderRequired,
        MediaCodec::Vp9 | MediaCodec::Av1 | MediaCodec::Opus => CodecStatus::RoyaltyFreePendingPort,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameTimingDecision {
    PresentNow,
    WaitMicros(u64),
    DropLate,
}

/// Synchronizes video frame presentation timestamps (PTS) against the master audio clock.
pub fn decide_av_sync(frame_pts_us: u64, audio_clock_us: u64, max_late_us: u64) -> FrameTimingDecision {
    if frame_pts_us + max_late_us < audio_clock_us {
        FrameTimingDecision::DropLate
    } else if frame_pts_us > audio_clock_us + 2_000 {
        FrameTimingDecision::WaitMicros(frame_pts_us - audio_clock_us)
    } else {
        FrameTimingDecision::PresentNow
    }
}

pub struct MediaChunk {
    pub pts_us: u64,
    pub payload: Vec<u8>,
}

pub struct MediaBufferQueue {
    queue: VecDeque<MediaChunk>,
    max_chunks: usize,
}

impl MediaBufferQueue {
    pub fn new(max_chunks: usize) -> Self {
        Self { queue: VecDeque::new(), max_chunks: max_chunks.max(1) }
    }

    pub fn push(&mut self, chunk: MediaChunk) -> bool {
        if self.queue.len() >= self.max_chunks {
            return false;
        }
        self.queue.push_back(chunk);
        true
    }

    pub fn pop_next(&mut self) -> Option<MediaChunk> {
        self.queue.pop_front()
    }

    pub fn buffered_count(&self) -> usize {
        self.queue.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn av_sync_decisions_and_codec_registry() {
        assert_eq!(decide_av_sync(100_000, 100_500, 20_000), FrameTimingDecision::PresentNow);
        assert_eq!(decide_av_sync(50_000, 100_000, 20_000), FrameTimingDecision::DropLate);
        assert_eq!(decide_av_sync(150_000, 100_000, 20_000), FrameTimingDecision::WaitMicros(50_000));
        assert_eq!(codec_status(MediaCodec::Av1), CodecStatus::RoyaltyFreePendingPort);
    }
}
