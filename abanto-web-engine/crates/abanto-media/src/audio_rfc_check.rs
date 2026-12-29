//! Phase 4 Kernel Audio ABI RFC Feasibility Contract (`docs/KERNEL_AUDIO_ABI_RFC.md`).
//!
//! IMPORTANT: These constants and ring layout are **PROPOSED** for ABANTO Kernel ABI v8.3.
//! They do NOT exist in `abanto-kernel-v8.1` (`abanto-abi v8.2`) yet — verified read-only
//! against `abanto-abi/src/syscall.rs` (slots 1..36, 60) and `capability.rs` (0..18).

use alloc::vec;
use alloc::vec::Vec;

pub const PROPOSED_SYSCALL_AUDIO_SUBMIT: u64 = 37;
pub const PROPOSED_CAP_AUDIO_PCM_RING: u16 = 19;
pub const PROPOSED_RIGHT_AUDIO_PCM_IO: u64 = 1 << 20;
pub const ASUTRA_AUDIO_MAGIC: u32 = 0x4455_4141; // "AAUD" little-endian
pub const PCM_FORMAT_S16LE: u16 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsutraAudioRingHeader {
    pub magic: u32,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub format: u16,
    pub capacity_frames: u32,
    pub head_frame: u32,
    pub tail_frame: u32,
    pub _reserved: u32,
}

/// Safe lock-free SPSC ring math test harness matching the RFC `AsutraAudioRing` contract.
pub struct PcmRingBuffer {
    pub header: AsutraAudioRingHeader,
    samples: Vec<i16>,
}

impl PcmRingBuffer {
    pub fn new(sample_rate_hz: u32, channels: u16, capacity_frames: u32) -> Self {
        let ch = channels.max(1);
        let cap = capacity_frames.max(1);
        Self {
            header: AsutraAudioRingHeader {
                magic: ASUTRA_AUDIO_MAGIC,
                sample_rate_hz,
                channels: ch,
                format: PCM_FORMAT_S16LE,
                capacity_frames: cap,
                head_frame: 0,
                tail_frame: 0,
                _reserved: 0,
            },
            samples: vec![0i16; (cap as usize) * (ch as usize)],
        }
    }

    pub fn free_frames(&self) -> u32 {
        let used = self.header.head_frame.wrapping_sub(self.header.tail_frame);
        self.header.capacity_frames.saturating_sub(used)
    }

    pub fn write_frames(&mut self, interleaved: &[i16]) -> usize {
        let ch = self.header.channels as usize;
        let frames_in = interleaved.len() / ch;
        let to_write = frames_in.min(self.free_frames() as usize);
        let cap = self.header.capacity_frames as usize;
        for f in 0..to_write {
            let slot = (self.header.head_frame as usize + f) % cap;
            let dst = slot * ch;
            let src = f * ch;
            self.samples[dst..dst + ch].copy_from_slice(&interleaved[src..src + ch]);
        }
        self.header.head_frame = self.header.head_frame.wrapping_add(to_write as u32);
        to_write
    }

    pub fn read_frames(&mut self, out: &mut [i16]) -> usize {
        let ch = self.header.channels as usize;
        let available = self.header.head_frame.wrapping_sub(self.header.tail_frame) as usize;
        let frames_out = (out.len() / ch).min(available);
        let cap = self.header.capacity_frames as usize;
        for f in 0..frames_out {
            let slot = (self.header.tail_frame as usize + f) % cap;
            let src = slot * ch;
            let dst = f * ch;
            out[dst..dst + ch].copy_from_slice(&self.samples[src..src + ch]);
        }
        self.header.tail_frame = self.header.tail_frame.wrapping_add(frames_out as u32);
        frames_out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_rfc_ring_wraparound_and_layout() {
        assert_eq!(core::mem::size_of::<AsutraAudioRingHeader>(), 28);
        let mut ring = PcmRingBuffer::new(48_000, 2, 4);
        assert_eq!(ring.write_frames(&[1, -1, 2, -2, 3, -3]), 3);
        let mut out = [0i16; 4];
        assert_eq!(ring.read_frames(&mut out), 2);
        assert_eq!(out, [1, -1, 2, -2]);
        // Wrap around capacity=4
        assert_eq!(ring.write_frames(&[4, -4, 5, -5, 6, -6]), 3);
        let mut out2 = [0i16; 8];
        assert_eq!(ring.read_frames(&mut out2), 4);
        assert_eq!(out2, [3, -3, 4, -4, 5, -5, 6, -6]);
    }
}
