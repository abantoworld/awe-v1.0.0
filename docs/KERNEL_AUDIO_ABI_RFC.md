# ABANTO Kernel ABI RFC v8.3: Audio PCM Output (`audio_cap` / `SyscallNumber::AudioSubmit`)

Status: **Proposed Specification — `UNSUPPORTED` in Kernel V8.1 (Read-Only Repo Untouched)**  
Target Kernel: `https://github.com/abantoworld/abanto-kernel-v8.1` (`abanto-kernel-v8.0`)

---

## 1. Current Kernel V8.1 Baseline (Verified Absent)
Inspection of `/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-abi` confirms:
- `CapabilityKind` stops at `TelemetryRing = 18` (`capability.rs:62`); no audio capability exists.
- `CapabilityRights` stops at `GDI_DISPATCH = 1 << 19` (`capability.rs:28`); no audio right exists.
- `SyscallNumber` has slots `1..36`, `60` (`syscall.rs`); no PCM write or audio negotiation syscall exists.
- `sample-audio-driver/src/main.rs` only seeds a driver-private `dma_cap` (`DmaArena`) and has zero shared browser/media audio ring.

**Policy:** Browser audio output MUST remain classified **`UNSUPPORTED`** until an upstream kernel release implements this contract and passes QEMU hardware/driver verification.

---

## 2. Format Negotiation & Parameters
Before submitting PCM frames, the client populates an `AudioFormatNegotiation` descriptor (`#[repr(C)]`) or inspects the `AsutraAudioRing` header initialized by `audio.adm`:
- **Supported Formats (`format` field):**
  - `1 = PCM_S16LE` (mandatory baseline: signed 16-bit little-endian interleaved frames)
  - `2 = PCM_F32LE` (optional normalized `[-1.0, 1.0]`, advertised via `supported_formats_mask`)
- **Sample Rate (`sample_rate_hz`):** Canonical `48_000 Hz` (valid bounded range: `8_000 ..= 192_000 Hz`; e.g., `44_100` / `48_000 Hz`). Values outside `[8000, 192000]` MUST return `SyscallError::InvalidArgument`.
- **Channel Count (`channels`):** `1` (mono) or `2` (stereo). `0` or `> 2` MUST return `SyscallError::InvalidArgument`.
- **Frame Alignment:** Every submitted buffer byte count / frame count MUST satisfy `frame_bytes == channels * bytes_per_sample` (`4` bytes/frame for 48 kHz stereo `PCM_S16LE`). Partial frames MUST be rejected.

---

## 3. Capability, Process Permissions & Isolation
- **`CapabilityKind::AudioPcmRing = 19`** (appended strictly after `TelemetryRing = 18`).
- **`CapabilityRights::AUDIO_PCM_IO = Self(1 << 20)`** (appended strictly after `GDI_DISPATCH = 1 << 19`), paired with `READ | WRITE`.
- **Zero Hardware Access:** Sandboxed `.aep` processes NEVER receive `DmaArena`, `PciDeviceBar`, `IrqChannel`, or `Mmio` rights. Only the isolated `audio.adm` driver domain touches HDA/AC97 DMA hardware.
- **PQC Attestation:** `validate_cap(dom, cap_handle, CapabilityKind::AudioPcmRing, CapabilityRights::AUDIO_PCM_IO)` verifies the domain ID ownership and `kernel_seal` on every `AudioSubmit` syscall.

---

## 4. `AsutraAudioRing` Buffer Semantics & Bounds
Mirrors `AsutraCommandRing` (`asutra_ring.rs`) and `AsutraInputRing` (`input_ring.rs`) as a page-aligned (`4096`), lock-free **SPSC** shared ring (1 browser producer -> `audio.adm` consumer):

```rust
#[repr(C, align(4096))]
pub struct AsutraAudioRing {
    pub magic: u32,                // 0x4455_4141 ("AAUD")
    pub version: u16,              // 1
    pub format: u16,               // 1 = PCM_S16LE, 2 = PCM_F32LE
    pub sample_rate_hz: u32,       // e.g. 48_000
    pub channels: u16,             // 1 or 2
    pub _hdr_pad0: u16,
    pub capacity_frames: u32,      // power of two (e.g. 4096 stereo S16LE frames = 16 KiB)
    pub watermark_frames: u32,     // consumer wakeup threshold (e.g. 512 frames = ~10.6 ms)
    pub completed_frames: AtomicU64,
    pub underrun_count: AtomicU64,
    pub presentation_pts_us: AtomicU64,
    pub _hdr_pad1: [u8; 24],
    pub tail: RingCursor,          // 64B-aligned producer frame index (.aep writes with Release)
    pub head: RingCursor,          // 64B-aligned consumer frame index (audio.adm writes with Release)
    // Followed by `capacity_frames * channels` interleaved PCM samples (RW+NX user mapping)
}
```

- **Capacity Masking:** `capacity_frames` MUST be a non-zero power of two (`idx = cursor & (capacity_frames - 1)`). Kernel/driver rejects rings where `magic != 0x4455_4141` or `capacity_frames` is not a power of two.
- **Full Ring Handling:** Available free frames = `capacity_frames - tail.wrapping_sub(head)`. If producer submits `n > free_frames`, write at most `free_frames` (or return `SyscallError::DeviceBusy` without overwriting unplayed audio).

---

## 5. Buffer Submission (`SyscallNumber::AudioSubmit = 37`) & Synchronization
- **Syscall Signature:** `sys_audio_submit(cap_handle: u64, submitted_frames: u64, flags: u64) -> i64`
  - Returns frames accepted (`>= 0`) or negative `SyscallError` (`InvalidCapability`, `PermissionDenied`, `DeviceBusy`, `InvalidArgument`).
  - `AUDIO_FLAG_DRAIN = 1 << 0` (flush queued audio on pause/seek), `AUDIO_FLAG_WAIT = 1 << 1` (optional `Futex`/`DoorbellRing` wait).
- **A/V Synchronization:**
  - `completed_frames` + `presentation_pts_us` allow `abanto-media::av_sync` to compute exact hardware playback clock drift against `QueryClock (7)` without blocking the browser main thread.
  - Consumer wakes producer via `DoorbellRing` when `tail.wrapping_sub(head) <= watermark_frames`.

---

## 6. Resource Limits & Cleanup
- **Memory Cap:** Maximum **1 active `AsutraAudioRing` per `.aep` domain**, capped at **64 KiB (`16 × 4 KiB` pages)** mapped `FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE` at `0x0038_0000_0000`.
- **Stream Stop / `app_close` / Quarantine:** On `ExitDomain (60)`, `app_close`, or AI-Shield `Quarantined`, kernel revokes `audio_cap`, revokes any associated `GrantCreate` ID (`grant_revoke_all_for_domain`), notifies `audio.adm` to mute/zero DMA tail buffers, and zeroes all ring pages before freeing frames (eliminating post-exit looping static or cross-process PCM leakage).
