# ABANTO Web Engine (AWE) — Known Limitations & Blockers

## 1. Transparency & Honesty Statement
In accordance with ABANTO Web Engine development principles, this document honestly records all known architectural limitations, unsupported web standards, and missing kernel capabilities as of release candidate v1.0.0-rc1.

---

## 2. Kernel ABI & Hardware Conduits (Kernel V8.1 vs V8.3)

| Capability | Current Status in Kernel V8.1 | Workaround / Mitigation | Target Resolution |
| :--- | :--- | :--- | :--- |
| **Network Socket Capability (`net_sock_cap`)** | Missing from standard `AppContext` header | Attenuated via `CapabilityToken` in `kernel_v8_1_adapter.rs` | Kernel V8.3 `AppContextV2Tail` |
| **Audio Hardware Conduit (`audio_cap`)** | Unmapped in Kernel V8.1 Ring-3 ABI | Web Audio and `<audio>` tags execute in silent mode | Kernel V8.3 audio driver conduit |
| **Direct Hardware Input (`input_cap`)** | Host must forward keyboard/mouse events via SDK | Host application pushes `InputEvent` records | Kernel V8.3 evdev conduit |
| **Hardware Video Acceleration** | No Ring-3 VA-API or V4L2 conduit | Software PNG/BMP decoding active; video streams blocked | Kernel V8.3 DRM/DMA ring access |

---

## 3. Web Standards & Specification Boundaries

1. **Streaming Video & Audio (HTML5 MSE / EME)**:
   - `<video>` and `<audio>` playback for H.264, VP9, AV1, AAC, and Opus is currently **BLOCKED**.
   - Websites heavily reliant on custom Media Source Extensions (such as YouTube, Netflix, or Vimeo) will render page thumbnails and navigation structures, but video playback will not start.

2. **Complex Script Shaping (Typography)**:
   - Latin, Bengali, and ASCII text runs are segmented and shaped using basic glyph substitution. Full OpenType complex shaping (GSUB/GPOS, Indic reordering, Arabic cursive joining) requires integration of an audited `#![no_std]` HarfBuzz port.

3. **HTTP/3 & QUIC Transport**:
   - RFC 9000 QUIC variable-length integer codecs and Long Header parsers are implemented and verified in `abanto-net`.
   - However, full HTTP/3 multi-stream congestion control and UDP connection migration require multi-threaded asynchronous I/O currently restricted in single-threaded Ring-3 microkernel runtimes.

4. **DOM Tree Scale (Bounded Memory Constraints)**:
   - By design, the default `MemoryLedger` compact profile limits the DOM arena to 4,096 elements and 256 KiB.
   - Massive single-page applications with excessive DOM virtualization (e.g., infinite-scroll feeds with >10,000 nodes) will trigger a controlled `HalError::OutOfMemory` rather than allowing unbounded system memory growth.

5. **Cloud Sandbox Egress Restrictions**:
   - When running within containerized cloud sandbox environments, direct outgoing raw TCP/UDP socket connections to arbitrary public endpoints (such as `github.com` or `wikipedia.org`) may be blocked by container network policy. AWE falls back cleanly to local fixtures or returns explicit capability denial.
