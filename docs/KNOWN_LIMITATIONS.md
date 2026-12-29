# ABANTO Web Engine (AWE) — Known Limitations & Blockers

## 1. Transparency & Honesty Statement
In accordance with ABANTO Web Engine development principles, this document honestly records all known architectural limitations, unsupported web standards, and missing kernel capabilities as of release candidate v1.0.0-rc1.

---

## 2. Kernel ABI & Hardware Conduits (Kernel ABI v8.3 Integration)

| Capability | Current Status in AWE + Kernel ABI v8.3 | Implementation Binding | Target Status |
| :--- | :--- | :--- | :--- |
| **Network Socket Capability (`net_sock_cap`)** | Live `AppContextV2Tail` + `netstack.adm` (212) binding implemented | `abi_v8_3_live::AbantoIpcNetDevice` & `"abanto.web_engine"` (dynamic `>= 256`, `LookupService=38`) | Bound |
| **Audio Hardware Conduit (`audio_cap`)** | Live `AsutraAudioRing` (`0x0038_0000_0000`, `0x4455_4141`) + `AudioSubmit` (37) | `abi_v8_3_live::AbantoAudioRingSink` (48 kHz `PCM_S16LE`) | Bound |
| **Direct Hardware Input (`input_cap`)** | Live RO+NX `AsutraInputRing` reader guard + IPC forwarding | `abi_v8_3_readiness::validate_input_event_read` | Bound |
| **Hardware Video Acceleration** | No Ring-3 VA-API or V4L2 DMA ring | Software BMP/PNG + ISOBMFF/OBU probing active; hardware codec DMA pending | Future DMA ring |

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
