# ABANTO Kernel ABI v8.3 Integration Plan & Dependency Graph

Status: **Planning & Readiness Artifact (Kernel V8.1 Repo Kept Read-Only)**

---

## 1. Dependency Graph (Upstream Kernel -> Drivers -> Web Engine -> Verification)

```text
[1. abanto-abi (Upstream v8.3)]
  ├── Freeze AppContext (0..280 B) & add AppContextV2Tail (280..512 B, "ANTAEPV2")
  ├── CapabilityKind::AudioPcmRing = 19, CapabilityRights::AUDIO_PCM_IO = 1<<20
  └── SyscallNumber::AudioSubmit = 37, AsutraAudioRing (4 KiB SPSC)
         │
         ├──────────────────────────────────────┬───────────────────────────────────┐
         ▼                                      ▼                                   ▼
[2a. abanto-kernel: adm_mgr & domain.rs]  [2b. driver-netstack & audio.adm]  [2c. asutra-gui]
  ├── Zero-fill 4096B ctx_phys page         ├── Per-domain socket ownership    ├── Focus-gated
  ├── Mint ipc_cap, RO input_cap,           ├── TLS X.509/SPKI cert export       per-window input
  │   net_sock_cap, audio_cap               │   or root CA verification        └── Tab audio mix
  ├── Persistent DOMAINS[idx] for .aep      └── AsutraAudioRing -> HDA DMA         & window surface
  │   (frees ADM_SANDBOX_SENTINEL)
  └── Per-domain IpcEndpoint & Grant cleanup
         │                                      │                                   │
         └──────────────────────────────────────┴───────────────────────────────────┘
                                                │
                                                ▼
                      [3. abanto-web-engine (abanto-kernel-hal + abanto-browser-app)]
                        ├── AppContextV2Tail strict negotiation (ABI v8.3 readiness)
                        ├── X.509 verification in abanto-net over TCP/TLS conduit
                        ├── AudioSink bound to AsutraAudioRing + AudioSubmit (37)
                        └── Re-pack abanto-browser.aep (x86_64-unknown-none)
                                                │
                                                ▼
                      [4. QEMU & Live Kernel V8.3 Integration Acceptance]
                        ├── Boot Kernel V8.3 + nvme.img + netstack.adm + audio.adm
                        ├── Verify COM1 markers ([awe] app_main, DNS/HTTPS, input, audio)
                        └── Run real browser execution stages (example.com -> complex sites)
```

---

## 2. Implementation Checklist (Upstream Kernel v8.3 Target)

### Stage A — `abanto-abi` (`v8.3` Contract)
- [ ] Keep `AppContext` (`280` bytes) untouched at offsets `0..280`.
- [ ] Define `AppContextV2Tail` (`232` bytes, `align(8)`) at offsets `280..512` with `context_magic_v2 = "ANTAEPV2"`, `abi_major = 8`, `abi_minor = 3`, `tail_size`, `total_context_bytes`, `granted_mask`, `domain_id`, `generation`, and the 4 `CapabilityToken` slots.
- [ ] Append `CapabilityKind::AudioPcmRing = 19`, `CapabilityRights::AUDIO_PCM_IO = 1 << 20`, `SyscallNumber::AudioSubmit = 37`, and `AsutraAudioRing`.

### Stage B — `abanto-kernel` (`adm_mgr.rs`, `domain.rs`, `grant.rs`)
- [ ] Zero all `4096` bytes of `ctx_phys` before writing `AppContext` / `AppContextV2Tail`.
- [ ] Add `AEP_FLAG_PERSISTENT_DOMAIN` so long-lived browsers run inside scheduled `DOMAINS[idx]` slots instead of `ADM_SANDBOX_SENTINEL`, resolving `domain.rs:1607` without bypassing `validate_cap`.
- [ ] Replace global 256-byte `IPC_MAILBOX` with per-domain channel endpoints and enforce grant revocation on exit/quarantine.
- [ ] Mint read-only (`FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE`) focused input rings (`INPUT_READ` only, no `WRITE`).
- [ ] Enforce per-domain audio ring limits (`<= 64 KiB`) and implement `SyscallNumber::AudioSubmit = 37`.
- [ ] Split `.aep` ELF section permissions (`.text` `RX`, `.rodata` `R+NX`, `.data/.bss` `RW+NX`) in `adm_mgr.rs`.

### Stage C — Userspace Services (`netstack.adm`, `audio.adm`, `asutra-gui`, `abanto-os`)
- [ ] `abanto-os/aep_loader.rs`: Raise single-shot VFS staging buffer or stream chunks above `32 KiB` (`abanto-browser.aep` is `1.23 MB`; Ring-0 accepts `16 MiB`).
- [ ] `netstack.adm`: Add `owner_domain_id` per `SocketSlot` (`NET_MAX_SOCKETS = 32`) and verify X.509 certificate chains (or export peer DER certificates to `abanto-net`).
- [ ] `audio.adm`: Poll `AsutraAudioRing` and mix into HDA DMA without exposing DMA/MMIO to `.aep`.
- [ ] `asutra-gui`: Route focus-scoped input events only to the active browser window.

### Stage D — Web Engine & Live Verification
- [ ] Bind `AbantoKernelV81Hal` v8.3 optional tail reader once upstream ABI `v8.3` lands.
- [ ] Boot actual Kernel V8.3 image in `qemu-system-x86_64` via `scripts/run_phase4_4_qemu.sh` and advance `NOT_TESTED` stages only after captured COM1 serial logs confirm live execution.
