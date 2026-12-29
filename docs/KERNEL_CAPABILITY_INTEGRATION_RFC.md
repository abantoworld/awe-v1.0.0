# ABANTO Kernel ABI RFC v8.3: Sandboxed Browser Capability Integration (`AppContextV2Tail`)

Status: **Reviewed Specification — NOT applied to upstream `abanto-kernel-v8.1` (Read-Only)**  
Target Kernel: `https://github.com/abantoworld/abanto-kernel-v8.1` (`abanto-kernel-v8.0`, ABI `v8.2 -> v8.3`)

---

## 1. Executive Summary
Inspection of the read-only ABANTO Kernel V8.1 source establishes that:
- `AppContext` (`crates/abanto-abi/src/module_lifecycle.rs:1138`) is **280 bytes (`align(8)`)** mapped onto a **4,096-byte page** at `AEP_CONTEXT_VA = 0x0019_0000_0000` (`adm_mgr.rs:1596-1614`) and grants Ring-3 `.aep` apps **only** `gpu_ring_cap`, `afs_file_cap`, `console_cap`, and `user_heap_vaddr`/`user_heap_bytes`.
- `prepare_aep_app_sandbox` (`adm_mgr.rs:1512-1590`) mints **only** `ConsolePort`, `GpuCommandRing`, and `AfsUserFile` tokens (`caps[..3]`).
- `.aep` apps run synchronously inside `ADM_SANDBOX_SENTINEL` (`ADM_EXEC_DCB`, `domain.rs:1440-1469`), rather than persistent scheduled `DOMAINS[idx]` slots.
- `domain.rs:1607` explicitly returns `SyscallError::PermissionDenied` if `cur_idx == ADM_SANDBOX_SENTINEL` calls `NetSocketOpen..NetClose` (because `netstack.adm` itself executes inside `ADM_EXEC_DCB`).

This RFC defines backwards-compatible ABI `v8.3` extensions (`AppContextV2Tail`) so sandboxed Ring-3 `.aep` browsers receive least-privilege capabilities without bypassing `validate_cap`, `ADM_SANDBOX_SENTINEL`, or hardware isolation.

---

## 2. `AppContextV2Tail` Review & Binary Contract

### 2.1 Exact Structure Layout, Offsets & Alignment
Because `size_of::<AppContext>() == 280` (`align == 8`) and `280 % 8 == 0`, placing `AppContextV2Tail` at byte offset `280` (`0x118`) requires **zero inter-struct padding**, produces a `512`-byte (`0x200`) combined `AppContextV2`, and fits cleanly inside the single `4096`-byte `AEP_CONTEXT_VA` page (`3,584` spare bytes remain for future minor extensions).

| Struct | Field | Type | Offset (B) | Size (B) | Alignment & Invariant |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `AppContext` (v8.2) | `abi_magic .. window_title` | legacy fields | `0` | `280` | **Frozen — zero byte changes** |
| `AppContextV2Tail` | `context_magic_v2` | `u64` | `280` | `8` | Must equal `0x3256_5045_4154_4E41` (`"ANTAEPV2"`) |
| `AppContextV2Tail` | `abi_major` | `u16` | `288` | `2` | Must equal `ABANTO_ABI_MAJOR` (`8`) |
| `AppContextV2Tail` | `abi_minor` | `u16` | `290` | `2` | Minimum `3` for `AppContextV2Tail` |
| `AppContextV2Tail` | `tail_size` | `u32` | `292` | `4` | Must be `>= 232` (`size_of::<AppContextV2Tail>()`) |
| `AppContextV2Tail` | `total_context_bytes` | `u32` | `296` | `4` | `280 + tail_size`, must be `<= 4096` (`PAGE_SIZE_4K`) |
| `AppContextV2Tail` | `granted_mask` | `u32` | `300` | `4` | Bitmask (`1<<0` net, `1<<1` ipc, `1<<2` input, `1<<3` audio) |
| `AppContextV2Tail` | `domain_id` | `u64` | `304` | `8` | Owning `DomainControlBlock.id` (non-zero when active) |
| `AppContextV2Tail` | `generation` | `u64` | `312` | `8` | Monotonic epoch incremented on restart/revocation |
| `AppContextV2Tail` | `net_sock_cap` | `CapabilityToken` | `320` | `48` | `NetSocketEndpoint (15)` or `EMPTY` |
| `AppContextV2Tail` | `ipc_cap` | `CapabilityToken` | `368` | `48` | `IpcEndpoint (5)` or `EMPTY` |
| `AppContextV2Tail` | `input_cap` | `CapabilityToken` | `416` | `48` | `InputEventRing (8)` mapped RO+NX or `EMPTY` |
| `AppContextV2Tail` | `audio_cap` | `CapabilityToken` | `464` | `48` | `AudioPcmRing (19)` or `EMPTY` (`UNSUPPORTED` in V8.1) |

Total size: `size_of::<AppContext>() (280) + size_of::<AppContextV2Tail>() (232) = 512 bytes`, `align_of::<AppContextV2Tail>() == 8`.

### 2.2 ABI Version Negotiation & Kernel Zero-Fill Requirement
- **Observation from `adm_mgr.rs:1596-1614`:** V8.1 calls `alloc_frame()` and writes only `AppContext` (`280` bytes) via `write_volatile`.
- **Mandatory v8.3 Kernel Requirement:** `prepare_aep_app_sandbox` MUST explicitly zero all `4096` bytes of `ctx_phys` before writing `AppContext` (v8.2) or `AppContext` + `AppContextV2Tail` (v8.3) so stale physical page contents at offsets `280..4096` can never impersonate `"ANTAEPV2"`.
- **Negotiation Algorithm (`abanto-kernel-hal::abi_v8_3_readiness`):**
  1. Validate legacy header: `ctx.abi_magic == ABANTO_ABI_MAGIC` (`0x0000_3038_544E_4241`). Reject immediately if mismatched.
  2. Probe offset `280` (`tail`): if `context_magic_v2 == 0`, return `NegotiatedAbi::LegacyV82` (legacy v8.2 kernel; all 4 optional capabilities `UNSUPPORTED`).
  3. If `context_magic_v2 != APP_CONTEXT_V2_MAGIC`, reject as corrupt/malformed tail (`AbiValidationError::BadTailMagic`).
  4. Require `abi_major == 8`, `abi_minor >= 3`, `tail_size >= 232`, `total_context_bytes == 280 + tail_size`, `total_context_bytes <= 4096`, and `domain_id != 0 && generation != 0`. Any violation returns an explicit size/bounds error and refuses all tail tokens.
  5. For each optional bit in `granted_mask`, validate handle != `0`, exact `CapabilityKind`, exact minimum `CapabilityRights`, zero forbidden rights, non-zero `kernel_seal`, and valid mapped `base_vaddr` / `byte_len` bounds. Unrequested or ungranted bits yield `OptionalCapState::Missing` (not crash).

### 2.3 Capability Ownership, Lifetime & Revocation
- **Ownership:** Every `CapabilityToken` in `AppContextV2Tail` is bound by `pqc_mint_capability_seal(dom.id, handle, kind, rights)` and cross-checked against `DOMAINS[cur_idx].caps[..cap_count]` inside `validate_cap()` (`domain.rs:877-901`). Passing a copied token from another process fails `validate_cap` and triggers `shield_record_capability_violation(dom.id)` (quarantine after 2 violations, `ai_shield.rs:209`).
- **Lifetime & Revocation:** On domain exit (`ExitDomain = 60`), AI-Shield quarantine, or `app_close`, the kernel zeroes `dom.caps`, sets `dom.cap_count = 0`, calls `grant_revoke_all_for_domain(dom.id)`, increments `generation`, and zeroes `ctx_phys` before freeing it. A stale cached `CapabilityToken` whose `(domain_id, generation)` or kernel slot is revoked MUST fail with `PermissionDenied` / `Revoked`.

### 2.4 Backward Compatibility & Invalid/Missing Handling
- **Legacy v8.2 `.aep` on v8.3 Kernel:** Reads `0..280` (`AppContext`) untouched; ignores `280..512`.
- **v8.3 Browser `.aep` on v8.2 Kernel:** Detects absent/zero `context_magic_v2`, downgrades cleanly to `LegacyV82`, logs `GAP: net_sock_cap/ipc_cap/input_cap/audio_cap unavailable`, and never dereferences unmapped virtual rings (`0x0030_0000_0000` / `0x0038_0000_0000`).

### 2.5 Security Implications of Each Exposed Capability

| Capability | Security Risk if Misconfigured | Mandatory Guard in v8.3 |
| :--- | :--- | :--- |
| `net_sock_cap` | SSRF to LAN/link-local/host metadata, DNS cache poisoning, socket exhaustion (`NET_MAX_SOCKETS = 32`), buffer over-read | Per-domain socket quota, `ZeroTrustFirewall` port/host policy, `CheriBounds` + `grant_validate_owner`, mandatory X.509 certificate verification (missing in V8.1 `netstack.adm`) |
| `ipc_cap` | Global `IPC_MAILBOX` eavesdropping/DoS across processes, pointer disclosure | Replace global 256B `IPC_MAILBOX` with per-domain channel endpoints; strict `user_vaddr < 0x0000_8000_0000_0000` and `len <= 256` (or owner-verified `GrantCreate`) |
| `input_cap` | Keylogging background/unfocused apps, injecting synthetic keystrokes (`InjectKeyEvent`) into OS shells | Map `AsutraInputRing` **read-only (`RO+NX`, never `FLAG_WRITABLE`)**, mint `INPUT_READ` **without `WRITE`**, and route per-window focus-filtered events only |
| `audio_cap` | Audio glitching, kernel heap/DMA OOB, cross-tab PCM snooping, infinite DMA loop after exit | Separate per-domain `AsutraAudioRing` (`<= 64 KiB`) mediated by `audio.adm`; zero hardware MMIO/DMA/IRQ; revoke + zero-fill on close/quarantine |

---

## 3. Complete `net_sock_cap` Interface Mapping (`v8.2` Kernel Source vs `v8.3` Browser Path)

### 3.1 Real Kernel Support Inventory (`netstack.adm` & `domain.rs`)
| Operation | Kernel Syscall / Op | Actual V8.1 Kernel Behavior | Missing / Restriction for `.aep` Browser |
| :--- | :--- | :--- | :--- |
| **DNS Resolution** | `NetSocketOp::DnsResolve = 8` (`sys_net_poll` / `Connect`) | Implemented in `driver-netstack/src/main.rs:1914` via `resolve_host_ipv4`: DoT RFC 7858 port 853 + UDP/53 + 32-entry LRU cache (`dhcp_dns.rs`). | Blocked in `.aep` (`ADM_SANDBOX_SENTINEL` denied at `domain.rs:1607`). `AbantoNetSockets::dns_resolve` must bind `DnsResolve` only when scheduled domain holds valid `sock_cap`. |
| **TCP Socket Creation** | `NetSocketOp::Open = 1` (`NetProto::Tcp = 2`, `sys_net_socket_open = 18`) | Allocates slot `0..31` (`NET_MAX_SOCKETS = 32`) in `driver-netstack/src/main.rs:1665`. | Shared 32-socket global table; needs per-domain `owner_domain_id` isolation so one tab cannot `Close`/`Recv` another's `conduit_slot`. |
| **Connection Lifecycle** | `Connect (2)` -> `Send (21)` / `Recv (22)` / `Poll (23)` -> `Close (24)` | 3-way SYN/SYN-ACK + TFO + BBR (`main.rs:1692-1912`); `Close` sends `FIN|ACK` and calls `zero_socket_secrets`. | Synchronous spin burst (`spin < 32/48`) + `ADM_NET_DATA_MAX = 16 KiB` per call; high-throughput needs `GrantCreate` + `DoorbellRing` (`NET_REQ_FLAG_ZERO_COPY_GRANT`). |
| **TLS Transport & X.509** | `NetSocketOp::TlsHandshake = 3` (`sys_net_tls_handshake = 20`) | `netstack.adm` runs TLS 1.3 (`X25519+ML-KEM-768`, `ChaCha20-Poly1305`) in `main.rs:734-762,1780`. **CRITICAL GAP:** `main.rs:735-755` hashes `Certificate`/`CertificateVerify` into the transcript **without verifying X.509 chain signatures or root CAs**. | Browser MUST NOT trust `netstack.adm` `tls_established` alone for HTTPS sites; either `abanto-net` terminates TLS over raw TCP (`NetProto::Tcp`) with X.509 verification + trust store, OR `netstack.adm` exposes raw certificate DER for mandatory Ring-3 chain validation. |
| **Permissions & `ADM_SANDBOX_SENTINEL`** | `CapabilityKind::NetSocketEndpoint (15)`, `READ \| WRITE \| NET_SOCKET` | `domain.rs:1607` explicitly returns `PermissionDenied` when `cur_idx == ADM_SANDBOX_SENTINEL`; `ZeroTrustFirewall` checks ops/ports in `netstack.adm`. | **Do NOT bypass `ADM_SANDBOX_SENTINEL`.** `.aep` browsers MUST run as a scheduled `DOMAINS[idx]` process (`AEP_FLAG_PERSISTENT_DOMAIN`) OR call `netstack.adm` via an `IpcEndpoint` + `GrantCreate` proxy domain. |

---

## 4. Safe Ring-3 `ipc_cap` and `input_cap` Specifications

### 4.1 `ipc_cap` (`CapabilityKind::IpcEndpoint = 5`)
- **Capability Validation:** `validate_cap(dom, handle, IpcEndpoint, IPC_SEND)` on `IpcSend (5)` and `IPC_RECV` on `IpcRecv (6)` (`domain.rs:1099-1142`). Handle = `0` or forged `kernel_seal` returns `InvalidCapability` and increments AI-Shield fault counters.
- **Process Ownership & Isolation Blocker:** Kernel V8.1 `IPC_MAILBOX` (`domain.rs:1109`) is a **single global 256-byte message ring** without peer endpoint addressing or `domain_id` scoping. For multi-tab / multi-process browser architecture (Shell <-> Renderer <-> Network), ABI `v8.3` requires **per-channel `EndpointPair(dom_a, dom_b)` mailboxes** plus zero-copy `GrantCreate`/`GrantMap`/`DoorbellRing` (`27..31`) validated by `grant_validate_owner(va, dom.id)`.
- **Buffer Bounds & Invalid Requests:** Canonical user-space pointer check (`ptr < 0x0000_8000_0000_0000`), non-zero mapped translation check via `read_user_slice`/`write_user_bytes`, `len == 0` or `len > 256` rejected (`InvalidPointer` / `InvalidArgument`) for inline IPC, page-aligned `<= MAX_GRANT_BYTES` for grants.
- **Revocation & Cleanup:** `ExitDomain` and `Quarantined` revoke all owned/mapped grants (`grant_revoke_all_for_domain`), flush queued channel messages owned by `dom.id`, and notify peers with `ConnectionClosed` / `EPIPE`.

### 4.2 `input_cap` (`CapabilityKind::InputEventRing = 8`)
- **Critical SPSC Shared-Ring Conflict Found in Kernel V8.1:** `AsutraInputRing` (`abanto-abi/src/input_ring.rs:78-94`) is a single 4 KiB page containing **shared mutable `head: InputCursorSlot` and `tail: InputCursorSlot`**. In V8.1, `asutra-gui` is the sole consumer updating `head`. If an `.aep` browser maps that page writable and writes `head`, it can race with `asutra-gui` and steal/corrupt OS input; if mapped read-only, writing `head` causes a `#PF` quarantine (`idt.rs:295`).
- **Safe v8.3 Input Delivery Model:**
  1. Map `AsutraInputRing` read-only (`FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE`, NO `FLAG_WRITABLE`) or allocate a **per-window `AsutraInputRing`** filled only for the currently focused browser window by `asutra-gui` / compositor.
  2. Mint `input_cap` strictly with `CapabilityRights::INPUT_READ` (`1 << 11`) — **NEVER `CapabilityRights::WRITE`** (`domain.rs:1055` requires `WRITE` for `InjectKeyEvent`, blocking keystroke injection from browsers).
  3. Event validation on read: verify `ring.magic == AsutraInputRing::INPUT_MAGIC` (`0x474E_5249_5453_5541`), `capacity == 128`, `tail.wrapping_sub(local_head) <= capacity`, bounded slot index `local_head & 127`, reject unknown `InputEventKind` (`> 5`) or invalid ASCII outside printable/control whitelist (`domain.rs:1065`).
  4. Revocation on focus loss / minimize / `app_close`: unmap or pause ring delivery and zero pending private cursor state.
