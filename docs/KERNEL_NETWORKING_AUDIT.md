# ABANTO Kernel V8.1 Network ABI Audit & v8.3 Requirements

**Status**: Kernel repository `/tmp/abanto-kernel-v8.1/abanto-kernel-v8.0` verified **strictly read-only** (`git status --short` clean).  
**Rule**: No Kernel syscalls were invented and no Kernel sandbox controls (`ADM_SANDBOX_SENTINEL` / capability validation) were bypassed.

---

## 1. Real Networking Functions Found in Kernel V8.1 (`abanto-abi`)

Verified directly inside `crates/abanto-abi/src/syscall.rs`, `crates/abanto-abi/src/net_socket.rs`, `crates/abanto-abi/src/capability.rs`, and `crates/driver-netstack/src/`:

| Layer | Symbol / Syscall | Number / Value | Kernel Implementation Status |
| --- | --- | --- | --- |
| Syscalls | `sys_net_kick` (`NetKick`) | `10` | Dispatches TX kick to `netstack.adm` ring (`CapabilityKind::NetDeviceRing`). |
| Syscalls | `sys_net_socket_open` (`NetSocketOpen`) | `18` | Opens a conduit slot in `netstack.adm` (`NetProto::{Udp, Tcp, Tls13, Http1, Http2, Http3Quic, DoH}`). |
| Syscalls | `sys_net_connect` (`NetConnect`) | `19` | Connects socket slot to peer IP / host & port. |
| Syscalls | `sys_net_tls_handshake` (`NetTlsHandshake`) | `20` | Invokes `netstack.adm` `pqc_tls13.rs` handshake (**note Blocker 3 below**). |
| Syscalls | `sys_net_send` (`NetSend`) | `21` | Transmits bytes through `NetSocketRequest::data_ptr` / zero-copy grant. |
| Syscalls | `sys_net_recv` (`NetRecv`) | `22` | Receives bytes into caller's `NetSocketRequest::data_ptr` (`data_cap`). |
| Syscalls | `sys_net_poll` (`NetPoll`) | `23` | Polls socket readiness or executes `NetSocketOp::DnsResolve` (verified in `app-chrome/src/net.rs:604-614`). |
| Syscalls | `sys_net_close` (`NetClose`) | `24` | Closes socket slot (`conduit_slot`). |
| Capability | `CapabilityKind::NetSocketEndpoint` | `15` | Requires `CapabilityRights::READ | WRITE | NET_SOCKET` (`domain.rs:1600-1695`). |
| Driver | `netstack.adm` (`ADM_ID_NETSTACK = 212`) | Hot ADM | Implements DHCPv4, ARP/NDP, ICMPv4, UDP/53 + DoT/853 `DnsResolver`, TCP + TFO + BBR (`tcp_bbr.rs`), X25519 + ML-KEM-768 + ChaCha20-Poly1305 TLS 1.3 (`pqc_tls13.rs`). |

### HAL Mapping Added in `abanto-kernel-hal`
- `AbantoNetSockets` (`crates/abanto-kernel-hal/src/kernel_v8_1_adapter.rs`) now:
  1. Verifies `CapabilityToken::is_valid()` AND `rights.contains(READ | WRITE | NET_SOCKET)` before every syscall, returning `HalError::CapabilityDenied` if absent.
  2. Maps `NetDevice::dns_resolve()` to `NetSocketOp::DnsResolve` + `sys_net_poll()`, reading `req.peer_ip.as_v4()`.
  3. Maps `AbantoNetSockets::tcp_poll()` to `NetSocketOp::Poll` + `sys_net_poll()`.
  4. Maps `AbantoNetSockets::tls_handshake_unverified_offload()` to `NetSocketOp::TlsHandshake` + `sys_net_tls_handshake()`, clearly marked as **NOT** providing X.509 certificate verification.

---

## 2. Exact Blockers Requiring ABANTO Kernel v8.3

1. **`AppContext` passed to `.aep` apps omits `net_sock_cap`**  
   - In `abanto-abi/src/module_lifecycle.rs:1138` and `abanto-kernel/src/loader/adm_mgr.rs:1523-1672`, `.aep` processes receive only `user_heap_vaddr`, `gpu_ring_cap`, `afs_file_cap`, and `console_cap`.  
   - `DomainCapabilityProfile::NET_SOCKET_CLIENT` (`handoff.rs:48-55`, `domain.rs:738`) is currently only minted into `BootHandoffBlock` for `ProcessRole::KernelOs` and `ProcessRole::AsutraGui`.  
   - *Required Kernel v8.3 fix*: Append `net_sock_cap` inside `AppContextV2Tail` (`docs/KERNEL_CAPABILITY_INTEGRATION_RFC.md`) with attenuated `READ | WRITE | NET_SOCKET` rights.

2. **`ADM_SANDBOX_SENTINEL` blocks `.aep` processes from calling `NetSocket*` syscalls**  
   - In `abanto-kernel/src/proc/domain.rs:1607`, if `cur_idx == ADM_SANDBOX_SENTINEL`, network syscalls immediately return `SyscallError::PermissionDenied`.  
   - *Required Kernel v8.3 fix*: Assign persistent scheduled domain IDs (`AEP_FLAG_PERSISTENT_DOMAIN` in `DOMAINS[idx]`) for permissioned Ring-3 `.aep` browsers so capability attenuation and origin isolation work without disabling sandbox isolation.

3. **`driver-netstack` does NOT verify X.509 certificate chains**  
   - Inspection of `crates/driver-netstack/src/main.rs` (`handle_tls13_inbound`, lines `735-762` & `792+`) shows `Certificate` and `CertificateVerify` handshake messages are hashed into the TLS 1.3 transcript, **but X.509 ASN.1 DER certificates are NOT parsed, RSA/ECDSA signatures are NOT verified, hostnames (SAN/CN) are NOT checked, validity timestamps are NOT checked, and trusted root CA anchors are NOT validated**. Peer certificates are also not exported to Ring-3.  
   - *AWE Security Guarantee*: AWE **never** trusts unverified kernel TLS offload for HTTPS browsing. Instead, `abanto-net` runs full `#![no_std]` TLS 1.3 (`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305`) AND complete X.509 ASN.1 DER chain verification (RSA PKCS#1 v1.5, RSA-PSS, ECDSA P-256 / P-384, SAN/CN hostname match, `Validity` timestamp check, `BasicConstraints`, bundled Mozilla/Debian trusted root CA anchors) purely in Ring-3 over raw TCP (`NetProto::Tcp` via `NetDevice`). Kernel v8.3 only needs to grant raw TCP/UDP transport sockets (`NetDevice`) + Ring-3 CSPRNG entropy (`sys_getrandom`) + UTC wall clock.

4. **QEMU Live-Browsing Execution on Kernel V8.1 Host Image**  
   - Neither `qemu-system-x86_64` nor booted Kernel V8.1 disk images (`abanto.img` / `nvme.img`) exist in this container, and Kernel V8.1 lacks `net_sock_cap` for `.aep` apps.  
   - Therefore, live Ring-3 QEMU internet browsing is honestly reported as **`BLOCKED` (waiting for Kernel v8.3 + QEMU image)** while:
     - `abanto-browser-app` (`x86_64-unknown-none` + AEP8 W^X + zero external malloc) builds and passes static verification, AND
     - All real-world internet browsing protocols (UDP DNS, TCP, TLS 1.3, X.509 root CA validation, HTTP/1.1, redirects, HTML/CSS/PNG/JS/Layout/Render) execute and pass end-to-end against **real servers and live internet websites** using an OS `NetDevice` implementation in `/tests/live_browser_runner/`.
