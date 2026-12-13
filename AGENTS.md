# MyPublicWiFi Rust — Project Architecture & Invariants

## Scope & Ports
Non-root Android Wi-Fi sharing & packet tunneling app (`Kotlin Jetpack Compose` + `Rust JNI` core `libmypublicwifi_core.so`):
- `:9050` (`host.rs` / `client.rs`): Custom TCP tunnel (`CMD_TCP_CONNECT`) + TCP-framed UDP fallback (`CMD_UDP_OVER_TCP` with bidirectional `PING`/`PONG`).
- `:9051`: Endpoint-Independent Mapping (Full-Cone) UDP fast-path for WhatsApp/Telegram VoIP (`STUN/RTP`) and Google `QUIC` (`UDP:443`).
- `:8282`: Dual HTTP (`CONNECT`, Plain HTTP, `/pac`) + SOCKS5 proxy for laptops/desktops (`Connect-Laptop-Antigravity.ps1`).

## Non-Negotiable Technical Invariants
1. **MTU & Buffer Sizing**: Keep `ClientVpnService` and `ClientConfig::mtu` at `1500` (with RFC-791 fragmentation fallback in `ip_packet.rs`), UDP buffers at `65536` (`1 MB` OS sockbuf), and `smoltcp` TCP buffers at `262_144` (`256 KB`) with `while` drain loops so large Gemini/Google QUIC downloads never silently drop.
2. **Half-Close Safety**: Keep `relay_bidirectional_tcp` in `rust-core/src/host.rs` independent between upload and download halves (never `try_join!`).
3. **Live Network Handles**: Keep `LiveUpstreamNet` (`host.rs`) and `LiveClientNet` (`client.rs`) dynamically updatable via JNI (`nativeUpdateUpstreamNetwork`, `nativeUpdateClientNetwork`) from `ConnectivityManager.NetworkCallback` and 10s watchdogs.
4. **Anti-Sleep & Android Contracts**: Preserve `PARTIAL_WAKE_LOCK`, `WIFI_MODE_FULL_LOW_LATENCY`, `MulticastLock` (`CHANGE_WIFI_MULTICAST_STATE`), `.removeCapability(NET_CAPABILITY_INTERNET)` on Client `NetworkRequest`, `DIRECT-MW-*` normalization (`HostPrefs.kt`), and `startForeground()` before `stopSelf()` in all foreground service `ACTION_STOP_*` branches.
5. **Host Socket Binding Isolation**: NEVER call `ConnectivityManager.bindProcessToNetwork(upstreamWifi)` in `HostForegroundService` — it tags LAN server sockets (`:9050/:9051/:8282`) with `fwmark=wlan0` and blackholes all replies to `p2p-wlan0-0`/`ap0` clients. Explicitly keep the Host process unbound (`cm.bindProcessToNetwork(null)`), bind outbound sockets per-socket via `android_setsocknetwork`, and exclude `TRANSPORT_VPN` plus `p2p/ap/swlan/softap/sap/wlan1` interfaces when detecting upstream networks.

## Verification
- Every Rust change must keep all 4 automated tests passing (`cargo test` in `rust-core`): DNS/CNAME & MTU-1500 fragmentation, Full-Cone VoIP + 1450B QUIC + Voucher DNS, 128KB parallel `smoltcp` TCP, and `:8282` Plain HTTP/PAC/SOCKS5 IPv6 fallback.
- Release builds must compile `arm64-v8a` & `armeabi-v7a` via `cargo ndk --platform 24` and pass `gradle assembleDebug` cleanly via `.github/workflows/build-apk.yml`.
