# MultiDnstt Android

MultiDnstt is an Android-only .NET MAUI client for independent DNSTT-over-UDP
transports and SSH sessions. Each configured clone owns one DNSTT process, one
SSH authentication and one local SOCKS5 endpoint. The central SOCKS5 listener
balances TCP connections across healthy clones.

## VPN data plane

On Android 13 and later, the app requests Android VPN consent, starts a foreground
`VpnService`, establishes an IPv4/IPv6 TUN interface, and passes its duplicated
file descriptor to the pinned MIT-licensed `tun2socks` engine. TCP traffic is
proxied through the local SOCKS5 balancer and SSH clones. UDP is restricted to
DNS (destination port 53): a bounded SOCKS5 UDP ASSOCIATE endpoint forwards DNS
datagrams through the existing DNS-over-TCP relay and SSH path. Other UDP,
fragmented SOCKS UDP datagrams, and unsupported IP traffic are not forwarded.

The configured DNSTT resolver must be an IPv4/IPv6 address literal plus port.
Android 13's VPN route exclusion API is used to bypass the VPN for exactly that
resolver IP, preventing the DNSTT transport from routing back into its own TUN.
Hostname resolvers and Android versions older than API 33 are rejected rather
than starting an unsafe or looping tunnel. The SSH password/profile is handed
to the explicit in-process service via memory, not placed in an Android intent.
The app reports connected only after the VPN TUN and native packet engine start.

## Build and verification

Native builds and tests run in GitHub Actions only. The `Android APK` workflow
tests DNSTT and the TUN-to-SOCKS adapter, cross-compiles DNSTT executables and
the native packet engine for ARM64, ARMv7, and x86_64 using an Android NDK
configuration that provides 16 KiB ELF page alignment for Android 16
compatibility. It packages them into the MAUI APK and uploads the APK and
native binaries.

To run it, push a change to `main`/`master` or manually dispatch **Android APK**
from the Actions tab. The project is Android-only.

## Configuration

Enter the DNSTT domain, UDP DNS resolver IP literal and port (for example
`8.8.8.8:53`), DNS-over-TCP upstream IP, 64-digit public key, SSH username and
password, and the SSH server's OpenSSH SHA-256 host-key fingerprint. The
fingerprint is required; the client rejects a key that does not match. Choose
1–64 independent clones (default 8). Passwords are kept in Android
`SecureStorage`; other settings use Android app preferences.

The configured resolver is used only by the DNSTT UDP transport and is excluded
from the VPN route. Device DNS requests are sent as DNS-over-TCP through the
configured upstream IP and the existing SOCKS/SSH chain. Applications' TCP
connections use the same local SOCKS balancer.

## Repository

* `src/MultiDnstt.App/` — Android-only .NET MAUI UI, VPN service, and tunnel.
* `src/dnstt/` — DNSTT Go source.
* `src/tun2socks-android/` — small native bridge to the pinned tun2socks engine.
* `native/android/` — CI-generated Android native libraries, not checked in.
* `.github/workflows/android.yml` — tests, native builds, APK package and upload.

## Third-party components

* DNSTT client source: [bamsoftware/dnstt](https://www.laptop.org/dnstt/).
* SSH implementation: [`Tmds.Ssh`](https://github.com/tmds/Tmds.Ssh), NuGet 0.26.0.
* Packet engine: [`xjasonlyu/tun2socks`](https://github.com/xjasonlyu/tun2socks),
  pinned to commit `d63b0471c647` (MIT license; notice is packaged in the app).
