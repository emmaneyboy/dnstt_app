# Android troubleshooting

## The DNSTT client does not start

Confirm that the APK contains `libdnstt-client.so` for the device ABI. The
GitHub Actions build currently publishes an ARM64 APK. Check the in-app activity
log for DNSTT process startup output and confirm the domain, numeric UDP resolver
and server public key with the provider.

## SSH authentication or host-key failure

The supplied SSH username/password must be accepted by the provider's SSH
endpoint carried by DNSTT. Compare the configured SHA-256 fingerprint with the
provider's independently published OpenSSH host-key fingerprint. A mismatch is
rejected.

## VPN consent or service startup fails

The full-device VPN requires Android 13 or later and an IPv4/IPv6 resolver
address literal with a port. These restrictions allow the VPN to exclude the
DNSTT resolver route and avoid a transport loop. Check the in-app activity log
for native packet-engine startup errors. The APK must contain both
`libdnstt-client.so` and `libtun2socks.so` for its ABI.

## Some application traffic does not work

TCP is proxied through SOCKS and SSH. UDP is supported only for DNS requests to
port 53 and is converted to DNS-over-TCP; other UDP datagrams are intentionally
rejected. Applications that require non-DNS UDP or unsupported IP protocols
will not work through this VPN.
