# AEGIS SHIELD

Privacy-focused Android VPN firewall. Flutter UI, native Kotlin engine. Build: push to GitHub -> Actions -> artifact `aegis-shield-apk`.

## What it really does
| Layer | Behavior |
|---|---|
| Companion mode | Detects external VPNs via `ConnectivityManager`/`NetworkCapabilities` (PendingIntent callback, survives process death and reboot). Alerts if the VPN drops, shows DNS/Private-DNS info. Never creates a second VPN and never touches another VPN app. **It does not filter another VPN's packets.** |
| Firewall mode | Own `VpnService`. Apps whose internet is denied (per app, per Wi-Fi/mobile) are routed into a black hole TUN; others are untouched. Blocklist or allowlist policy. Rebuilt on network change. |
| DNS Shield mode | Own `VpnService` routing only the DNS address into the app. Local resolver: blocklist/custom lists, upstream DoH or DoT with certificate + hostname verification. Fail-closed (SERVFAIL, no plaintext fallback). IPv4 + IPv6. UDP DNS only. |
| WireGuard mode | `wireguard-android` GoBackend. Config stored AES-GCM encrypted with an Android Keystore key. Kill switch: best-effort black-hole service if the tunnel drops; system Always-on + Lockdown is the strong option (button opens Android VPN settings). |
| Shizuku | Detects service, privilege level (ADB/root), requests permission, reacts to binder death/reconnect. App works fully without it. No privileged commands are executed in v1. |
| Leak check | User-triggered. Compares DNS servers vs. underlying networks, checks IPv6 reachability vs. VPN routes, reads public IPs from ipify.org. Reports "no indicators", never "safe". |

## Limits (Android / design)
- Only one VPN can be active: Firewall, DNS Shield and WireGuard run one at a time; starting one replaces an external VPN (user confirmation + system dialog).
- Firewall mode cannot be combined with DNS filtering in a single tunnel (would need a userspace packet forwarder; not included).
- Not implemented: Compatible VPN Chain mode (no documented provider API), config export, DNS-over-TCP interception.
- No HTTPS interception, no CA install. Cannot defend against a compromised device, malicious VPN servers, or traffic correlation.
- Blocklist integrity: HTTPS only + format/size validation + SHA-256 recorded; there is no signed list.

## Threat model (short)
Protects against: local-network DNS snooping/tampering (DoH/DoT), known ad/tracker domains, unwanted app connections, unnoticed VPN drops. Does not protect against: malware with root, OS-level compromise, server-side logging by your VPN/DNS provider, fingerprinting.

## Privacy & permissions
INTERNET (DoH/DoT, list update), ACCESS_NETWORK_STATE (monitoring), POST_NOTIFICATIONS (VPN-drop alert), RECEIVE_BOOT_COMPLETED (re-arm monitoring), Shizuku API permission. App list uses a launcher `<queries>` filter (no QUERY_ALL_PACKAGES). No analytics, no telemetry, `allowBackup=false`. Logs stay local (optional, capped at 500).

## Shizuku
Install Shizuku, start it (wireless debugging or root), open AEGIS -> Shield tab -> "Request permission".

## Build
Workflow generates the Android platform (`flutter create`), copies `native/*.kt` + manifest, sets minSdk 26, adds WireGuard/Shizuku dependencies, builds split-ABI release APKs.

## Testing
See `TESTING.md`: the 12 required scenarios as a manual checklist. **None were executed by the author**; results must be recorded on a real device.
