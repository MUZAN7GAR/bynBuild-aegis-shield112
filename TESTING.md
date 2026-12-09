# Validation checklist (record real results; none executed yet)
| # | Test | Result |
|---|---|---|
| 1 | Start external VPN; Companion mode shows "External VPN" and does not disconnect it | |
| 2 | Stop external VPN; red alert + notification | |
| 3 | WireGuard mode: tunnel up, exit IP changes | |
| 4 | Firewall: block an app on Wi-Fi only, verify Wi-Fi blocked / mobile works | |
| 5 | IPv4 and IPv6 (test-ipv6.com) with each mode | |
| 6 | DNS leak check + dnsleaktest.com in WireGuard and DNS Shield modes | |
| 7 | Kill switch: drop WireGuard server, traffic stops | |
| 8 | Wi-Fi off -> mobile: rules re-applied | |
| 9 | Reboot: monitoring re-armed; Always-on VPN restarts engine | |
| 10 | Stop Shizuku: app keeps working, status updates | |
| 11 | Memory/battery over 24h (adb dumpsys meminfo / batterystats) | |
| 12 | Kill service while Firewall active: confirm no unprotected window on blocked apps (Always-on + Lockdown) | |
