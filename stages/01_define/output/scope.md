---
status: development
---

# First release scope

- Connect using a local relay profile or a VPN Gate directory entry.
- Use the in-process OpenVPN client over TCP or UDP and the signed WinDivert driver.
- Accept executable basenames through typing or browsing.
- Offer an allowlist and a bypass list for Windows process routing.
- Offer a portable ZIP with movable settings and saved relays. On full exit,
  request cleanup of the bundled driver only when GateSplit started it and it appears idle.
- Target Windows 10 Home and Windows 11 on x64. Windows 10 Home remains unverified.

See the [verification record](../../03_verify/output/verification.md) for the
current position on relay compatibility and route validation.
