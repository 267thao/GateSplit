# GateSplit

GateSplit is a Rust Windows VPN client with executable-name routing. It uses
WinDivert to capture outgoing packets and sends selected IPv4 TCP and UDP
traffic through its in-process OpenVPN transport. It does not need Wintun or
a separate VPN or proxy program.

Windows 10 Home and Windows 11 x64 are the compatibility targets. See the
[verification record](stages/03_verify/output/verification.md) for what has
actually been tested. Do not rely on this preview for privacy protection.

## Run

1. Put `WinDivert.dll` and the signed `WinDivert64.sys` from the official
   [WinDivert 2.2.2 x64 distribution](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
   beside `gatesplit.exe`. Keep WinDivert's license with those files. Driver
   activation requires administrator access.
2. Select **Browse profile** and choose a trusted TCP relay profile. VPN Gate's
   downloadable profiles supply the endpoint and certificates.
3. Choose **Allowlist** to tunnel listed processes, or **Bypass list** to keep
   listed processes on the direct interface. Type `chrome.exe` and press Enter,
   or use **Add executable**. Both controls store the case-insensitive filename
   alone, so all copies with that basename match the rule.
4. Select **Connect**, then start fresh connections in your applications. Use
   **Disconnect** to stop packet interception and close the relay session.

GateSplit supports TCP relay profiles, IPv4, TLS certificate verification,
AES-GCM, and explicitly configured AES-CBC with HMAC. Profiles requiring
UDP, compression, shared control-channel keys, or scripts are unsupported.
Rules apply to the current Windows user. Delegated DNS and helper processes
can have their own routes. GateSplit drops captured TCP or UDP packets if
it cannot identify their owner, and does not tunnel IPv6 or other protocols.
Loopback traffic is not intercepted. This is not a system-wide kill switch.

## Build and verify

```powershell
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

See the [verification record](stages/03_verify/output/verification.md) for
live and elevated checks. The [ICM workspace](AGENTS.md) routes development
tasks. GateSplit source uses the [MIT License](LICENSE).

The x64 preview bundles WinDivert 2.2.2 under LGPLv3. Its upstream notices
and license are in `WinDivert-README.txt` and `WinDivert-LICENSE.txt`; the
unmodified upstream source and build files are in `WinDivert-2.2.2-source.zip`.
GateSplit loads the DLL dynamically from the application directory, where it
can be replaced with a compatible modified build.
