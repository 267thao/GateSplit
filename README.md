# GateSplit

GateSplit is a Rust Windows VPN client with executable-name routing. It
implements the relay protocol in process, uses Wintun for the virtual adapter,
and uses Windows Filtering Platform to steer outbound connections.

The Wintun tunnel passed live IPv4 egress testing with an explicitly bound
socket. Automatic routing failed in both modes on the Windows 11 24H2 test
guest: Windows blocked the connections intended for the tunnel rather than
steering them. Do not rely on this preview for per-process VPN protection.

## Run

1. On Windows 11 24H2 or newer, put the official [Wintun](https://www.wintun.net/)
   DLL for your architecture beside `gatesplit.exe`. Keep the license supplied
   with the DLL. GateSplit creates the adapter on connect. Windows may prompt
   for administrator access.
2. Select **Browse profile** and choose a trusted TCP relay profile. VPN Gate's
   downloadable profiles supply the endpoint and certificates.
3. Choose **Allowlist** to tunnel listed processes, or **Bypass list** to keep
   listed processes on the direct interface. Type `chrome.exe` and press Enter,
   or use **Add executable**. Both controls store the case-insensitive filename
   alone, so all copies with that basename match the rule.
4. Select **Connect**, then start fresh connections in your applications. Use
   **Disconnect** to remove the routing policies and close the adapter.

GateSplit supports TCP relay profiles, IPv4, TLS certificate verification,
AES-GCM, and explicitly configured AES-CBC with HMAC. Profiles requiring
UDP, compression, shared control-channel keys, or scripts are unsupported.
The routing policies scope to the current Windows user. Delegated DNS and
helper processes can have their own routes. GateSplit blocks IPv6 traffic for
processes assigned to its IPv4-only tunnel while a routing session is active.

## Build and verify

```powershell
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

See the [verification record](stages/03_verify/output/verification.md) for
live and elevated checks. The [ICM workspace](AGENTS.md) routes development
tasks. GateSplit source uses the [MIT License](LICENSE).
