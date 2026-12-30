---
status: windivert-windows-11-live-egress-passed-windows-10-home-unverified
---

# Windows verification

## Portable driver and storage checks on 2026-12-31

On Windows 11 Pro build 26200, the x64 release connected to a saved relay.
Hiding the window and disconnecting left WinDivert running. Full Exit while
connected and Exit after Disconnect both removed the newly started service
and allowed deletion of the test driver file. With a pre-existing service
or a separate process holding a WinDivert socket handle, Exit left the
driver running. The harness stopped the idle test driver between cases.

A clean launch created Data/settings.txt. After moving the folder, the
selected local relay reconnected, the original LocalAppData settings were
unchanged and the entire test folder could be deleted after Exit.
The default suite passed 25 tests with 18 ignored. Clippy passed with warnings
denied. Windows 10 Home remains unverified.

## DNS and full-page checks on 2026-12-31

- The earlier elevated test environment had SeDebugPrivilege enabled. With it
  disabled, opening Dnscache with SYNCHRONIZE returned access denied. Limited
  query access and token reads succeeded. With the old executable connected,
  Windows failed to resolve www.w3.org, www.freebsd.org and www.cern.ch.
- With the same privilege disabled and the same saved TCP relay, all three
  names resolved after the process lookup fix in 22 to 532 ms. No DNS server
  setting or driver changed.
- With Chrome listed and Firefox unlisted, Firefox retained its baseline
  public IPv4 address. Firefox completed navigation to W3C, Python, Wikipedia
  and GitHub in 0.34 to 1.1 seconds. Fresh Chrome processes returned page DOMs
  for the same sites in 7.2 to 17.1 seconds including startup. All tests were
  on this PC. The second PC remains unverified.
- 24 default tests passed, 18 were ignored, and Clippy passed with warnings
  denied. The new test checks user identity and liveness without wait access.

## Browser routing check on 2026-12-29

- Ran the local release executable with a saved TCP relay and Chrome on
  the allowlist. Firefox used the existing session and Chrome used a fresh
  headless profile. Each browser completed four rounds of five HTTPS fetches.
  Firefox kept the baseline public IPv4 address in every round. Chrome
  returned a different public address in every round.
- Firefox requests took 3 to 345 ms. Chrome requests took 129 to 4439 ms.
  These checks measured fetch completion, not page rendering. The original
  indefinite loading was not consistently reproducible before the patch.
- The default suite passed 23 tests and skipped 18. Clippy passed with
  warnings denied. Regression tests cover missing initial TCP ownership and
  continued direct forwarding after packet errors or tunnel worker exit.

## VPN Gate relay directory

- The parser tests passed for directory metadata, an oversized or truncated
  response, and selecting a profile without decoding preceding relay rows.
- The Windows desktop control test verified that startup leaves the
  directory idle and that the first opening of **Browse relays** fetches the
  list. The test checked the columns, filtered by country, and retained the
  country after a manual refresh. The browser opened in an owned window
  without resizing the main window, and closing and reopening retained the
  loaded country filter.
- The Windows test exported a relay from the live VPN Gate list without
  creating a session, selected it at the top of the dropdown, and retained
  an existing `.OVPN` file in the list. It also checked the displayed session
  count and verified that deletion removes the saved profile while protecting
  a profile stored outside the local relay folder.
- Parser coverage includes VPN Gate country codes, session counts, and uptime
  reported in milliseconds.
- The cache test saved a relay profile, reloaded and parsed it directly
  from disk, then replaced it with a profile imported from a local file
  and confirmed that only one cache file remained.
- The process profile tests cover the four defaults, migration from an
  existing process list, and saving and restoring the selected profile.
- The live directory test established a TCP tunnel using a profile read on
  demand. Other attempts received relay authentication rejections.
- These checks exercised the directory, desktop controls, and relay handshake.
  The WinDivert egress results below were collected before this change.

```powershell
cargo test --locked filters_and_refreshes_the_live_relay_list -- --ignored
cargo test --locked opens_a_tunnel_from_the_live_directory -- --ignored
```

## UDP relay transport

- The loopback protocol test discarded the initial UDP reset, reordered TLS
  control messages, and reordered and duplicated encrypted data packets.
  GateSplit retried the reset and delivered both distinct data packets.
- Two live VPN Gate UDP relays selected by directory IP returned encrypted
  DNS responses. Other attempts timed out or received authentication
  rejections.
- The Thai UDP relay at `27.130.205.31` did not answer ICMP in the live check.
  The active OpenVPN control-channel probe measured 226 ms, and the same
  session returned an encrypted DNS response.
- The bundled WinDivert helper compiled the production filter with an IPv4
  UDP relay socket exclusion.
- A route-scoped WinDivert check sent DNS probes from two executable names
  through the Thai UDP relay at `27.130.205.31`. It verified tunneled and direct
  egress in both process rule modes and verified direct egress after cleanup.
- The old client lost authenticated traffic from that relay during an idle
  test. The relay advertised a 3-second keepalive and a 10-second timeout.
  With the client using those values, the same relay returned a DNS reply
  and stayed connected through a 115-second idle test.

Set `GATESPLIT_TEST_UDP_RELAY_IP` to the address of a currently listed UDP
relay before running the live check. Set `GATESPLIT_TEST_SOAK_SECONDS` to
keep polling the established session after the DNS response.

```powershell
cargo test --locked exchanges_dns_through_a_live_udp_directory_relay -- --ignored
```

## WinDivert production backend

- The x64 kernel driver from the official WinDivert 2.2.2 release has a
  valid Authenticode signature on the build host. That does not verify driver
  loading or routing on every target edition.
- The elevated UDP fixture tests both rule modes using a listed executable
  and a lookalike basename. Its direct reply comes from the lab network and
  its tunneled reply is simulated. It passed all four cases on Windows 11
  build 26100.1742.
- Live HTTPS passed in both modes on the same guest. Selected executables
  reported a different public IPv4 address through VPN Gate, and unselected
  executables matched the direct baseline.
- Windows 10 Home driver loading and routing remain unverified. The lab has
  no Windows 10 Home guest, and the workspace drive lacks room for another
  Windows installation.
- The live UDP and QUIC probes returned public IPv4 addresses with no tunnel
  on the build host, including when launched using the renamed probe
  executables. Neither probe has been verified through the relay: the
  isolated Windows 11 guest rejected its provisioned login after a reboot.

On an isolated, elevated test host, place the x64 WinDivert DLL and driver
beside the test executable or set `GATESPLIT_TEST_WINDIVERT_DIR` to their
directory. Set `GATESPLIT_DIVERT_UDP_TARGET` to an IPv4 UDP lab endpoint that
responds to `probe!` with `direct`, and set `GATESPLIT_TEST_PROFILE` to a
trusted TCP relay profile for the live tests. The live UDP test uses the
Windows `nslookup.exe` client and an OpenDNS IPv4 source address query. The
QUIC test requires `GATESPLIT_TEST_HTTP3_CURL` to point to a test-only curl
build with HTTP/3 and native certificate support. It requests HTTP/3 only
so falling back to TCP cannot pass the test. Neither client is needed to
run GateSplit.

```powershell
cargo test --locked divert_routes_selected_and_unselected_ipv4 -- --ignored
cargo test --locked verifies_live_egress_in_both_modes -- --ignored
cargo test --locked verifies_live_udp_egress_in_both_modes -- --ignored
cargo test --locked verifies_live_quic_egress_in_both_modes -- --ignored
```

For an x64 lab VM without Rust, put `GateSplit-routing-checks.exe` next to
the WinDivert files from the preview. From an elevated PowerShell in that
directory, set `GATESPLIT_TEST_PROFILE` to the path to your relay profile.
Set `GATESPLIT_TEST_HTTP3_CURL` for the optional QUIC test.

```powershell
.\GateSplit-routing-checks.exe --ignored --exact vpn::tests::verifies_live_egress_in_both_modes
.\GateSplit-routing-checks.exe --ignored --exact vpn::tests::verifies_live_udp_egress_in_both_modes
.\GateSplit-routing-checks.exe --ignored --exact vpn::tests::verifies_live_quic_egress_in_both_modes
```

## Historical Wintun and WFP observations

- The official Wintun 0.14.1 x64 DLL had a valid Authenticode signature.
- A Windows 11 host sent an IPv4 UDP datagram through Wintun and received an
  injected reply on the original socket. The Windows 11 24H2 guest passed the
  same adapter check.
- GateSplit authenticated to a live VPN Gate TCP relay and exchanged an
  encrypted DNS request and response. An HTTPS request explicitly bound to
  the Wintun tunnel then reported a different public IPv4 address from the
  direct connection.
- Windows Filtering Platform matched a complete executable basename and
  left a similarly named process alone. Closing the dynamic filter session
  restored connectivity. The policy that automatically picks the outgoing
  interface requires the newer Windows routing API.
- On Windows 11 24H2 build 26100.1742, an explicitly bound TCP control reached
  Wintun, but neither automatic mode sent its intended TCP traffic to the
  adapter. The traffic guards rejected the attempted direct connections from
  the listed executable in allowlist mode and from the unlisted executable in
  bypass mode.
- Diagnostic connection policies without traffic guards also failed to steer
  traffic. Removing the filename condition, using an exact executable path, and
  supplying an explicit next hop did not restore TCP routing on that build.
  Destination-scoped UDP probes still used the direct interface.
- The independent live automatic egress check failed to connect. The earlier
  explicitly bound live egress result still verifies the tunnel transport, not
  automatic process routing.
- The startup probe on build 26100.1742 was blocked on the direct interface
  (Winsock error 10013). GateSplit rejected activation rather than installing
  the user's split-tunnel rules on that host.
- A WFP state dump confirmed that Windows registered GateSplit's IPv4 filter
  under `FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V4` with the built-in
  connection-policy callout and a provider context containing the Wintun LUID
  and source address. Registration did not imply steering worked.

## Historical elevated checks

Place the official Wintun DLL beside the test executable or set
`GATESPLIT_TEST_WINTUN` to its path. Supply a trusted TCP relay profile through
`GATESPLIT_TEST_PROFILE`.

```powershell
cargo test --locked moves_ipv4_datagrams_through_wintun -- --ignored
cargo test --locked carries_live_ipv4_traffic_through_wintun -- --ignored
```

On Windows 11 24H2 or newer, the old packet test uses an explicit TCP bind
as a positive control before checking both modes.

```powershell
cargo test --locked routes_new_connections_by_process_name_in_both_modes -- --ignored
cargo test --locked verifies_process_routing_before_activation -- --ignored
```
