---
status: windivert-windows-11-live-egress-passed-windows-10-home-unverified
---

# Windows verification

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
