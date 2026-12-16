---
status: live-wintun-egress-passed-automatic-routing-failed
---

# Windows verification

## Observed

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

## Elevated checks

Place the official Wintun DLL beside the test executable or set
`GATESPLIT_TEST_WINTUN` to its path. Supply a trusted TCP relay profile through
`GATESPLIT_TEST_PROFILE`.

```powershell
cargo test --locked moves_ipv4_datagrams_through_wintun -- --ignored
cargo test --locked carries_live_ipv4_traffic_through_wintun -- --ignored
```

On Windows 11 24H2 or newer, run the process steering and public egress tests.
The packet test uses an explicit TCP bind as a positive control before checking
both modes. The egress test compares selected and unselected executables with
the direct baseline.

```powershell
cargo test --locked routes_new_connections_by_process_name_in_both_modes -- --ignored
cargo test --locked verifies_live_egress_in_both_modes -- --ignored
```
