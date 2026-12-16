# GateSplit project map

This diagram shows the current implementation boundaries and the main path of
VPN traffic through the application. Update it when architecture or data flow
changes, and review it before each GitHub push.

```mermaid
flowchart LR
    User[User]
    UI["Rust desktop UI<br/>src/ui.rs"]
    Directory["VPN Gate directory<br/>src/directory.rs"]
    Feed["VPN Gate HTTPS feed"]
    Cache["Saved relay profiles<br/>LocalAppData"]
    Ping["Relay latency<br/>UDP control channel or ICMP"]
    Profile["Named process profiles and routing rules<br/>src/profile.rs"]
    VPN["VPN session and protocol<br/>src/vpn.rs · src/relay.rs · src/wire.rs"]
    Steering["Packet steering<br/>src/steering.rs"]
    Driver["WinDivert packet capture and injection<br/>src/divert.rs"]
    Owners["Windows socket ownership and process rules<br/>src/owners.rs"]
    NAT["IPv4 flow translation<br/>src/packet.rs"]
    Peer["VPN relay"]
    Legacy["Legacy profile compatibility<br/>src/legacy.rs"]

    User --> UI
    UI -->|First browse, refresh, or selected relay| Directory
    Directory -->|Stream bounded response| Feed
    Directory -->|Relay metadata| UI
    Directory -->|Selected profile| VPN
    Directory -->|Save selected profile| Cache
    Cache -->|Relay dropdown| UI
    Cache -->|Reconnect from local profile| VPN
    VPN -->|Connected endpoint| Ping
    Ping -->|Round-trip time| UI
    UI --> Profile
    UI --> VPN
    Profile --> Legacy
    Profile --> VPN
    VPN -->|TCP or UDP| Peer
    Driver <-->|Capture and reinject| Steering
    Steering --> Owners
    Steering <-->|Selected packets| NAT
    NAT <--> VPN
    Driver -->|Direct traffic| Internet[Direct network]
```

## Source index

| Area | Files | Responsibility |
| --- | --- | --- |
| Application entry and UI | `src/main.rs`, `src/ui.rs` | Start the app and provide profile, process-rule, and connection controls. |
| Relay directory and exports | `src/directory.rs` | Fetch metadata on demand and save individual relay profiles. |
| Relay latency | `src/wire.rs`, `src/latency.rs` | Measure acknowledgments on the active UDP control channel or use ICMP for TCP relays. |
| Profiles and process policy | `src/profile.rs`, `src/relay.rs`, `src/legacy.rs` | Validate routing rules and relay profiles. |
| VPN protocol | `src/vpn.rs`, `src/relay.rs`, `src/wire.rs` | Authenticate the relay and carry encrypted packets over TCP or IPv4 UDP. |
| Process steering | `src/steering.rs`, `src/owners.rs` | Resolve socket ownership and route packets by executable basename. |
| Packet I/O | `src/divert.rs`, `src/packet.rs` | Capture and reinject packets with WinDivert; translate selected IPv4 flows. |
| Historical probes | `src/routing.rs`, `src/adapter.rs` | Exercise the former WFP/Wintun design in test builds only. |
| Platform notes | `_shared/windows-vpn.md` | Record Windows VPN and routing behavior relied on by the implementation. |
| Development stages | `stages/` | Track product scope, implementation notes, and verification outcomes. |

