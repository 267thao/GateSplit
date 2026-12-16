# GateSplit project map

This diagram shows the current implementation boundaries and the main path of
VPN traffic through the application. Update it when architecture or data flow
changes, and review it before each GitHub push.

```mermaid
flowchart LR
    User[User]
    UI["Rust desktop UI<br/>src/ui.rs"]
    Profile["Profile parsing<br/>src/profile.rs"]
    VPN["VPN session and protocol<br/>src/vpn.rs · src/relay.rs · src/wire.rs"]
    Routing["Process routing policy<br/>src/routing.rs"]
    Adapter["Virtual adapter lifecycle<br/>src/adapter.rs"]
    Driver["Wintun virtual adapter"]
    Windows["Windows Filtering Platform<br/>Windows routes and interfaces"]
    Peer["VPN relay"]
    Legacy["Legacy profile compatibility<br/>src/legacy.rs"]

    User --> UI
    UI --> Profile
    UI --> Routing
    UI --> VPN
    Profile --> Legacy
    Profile --> VPN
    VPN --> Peer
    VPN <--> Adapter
    Adapter --> Driver
    Routing --> Windows
    Driver <--> Windows
    Windows -->|Selected app packets| Adapter
    Adapter -->|Tunnel packets| VPN
    Windows -->|Bypassed app packets| Internet[Direct network]
```

## Source index

| Area | Files | Responsibility |
| --- | --- | --- |
| Application entry and UI | `src/main.rs`, `src/ui.rs` | Start the app and provide profile, process-rule, and connection controls. |
| Profiles | `src/profile.rs`, `src/legacy.rs` | Parse and validate relay profiles and supported legacy compatibility. |
| VPN protocol | `src/vpn.rs`, `src/relay.rs`, `src/wire.rs` | Establish the encrypted session and exchange tunnel packets with the relay. |
| Routing | `src/routing.rs` | Configure and remove process-based Windows routing policy. |
| Virtual adapter | `src/adapter.rs` | Manage the Wintun interface and packet ring. |
| Platform notes | `_shared/windows-vpn.md` | Record Windows VPN and routing behavior relied on by the implementation. |
| Development stages | `stages/` | Track product scope, implementation notes, and verification outcomes. |

