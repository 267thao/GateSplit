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
    Steering["Separate TCP and UDP capture<br/>src/steering.rs"]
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
    Driver <-->|Capture and reinject direct traffic immediately| Steering
    Driver -->|SOCKET and FLOW events| RouteCache["TCP and UDP route caches<br/>src/connections.rs"]
    Steering --> RouteCache
    RouteCache -->|New, expired or invalidated flows| Owners
    Steering -->|Bounded queue for selected packets only| NAT
    NAT -->|Local reset for stale TCP connections| Driver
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
| Process steering | `src/steering.rs`, `src/connections.rs`, `src/owners.rs` | Separate TCP and UDP capture threads cache routes for up to 2 seconds and 100 ms respectively. Socket and flow events invalidate entries. Without both monitors, each packet requires an ownership check. Windows services that deny wait access use a limited process query without PID caching. |
| Packet I/O | `src/divert.rs`, `src/packet.rs` | Capture and reinject packets with WinDivert; translate selected IPv4 flows. |
| Historical probes | `src/routing.rs`, `src/adapter.rs` | Exercise the former WFP/Wintun design in test builds only. |
| Platform notes | `_shared/windows-vpn.md` | Record Windows VPN and routing behavior relied on by the implementation. |
| Development stages | `stages/` | Track product scope, implementation notes, and verification outcomes. |

## Key functions

Start here when changing profile settings or the relay browser. This is a
short entry-point guide, not a full API reference.

| Function | When to look here | Behavior to preserve |
| --- | --- | --- |
| [`ProcessProfiles::read`](src/profile.rs#L124) | The desktop UI calls it after reading settings from disk. | Parses settings text without doing file I/O. Missing or empty text gets defaults; older nondefault application lists are kept in a profile named **Previous rules**. |
| [`ProcessProfiles::validate_name`](src/profile.rs#L193) | The settings reader and the Add/Rename dialog use the same name rules. | Trims input, rejects empty or control-character names and names over 60 UTF-16 units, and checks for duplicates without regard to case. A rename may keep its own name. No state changes. |
| [`State::change_profiles`](src/ui.rs#L1045) | UI actions use it to add, rename, select, or otherwise edit a profile. | Saves the edit before returning success. If saving fails, restores the previous in-memory profiles and redraws the controls. |
| [`State::save`](src/ui.rs#L947) | Look here when changing where or how the desktop UI persists settings. | Creates the settings folder if needed, writes the updated text to a temporary file, then renames it to the settings path. File errors go back to the caller. |
| [`State::draw_relays`](src/ui.rs#L1185) | A relay refresh or country-filter change redraws the browser. | Rebuilds the visible rows from the in-memory list and keeps the requested relay selected if it is still visible. It updates the UI and its row-to-relay mapping without fetching data. |

Existing checks: [`seeds_defaults_and_preserves_previous_rules`](src/profile.rs#L238)
covers defaults, legacy settings, duplicate names, and a save-format round trip.
The opt-in Windows check
[`filters_and_refreshes_the_live_relay_list`](src/ui.rs#L2100) exercises
profile renaming, saved application rules, and relay filtering; it requires desktop controls and VPN Gate access.
