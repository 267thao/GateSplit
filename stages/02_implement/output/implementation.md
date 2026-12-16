---
status: development
---

# Implementation map

| Area | Source |
| --- | --- |
| Desktop controls and name-only settings | [ui.rs](../../../src/ui.rs), [profile.rs](../../../src/profile.rs) |
| VPN Gate directory and saved relay profiles | [directory.rs](../../../src/directory.rs) |
| Live relay ping | [wire.rs](../../../src/wire.rs), [latency.rs](../../../src/latency.rs) |
| Relay profile and TLS trust | [relay.rs](../../../src/relay.rs) |
| TCP framing, reliable UDP control messages, and data encryption | [wire.rs](../../../src/wire.rs), [legacy.rs](../../../src/legacy.rs) |
| Native Windows process rules | [routing.rs](../../../src/routing.rs) |
| Packet pump and Wintun adapter | [vpn.rs](../../../src/vpn.rs), [adapter.rs](../../../src/adapter.rs) |

## Deferred UI plan

Keep the current UI focused on the main orchestrator and VPN functionality.
After the core functionality is stable, evaluate a custom-themed **egui**
interface with a compact Windows XP Mark II-inspired visual style. The theme
should use custom colors, spacing, borders, and widget painting while
preserving egui's lightweight, cross-platform approach for future macOS and
Linux support.

This is a future design task, not part of the current implementation scope.
