---
status: development
---

# Implementation map

Use the [source index](../../../PROJECT_MAP.md#source-index) for module ownership
and the [packet flow diagram](../../../PROJECT_MAP.md) for runtime dependencies.

## Portable edition

[Storage selection](../../../src/storage.rs) uses the [portable marker](../../../assets/portable.txt)
next to the executable. The [driver lifecycle](../../../src/driver.rs) runs
cleanup after the UI returns. See the [Windows reference](../../../_shared/windows-vpn.md)
for the ownership checks.

## Deferred UI plan

Keep the current UI focused on the main orchestrator and VPN functionality.
After the core functionality is stable, evaluate a custom-themed **egui**
interface with a compact Windows XP Mark II-inspired visual style. The theme
should use custom colors, spacing, borders, and widget painting while
preserving egui's lightweight, cross-platform approach for future macOS and
Linux support.

This is a future design task, not part of the current implementation scope.
