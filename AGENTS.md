# GateSplit

GateSplit is a Rust VPN client for Windows x64. Production routing uses
WinDivert and an in-process OpenVPN client. Wintun and WFP are test-only.

## Start here

- [README](README.md) covers setup, running the app, and build commands.
- [Project map](PROJECT_MAP.md) traces packet flow and lists source files.
- [Workspace map](CONTEXT.md) links the scope, implementation, and verification stages.

## Before handoff

- For code changes, run the [locked build, tests, and Clippy](README.md#build-and-verify).
  Report skipped live checks separately.
- For routing changes, follow the [Windows checks](stages/03_verify/CONTEXT.md).
  Record results and remaining gaps in the [verification record](stages/03_verify/output/verification.md).
- Update the [project map](PROJECT_MAP.md) when architecture, component boundaries,
  or data flow change. Review it before every GitHub push and correct any drift.
- Before publishing a release, read the [routing verdict](stages/03_verify/output/check.md).
  Build portable ZIPs from a clean folder with [portable.txt](assets/portable.txt).
  Exclude user settings, error logs and relay profiles.
