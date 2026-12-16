# GateSplit workspace

See the [visual project map](PROJECT_MAP.md) for the current component and data
flow overview.

| Stage | Contract | Current output |
| --- | --- | --- |
| Define | [01 Define](stages/01_define/CONTEXT.md) | [Scope](stages/01_define/output/scope.md) |
| Implement | [02 Implement](stages/02_implement/CONTEXT.md) | [Implementation](stages/02_implement/output/implementation.md) |
| Verify | [03 Verify](stages/03_verify/CONTEXT.md) | [Verification](stages/03_verify/output/verification.md) |

Read the [routing verdict](stages/03_verify/output/check.md) before release.

Stable platform references live in [_shared/windows-vpn.md](_shared/windows-vpn.md).
Application source stays under [src](src/) so the Cargo layout follows Rust
conventions. Stage outputs link to implementation files from their canonical
locations. Build outputs are local to Cargo's target directory.

This layout uses [ICM Architect](https://github.com/RinDig/icm-architect).
