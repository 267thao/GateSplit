# 02 Implement the feature

## Inputs

- Working scope in `../01_define/output/scope.md`.
- Reference in `../../_shared/windows-vpn.md`.

## Process

1. Follow the [implementation map](output/implementation.md) to the runtime entry points.
2. Check setup, error recovery, and disconnect through Wintun and Windows Filtering Platform.

## Outputs

- [Implementation map](output/implementation.md)
- [Rust application](../../src/)

## Check

A maintainer runs `cargo test --locked` and checks that each implemented scope item has a linked code entry point.


