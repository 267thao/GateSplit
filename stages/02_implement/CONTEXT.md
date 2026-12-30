# Implement a change

1. Check the [scope](../01_define/output/scope.md) and [Windows routing reference](../../_shared/windows-vpn.md).
2. Use the [implementation map](output/implementation.md) to find the relevant Rust modules.
3. For routing changes, check WinDivert startup, packet handling, failure recovery,
   and disconnect. Preserve direct traffic when the VPN stalls.
4. Follow the [verification steps](../03_verify/CONTEXT.md).
