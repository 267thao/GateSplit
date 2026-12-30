# Verify Windows routing

1. Run the [build and checks](../../README.md#build-and-verify).
2. Follow the [WinDivert procedure](output/verification.md#windivert-production-backend)
   on an isolated host. Check both allowlist and bypass modes against a direct
   public IPv4 baseline.
3. Launch the release executable with administrator access and
   `SeDebugPrivilege` disabled. Test uncached DNS lookups. An enabled debug
   privilege can hide failures when checking the Windows DNS service.
4. Load full pages in both a listed and an unlisted browser. Check existing
   and new connections, verify the expected public IP for each, then confirm
   direct connectivity after disconnect.
5. For portable releases, move an extracted folder with a saved profile.
   Verify selection survives the move and that per-user settings stay intact.
   Test Exit while connected, Exit after Disconnect, tray hiding, an already
   running driver and another process holding a WinDivert handle.
6. Update the [verification record](output/verification.md) with the tested
   Windows version, observed results, and skipped checks. Update the
   [routing verdict](output/check.md) if release readiness changes.
