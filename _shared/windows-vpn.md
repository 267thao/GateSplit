# Windows tunnel and routing reference

GateSplit loads the official x64 WinDivert DLL from its executable directory.
The signed WinDivert driver captures outbound non-loopback TCP and UDP
packets. WinDivert's network layer does not supply a process ID, so GateSplit
uses Windows IP Helper socket tables and checks the owning process's user
and executable basename. It reinjects direct traffic unchanged apart from
checksum calculation. It translates selected IPv4 flows to the VPN lease
and restores the local tuple on authenticated replies. No virtual adapter
is used on this production path.
[WinDivert documentation](https://reqrypt.org/windivert-doc.html)

## Driver lifetime

GateSplit checks for an absent WinDivert service before opening capture.
After a successful first load, normal exit checks the service type and
binary path against the bundled driver. A WinDivert REFLECT snapshot with
`NO_INSTALL` checks for other handles without starting a driver. GateSplit
requests a service stop only on an empty snapshot. It never deletes a
service or terminates another application.

The snapshot and stop request are separate operations. A concurrent open
can race with shutdown. Cleanup is best effort and does not run on forced
termination. See the [portable removal instructions](../README.md#portable-edition)
and [WinDivert reference](https://reqrypt.org/windivert-doc.html).

## Historical design

The former Wintun/WFP design remains available as a test-only probe. The
Windows 11 24H2 connection-policy API did not reliably steer traffic in the
test guest, even though explicitly bound traffic worked.
[Connection policies](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmconnectionpolicyadd0)
