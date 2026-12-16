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

The former Wintun/WFP design remains available as a test-only probe. The
Windows 11 24H2 connection-policy API did not reliably steer traffic in the
test guest, even though explicitly bound traffic worked.
[Connection policies](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmconnectionpolicyadd0)
