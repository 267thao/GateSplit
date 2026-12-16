# Windows tunnel and routing reference

GateSplit loads the official architecture-specific Wintun DLL alongside the
app. Wintun provides the raw-IP adapter and packet ring. The Rust app handles
the relay protocol and cryptography.
[Wintun deployment and API](https://git.zx2c4.com/wintun/about/)

Windows Filtering Platform selects the outbound interface using dynamic
connection policies. GateSplit compares the complete executable basename
against the filename suffix in the Windows application identifier. The routing
API requires Windows 11 24H2 or newer.
[Connection policies](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmconnectionpolicyadd0)
[Match operators](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ne-fwptypes-fwp_match_type)
