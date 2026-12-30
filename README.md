# GateSplit

GateSplit is a Rust Windows VPN client with executable-name routing. It uses
WinDivert to capture outgoing packets and sends selected IPv4 TCP and UDP
traffic through its in-process OpenVPN client over TCP or UDP. It does not need Wintun or
a separate VPN or proxy program.

Windows 10 Home and Windows 11 x64 are the compatibility targets. See the
[verification record](stages/03_verify/output/verification.md) for what has
actually been tested. Do not rely on this preview for privacy protection.

## Portable edition

Extract the entire portable ZIP to a writable folder you trust. Exit any
running copy of GateSplit, then run `gatesplit.exe` as administrator. The ZIP
includes the signed WinDivert driver and DLL. No installer is required.

With `portable.txt` beside the executable, GateSplit stores settings, saved
relays and the last tunnel error in `Data\` beside it. A fresh portable copy
starts with default settings. Without the marker, the data folder remains
`%LOCALAPPDATA%\GateSplit\`. Changing modes leaves both folders intact.

- To move or upgrade, choose **Exit**, then move the whole folder or copy
  `Data\` into a fresh extraction. Profiles saved in `Data\` follow the move.
  Files selected elsewhere keep their original paths. Copy them into
  `Data\` and select them there if you want them to travel with the app.
- Share the original ZIP. Your configured folder can contain private profiles.
- To remove the app, choose **Exit** and delete the folder after backing up
  anything you want to keep. Closing the window hides the app in the tray.
  Disconnecting stops interception and leaves the driver loaded.
- On normal exit, GateSplit requests a stop only for a driver it started
  from its own folder and only when it detects no other active handles.
  A shared or previously loaded driver, a failed check, or a forced exit
  can leave `WinDivert64.sys` locked. Close other WinDivert apps and restart
  Windows if needed, then delete the folder before opening GateSplit again.

## Run

1. For a source build, put `WinDivert.dll` and the signed `WinDivert64.sys` from the official
   [WinDivert 2.2.2 x64 distribution](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
   beside `gatesplit.exe`. Keep WinDivert's license with those files. Driver
   activation requires administrator access.
2. The **Relay source** dropdown lists the `.ovpn` files in the data folder. Use **Choose file** for a profile stored
   elsewhere. **Browse relays** fetches the online list on first open.
   Filter by **Country**, then choose **Save profile** to export the relay
   or **Connect relay** to export and connect. Either action selects the
   new profile at the top of the dropdown. While disconnected, use
   **Delete saved relay** to remove the selected file from GateSplit's
   local folder. **Open relay folder** opens it in File Explorer. You can
   copy in `.ovpn` files and open the dropdown to see them.
   The online list shows active **Sessions** and server **Uptime** from the
   last refresh. The table uses country codes, and the filter uses full names.
3. Choose **Allowlist** to tunnel listed processes, or **Bypass list** to keep
   listed processes on the direct interface. Use **Process profile** to switch
   between sets of executable names. **+**, **Rename**, and **−** manage these
   sets. New installs start with four profiles, with Chrome in Profile 1.
   Type `chrome.exe` and press Enter,
   or use **Add executable**. Both controls store the case-insensitive filename
   alone, so all copies with that basename match the rule.
4. Connect to the chosen relay or file, then start fresh connections in
   your applications. **Relay ping** updates every few seconds. GateSplit
   measures acknowledgments on the active UDP control channel and uses
   ICMP for TCP relays. If a probe gets no reply, the connection status
   still reflects the tunnel itself.
   **Save current relay** saves the active profile and switches the source
   to the saved local copy while the current tunnel stays connected.
   Use **Disconnect** to stop packet interception and close the relay session.

If a tunnel stops after connecting, GateSplit shows the reason in the status
area and saves `last-tunnel-error.txt` in the data folder. Select **Disconnect** to
clear routing rules for the stopped session.

The main window’s **X** hides GateSplit to the Windows notification area.
Click the tray icon or choose **Show** from its context menu to reopen the
window. **Exit** in the main window or tray menu disconnects and quits.

GateSplit keeps the directory listing in memory and limits each directory
download to 20 MiB. Exports fetch and decode only the selected profile and
keep separate files for different relays. The dropdown also reads existing
profiles, including `last-relay.ovpn` from earlier versions. Connecting to a
saved relay reads the file directly. If a saved relay goes offline, use
**Browse relays** to fetch a current list.

GateSplit supports TCP and IPv4 UDP relay profiles, TLS certificate verification,
AES-GCM, and explicitly configured AES-CBC with HMAC. Profiles requiring
compression, shared control-channel keys, or scripts are unsupported.
Rules apply to the current Windows user. Delegated DNS and helper processes
can have their own routes. GateSplit drops captured TCP or UDP packets if
it cannot identify their owner, and does not tunnel IPv6 or other protocols.
Loopback traffic is not intercepted. This is not a system-wide kill switch.

## Build and verify

```powershell
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

For a portable build, copy [portable.txt](assets/portable.txt) beside the release
executable and the WinDivert files. Package a clean folder without user data.

See the [verification record](stages/03_verify/output/verification.md) for
live and elevated checks and the [contributor guide](AGENTS.md) for development tasks.
GateSplit source uses the [MIT License](LICENSE).

The x64 preview bundles WinDivert 2.2.2 under LGPLv3. Its upstream notices
and license are in `WinDivert-README.txt` and `WinDivert-LICENSE.txt`; the
unmodified upstream source and build files are in `WinDivert-2.2.2-source.zip`.
GateSplit loads the DLL dynamically from the application directory, where it
can be replaced with a compatible modified build.
