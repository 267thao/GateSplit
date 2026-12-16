use std::{
    ffi::c_void,
    os::windows::ffi::OsStrExt,
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, FreeLibrary, HMODULE},
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
            DeleteUnicastIpAddressEntry, GetUnicastIpAddressEntry, InitializeIpForwardEntry,
            InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, IpDadStatePreferred, SOCKADDR_IN, SOCKADDR_INET,
    },
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};
use windows::core::{GUID, PCSTR, PCWSTR, w};

use crate::relay::Lease;

pub const MTU: usize = 1500;
type Outcome<T> = Result<T, String>;
type Handle = *mut c_void;

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

struct Wintun {
    _library: Library,
    close: unsafe extern "system" fn(Handle),
    luid: unsafe extern "system" fn(Handle, *mut NET_LUID_LH),
    end: unsafe extern "system" fn(Handle),
    receive: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Handle, *const u8),
    allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    send: unsafe extern "system" fn(Handle, *const u8),
}

pub struct Adapter {
    api: Wintun,
    adapter: Handle,
    session: Handle,
    address: Option<MIB_UNICASTIPADDRESS_ROW>,
    route: Option<MIB_IPFORWARD_ROW2>,
}

// The adapter and packet ring move together to one worker and stay owned
// there until that worker terminates.
unsafe impl Send for Adapter {}

impl Adapter {
    pub fn open() -> Outcome<Self> {
        let path = std::env::current_exe()
            .map_err(|error| error.to_string())?
            .with_file_name("wintun.dll");
        #[cfg(test)]
        let path = std::env::var_os("GATESPLIT_TEST_WINTUN")
            .map(std::path::absolute)
            .transpose()
            .map_err(|error| error.to_string())?
            .unwrap_or(path);
        let path = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let library = Library(
            unsafe {
                LoadLibraryExW(
                    PCWSTR(path.as_ptr()),
                    None,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            }
            .map_err(|error| format!("Place the official wintun.dll beside GateSplit. {error}"))?,
        );
        macro_rules! symbol {
            ($name:literal, $signature:ty) => {{
                let name = concat!($name, "\0");
                let pointer = unsafe { GetProcAddress(library.0, PCSTR(name.as_ptr())) }
                    .ok_or(concat!("Wintun is missing ", $name, "."))?;
                // The signature is defined by the public Wintun C ABI.
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(pointer)
                }
            }};
        }
        let create = symbol!(
            "WintunCreateAdapter",
            unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle
        );
        let start = symbol!(
            "WintunStartSession",
            unsafe extern "system" fn(Handle, u32) -> Handle
        );
        let api = Wintun {
            close: symbol!("WintunCloseAdapter", unsafe extern "system" fn(Handle)),
            luid: symbol!(
                "WintunGetAdapterLUID",
                unsafe extern "system" fn(Handle, *mut NET_LUID_LH)
            ),
            end: symbol!("WintunEndSession", unsafe extern "system" fn(Handle)),
            receive: symbol!(
                "WintunReceivePacket",
                unsafe extern "system" fn(Handle, *mut u32) -> *mut u8
            ),
            release: symbol!(
                "WintunReleaseReceivePacket",
                unsafe extern "system" fn(Handle, *const u8)
            ),
            allocate: symbol!(
                "WintunAllocateSendPacket",
                unsafe extern "system" fn(Handle, u32) -> *mut u8
            ),
            send: symbol!(
                "WintunSendPacket",
                unsafe extern "system" fn(Handle, *const u8)
            ),
            _library: library,
        };
        let adapter = unsafe { create(w!("GateSplit Tunnel"), w!("GateSplit"), std::ptr::null()) };
        if adapter.is_null() {
            return Err(format!(
                "Create the Wintun adapter. {}",
                std::io::Error::last_os_error()
            ));
        }
        let session = unsafe { start(adapter, 4 * 1024 * 1024) };
        if session.is_null() {
            let error = std::io::Error::last_os_error();
            unsafe {
                (api.close)(adapter);
            }
            return Err(format!("Start the Wintun session. {error}"));
        }
        Ok(Self {
            api,
            adapter,
            session,
            address: None,
            route: None,
        })
    }

    pub fn configure(&mut self, lease: &Lease) -> Outcome<u64> {
        let mut interface = NET_LUID_LH::default();
        unsafe {
            (self.api.luid)(self.adapter, &mut interface);
        }
        let luid = unsafe { interface.Value };
        let mut address = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe {
            InitializeUnicastIpAddressEntry(&mut address);
        }
        address.InterfaceLuid = interface;
        address.Address = ipv4(lease.address.octets());
        address.OnLinkPrefixLength = lease.prefix;
        address.SkipAsSource = false;
        checked(
            unsafe { CreateUnicastIpAddressEntry(&address) }.0,
            "Assign the relay IPv4 address",
        )?;
        self.address = Some(address);
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            checked(
                unsafe { GetUnicastIpAddressEntry(&mut address) }.0,
                "Read back the tunnel IPv4 address",
            )?;
            if address.DadState == IpDadStatePreferred {
                break;
            }
            if Instant::now() >= deadline {
                return Err("The Windows tunnel address did not become usable.".into());
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        let mut route = MIB_IPFORWARD_ROW2::default();
        unsafe {
            InitializeIpForwardEntry(&mut route);
        }
        route.InterfaceLuid = interface;
        route.DestinationPrefix.Prefix = ipv4([0; 4]);
        route.DestinationPrefix.PrefixLength = 0;
        route.NextHop = ipv4([0; 4]);
        route.Metric = 9999;
        checked(
            unsafe { CreateIpForwardEntry2(&route) }.0,
            "Add the interface-scoped tunnel route",
        )?;
        self.route = Some(route);
        Ok(luid)
    }

    pub fn read(&self, output: &mut [u8; MTU]) -> Outcome<usize> {
        for _ in 0..32 {
            let mut size = 0;
            let packet = unsafe { (self.api.receive)(self.session, &mut size) };
            if packet.is_null() {
                let error = std::io::Error::last_os_error();
                return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS.0 as i32) {
                    Ok(0)
                } else {
                    Err(format!("Read a Wintun packet. {error}"))
                };
            }
            let size = size as usize;
            let supported = size >= 20 && size <= output.len() && unsafe { *packet >> 4 == 4 };
            if supported {
                unsafe {
                    std::ptr::copy_nonoverlapping(packet, output.as_mut_ptr(), size);
                }
            }
            unsafe {
                (self.api.release)(self.session, packet);
            }
            if supported {
                return Ok(size);
            }
        }
        Ok(0)
    }

    pub fn write(&self, packet: &[u8]) -> Outcome<()> {
        let buffer = unsafe { (self.api.allocate)(self.session, packet.len() as u32) };
        if buffer.is_null() {
            let error = std::io::Error::last_os_error();
            // A full ring is packet loss. TCP can retransmit after it drains.
            return if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW.0 as i32) {
                Ok(())
            } else {
                Err(format!("Allocate a Wintun packet. {error}"))
            };
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (self.api.send)(self.session, buffer);
        }
        Ok(())
    }
}

fn ipv4(bytes: [u8; 4]) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(bytes),
                },
            },
            ..Default::default()
        },
    }
}

fn checked(code: u32, action: &str) -> Outcome<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{action}. Windows error {code}."))
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if let Some(route) = &self.route {
            unsafe {
                let _ = DeleteIpForwardEntry2(route);
            }
        }
        if let Some(address) = &self.address {
            unsafe {
                let _ = DeleteUnicastIpAddressEntry(address);
            }
        }
        unsafe {
            (self.api.end)(self.session);
            (self.api.close)(self.adapter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::Cipher;
    use std::{
        net::{Ipv4Addr, UdpSocket},
        os::windows::io::AsRawSocket,
    };
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP, SOCKET, setsockopt};

    #[test]
    #[ignore = "requires the official Wintun DLL and an elevated Windows test host"]
    fn moves_ipv4_datagrams_through_wintun() {
        let mut adapter = Adapter::open().unwrap();
        let source = Ipv4Addr::new(192, 0, 2, 54);
        let destination = Ipv4Addr::new(198, 51, 100, 8);
        let lease = Lease {
            address: source,
            prefix: 24,
            gateway: None,
            peer_id: None,
            cipher: Cipher::Aes128Gcm,
            exporter: true,
            keepalive: Default::default(),
        };
        let luid = NET_LUID_LH {
            Value: adapter.configure(&lease).unwrap(),
        };
        let mut index = 0;
        assert_eq!(
            unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) }.0,
            0
        );
        let socket = UdpSocket::bind((source, 0)).unwrap();
        let network_index = index.to_be_bytes();
        assert_eq!(
            unsafe {
                setsockopt(
                    SOCKET(socket.as_raw_socket() as usize),
                    IPPROTO_IP.0,
                    IP_UNICAST_IF,
                    Some(&network_index),
                )
            },
            0
        );
        socket.connect((destination, 40000)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let outbound = b"GateSplit native packet";
        socket.send(outbound).unwrap();
        let mut packet = [0; MTU];
        let deadline = Instant::now() + Duration::from_secs(3);
        let length = loop {
            let length = adapter.read(&mut packet).unwrap();
            if length >= 28
                && packet[12..16] == source.octets()
                && packet[16..20] == destination.octets()
            {
                break length;
            }
            assert!(
                Instant::now() < deadline,
                "Windows did not send any matching IPv4 data to the adapter"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let header = usize::from(packet[0] & 0x0f) * 4;
        assert_eq!(&packet[header + 8..length], outbound);

        // Return a UDP datagram on the reverse of the established flow. IPv4
        // allows a zero UDP checksum, but its IP header checksum is mandatory.
        let reply = b"GateSplit driver received";
        let mut frame = vec![0; 28 + reply.len()];
        frame[0] = 0x45;
        let frame_len = frame.len() as u16;
        frame[2..4].copy_from_slice(&frame_len.to_be_bytes());
        frame[8] = 64;
        frame[9] = 17;
        frame[12..16].copy_from_slice(&destination.octets());
        frame[16..20].copy_from_slice(&source.octets());
        let mut sum = frame[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_be_bytes(*word) as u32)
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        frame[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        frame[20..22].copy_from_slice(&40000u16.to_be_bytes());
        frame[22..24].copy_from_slice(&socket.local_addr().unwrap().port().to_be_bytes());
        frame[24..26].copy_from_slice(&((8 + reply.len()) as u16).to_be_bytes());
        frame[28..].copy_from_slice(reply);
        adapter.write(&frame).unwrap();
        let received = socket.recv(&mut packet).unwrap();
        assert_eq!(&packet[..received], reply);
    }

    #[test]
    #[ignore = "requires Wintun on an isolated Windows 11 24H2 host"]
    fn routes_new_connections_by_process_name_in_both_modes() {
        use crate::{
            profile::{Mode, ProcessName, Profile},
            routing::{self, DirectRoutes, PolicyApi},
        };
        use std::{fs, path::Path, process::Command};

        let temp =
            std::env::temp_dir().join(format!("gatesplit-route-test-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let named = temp.join("gatesplit-selected.exe");
        let different = temp.join("other-gatesplit-selected.exe");
        let result = (|| -> Outcome<()> {
            let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/curl.exe");
            for path in [&named, &different] {
                fs::copy(&system, path).map_err(|error| error.to_string())?;
            }
            let api = PolicyApi::load()?;
            let direct = DirectRoutes::read();
            let mut adapter = Adapter::open()?;
            let lease = Lease {
                address: Ipv4Addr::new(192, 0, 2, 54),
                prefix: 24,
                gateway: None,
                peer_id: None,
                cipher: Cipher::Aes128Gcm,
                exporter: true,
                keepalive: Default::default(),
            };
            let luid = adapter.configure(&lease)?;
            let probe = |executable: &Path, port: u16, bind: bool| -> Outcome<bool> {
                let url = format!("http://198.51.100.8:{port}/");
                let mut command = Command::new(executable);
                if bind {
                    command.args(["--interface", &lease.address.to_string()]);
                }
                let mut child = command
                    .args([
                        "--ipv4",
                        "--noproxy",
                        "*",
                        "--max-time",
                        "15",
                        "--silent",
                        &url,
                    ])
                    .spawn()
                    .map_err(|error| error.to_string())?;
                let observed = (|| {
                    let deadline = Instant::now() + Duration::from_secs(16);
                    let mut packet = [0; MTU];
                    while Instant::now() < deadline {
                        let length = adapter.read(&mut packet)?;
                        let header = usize::from(packet[0] & 0x0f) * 4;
                        if header >= 20
                            && length >= header + 20
                            && packet[9] == 6
                            && packet[16..20] == [198, 51, 100, 8]
                            && packet[header + 2..header + 4] == port.to_be_bytes()
                        {
                            return Ok(true);
                        }
                        if child
                            .try_wait()
                            .map_err(|error| error.to_string())?
                            .is_some()
                        {
                            return Ok(false);
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(false)
                })();
                let _ = child.kill();
                child.wait().map_err(|error| error.to_string())?;
                observed
            };
            if !probe(&named, 37999, true)? {
                return Err("The explicitly bound TCP control did not reach Wintun.".into());
            }
            let mut mismatches = Vec::new();
            for (mode, port) in [(Mode::Allow, 37000), (Mode::Bypass, 37010)] {
                let profile = Profile {
                    mode,
                    applications: vec![ProcessName::from_path(&named)?],
                };
                let routes = routing::apply(&api, &profile, luid, &direct)?;
                let observed = (
                    probe(&named, port, false)?,
                    probe(&different, port + 1, false)?,
                );
                drop(routes);
                if observed != (mode == Mode::Allow, mode == Mode::Bypass) {
                    mismatches.push(format!(
                        "{mode:?}: observed a tunnel packet for listed: {}, other: {}.",
                        observed.0, observed.1
                    ));
                }
            }
            if mismatches.is_empty() {
                Ok(())
            } else {
                Err(mismatches.join("\n"))
            }
        })();
        for path in [&named, &different] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(temp).unwrap();
        result.unwrap();
    }
}
