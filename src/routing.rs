use std::{
    mem::{size_of, transmute},
    net::SocketAddrV4,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, FreeLibrary, HANDLE, HLOCAL, HMODULE, LocalFree},
        NetworkManagement::{
            IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
            Ndis::NET_LUID_LH,
            WindowsFilteringPlatform::*,
        },
        Networking::WinSock::*,
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            },
            GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::{
            Com::CoCreateGuid,
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Rpc::RPC_C_AUTHN_WINNT,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{GUID, HSTRING, PCWSTR, PWSTR, s, w},
};

use crate::profile::{Mode, ProcessName, Profile};

type Outcome<T> = Result<T, String>;
type AddPolicy = unsafe extern "system" fn(
    HANDLE,
    *const FWPM_PROVIDER_CONTEXT3,
    FWP_IP_VERSION,
    u64,
    u32,
    *const FWPM_FILTER_CONDITION0,
    PSECURITY_DESCRIPTOR,
) -> u32;

const DISPLAY: FWPM_DISPLAY_DATA0 = FWPM_DISPLAY_DATA0 {
    name: PWSTR(w!("GateSplit process routing").0.cast_mut()),
    description: PWSTR::null(),
};
pub const UNSUPPORTED: &str =
    "This Windows version lacks process routing. Windows 11 24H2 or newer is required.";

fn checked(code: u32, operation: &str) -> Outcome<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{operation} failed (Windows error {code:#010x})."))
    }
}

pub struct PolicyApi {
    library: HMODULE,
    add: AddPolicy,
}

impl PolicyApi {
    pub fn load() -> Outcome<Self> {
        let library =
            unsafe { LoadLibraryExW(w!("fwpuclnt.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|error| format!("Load Windows Filtering Platform. {error}"))?;
        let symbol = unsafe { GetProcAddress(library, s!("FwpmConnectionPolicyAdd0")) };
        match symbol {
            Some(symbol) => {
                // The SDK declares AddPolicy's signature. Resolve it at runtime so
                // earlier Windows builds can still open the application.
                let add =
                    unsafe { transmute::<unsafe extern "system" fn() -> isize, AddPolicy>(symbol) };
                Ok(Self { library, add })
            }
            None => {
                unsafe {
                    let _ = FreeLibrary(library);
                }
                Err(UNSUPPORTED.into())
            }
        }
    }
}

impl Drop for PolicyApi {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.library);
        }
    }
}

pub struct Session(HANDLE);

// BFE session handles are RPC context handles. The GUI owns one after the
// connection worker finishes and can move it to a disconnect worker.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // Closing the dynamic session removes all of its policies and filters.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

impl Session {
    fn open() -> Outcome<Self> {
        let mut handle = HANDLE::default();
        let session = FWPM_SESSION0 {
            displayData: DISPLAY,
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 4000,
            ..Default::default()
        };
        checked(
            unsafe {
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut handle,
                )
            },
            "Open the Windows filtering session",
        )?;
        Ok(Self(handle))
    }

    fn sublayer(&self) -> Outcome<GUID> {
        let key = unsafe { CoCreateGuid() }.map_err(|error| error.to_string())?;
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: DISPLAY,
            weight: 0x7000,
            ..Default::default()
        };
        checked(
            unsafe { FwpmSubLayerAdd0(self.0, &layer, None) },
            "Register the GateSplit filter layer",
        )?;
        Ok(key)
    }

    fn filter(
        &self,
        family: Family,
        sublayer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u64,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Outcome<()> {
        let filter = FWPM_FILTER0 {
            displayData: DISPLAY,
            layerKey: family.layer(),
            subLayerKey: sublayer,
            weight: value64(&weight),
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        checked(
            unsafe { FwpmFilterAdd0(self.0, &filter, None, None) },
            "Install a GateSplit traffic guard",
        )
    }

    fn policy(
        &self,
        api: &PolicyApi,
        family: Family,
        weight: u64,
        route: Route,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> Outcome<()> {
        let (v4_source, v6_source) = match route.source {
            Address::V4(address) => (address, FWP_BYTE_ARRAY16::default()),
            Address::V6(bytes) => (0, FWP_BYTE_ARRAY16 { byteArray16: bytes }),
        };
        let address_value = match family {
            Family::V4 => value32(v4_source),
            Family::V6 => FWP_VALUE0 {
                r#type: FWP_BYTE_ARRAY16_TYPE,
                Anonymous: FWP_VALUE0_0 {
                    byteArray16: (&v6_source as *const FWP_BYTE_ARRAY16).cast_mut(),
                },
            },
        };
        let mut values = [
            FWPM_NETWORK_CONNECTION_POLICY_SETTING0 {
                r#type: FWP_NETWORK_CONNECTION_POLICY_NEXT_HOP_INTERFACE,
                value: value64(&route.luid),
            },
            FWPM_NETWORK_CONNECTION_POLICY_SETTING0 {
                r#type: FWP_NETWORK_CONNECTION_POLICY_SOURCE_ADDRESS,
                value: address_value,
            },
        ];
        let mut settings = FWPM_NETWORK_CONNECTION_POLICY_SETTINGS0 {
            numSettings: values.len() as u32,
            settings: values.as_mut_ptr(),
        };
        let context = FWPM_PROVIDER_CONTEXT3 {
            providerContextKey: unsafe { CoCreateGuid() }.map_err(|error| error.to_string())?,
            displayData: DISPLAY,
            r#type: FWPM_NETWORK_CONNECTION_POLICY_CONTEXT,
            Anonymous: FWPM_PROVIDER_CONTEXT3_0 {
                networkConnectionPolicy: &mut settings,
            },
            ..Default::default()
        };
        checked(
            unsafe {
                (api.add)(
                    self.0,
                    &context,
                    family.version(),
                    weight,
                    conditions.len() as u32,
                    conditions.as_ptr(),
                    PSECURITY_DESCRIPTOR::default(),
                )
            },
            "Install a Windows connection policy",
        )
    }
}

fn value32(value: u32) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: value },
    }
}

fn value64(value: &u64) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: (value as *const u64).cast_mut(),
        },
    }
}

struct UserDescriptor(PSECURITY_DESCRIPTOR);

impl UserDescriptor {
    fn current() -> Outcome<Self> {
        struct Token(HANDLE);
        impl Drop for Token {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
        (|| -> windows::core::Result<_> {
            unsafe {
                let mut token = HANDLE::default();
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
                let token = Token(token);
                let mut bytes = 0;
                let _ = GetTokenInformation(token.0, TokenUser, None, 0, &mut bytes);
                let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
                GetTokenInformation(
                    token.0,
                    TokenUser,
                    Some(buffer.as_mut_ptr().cast()),
                    bytes,
                    &mut bytes,
                )?;
                let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
                let mut sid_text = PWSTR::null();
                ConvertSidToStringSidW(user.User.Sid, &mut sid_text)?;
                let sid = sid_text.to_string();
                LocalFree(Some(HLOCAL(sid_text.0.cast())));
                // Match the user SID for the connecting process, including the
                // user's normal non-elevated applications.
                let sddl = HSTRING::from(format!("D:(A;;CC;;;{})", sid?));
                let mut descriptor = PSECURITY_DESCRIPTOR::default();
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    &sddl,
                    1,
                    &mut descriptor,
                    None,
                )?;
                Ok(Self(descriptor))
            }
        })()
        .map_err(|error| format!("Identify the current Windows user for routing. {error}"))
    }

    fn blob(&self) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB {
            size: unsafe { windows::Win32::Security::GetSecurityDescriptorLength(self.0) },
            data: self.0.0.cast(),
        }
    }
}

impl Drop for UserDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

fn scoped_conditions(user: &mut FWP_BYTE_BLOB) -> [FWPM_FILTER_CONDITION0; 2] {
    [
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: user },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        },
    ]
}

fn app_suffix(name: &ProcessName) -> Vec<u16> {
    // Microsoft's FWP_MATCH_PREFIX compares a suffix. Include the path separator
    // so alsochrome.exe never matches a rule for chrome.exe.
    "\\".encode_utf16()
        .chain(name.as_str().encode_utf16())
        .chain([0])
        .collect()
}

fn app_condition(blob: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_PREFIX,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        },
    }
}

fn interface_condition(luid: &u64, comparison: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        matchType: comparison,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint64: (luid as *const u64).cast_mut(),
            },
        },
    }
}

pub fn probe_policy(
    api: &PolicyApi,
    tunnel: u64,
    process: &ProcessName,
    destination: SocketAddrV4,
) -> Outcome<Session> {
    let target = route(Family::V4, Some(tunnel))
        .ok_or("Windows did not install a usable IPv4 route on the tunnel interface.")?;
    let session = Session::open()?;
    let sublayer = session.sublayer()?;
    let user = UserDescriptor::current()?;
    let mut user_blob = user.blob();
    let mut suffix = app_suffix(process);
    let mut app_blob = FWP_BYTE_BLOB {
        size: (suffix.len() * size_of::<u16>()) as u32,
        data: suffix.as_mut_ptr().cast(),
    };
    let mut conditions = scoped_conditions(&mut user_blob).to_vec();
    conditions.extend([
        app_condition(&mut app_blob),
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: u32::from_be_bytes(destination.ip().octets()),
                },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint16: destination.port(),
                },
            },
        },
    ]);
    // Install the direct-route block first so a failed probe cannot leave the host.
    conditions.push(interface_condition(&tunnel, FWP_MATCH_NOT_EQUAL));
    session.filter(Family::V4, sublayer, FWP_ACTION_BLOCK, 40, &mut conditions)?;
    conditions.pop();
    session.policy(api, Family::V4, 30, target, &conditions)?;
    Ok(session)
}

#[derive(Clone, Copy)]
enum Address {
    V4(u32),
    V6([u8; 16]),
}

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn version(self) -> FWP_IP_VERSION {
        match self {
            Self::V4 => FWP_IP_VERSION_V4,
            Self::V6 => FWP_IP_VERSION_V6,
        }
    }

    fn layer(self) -> GUID {
        match self {
            Self::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        }
    }

    fn probe(self) -> SOCKADDR_INET {
        match self {
            Self::V4 => SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                        },
                    },
                    ..Default::default()
                },
            },
            Self::V6 => SOCKADDR_INET {
                Ipv6: SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: std::net::Ipv6Addr::new(
                                0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
                            )
                            .octets(),
                        },
                    },
                    ..Default::default()
                },
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Route {
    luid: u64,
    source: Address,
}

fn route(family: Family, interface: Option<u64>) -> Option<Route> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let interface = interface.map(|value| NET_LUID_LH { Value: value });
    unsafe {
        // This is a routing-table lookup. It sends no network traffic.
        let result = GetBestRoute2(
            interface.as_ref().map(|luid| luid as *const _),
            0,
            None,
            &family.probe(),
            0,
            &mut row,
            &mut source,
        );
        if result.0 != 0 || interface.is_some_and(|luid| luid.Value != row.InterfaceLuid.Value) {
            return None;
        }
        let source = match (family, source.si_family) {
            (Family::V4, AF_INET) => {
                let ipv4 = u32::from_be_bytes(source.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                if ipv4 == 0 {
                    return None;
                }
                Address::V4(ipv4)
            }
            (Family::V6, AF_INET6) => {
                let octets = source.Ipv6.sin6_addr.u.Byte;
                let address = std::net::Ipv6Addr::from(octets);
                if address.is_unspecified() || address.is_unicast_link_local() {
                    return None;
                }
                Address::V6(octets)
            }
            _ => return None,
        };
        Some(Route {
            luid: row.InterfaceLuid.Value,
            source,
        })
    }
}

pub struct DirectRoutes([Option<Route>; 2]);

impl DirectRoutes {
    pub fn read() -> Self {
        Self([route(Family::V4, None), route(Family::V6, None)])
    }
}

pub fn apply(
    api: &PolicyApi,
    profile: &Profile,
    tunnel: u64,
    direct: &DirectRoutes,
) -> Outcome<Session> {
    let session = Session::open()?;
    let ipv4 = route(Family::V4, Some(tunnel))
        .ok_or("Windows did not install a usable IPv4 route on the tunnel interface.")?;
    let vpn_routes = [Some(ipv4), route(Family::V6, Some(tunnel))];
    let normal_routes = DirectRoutes::read();
    if normal_routes
        .0
        .iter()
        .flatten()
        .any(|route| route.luid == tunnel)
    {
        return Err(
            "The tunnel interface unexpectedly changed the machine's default egress.".into(),
        );
    }

    let user = UserDescriptor::current()?;
    let mut user_blob = user.blob();
    checked(
        unsafe { FwpmTransactionBegin0(session.0, 0) },
        "Begin the Windows filtering transaction",
    )?;
    let result = (|| {
        let sublayer = session.sublayer()?;
        for (index, family) in [Family::V4, Family::V6].into_iter().enumerate() {
            let conditions = scoped_conditions(&mut user_blob);
            if profile.mode == Mode::Bypass {
                if let Some(route) = vpn_routes[index] {
                    session.policy(api, family, 10, route, &conditions)?;
                }
                let mut guard = conditions.to_vec();
                if vpn_routes[index].is_some() {
                    guard.push(interface_condition(&tunnel, FWP_MATCH_NOT_EQUAL));
                }
                session.filter(family, sublayer, FWP_ACTION_BLOCK, 10, &mut guard)?;
            }
            for name in &profile.applications {
                let mut suffix = app_suffix(name);
                let mut blob = FWP_BYTE_BLOB {
                    size: (suffix.len() * size_of::<u16>()) as u32,
                    data: suffix.as_mut_ptr().cast(),
                };
                let mut conditions = conditions.to_vec();
                conditions.push(app_condition(&mut blob));
                let target = if profile.mode == Mode::Allow {
                    vpn_routes[index]
                } else {
                    direct.0[index]
                };
                if let Some(target) = target {
                    session.policy(api, family, 30, target, &conditions)?;
                    if profile.mode == Mode::Bypass {
                        conditions.push(interface_condition(&target.luid, FWP_MATCH_EQUAL));
                        session.filter(family, sublayer, FWP_ACTION_PERMIT, 30, &mut conditions)?;
                        conditions.pop();
                    }
                    conditions.push(interface_condition(&target.luid, FWP_MATCH_NOT_EQUAL));
                }
                session.filter(family, sublayer, FWP_ACTION_BLOCK, 40, &mut conditions)?;
            }
        }
        checked(
            unsafe { FwpmTransactionCommit0(session.0) },
            "Commit the Windows process routing policies",
        )
    })();
    if let Err(error) = result {
        unsafe {
            FwpmTransactionAbort0(session.0);
        }
        return Err(error);
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn suffix_matches_an_entire_executable_basename() {
        let suffix = app_suffix(&ProcessName::parse("ChRoMe.ExE").unwrap());
        assert_eq!(suffix, "\\chrome.exe\0".encode_utf16().collect::<Vec<_>>());
    }

    #[test]
    #[ignore = "requires a Windows host with a working default IPv4 route"]
    fn finds_the_current_direct_ipv4_interface() {
        let routes = DirectRoutes::read();
        let ipv4 = routes.0[0].expect("expected Windows to report an IPv4 default path");
        let bound = route(Family::V4, Some(ipv4.luid)).expect("expected an interface-scoped route");
        assert_eq!(bound.luid, ipv4.luid);
    }

    #[test]
    #[ignore = "requires an elevated Windows test session"]
    fn native_guard_distinguishes_same_basename_from_lookalike() {
        let system =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let folder =
            std::env::temp_dir().join(format!("gatesplit-name-test-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let selected = folder.join("gatesplit-firewall-test.exe");
        let lookalike = folder.join("other-gatesplit-firewall-test.exe");
        let result = (|| -> Outcome<()> {
            for path in [&selected, &lookalike] {
                fs::copy(system.join("curl.exe"), path).map_err(|error| error.to_string())?;
            }
            let probe = |path: &std::path::Path| {
                Command::new(path)
                    .args([
                        "--ipv4",
                        "--noproxy",
                        "*",
                        "--fail",
                        "--silent",
                        "--max-time",
                        "6",
                        "https://www.cloudflare.com/",
                    ])
                    .output()
                    .map(|output| output.status.success())
                    .map_err(|error| error.to_string())
            };
            if !probe(&selected)? {
                return Err("No direct test connectivity.".into());
            }
            let session = Session::open()?;
            let sublayer = session.sublayer()?;
            let user = UserDescriptor::current()?;
            let mut user = user.blob();
            let mut suffix = app_suffix(&ProcessName::from_path(&selected)?);
            let mut blob = FWP_BYTE_BLOB {
                size: (suffix.len() * size_of::<u16>()) as u32,
                data: suffix.as_mut_ptr().cast(),
            };
            let mut conditions = scoped_conditions(&mut user).to_vec();
            conditions.push(app_condition(&mut blob));
            session.filter(Family::V4, sublayer, FWP_ACTION_BLOCK, 10, &mut conditions)?;
            if probe(&selected)? || !probe(&lookalike)? {
                return Err("Windows did not enforce the expected name match.".into());
            }
            drop(session);
            if !probe(&selected)? {
                return Err("Closing the WFP session did not restore connectivity.".into());
            }
            Ok(())
        })();
        for path in [&selected, &lookalike] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(folder).unwrap();
        result.unwrap();
    }
}
