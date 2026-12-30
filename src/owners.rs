use std::{
    collections::HashMap,
    ffi::c_void,
    mem::{align_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::{Duration, Instant},
};

use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, STILL_ACTIVE, WAIT_TIMEOUT},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
        Security::{EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{
            GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
    core::PWSTR,
};

use crate::{
    packet::{Flow, Protocol},
    profile::{Mode, ProcessName, Profile},
};

#[derive(Clone, Copy)]
pub(crate) enum Decision {
    Direct,
    Tunnel,
    Unknown,
}

pub(crate) struct Owners {
    profile: Profile,
    user: User,
    processes: HashMap<u32, (Handle, Decision)>,
    table: Vec<u32>,
    next_cleanup: Instant,
}

impl Owners {
    pub(crate) fn new(profile: Profile) -> Result<Self, String> {
        let user = User::query(unsafe { GetCurrentProcess() })
            .map_err(|error| format!("Read Windows user identity. {error}"))?;
        Ok(Self {
            profile,
            user,
            processes: HashMap::new(),
            table: Vec::new(),
            next_cleanup: Instant::now(),
        })
    }

    pub(crate) fn decide(&mut self, flow: Flow, interface: u32) -> Result<Decision, String> {
        let owner = self.lookup(flow, interface)?;
        let Some(pid) = owner.0 else {
            return Ok(Decision::Unknown);
        };
        if owner.1 {
            return Ok(Decision::Unknown);
        }
        if pid == std::process::id() || pid == 4 {
            return Ok(Decision::Direct);
        }
        let now = Instant::now();
        if now >= self.next_cleanup {
            self.processes.retain(|_, (handle, _)| handle.running());
            self.next_cleanup = now + Duration::from_secs(10);
        }
        if let Some((handle, decision)) = self.processes.get(&pid)
            && handle.running()
        {
            return Ok(*decision);
        }
        self.processes.remove(&pid);
        let Some((handle, can_wait)) = Handle::open_owner(pid) else {
            return Ok(Decision::Unknown);
        };
        let Ok(user) = User::query(handle.0) else {
            return Ok(Decision::Unknown);
        };
        let tunnel = if unsafe { EqualSid(self.user.sid().User.Sid, user.sid().User.Sid) }.is_ok() {
            let Some(name) = handle.name() else {
                return Ok(Decision::Unknown);
            };
            (self.profile.mode == Mode::Allow) == self.profile.applications.contains(&name)
        } else {
            false
        };
        if !handle.active(can_wait) {
            return Ok(Decision::Unknown);
        }
        let decision = if tunnel {
            Decision::Tunnel
        } else {
            Decision::Direct
        };
        if can_wait {
            self.processes.insert(pid, (handle, decision));
        }
        Ok(decision)
    }

    fn lookup(&mut self, flow: Flow, interface: u32) -> Result<(Option<u32>, bool), String> {
        let af4 = u32::from(AF_INET.0);
        let af6 = u32::from(AF_INET6.0);
        let mut found = (None, false);
        let mut record = |pid| {
            if pid != 0 {
                found.1 |= found.0.is_some_and(|previous| previous != pid);
                found.0 = Some(pid);
            }
        };
        let local = flow.local.ip();
        let remote = flow.remote.ip();
        let local_port = flow.local.port();
        let remote_port = flow.remote.port();
        let port = |raw| u16::from_be(raw as u16);
        let v4 = |raw: u32| Ipv4Addr::from(raw.to_ne_bytes());
        match (flow.protocol, local, remote) {
            (Protocol::Tcp, IpAddr::V4(local), IpAddr::V4(remote)) => {
                for row in table::<MIB_TCPROW_OWNER_PID>(&mut self.table, |ptr, size| unsafe {
                    GetExtendedTcpTable(ptr, size, false, af4, TCP_TABLE_OWNER_PID_ALL, 0)
                })? {
                    if port(row.dwLocalPort) == local_port
                        && port(row.dwRemotePort) == remote_port
                        && v4(row.dwLocalAddr) == local
                        && v4(row.dwRemoteAddr) == remote
                    {
                        record(row.dwOwningPid);
                    }
                }
            }
            (Protocol::Tcp, IpAddr::V6(local), IpAddr::V6(remote)) => {
                for row in table::<MIB_TCP6ROW_OWNER_PID>(&mut self.table, |ptr, size| unsafe {
                    GetExtendedTcpTable(ptr, size, false, af6, TCP_TABLE_OWNER_PID_ALL, 0)
                })? {
                    if port(row.dwLocalPort) == local_port
                        && port(row.dwRemotePort) == remote_port
                        && row.ucLocalAddr == local.octets()
                        && row.ucRemoteAddr == remote.octets()
                        && scope_matches(row.dwLocalScopeId, interface)
                    {
                        record(row.dwOwningPid);
                    }
                }
            }
            (Protocol::Udp, IpAddr::V4(local), _) => {
                for row in table::<MIB_UDPROW_OWNER_PID>(&mut self.table, |ptr, size| unsafe {
                    GetExtendedUdpTable(ptr, size, false, af4, UDP_TABLE_OWNER_PID, 0)
                })? {
                    let address = v4(row.dwLocalAddr);
                    if port(row.dwLocalPort) == local_port
                        && (address == local || address.is_unspecified())
                    {
                        record(row.dwOwningPid);
                    }
                }

                for row in table::<MIB_UDP6ROW_OWNER_PID>(&mut self.table, |ptr, size| unsafe {
                    GetExtendedUdpTable(ptr, size, false, af6, UDP_TABLE_OWNER_PID, 0)
                })? {
                    let address = Ipv6Addr::from(row.ucLocalAddr);
                    if port(row.dwLocalPort) == local_port
                        && (address.is_unspecified() || address.to_ipv4_mapped() == Some(local))
                    {
                        record(row.dwOwningPid);
                    }
                }
            }
            (Protocol::Udp, IpAddr::V6(local), _) => {
                for row in table::<MIB_UDP6ROW_OWNER_PID>(&mut self.table, |ptr, size| unsafe {
                    GetExtendedUdpTable(ptr, size, false, af6, UDP_TABLE_OWNER_PID, 0)
                })? {
                    let address = Ipv6Addr::from(row.ucLocalAddr);
                    if port(row.dwLocalPort) == local_port
                        && (address == local || address.is_unspecified())
                        && scope_matches(row.dwLocalScopeId, interface)
                    {
                        record(row.dwOwningPid);
                    }
                }
            }
            _ => {}
        }
        Ok(found)
    }
}

fn scope_matches(scope: u32, interface: u32) -> bool {
    scope == 0 || scope == interface
}

fn table<T: Copy>(
    storage: &mut Vec<u32>,
    read: impl Fn(Option<*mut c_void>, *mut u32) -> u32,
) -> Result<&[T], String> {
    assert!(align_of::<T>() <= align_of::<u32>());
    if storage.is_empty() {
        storage.resize(1024, 0);
    }
    for _ in 0..4 {
        let mut bytes = (storage.len() * size_of::<u32>()) as u32;
        match read(Some(storage.as_mut_ptr().cast()), &mut bytes) {
            0 => {
                let count = storage[0] as usize;
                let used = size_of::<u32>().saturating_add(count.saturating_mul(size_of::<T>()));
                if used > bytes as usize {
                    return Err("Windows returned an invalid socket table.".into());
                }

                return Ok(unsafe {
                    std::slice::from_raw_parts(storage.as_ptr().add(1).cast(), count)
                });
            }
            error if error == ERROR_INSUFFICIENT_BUFFER.0 => {
                storage.resize((bytes as usize).div_ceil(size_of::<u32>()), 0);
            }
            error => {
                return Err(format!(
                    "Read the Windows socket ownership table ({error})."
                ));
            }
        }
    }
    Err("The Windows socket ownership table did not stabilize.".into())
}

struct Handle(HANDLE);

unsafe impl Send for Handle {}

impl Handle {
    fn open_owner(pid: u32) -> Option<(Self, bool)> {
        // Windows can deny SYNCHRONIZE on service processes such as Dnscache
        // even when it allows querying the image and user. Never cache a PID
        // without a waitable handle to detect exit and reuse.
        let query = PROCESS_QUERY_LIMITED_INFORMATION;
        if let Ok(handle) = unsafe { OpenProcess(query | PROCESS_SYNCHRONIZE, false, pid) } {
            return Some((Self(handle), true));
        }
        unsafe { OpenProcess(query, false, pid) }
            .ok()
            .map(|h| (Self(h), false))
    }

    fn active(&self, can_wait: bool) -> bool {
        if can_wait {
            return self.running();
        }
        let mut code = 0;
        unsafe { GetExitCodeProcess(self.0, &mut code) }.is_ok() && code == STILL_ACTIVE.0 as u32
    }

    fn running(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }

    fn name(&self) -> Option<ProcessName> {
        let mut path = vec![0u16; 32_768];
        let mut length = path.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                self.0,
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut length,
            )
        }
        .ok()?;
        let path = String::from_utf16(&path[..length as usize]).ok()?;
        ProcessName::from_path(Path::new(&path)).ok()
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct User(Vec<usize>);

impl User {
    fn query(process: HANDLE) -> windows::core::Result<Self> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }?;
        let token = Handle(token);
        let mut length = 0;
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut length) };
        let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                length,
                &mut length,
            )
        }?;
        Ok(Self(buffer))
    }

    fn sid(&self) -> &TOKEN_USER {
        unsafe { &*self.0.as_ptr().cast::<TOKEN_USER>() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limited_query_handle_verifies_owner_without_wait_access() {
        let h = Handle(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, std::process::id()).unwrap()
        });
        assert!(!h.running());
        assert!(h.active(false));
        assert!(h.name().is_some());
        let user = User::query(h.0).unwrap();
        let current = User::query(unsafe { GetCurrentProcess() }).unwrap();
        assert!(unsafe { EqualSid(current.sid().User.Sid, user.sid().User.Sid) }.is_ok());
    }
}
