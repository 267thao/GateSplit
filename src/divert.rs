use crate::relay::Transport;
use std::{
    ffi::{CString, c_char},
    mem::transmute,
    net::SocketAddr,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use windows::{
    Win32::{
        Foundation::{ERROR_HOST_UNREACHABLE, ERROR_NO_DATA, FreeLibrary, HANDLE, HMODULE},
        System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LoadLibraryExW,
        },
    },
    core::{BOOL, PCSTR, PCWSTR},
};

const MAX_PACKET: usize = 40 + 65_535;
const OUTBOUND: u32 = 1 << 17;
const FILTER: &str = "outbound and !loopback and \
    (tcp or udp or (ip and (ip.Protocol == 6 or ip.Protocol == 17)))";

type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type Recv = unsafe extern "C" fn(HANDLE, *mut u8, u32, *mut u32, *mut Address) -> BOOL;
type SendPacket = unsafe extern "C" fn(HANDLE, *const u8, u32, *mut u32, *const Address) -> BOOL;
type Shutdown = unsafe extern "C" fn(HANDLE, i32) -> BOOL;
type Close = unsafe extern "C" fn(HANDLE) -> BOOL;
type Checksums = unsafe extern "C" fn(*mut u8, u32, *mut Address, u64) -> BOOL;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub(crate) struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    data: [u32; 16],
}

const _: () = assert!(size_of::<Address>() == 80);

impl Address {
    pub(crate) fn inbound(self) -> Self {
        Self {

            data: self.data,
            flags: self.flags & !OUTBOUND,
            ..Self::default()
        }
    }

    pub(crate) fn interface(self) -> u32 {
        self.data[0]
    }
}

pub(crate) struct Packet {
    pub(crate) bytes: Vec<u8>,
    pub(crate) address: Address,
}

pub(crate) struct Api {
    _library: Library,
    open: Open,
    recv: Recv,
    send: SendPacket,
    shutdown: Shutdown,
    close: Close,
    checksums: Checksums,
}

struct Library(HMODULE);


unsafe impl Send for Library {}
unsafe impl Sync for Library {}

impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

fn distribution_dir() -> Result<PathBuf, String> {
    #[cfg(test)]
    if let Some(directory) = std::env::var_os("GATESPLIT_TEST_WINDIVERT_DIR") {
        return std::path::absolute(directory).map_err(|error| error.to_string());
    }
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    Ok(exe
        .parent()
        .ok_or("Could not locate GateSplit.")?
        .to_owned())
}

impl Api {
    pub(crate) fn load() -> Result<Self, String> {
        let directory = distribution_dir()?;
        if !directory.join("WinDivert64.sys").is_file() {
            return Err("Place the signed WinDivert64.sys beside GateSplit.".into());
        }
        Self::load_library(&directory.join("WinDivert.dll"))
    }

    fn load_library(path: &Path) -> Result<Self, String> {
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
            .map_err(|error| format!("Load WinDivert.dll beside GateSplit. {error}"))?,
        );
        macro_rules! symbol {
            ($name:literal, $signature:ty) => {{
                let name = concat!($name, "\0");
                let pointer = unsafe { GetProcAddress(library.0, PCSTR(name.as_ptr())) }
                    .ok_or(concat!("WinDivert is missing ", $name, "."))?;
                unsafe { transmute::<unsafe extern "system" fn() -> isize, $signature>(pointer) }
            }};
        }
        Ok(Self {
            open: symbol!("WinDivertOpen", Open),
            recv: symbol!("WinDivertRecv", Recv),
            send: symbol!("WinDivertSend", SendPacket),
            shutdown: symbol!("WinDivertShutdown", Shutdown),
            close: symbol!("WinDivertClose", Close),
            checksums: symbol!("WinDivertHelperCalcChecksums", Checksums),
            _library: library,
        })
    }
}

pub(crate) struct Device {
    api: Api,
    handle: HANDLE,
}


unsafe impl Send for Device {}
unsafe impl Sync for Device {}

impl Device {
    pub(crate) fn routing_filter(
        (transport, local, remote): (Transport, SocketAddr, SocketAddr),
    ) -> String {
        let protocol = match transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let ip = if local.is_ipv4() { "ip" } else { "ipv6" };
        format!(
            "({FILTER}) and (!{ip} or !{protocol} or {ip}.SrcAddr != {} or {protocol}.SrcPort != {} or {ip}.DstAddr != {} or {protocol}.DstPort != {})",
            local.ip(), local.port(), remote.ip(), remote.port()
        )
    }

    pub(crate) fn open_filter(filter: &str) -> Result<Arc<Self>, String> {
        Self::open_layer(filter, 0, 0)
    }

    pub(crate) fn observe(layer: i32, protocol: crate::packet::Protocol) -> Result<Arc<Self>, String> {
        // SNIFF | RECV_ONLY: metadata only, never block socket operations.
        let filter = match protocol {
            crate::packet::Protocol::Tcp => "protocol == 6",
            crate::packet::Protocol::Udp => "protocol == 17",
        };
        Self::open_layer(filter, layer, 1 | 4)
    }

    pub(crate) fn next_port(&self) -> Result<Option<u16>, String> {
        let mut address = Address::default();
        if unsafe {
            (self.api.recv)(self.handle, std::ptr::null_mut(), 0,
                std::ptr::null_mut(), &mut address)
        }.as_bool() {
            // FLOW and SOCKET share the same host-order LocalPort at byte 52.
            return Ok(Some(address.data[13] as u16));
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_NO_DATA.0 as i32) {
            return Ok(None);
        }
        Err(last_error("Read WinDivert connection event"))
    }

    fn open_layer(filter: &str, layer: i32, flags: u64) -> Result<Arc<Self>, String> {
        let api = Api::load()?;
        let filter = CString::new(filter).map_err(|error| error.to_string())?;
        let absent = layer == 0 && crate::driver::absent();
        let handle = unsafe { (api.open)(filter.as_ptr(), layer, 0, flags) };
        if handle.is_invalid() {
            return Err(last_error("Start the signed WinDivert packet driver"));
        }
        if absent {
            crate::driver::remember_start();
        }
        Ok(Arc::new(Self { api, handle }))
    }

    // Snapshot existing handles using the same shutdown sequence as windivertctl.
    // NO_INSTALL ensures an exit check cannot load the driver.
    pub(crate) fn idle() -> bool {
        let Ok(snapshot) = Self::open_layer("true", 4, 1 | 4 | 0x10) else {
            return false;
        };
        if !unsafe { (snapshot.api.shutdown)(snapshot.handle, 3) }.as_bool() {
            return false;
        }
        matches!(snapshot.read(&mut Vec::new()), Ok(None))
    }

    pub(crate) fn read(&self, buffer: &mut Vec<u8>) -> Result<Option<Packet>, String> {
        buffer.resize(MAX_PACKET, 0);
        let mut length = 0;
        let mut address = Address::default();
        if !unsafe {
            (self.api.recv)(
                self.handle,
                buffer.as_mut_ptr(),
                MAX_PACKET as u32,
                &mut length,
                &mut address,
            )
        }
        .as_bool()
        {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_DATA.0 as i32) {
                Ok(None)
            } else {
                Err(format!("Read a WinDivert packet. {error}"))
            };
        }
        Ok(Some(Packet {
            bytes: buffer[..length as usize].to_vec(),
            address,
        }))
    }

    pub(crate) fn checksum(&self, bytes: &mut [u8], address: &mut Address) -> Result<(), String> {
        if unsafe { (self.api.checksums)(bytes.as_mut_ptr(), bytes.len() as u32, address, 0) }
            .as_bool()
        {
            Ok(())
        } else {
            Err("WinDivert could not calculate packet checksums.".into())
        }
    }

    pub(crate) fn inject(&self, packet: &mut Packet) -> Result<(), String> {
        self.checksum(&mut packet.bytes, &mut packet.address)?;
        let mut written = 0;
        let ok = unsafe {
            (self.api.send)(
                self.handle,
                packet.bytes.as_ptr(),
                packet.bytes.len() as u32,
                &mut written,
                &packet.address,
            )
        };
        if !ok.as_bool() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_HOST_UNREACHABLE.0 as i32) {


                return Ok(());
            }
            return Err(format!("Reinject a WinDivert packet. {error}"));
        }
        if written as usize != packet.bytes.len() {
            return Err("WinDivert reinjected an incomplete packet.".into());
        }
        Ok(())
    }

    pub(crate) fn stop_receiving(&self) -> Result<(), String> {
        if unsafe { (self.api.shutdown)(self.handle, 1) }.as_bool() {
            Ok(())
        } else {
            Err(last_error("Stop WinDivert packet reception"))
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.close)(self.handle);
        }
    }
}

fn last_error(operation: &str) -> String {
    format!("{operation}. {}", std::io::Error::last_os_error())
}
