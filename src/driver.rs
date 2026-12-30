use std::sync::atomic::{AtomicBool, Ordering};
use windows::{
    Win32::{Foundation::ERROR_SERVICE_DOES_NOT_EXIST, System::Services::*},
    core::{PCWSTR, w},
};

static STARTED: AtomicBool = AtomicBool::new(false);

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> windows::core::Result<Service> {
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.map(Service)
}

pub(crate) fn absent() -> bool {
    let Ok(manager) = manager() else { return false };
    match unsafe { OpenServiceW(manager.0, w!("WinDivert"), SERVICE_QUERY_CONFIG) }.map(Service) {
        Err(err) => err.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult(),
        Ok(_) => false,
    }
}

pub(crate) fn remember_start() {
    STARTED.store(true, Ordering::Release);
}

fn bundled_driver(service: &Service) -> bool {
    // QueryServiceConfigW caps the variable-size result at 8 KiB.
    let mut buffer = [0usize; 8192 / size_of::<usize>()];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut needed = 0;
    if unsafe { QueryServiceConfigW(service.0, Some(config), 8192, &mut needed) }.is_err() {
        return false;
    }
    let config = unsafe { &*config };
    if config.dwServiceType != SERVICE_KERNEL_DRIVER || config.lpBinaryPathName.is_null() {
        return false;
    }
    let Ok(raw) = (unsafe { config.lpBinaryPathName.to_string() }) else {
        return false;
    };
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let expected = exe.with_file_name("WinDivert64.sys");
    let path = raw.trim_matches('"');
    let path = path.strip_prefix(r"\??\").unwrap_or(path);
    expected
        .to_str()
        .is_some_and(|p| p.eq_ignore_ascii_case(path))
}

// Run only after the UI and its sessions have dropped. An unknown owner,
// an inaccessible service or a failed snapshot always means leave it alone.
pub(crate) fn cleanup() {
    if !STARTED.swap(false, Ordering::AcqRel) {
        return;
    }
    let Ok(manager) = manager() else { return };
    let Ok(service) = (unsafe {
        OpenServiceW(
            manager.0,
            w!("WinDivert"),
            SERVICE_QUERY_CONFIG | SERVICE_STOP,
        )
    })
    .map(Service) else {
        return;
    };
    if bundled_driver(&service) && crate::divert::Device::idle() {
        let mut status = SERVICE_STATUS::default();
        let _ = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    }
}
