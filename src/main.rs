#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(all(windows, test))]
mod adapter;
#[cfg(windows)]
mod connections;
#[cfg(windows)]
mod directory;
#[cfg(windows)]
mod divert;
#[cfg(windows)]
mod driver;
#[cfg(windows)]
mod latency;
#[cfg(any(windows, test))]
mod legacy;
#[cfg(windows)]
mod owners;
#[cfg(windows)]
mod packet;
#[cfg(any(windows, test))]
mod profile;
#[cfg(any(windows, test))]
mod relay;
#[cfg(all(windows, test))]
mod routing;
#[cfg(windows)]
mod steering;
#[cfg(windows)]
mod storage;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
mod vpn;
#[cfg(any(windows, test))]
mod wire;

#[cfg(windows)]
fn main() {
    let result = ui::run();
    driver::cleanup();
    if let Err(error) = result {
        ui::show_error(&error);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("GateSplit requires Windows 10 or Windows 11.");
}
