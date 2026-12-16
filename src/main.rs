#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod adapter;
#[cfg(any(windows, test))]
mod legacy;
#[cfg(any(windows, test))]
mod profile;
#[cfg(any(windows, test))]
mod relay;
#[cfg(windows)]
mod routing;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
mod vpn;
#[cfg(any(windows, test))]
mod wire;

#[cfg(windows)]
fn main() {
    if let Err(error) = ui::run() {
        ui::show_error(&error);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("GateSplit requires Windows 11.");
}
