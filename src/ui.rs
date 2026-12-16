use std::{
    cell::RefCell,
    collections::BTreeSet,
    fs,
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::Command,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use windows::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::{
            COLOR_WINDOW, DEFAULT_GUI_FONT, GetMonitorInfoW, GetStockObject, HBRUSH,
            MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
        },
        System::{
            LibraryLoader::GetModuleHandleW, SystemInformation::GetSystemWindowsDirectoryW,
            Threading::CreateMutexW,
        },
        UI::{
            Controls::{Dialogs::*, *},
            HiDpi::GetDpiForSystem,
            Input::KeyboardAndMouse::{EnableWindow, SetFocus, VK_RETURN},
            Shell::{
                IsUserAnAdmin, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
                NIM_SETFOCUS, NIM_SETVERSION, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
                Shell_NotifyIconW, ShellExecuteW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::{PCWSTR, PWSTR, w},
};

use crate::{
    directory::{self, RelayEntry, RelayId, RelayProfile, SavedRelay},
    divert::Api,
    latency,
    profile::{Mode, ProcessName, ProcessProfile, ProcessProfiles, Profile, Settings},
    relay::Transport,
    vpn::{self, Session},
    wire::PingReading,
};

const ADD: usize = 101;
const REMOVE: usize = 102;
const CONNECT: usize = 103;
const DISCONNECT: usize = 104;
const LIST: usize = 105;
const ADD_NAME: usize = 106;
const PICK_PROFILE: usize = 107;
const COUNTRY: usize = 108;
const REFRESH_RELAYS: usize = 109;
const RELAY_LIST: usize = 110;
const CONNECT_RELAY: usize = 111;
const OPEN_DIRECTORY: usize = 112;
const RELAY_SOURCE: usize = 113;
const PROCESS_PROFILE: usize = 114;
const ADD_PROFILE: usize = 115;
const RENAME_PROFILE: usize = 116;
const DELETE_PROFILE: usize = 117;
const SAVE_PROFILE: usize = 118;
const CANCEL_PROFILE: usize = 119;
const SAVE_CURRENT_RELAY: usize = 120;
const EXIT_APP: usize = 121;
const SHOW_APP: usize = 122;
const EXPORT_RELAY: usize = 123;
const DELETE_SAVED_RELAY: usize = 124;
const OPEN_RELAY_FOLDER: usize = 125;
const TRAY_ID: u32 = 1;
const TRAY_MESSAGE: u32 = WM_APP + 1;
const EXIT_MESSAGE: u32 = WM_APP + 2;
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const WINDOW_WIDTH: i32 = 588;
const WINDOW_HEIGHT: i32 = 535;
const DIRECTORY_HEIGHT: i32 = 357;
const APP_ICON: PCWSTR = PCWSTR(std::ptr::without_provenance(1));
const DIRECTORY_CLASS: PCWSTR = w!("GateSplitRelayDirectory");
const WINDOW_STYLE_MAIN: WINDOW_STYLE =
    WINDOW_STYLE(WS_OVERLAPPED.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_MINIMIZEBOX.0);
const DIRECTORY_STYLE: WINDOW_STYLE = WINDOW_STYLE(WS_POPUP.0 | WS_CAPTION.0 | WS_SYSMENU.0);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn format_uptime(uptime: Duration) -> String {
    let seconds = uptime.as_secs();
    let hours = seconds / 3_600;
    let minutes = (seconds / 60) % 60;
    if hours >= 24 {
        format!("{}d {}h", hours / 24, hours % 24)
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {}s", seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

fn tray_data(window: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: TRAY_ID,
        ..Default::default()
    }
}

fn add_tray_icon(window: HWND) -> bool {
    let mut tray = tray_data(window);
    tray.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    tray.uCallbackMessage = TRAY_MESSAGE;
    for (cell, unit) in tray.szTip.iter_mut().zip("GateSplit".encode_utf16()) {
        *cell = unit;
    }
    unsafe {
        tray.hIcon = HICON(GetClassLongPtrW(window, GCLP_HICONSM) as *mut _);
        if !Shell_NotifyIconW(NIM_ADD, &tray).as_bool() {
            return false;
        }
        tray.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        if Shell_NotifyIconW(NIM_SETVERSION, &tray).as_bool() {
            return true;
        }
        let _ = Shell_NotifyIconW(NIM_DELETE, &tray);
        false
    }
}

fn show_main_window(window: HWND) {
    unsafe {
        let _ = ShowWindow(window, SW_RESTORE);
        let _ = SetForegroundWindow(window);
    }
}

fn tray_menu(window: HWND, location: WPARAM) -> windows::core::Result<()> {
    let x = location.0 as i16 as i32;
    let y = (location.0 >> 16) as i16 as i32;
    unsafe {
        let menu = CreatePopupMenu()?;
        let result = (|| {
            AppendMenuW(menu, MF_STRING, SHOW_APP, w!("Show"))?;
            AppendMenuW(menu, MF_STRING, EXIT_APP, w!("Exit"))?;
            let _ = SetForegroundWindow(window);
            let selected = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                x,
                y,
                None,
                window,
                None,
            )
            .0;
            // Dismiss the menu correctly when the user clicks elsewhere.
            let _ = PostMessageW(Some(window), WM_NULL, WPARAM(0), LPARAM(0));
            if selected == 0 {
                let _ = Shell_NotifyIconW(NIM_SETFOCUS, &tray_data(window));
            } else {
                PostMessageW(
                    Some(window),
                    WM_COMMAND,
                    WPARAM(selected as usize),
                    LPARAM(0),
                )?;
            }
            Ok(())
        })();
        let _ = DestroyMenu(menu);
        result
    }
}

fn window_rect(
    dpi: u32,
    height: i32,
    style: WINDOW_STYLE,
    extended_style: WINDOW_EX_STYLE,
) -> windows::core::Result<RECT> {
    let mut rect = RECT {
        right: WINDOW_WIDTH * dpi as i32 / 96,
        bottom: height * dpi as i32 / 96,
        ..Default::default()
    };
    unsafe { AdjustWindowRectEx(&mut rect, style, false, extended_style) }?;
    Ok(RECT {
        right: rect.right - rect.left,
        bottom: rect.bottom - rect.top,
        ..Default::default()
    })
}

fn directory_position(
    owner: RECT,
    work_area: RECT,
    width: i32,
    height: i32,
    gap: i32,
) -> (i32, i32) {
    let right = owner.right + gap;
    let left = owner.left - gap - width;
    let x = if right + width <= work_area.right {
        right
    } else if left >= work_area.left {
        left
    } else {
        owner.left + (owner.right - owner.left - width) / 2
    };
    (
        x.min(work_area.right - width).max(work_area.left),
        owner.top.min(work_area.bottom - height).max(work_area.top),
    )
}

fn register_window_class(
    instance: HINSTANCE,
    class: PCWSTR,
    procedure: WNDPROC,
) -> windows::core::Result<()> {
    let load_icon = |width, height| {
        unsafe {
            LoadImageW(
                Some(instance),
                APP_ICON,
                IMAGE_ICON,
                GetSystemMetrics(width),
                GetSystemMetrics(height),
                LR_SHARED,
            )
        }
        .map(|handle| HICON(handle.0))
    };
    let registration = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: procedure,
        hInstance: instance,
        lpszClassName: class,
        hCursor: unsafe { LoadCursorW(None, IDC_ARROW) }?,
        hIcon: load_icon(SM_CXICON, SM_CYICON)?,
        hIconSm: load_icon(SM_CXSMICON, SM_CYSMICON)?,
        hbrBackground: HBRUSH((COLOR_WINDOW.0 as usize + 1) as *mut _),
        ..Default::default()
    };
    if unsafe { RegisterClassExW(&registration) } == 0 {
        return Err(windows::core::Error::from_thread());
    }
    Ok(())
}

pub fn show_error(message: &str) {
    show_window_error(None, message);
}

fn show_window_error(owner: Option<HWND>, message: &str) {
    unsafe {
        MessageBoxW(
            owner,
            PCWSTR(wide(message).as_ptr()),
            w!("GateSplit"),
            MB_OK | MB_ICONERROR,
        )
    };
}

fn set_text(control: HWND, text: &str) {
    unsafe {
        let _ = SetWindowTextW(control, PCWSTR(wide(text).as_ptr()));
    }
}

fn get_text(control: HWND) -> String {
    let mut buffer = vec![0u16; unsafe { GetWindowTextLengthW(control) } as usize + 1];
    let count = unsafe { GetWindowTextW(control, &mut buffer) };
    String::from_utf16_lossy(&buffer[..count as usize])
}

fn choose_file(owner: HWND, filter: PCWSTR, title: PCWSTR) -> Result<Option<PathBuf>, String> {
    let mut name = [0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: filter,
        lpstrFile: PWSTR(name.as_mut_ptr()),
        nMaxFile: name.len() as u32,
        lpstrTitle: title,
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut dialog) }.as_bool() {
        let len = name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(name.len());
        let path = PathBuf::from(std::ffi::OsString::from_wide(&name[..len]));
        return Ok(Some(path));
    }
    let code = unsafe { CommDlgExtendedError() };
    if code.0 == 0 {
        Ok(None)
    } else {
        Err(format!("The file dialog returned error {}.", code.0))
    }
}

struct MutexHandle(HANDLE);

impl Drop for MutexHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct Layout {
    parent: HWND,
    instance: HINSTANCE,
    dpi: u32,
}

impl Layout {
    fn control(
        &self,
        class: PCWSTR,
        label: &str,
        style: WINDOW_STYLE,
        id: usize,
        bounds: [i32; 4],
    ) -> windows::core::Result<HWND> {
        let [x, y, width, height] = bounds.map(|unit| unit * self.dpi as i32 / 96);
        unsafe {
            let handle = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                PCWSTR(wide(label).as_ptr()),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                width,
                height,
                Some(self.parent),
                Some(HMENU(id as *mut _)),
                Some(self.instance),
                None,
            )?;
            let font = GetStockObject(DEFAULT_GUI_FONT);
            SendMessageW(
                handle,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
            Ok(handle)
        }
    }
}

#[derive(Default)]
struct State {
    directory_window: HWND,
    country: HWND,
    refresh_relays: HWND,
    relay_list: HWND,
    relay_status: HWND,
    connect_relay: HWND,
    export_relay: HWND,
    relay_source: HWND,
    save_current_relay: HWND,
    relay_choices: Vec<PathBuf>,
    local_profile_path: String,
    pick_profile: HWND,
    delete_saved_relay: HWND,
    mode: HWND,
    name: HWND,
    list: HWND,
    add: HWND,
    add_name: HWND,
    remove: HWND,
    connect: HWND,
    disconnect: HWND,
    status: HWND,
    exit_button: HWND,
    ping_label: HWND,
    storage: Option<PathBuf>,
    process_profiles: ProcessProfiles,
    profile_picker: HWND,
    add_profile: HWND,
    rename_profile: HWND,
    delete_profile: HWND,
    profile_name: HWND,
    save_profile: HWND,
    cancel_profile: HWND,
    editing_profile: Option<ProfileEdit>,
    relays: Vec<RelayEntry>,
    countries: Vec<String>,
    visible_relays: Vec<usize>,
    directory_opened: bool,
    directory_work: Option<Receiver<Result<Vec<RelayEntry>, String>>>,
    relay_export: Option<RelayExport>,
    work: Option<Receiver<Result<Option<ConnectedRelay>, String>>>,
    ping_work: Option<Receiver<Option<u32>>>,
    next_ping: Option<Instant>,
    session: Option<Session>,
    active_relay: Option<RelayProfile>,
    active_source: Option<RelaySource>,
    cache_warning: Option<String>,
    availability: Option<String>,
    reported_failure: Option<String>,
    connected: bool,
    closing: bool,
    tray_added: bool,
    taskbar_created: u32,
}

#[derive(Clone, Copy)]
enum ProfileEdit {
    Add,
    Rename(usize),
}

struct ConnectedRelay {
    session: Session,
    relay: RelayProfile,
    source: RelaySource,
}

struct RelayExport {
    work: Receiver<Result<PathBuf, String>>,
    connect: bool,
}

#[derive(Clone, Copy)]
enum RelaySource {
    Online,
    LocalFile,
    SavedLocal,
}

impl State {
    fn setup(&mut self, layout: Layout) -> windows::core::Result<()> {
        let common_controls = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES,
        };
        unsafe { InitCommonControlsEx(&common_controls) }.ok()?;
        let label = w!("STATIC");
        let button = w!("BUTTON");
        let edit = WS_TABSTOP | WS_BORDER | WINDOW_STYLE(ES_AUTOHSCROLL as u32);
        layout.control(label, "Relay source", WINDOW_STYLE(0), 0, [24, 18, 280, 20])?;
        layout.control(
            button,
            "Browse relays...",
            WS_TABSTOP,
            OPEN_DIRECTORY,
            [422, 14, 142, 27],
        )?;
        self.relay_source = layout.control(
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            RELAY_SOURCE,
            [24, 49, 540, 218],
        )?;
        self.pick_profile = layout.control(
            button,
            "Choose file...",
            WS_TABSTOP,
            PICK_PROFILE,
            [449, 86, 115, 28],
        )?;
        self.delete_saved_relay = layout.control(
            button,
            "Delete saved relay",
            WS_TABSTOP,
            DELETE_SAVED_RELAY,
            [300, 86, 141, 28],
        )?;
        layout.control(
            button,
            "Open relay folder",
            WS_TABSTOP,
            OPEN_RELAY_FOLDER,
            [24, 86, 142, 28],
        )?;
        layout.control(
            label,
            "Routing mode",
            WINDOW_STYLE(0),
            0,
            [24, 149, 540, 20],
        )?;
        self.mode = layout.control(
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            0,
            [24, 172, 540, 140],
        )?;
        for (index, option) in [
            "Allowlist - only listed processes use the VPN",
            "Bypass list - listed processes use the direct connection",
        ]
        .into_iter()
        .enumerate()
        {
            unsafe {
                SendMessageW(
                    self.mode,
                    CB_INSERTSTRING,
                    Some(WPARAM(index)),
                    Some(LPARAM(wide(option).as_ptr() as isize)),
                );
            }
        }
        layout.control(
            label,
            "Process name (for example, chrome.exe)",
            WINDOW_STYLE(0),
            0,
            [24, 211, 540, 20],
        )?;
        self.name = layout.control(w!("EDIT"), "", edit, 0, [24, 234, 338, 30])?;
        self.add_name =
            layout.control(button, "Add name", WS_TABSTOP, ADD_NAME, [370, 234, 68, 30])?;
        self.add = layout.control(
            button,
            "Add executable...",
            WS_TABSTOP,
            ADD,
            [446, 234, 118, 30],
        )?;
        layout.control(
            label,
            "Process profile",
            WINDOW_STYLE(0),
            0,
            [24, 283, 86, 22],
        )?;
        self.profile_picker = layout.control(
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            PROCESS_PROFILE,
            [113, 279, 310, 170],
        )?;
        self.add_profile =
            layout.control(button, "+", WS_TABSTOP, ADD_PROFILE, [429, 279, 29, 26])?;
        self.rename_profile = layout.control(
            button,
            "Rename",
            WS_TABSTOP,
            RENAME_PROFILE,
            [464, 279, 64, 26],
        )?;
        self.delete_profile =
            layout.control(button, "−", WS_TABSTOP, DELETE_PROFILE, [534, 279, 30, 26])?;
        self.profile_name = layout.control(w!("EDIT"), "", edit, 0, [113, 279, 310, 26])?;
        self.save_profile =
            layout.control(button, "Save", WS_TABSTOP, SAVE_PROFILE, [429, 279, 61, 26])?;
        self.cancel_profile = layout.control(
            button,
            "Cancel",
            WS_TABSTOP,
            CANCEL_PROFILE,
            [496, 279, 68, 26],
        )?;
        self.show_profile_editor(false);
        self.list = layout.control(
            w!("LISTBOX"),
            "",
            WS_TABSTOP
                | WS_VSCROLL
                | WS_HSCROLL
                | WS_BORDER
                | WINDOW_STYLE((LBS_NOTIFY | LBS_NOINTEGRALHEIGHT) as u32),
            LIST,
            [24, 312, 540, 92],
        )?;
        self.remove = layout.control(button, "Remove", WS_TABSTOP, REMOVE, [24, 413, 96, 30])?;
        self.save_current_relay = layout.control(
            button,
            "Save current relay",
            WS_TABSTOP,
            SAVE_CURRENT_RELAY,
            [422, 413, 142, 29],
        )?;
        self.exit_button =
            layout.control(button, "Exit", WS_TABSTOP, EXIT_APP, [128, 413, 68, 30])?;
        self.ping_label = layout.control(label, "", WINDOW_STYLE(0), 0, [24, 458, 300, 23])?;
        self.status = layout.control(
            label,
            "Checking connection...",
            WINDOW_STYLE(0),
            0,
            [24, 489, 540, 43],
        )?;
        self.disconnect = layout.control(
            button,
            "Disconnect",
            WS_TABSTOP,
            DISCONNECT,
            [336, 455, 110, 32],
        )?;
        self.connect =
            layout.control(button, "Connect", WS_TABSTOP, CONNECT, [454, 455, 110, 32])?;
        self.setup_directory(&layout)?;
        self.load();
        self.reload_relay_choices();
        self.availability = Api::load().err();
        self.set_relays(Vec::new());
        self.refresh();
        unsafe {
            SendMessageW(self.name, EM_SETLIMITTEXT, Some(WPARAM(255)), None);
            SendMessageW(self.profile_name, EM_SETLIMITTEXT, Some(WPARAM(60)), None);
            let _ = SetFocus(Some(self.name));
        }
        Ok(())
    }

    fn setup_directory(&mut self, layout: &Layout) -> windows::core::Result<()> {
        let size = window_rect(
            layout.dpi,
            DIRECTORY_HEIGHT,
            DIRECTORY_STYLE,
            WS_EX_TOOLWINDOW,
        )?;
        self.directory_window = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                DIRECTORY_CLASS,
                w!("VPN Gate relays"),
                DIRECTORY_STYLE,
                0,
                0,
                size.right,
                size.bottom,
                Some(layout.parent),
                None,
                Some(layout.instance),
                None,
            )?
        };
        let layout = Layout {
            parent: self.directory_window,
            instance: layout.instance,
            dpi: layout.dpi,
        };
        let label = w!("STATIC");
        let button = w!("BUTTON");
        layout.control(label, "Country", WINDOW_STYLE(0), 0, [24, 22, 55, 22])?;
        self.country = layout.control(
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            COUNTRY,
            [82, 18, 220, 175],
        )?;
        self.refresh_relays = layout.control(
            button,
            "Refresh",
            WS_TABSTOP,
            REFRESH_RELAYS,
            [444, 18, 120, 26],
        )?;
        self.relay_list = layout.control(
            w!("SysListView32"),
            "",
            WS_TABSTOP | WS_BORDER | WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS),
            RELAY_LIST,
            [24, 56, 540, 230],
        )?;
        self.setup_relay_columns(layout.dpi)?;
        self.relay_status = layout.control(label, "", WINDOW_STYLE(0), 0, [24, 300, 278, 44])?;
        self.export_relay = layout.control(
            button,
            "Save profile",
            WS_TABSTOP,
            EXPORT_RELAY,
            [312, 300, 124, 30],
        )?;
        self.connect_relay = layout.control(
            button,
            "Connect relay",
            WS_TABSTOP,
            CONNECT_RELAY,
            [444, 300, 120, 30],
        )?;
        Ok(())
    }

    fn open_directory(&self, owner: HWND) -> windows::core::Result<()> {
        unsafe {
            if IsWindowVisible(self.directory_window).as_bool() {
                let _ = SetForegroundWindow(self.directory_window);
            } else {
                let mut main = RECT::default();
                let mut dialog = RECT::default();
                GetWindowRect(owner, &mut main)?;
                GetWindowRect(self.directory_window, &mut dialog)?;
                let monitor = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
                let mut info = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                let (left, top) = if GetMonitorInfoW(monitor, &mut info).as_bool() {
                    directory_position(
                        main,
                        info.rcWork,
                        dialog.right - dialog.left,
                        dialog.bottom - dialog.top,
                        (12 * GetDpiForSystem() / 96) as i32,
                    )
                } else {
                    (main.left, main.top)
                };
                SetWindowPos(
                    self.directory_window,
                    None,
                    left,
                    top,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                )?;
                let _ = ShowWindow(self.directory_window, SW_SHOW);
                let _ = SetFocus(Some(if self.relays.is_empty() {
                    self.refresh_relays
                } else {
                    self.relay_list
                }));
            }
        }
        Ok(())
    }

    fn mode(&self) -> Mode {
        if unsafe { SendMessageW(self.mode, CB_GETCURSEL, None, None) }.0 == 1 {
            Mode::Bypass
        } else {
            Mode::Allow
        }
    }

    fn settings(&self) -> Settings {
        Settings {
            profile_path: self.local_profile_path.clone(),
            mode: self.mode(),
            applications: self.process_profiles.applications().to_vec(),
        }
    }

    fn load(&mut self) {
        self.storage = std::env::var_os("LOCALAPPDATA")
            .map(|base| PathBuf::from(base).join("GateSplit").join("settings.txt"));
        let saved = self
            .storage
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok());
        let (settings, profiles) = ProcessProfiles::read(saved.as_deref());
        self.local_profile_path = settings.profile_path;
        unsafe {
            SendMessageW(
                self.mode,
                CB_SETCURSEL,
                Some(WPARAM(usize::from(settings.mode == Mode::Bypass))),
                None,
            );
        }
        self.process_profiles = profiles;
        self.draw_profiles();
    }

    fn relay_folder(&self) -> Option<PathBuf> {
        self.storage
            .as_ref()
            .and_then(|path| path.parent().map(PathBuf::from))
    }

    fn open_relay_folder(&self) -> Result<(), String> {
        let folder = self
            .relay_folder()
            .ok_or("Windows did not provide a LocalAppData folder.")?;
        fs::create_dir_all(&folder).map_err(|error| format!("Create the relay folder. {error}"))?;
        let mut windows_dir = [0u16; MAX_PATH as usize];
        let length = unsafe { GetSystemWindowsDirectoryW(Some(&mut windows_dir)) } as usize;
        if length == 0 || length >= windows_dir.len() {
            return Err("Could not locate the Windows installation directory.".into());
        }
        let explorer = PathBuf::from(std::ffi::OsString::from_wide(&windows_dir[..length]))
            .join("explorer.exe");
        // Explorer parses commas as switches outside quotes.
        let mut argument = std::ffi::OsString::from("\"");
        argument.push(folder.as_os_str());
        argument.push("\"");
        Command::new(explorer)
            .raw_arg(argument)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("Open the relay folder in File Explorer. {error}"))
    }

    fn reload_relay_choices(&mut self) {
        let preferred = PathBuf::from(&self.local_profile_path);
        self.relay_choices = self
            .relay_folder()
            .and_then(|folder| fs::read_dir(folder).ok())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("ovpn"))
                    && path.is_file()
            })
            .collect();
        self.relay_choices
            .sort_by_cached_key(|path| path.to_string_lossy().to_lowercase());
        if preferred.is_file() {
            self.relay_choices
                .retain(|path| !path.as_os_str().eq_ignore_ascii_case(preferred.as_os_str()));
            self.relay_choices.insert(0, preferred);
        } else if let Some(index) = self.relay_choices.iter().position(|path| {
            path.file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("last-relay.ovpn"))
        }) {
            self.relay_choices.swap(0, index);
        }
        self.local_profile_path = self
            .relay_choices
            .first()
            .map_or_else(String::new, |path| path.to_string_lossy().into_owned());
        unsafe {
            SendMessageW(self.relay_source, CB_RESETCONTENT, None, None);
            for path in &self.relay_choices {
                let label = if let Ok(relay) = SavedRelay::read(path) {
                    format!("{} · {}", relay.country, relay.ip)
                } else {
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                };
                SendMessageW(
                    self.relay_source,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(wide(&label).as_ptr() as isize)),
                );
            }
            if !self.relay_choices.is_empty() {
                SendMessageW(self.relay_source, CB_SETCURSEL, Some(WPARAM(0)), None);
            }
        }
    }

    fn select_relay_file(&mut self, path: PathBuf) -> Result<(), String> {
        self.local_profile_path = path.to_string_lossy().into_owned();
        self.reload_relay_choices();
        self.save()
    }

    fn selected_saved_relay(&self) -> Option<PathBuf> {
        let path = PathBuf::from(&self.local_profile_path);
        let folder = self.relay_folder()?;
        if path
            .parent()
            .is_some_and(|parent| parent.as_os_str().eq_ignore_ascii_case(folder.as_os_str()))
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ovpn"))
            && self.relay_choices.contains(&path)
        {
            Some(path)
        } else {
            None
        }
    }

    fn delete_selected_relay(&mut self) -> Result<(), String> {
        let path = self
            .selected_saved_relay()
            .ok_or("Choose a saved relay to delete.")?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("Delete the saved relay. {error}")),
        }
        self.reload_relay_choices();
        self.save()
    }

    fn start_relay_export(&mut self, connect: bool) -> Result<(), String> {
        let selected = self
            .selected_relay()
            .cloned()
            .ok_or("Choose a VPN Gate relay.")?;
        let folder = self
            .relay_folder()
            .ok_or("Windows did not provide a LocalAppData folder.")?;
        let (sender, work) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(directory::load(&selected).and_then(|profile| {
                profile.parse()?;
                profile.save_to(&folder)
            }));
        });
        self.relay_export = Some(RelayExport { work, connect });
        set_text(self.relay_status, "Saving the selected relay...");
        Ok(())
    }

    fn connect_relay_file(&mut self, source: RelaySource) -> Result<(), String> {
        let path = PathBuf::from(&self.local_profile_path);
        if !path.is_file() {
            return Err("Choose an existing relay profile file.".into());
        }
        let profile = Profile::new(&self.settings())?;
        self.save()?;
        self.start(
            move || {
                let mut relay = RelayProfile::read(&path)?;
                let session = vpn::connect(profile, || relay.parse())?;
                relay.record_peer(session.peer.ip());
                Ok(Some(ConnectedRelay {
                    session,
                    relay,
                    source,
                }))
            },
            "Connecting to the relay...",
        );
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        let path = self
            .storage
            .as_ref()
            .ok_or("Windows did not provide a LocalAppData folder.")?;
        fs::create_dir_all(path.parent().expect("settings folder"))
            .map_err(|error| format!("Create the settings folder. {error}"))?;
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, self.process_profiles.encode(&self.settings()))
            .and_then(|()| fs::rename(temporary, path))
            .map_err(|error| format!("Save GateSplit settings. {error}"))
    }

    fn draw_list(&self) {
        unsafe {
            SendMessageW(self.list, LB_RESETCONTENT, None, None);
            let mut longest = 0;
            for name in self.process_profiles.applications() {
                let value = wide(name.as_str());
                longest = longest.max(value.len());
                SendMessageW(
                    self.list,
                    LB_ADDSTRING,
                    None,
                    Some(LPARAM(value.as_ptr() as isize)),
                );
            }
            SendMessageW(
                self.list,
                LB_SETHORIZONTALEXTENT,
                Some(WPARAM(longest * 9)),
                None,
            );
        }
    }

    fn draw_profiles(&self) {
        unsafe {
            SendMessageW(self.profile_picker, CB_RESETCONTENT, None, None);
            for profile in &self.process_profiles.entries {
                SendMessageW(
                    self.profile_picker,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(wide(&profile.name).as_ptr() as isize)),
                );
            }
            SendMessageW(
                self.profile_picker,
                CB_SETCURSEL,
                Some(WPARAM(self.process_profiles.selected)),
                None,
            );
        }
        self.draw_list();
    }

    fn show_profile_editor(&self, editing: bool) {
        unsafe {
            for control in [self.profile_name, self.save_profile, self.cancel_profile] {
                let _ = ShowWindow(control, if editing { SW_SHOWNA } else { SW_HIDE });
            }
            for control in [
                self.profile_picker,
                self.add_profile,
                self.rename_profile,
                self.delete_profile,
            ] {
                let _ = ShowWindow(control, if editing { SW_HIDE } else { SW_SHOWNA });
            }
        }
    }

    fn edit_profile(&mut self, edit: ProfileEdit) {
        let name = match edit {
            ProfileEdit::Add => "",
            ProfileEdit::Rename(index) => &self.process_profiles.entries[index].name,
        };
        set_text(self.profile_name, name);
        self.editing_profile = Some(edit);
        self.show_profile_editor(true);
        unsafe {
            let _ = SetFocus(Some(self.profile_name));
            SendMessageW(
                self.profile_name,
                EM_SETSEL,
                Some(WPARAM(0)),
                Some(LPARAM(-1)),
            );
        }
    }

    fn close_profile_editor(&mut self) {
        self.editing_profile = None;
        self.show_profile_editor(false);
        let _ = unsafe { SetFocus(Some(self.profile_picker)) };
    }

    fn change_profiles(&mut self, change: impl FnOnce(&mut ProcessProfiles)) -> Result<(), String> {
        let previous = self.process_profiles.clone();
        change(&mut self.process_profiles);
        if let Err(error) = self.save() {
            self.process_profiles = previous;
            self.draw_profiles();
            return Err(error);
        }
        self.draw_profiles();
        Ok(())
    }

    fn selection(&self) -> Option<usize> {
        let selection = unsafe { SendMessageW(self.list, LB_GETCURSEL, None, None) }.0;
        usize::try_from(selection)
            .ok()
            .filter(|index| *index < self.process_profiles.applications().len())
    }

    fn selected_country(&self) -> Option<&str> {
        let index = unsafe { SendMessageW(self.country, CB_GETCURSEL, None, None) }.0;
        usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| self.countries.get(index))
            .map(String::as_str)
    }

    fn selected_relay(&self) -> Option<&RelayId> {
        let index = unsafe {
            SendMessageW(
                self.relay_list,
                LVM_GETNEXTITEM,
                Some(WPARAM(usize::MAX)),
                Some(LPARAM(LVNI_SELECTED as isize)),
            )
        }
        .0;
        let index = *self.visible_relays.get(usize::try_from(index).ok()?)?;
        Some(&self.relays[index].id)
    }

    fn setup_relay_columns(&self, dpi: u32) -> windows::core::Result<()> {
        let styles = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER;
        unsafe {
            SendMessageW(
                self.relay_list,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                Some(WPARAM(styles as usize)),
                Some(LPARAM(styles as isize)),
            );
        }
        for (index, (title, width, alignment)) in [
            ("Country", 56, LVCFMT_LEFT),
            ("IP address", 106, LVCFMT_LEFT),
            ("Ping (ms)", 65, LVCFMT_RIGHT),
            ("Speed (Mbps)", 89, LVCFMT_RIGHT),
            ("Sessions", 58, LVCFMT_RIGHT),
            ("Uptime", 72, LVCFMT_RIGHT),
            ("Score", 69, LVCFMT_RIGHT),
        ]
        .into_iter()
        .enumerate()
        {
            let mut text = wide(title);
            let column = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH | LVCF_FMT,
                fmt: alignment,
                cx: width * dpi as i32 / 96,
                pszText: PWSTR(text.as_mut_ptr()),
                ..Default::default()
            };
            let result = unsafe {
                SendMessageW(
                    self.relay_list,
                    LVM_INSERTCOLUMNW,
                    Some(WPARAM(index)),
                    Some(LPARAM(&column as *const LVCOLUMNW as isize)),
                )
            };
            if result.0 < 0 {
                return Err(windows::core::Error::from_hresult(
                    windows::Win32::Foundation::E_FAIL,
                ));
            }
        }
        Ok(())
    }

    fn select_relay_row(&self, row: usize) {
        let state = LVITEMW {
            state: LVIS_SELECTED,
            stateMask: LVIS_SELECTED,
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                self.relay_list,
                LVM_SETITEMSTATE,
                Some(WPARAM(row)),
                Some(LPARAM(&state as *const LVITEMW as isize)),
            );
        }
    }

    fn set_relays(&mut self, relays: Vec<RelayEntry>) {
        let selected = self.selected_relay().cloned();
        let country = self.selected_country().map(str::to_owned);
        self.countries = relays
            .iter()
            .map(|relay| relay.country.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.relays = relays;
        let selected_country = country
            .and_then(|country| self.countries.iter().position(|item| *item == country))
            .map_or(0, |index| index + 1);
        unsafe {
            SendMessageW(self.country, CB_RESETCONTENT, None, None);
            for label in
                std::iter::once("All Countries").chain(self.countries.iter().map(String::as_str))
            {
                SendMessageW(
                    self.country,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(wide(label).as_ptr() as isize)),
                );
            }
            SendMessageW(
                self.country,
                CB_SETCURSEL,
                Some(WPARAM(selected_country)),
                None,
            );
        }
        self.draw_relays(selected.as_ref());
    }

    fn draw_relays(&mut self, selected: Option<&RelayId>) {
        let country = self.selected_country().map(str::to_owned);
        self.visible_relays.clear();
        unsafe {
            SendMessageW(self.relay_list, WM_SETREDRAW, Some(WPARAM(0)), None);
            SendMessageW(self.relay_list, LVM_DELETEALLITEMS, None, None);
            for (index, relay) in self.relays.iter().enumerate().filter(|(_, relay)| {
                country
                    .as_deref()
                    .is_none_or(|country| country == relay.country)
            }) {
                let mut name = wide(&relay.country_code);
                let row = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: self.visible_relays.len() as i32,
                    pszText: PWSTR(name.as_mut_ptr()),
                    ..Default::default()
                };
                let position = SendMessageW(
                    self.relay_list,
                    LVM_INSERTITEMW,
                    None,
                    Some(LPARAM(&row as *const LVITEMW as isize)),
                )
                .0;
                if position < 0 {
                    break;
                }
                self.visible_relays.push(index);
                let fields = [
                    relay.id.ip.to_string(),
                    relay
                        .ping
                        .map_or_else(|| "—".into(), |ping| ping.to_string()),
                    relay.speed.map_or_else(
                        || "—".into(),
                        |speed| format!("{:.1}", speed as f64 / 1_000_000.0),
                    ),
                    relay
                        .sessions
                        .map_or_else(|| "—".into(), |count| count.to_string()),
                    relay.uptime.map_or_else(|| "—".into(), format_uptime),
                    relay.score.to_string(),
                ];
                for (column, value) in fields.iter().enumerate() {
                    let mut text = wide(value);
                    let cell = LVITEMW {
                        iSubItem: column as i32 + 1,
                        pszText: PWSTR(text.as_mut_ptr()),
                        ..Default::default()
                    };
                    SendMessageW(
                        self.relay_list,
                        LVM_SETITEMTEXTW,
                        Some(WPARAM(position as usize)),
                        Some(LPARAM(&cell as *const LVITEMW as isize)),
                    );
                }
                if selected == Some(&relay.id) {
                    self.select_relay_row(position as usize);
                }
            }
            SendMessageW(self.relay_list, WM_SETREDRAW, Some(WPARAM(1)), None);
            let _ =
                windows::Win32::Graphics::Gdi::InvalidateRect(Some(self.relay_list), None, true);
        }
    }

    fn start_directory_fetch(&mut self) {
        if !unsafe { IsWindowVisible(self.directory_window) }.as_bool()
            || self.directory_work.is_some()
        {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(directory::fetch());
        });
        self.directory_work = Some(receiver);
        set_text(self.relay_status, "Fetching VPN Gate relays...");
    }

    fn poll_directory(&mut self) {
        let Some(work) = &self.directory_work else {
            return;
        };
        let result = match work.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("The relay directory worker stopped.".into()),
            Ok(result) => result,
        };
        self.directory_work = None;
        match result {
            Ok(relays) => {
                let total = relays.len();
                self.set_relays(relays);
                set_text(self.relay_status, &format!("{total} relays loaded"));
            }
            Err(error) => {
                let message = if self.relays.is_empty() {
                    "Could not load the relay list. Use Refresh to try again."
                } else {
                    "Could not refresh. The previous relay list is still available."
                };
                set_text(self.relay_status, &format!("{message}\r\n{error}"));
            }
        }
        self.update_buttons();
    }

    fn add_process(&mut self, name: ProcessName) -> Result<(), String> {
        if !self.process_profiles.applications().contains(&name) {
            self.change_profiles(|profiles| {
                profiles.entries[profiles.selected]
                    .applications
                    .push(name.clone());
            })?;
        }
        let index = self
            .process_profiles
            .applications()
            .iter()
            .position(|application| *application == name)
            .unwrap();
        unsafe {
            SendMessageW(self.list, LB_SETCURSEL, Some(WPARAM(index)), None);
        }
        Ok(())
    }

    fn refresh(&mut self) {
        let failure = self.session.as_ref().and_then(Session::failure);
        self.connected = self.session.is_some() && failure.is_none();
        if failure != self.reported_failure {
            if let (Some(failure), Some(settings)) = (&failure, &self.storage)
                && let Some(folder) = settings.parent()
            {
                let _ = fs::create_dir_all(folder)
                    .and_then(|()| fs::write(folder.join("last-tunnel-error.txt"), failure));
            }
            self.reported_failure.clone_from(&failure);
        }
        let mut status: String = match (
            failure,
            self.session.as_ref().map(|session| session.transport),
        ) {
            (Some(failure), _) => format!("{failure}\r\nSelect Disconnect to clear routing rules."),
            (None, Some(Transport::Udp)) => "Connected over UDP. Process routing active.".into(),
            (None, Some(Transport::Tcp)) => "Connected over TCP. Process routing active.".into(),
            (None, None) => self
                .availability
                .clone()
                .unwrap_or_else(|| "Disconnected".into()),
        };
        if self.connected
            && let (Some(source), Some(relay)) = (self.active_source, &self.active_relay)
        {
            let source = match source {
                RelaySource::Online => "Online relay",
                RelaySource::LocalFile => "Local file",
                RelaySource::SavedLocal => "Saved local relay",
            };
            status.push_str(&format!("\r\n{source} · {}", relay.relay.ip));
        }
        if self.connected
            && let Some(warning) = &self.cache_warning
        {
            status.push_str("\r\n");
            status.push_str(warning);
        }
        set_text(self.status, &status);
        self.poll_ping();
        self.update_buttons();
    }

    fn poll_ping(&mut self) {
        let Some(session) = self.session.as_ref().filter(|_| self.connected) else {
            self.next_ping = None;
            self.ping_work = None;
            set_text(self.ping_label, "");
            return;
        };
        if let Some(ping) = &session.udp_ping {
            let label = match *ping.lock().expect("relay ping") {
                PingReading::Measuring => "Measuring relay ping...".into(),
                PingReading::TimedOut => "Relay ping: no reply".into(),
                PingReading::Milliseconds(ms) => format!("Relay ping: {ms} ms"),
            };
            set_text(self.ping_label, &label);
            return;
        }
        let peer = session.peer;
        if let Some(probe) = &self.ping_work {
            let sample = match probe.try_recv() {
                Ok(sample) => sample,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => None,
            };
            self.ping_work = None;
            let label = sample.map_or_else(
                || "Relay ping: no ICMP reply".into(),
                |milliseconds| format!("Relay ping: {milliseconds} ms"),
            );
            set_text(self.ping_label, &label);
        }
        let now = Instant::now();
        if self.next_ping.is_some_and(|next| next > now) {
            return;
        }
        if self.next_ping.is_none() {
            set_text(self.ping_label, "Measuring relay ping...");
        }
        self.next_ping = Some(now + Duration::from_secs(5));
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(latency::measure(peer));
        });
        self.ping_work = Some(receiver);
    }

    fn update_buttons(&self) {
        let idle = self.work.is_none();
        let editable = idle
            && self.relay_export.is_none()
            && self.session.is_none()
            && self.editing_profile.is_none();
        let has_profile = !self.process_profiles.entries.is_empty();
        let can_connect = editable
            && self.availability.is_none()
            && !self.process_profiles.applications().is_empty();
        unsafe {
            let _ = EnableWindow(
                self.refresh_relays,
                self.directory_work.is_none() && self.relay_export.is_none(),
            );
            let _ = EnableWindow(self.exit_button, !self.closing);
            let _ = EnableWindow(self.relay_source, editable);
            let _ = EnableWindow(
                self.export_relay,
                idle && self.directory_work.is_none()
                    && self.relay_export.is_none()
                    && self.selected_relay().is_some(),
            );
            let _ = EnableWindow(
                self.connect_relay,
                can_connect && self.directory_work.is_none() && self.selected_relay().is_some(),
            );
            let _ = EnableWindow(self.mode, editable);
            let _ = EnableWindow(self.pick_profile, editable);
            let _ = EnableWindow(
                self.delete_saved_relay,
                editable && self.selected_saved_relay().is_some(),
            );
            let _ = EnableWindow(self.name, editable && has_profile);
            let _ = EnableWindow(self.add, editable && has_profile);
            let _ = EnableWindow(self.add_name, editable && has_profile);
            let _ = EnableWindow(self.profile_picker, editable && has_profile);
            let _ = EnableWindow(self.add_profile, editable);
            let _ = EnableWindow(self.rename_profile, editable && has_profile);
            let _ = EnableWindow(self.delete_profile, editable && has_profile);
            let _ = EnableWindow(
                self.save_current_relay,
                idle && self.relay_export.is_none()
                    && self.connected
                    && self.active_relay.is_some(),
            );
            let _ = EnableWindow(self.remove, editable && self.selection().is_some());
            let _ = EnableWindow(
                self.connect,
                can_connect && !self.local_profile_path.is_empty(),
            );
            let _ = EnableWindow(
                self.disconnect,
                idle && (self.connected || self.session.is_some()),
            );
        }
    }

    fn start(
        &mut self,
        operation: impl FnOnce() -> Result<Option<ConnectedRelay>, String> + Send + 'static,
        status: &str,
    ) {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(operation());
        });
        self.work = Some(receiver);
        self.cache_warning = None;
        self.ping_work = None;
        self.next_ping = None;
        set_text(self.ping_label, "");
        set_text(self.status, status);
        self.update_buttons();
    }

    fn disconnect(&mut self) {
        if let Some(session) = self.session.take() {
            self.active_relay = None;
            self.active_source = None;
            self.start(
                move || session.disconnect().map(|()| None),
                "Disconnecting...",
            );
        }
    }

    fn command(&mut self, owner: HWND, id: usize) -> Result<(), String> {
        if id == OPEN_RELAY_FOLDER {
            return self.open_relay_folder();
        }
        if id == OPEN_DIRECTORY {
            if self.relay_export.is_none() {
                self.reload_relay_choices();
            }
            self.open_directory(owner)
                .map_err(|error| format!("Open the relay directory. {error}"))?;
            if !self.directory_opened {
                self.directory_opened = true;
                let _ = unsafe { SetFocus(Some(self.country)) };
                self.start_directory_fetch();
                self.update_buttons();
            }
            return Ok(());
        }
        if id == REFRESH_RELAYS || id == COUNTRY {
            if id == REFRESH_RELAYS {
                self.start_directory_fetch();
            } else {
                let selected = self.selected_relay().cloned();
                self.draw_relays(selected.as_ref());
            }
            self.update_buttons();
            return Ok(());
        }
        if self.work.is_some() {
            return Ok(());
        }
        if let Some(edit) = self.editing_profile {
            match id {
                SAVE_PROFILE => {
                    let editing = match edit {
                        ProfileEdit::Add => None,
                        ProfileEdit::Rename(index) => Some(index),
                    };
                    let text = get_text(self.profile_name);
                    let name = self
                        .process_profiles
                        .validate_name(&text, editing)?
                        .to_owned();
                    self.change_profiles(|profiles| {
                        if let Some(index) = editing {
                            profiles.entries[index].name = name;
                        } else {
                            profiles.selected = profiles.entries.len();
                            profiles.entries.push(ProcessProfile {
                                name,
                                applications: Vec::new(),
                            });
                        }
                    })?;
                    self.close_profile_editor();
                }
                CANCEL_PROFILE => self.close_profile_editor(),
                _ => {}
            }
            self.update_buttons();
            return Ok(());
        }
        let editable = self.session.is_none() && self.relay_export.is_none();
        let has_profile = !self.process_profiles.entries.is_empty();
        match id {
            PROCESS_PROFILE if editable => {
                let index =
                    unsafe { SendMessageW(self.profile_picker, CB_GETCURSEL, None, None) }.0;
                if let Ok(index) = usize::try_from(index)
                    && index < self.process_profiles.entries.len()
                    && index != self.process_profiles.selected
                {
                    self.change_profiles(|profiles| profiles.selected = index)?;
                }
            }
            ADD_PROFILE if editable => self.edit_profile(ProfileEdit::Add),
            RENAME_PROFILE if editable && has_profile => {
                self.edit_profile(ProfileEdit::Rename(self.process_profiles.selected));
            }
            DELETE_PROFILE if editable && has_profile => {
                let name = &self.process_profiles.entries[self.process_profiles.selected].name;
                let message = wide(&format!("Delete the process profile “{name}”?"));
                if unsafe {
                    MessageBoxW(
                        Some(owner),
                        PCWSTR(message.as_ptr()),
                        w!("GateSplit"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                    )
                } == IDYES
                {
                    self.change_profiles(|profiles| {
                        profiles.entries.remove(profiles.selected);
                        profiles.selected = profiles
                            .selected
                            .min(profiles.entries.len().saturating_sub(1));
                    })?;
                }
            }
            ADD_NAME if editable && has_profile => {
                self.add_process(ProcessName::parse(&get_text(self.name))?)?;
                set_text(self.name, "");
                unsafe {
                    let _ = SetFocus(Some(self.name));
                }
            }
            ADD if editable && has_profile => {
                if let Some(path) = choose_file(
                    owner,
                    w!("Executables\0*.exe\0"),
                    w!("Choose an application executable"),
                )? {
                    self.add_process(ProcessName::from_path(&path)?)?;
                }
            }
            PICK_PROFILE if editable => {
                if let Some(path) = choose_file(
                    owner,
                    w!("Relay profiles\0*.ovpn;*.conf\0"),
                    w!("Choose a relay profile"),
                )? {
                    self.select_relay_file(path)?;
                }
            }
            RELAY_SOURCE if editable => {
                let index = unsafe { SendMessageW(self.relay_source, CB_GETCURSEL, None, None) }.0;
                if let Some(path) = usize::try_from(index)
                    .ok()
                    .and_then(|index| self.relay_choices.get(index))
                {
                    self.local_profile_path = path.to_string_lossy().into_owned();
                    self.save()?;
                }
            }
            DELETE_SAVED_RELAY if editable => {
                if let Some(path) = self.selected_saved_relay() {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    let prompt = wide(&format!("Delete “{name}” from GateSplit’s saved relays?"));
                    if unsafe {
                        MessageBoxW(
                            Some(owner),
                            PCWSTR(prompt.as_ptr()),
                            w!("Delete saved relay"),
                            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                        )
                    } == IDYES
                    {
                        self.delete_selected_relay()?;
                    }
                }
            }
            REMOVE if editable => {
                if let Some(index) = self.selection() {
                    self.change_profiles(|profiles| {
                        profiles.entries[profiles.selected]
                            .applications
                            .remove(index);
                    })?;
                }
            }
            CONNECT if editable && self.availability.is_none() => {
                let path = PathBuf::from(&self.local_profile_path);
                let source = if path.parent() == self.relay_folder().as_deref() {
                    RelaySource::SavedLocal
                } else {
                    RelaySource::LocalFile
                };
                self.connect_relay_file(source)?;
            }
            CONNECT_RELAY if editable && self.availability.is_none() => {
                Profile::new(&self.settings())?;
                self.start_relay_export(true)?;
            }
            EXPORT_RELAY if self.relay_export.is_none() => {
                self.start_relay_export(false)?;
            }
            SAVE_CURRENT_RELAY
                if self.relay_export.is_none()
                    && self
                        .session
                        .as_ref()
                        .is_some_and(|session| session.failure().is_none()) =>
            {
                if let Some(relay) = &self.active_relay {
                    let folder = self
                        .relay_folder()
                        .ok_or("Windows did not provide a LocalAppData folder.")?;
                    let path = relay.save_to(&folder)?;
                    self.select_relay_file(path)?;
                    self.active_source = Some(RelaySource::SavedLocal);
                    self.cache_warning = Some("Current relay saved.".into());
                    self.refresh();
                }
            }
            DISCONNECT => self.disconnect(),
            _ => {}
        }
        self.update_buttons();
        Ok(())
    }

    fn tick(&mut self, owner: HWND) {
        self.poll_directory();
        if let Some(export) = &self.relay_export {
            let result = match export.work.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => {
                    Some(Err("The relay export worker stopped unexpectedly.".into()))
                }
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                let connect = export.connect;
                self.relay_export = None;
                if self.closing {
                    let _ =
                        unsafe { PostMessageW(Some(owner), EXIT_MESSAGE, WPARAM(0), LPARAM(0)) };
                    return;
                }
                match result.and_then(|path| self.select_relay_file(path)) {
                    Ok(()) => {
                        set_text(self.relay_status, "Relay saved to the dropdown.");
                        if connect {
                            match self.connect_relay_file(RelaySource::Online) {
                                Ok(()) => {
                                    let _ = unsafe { ShowWindow(self.directory_window, SW_HIDE) };
                                }
                                Err(error) => set_text(self.relay_status, &error),
                            }
                        }
                    }
                    Err(error) => set_text(self.relay_status, &error),
                }
            }
        }
        if let Some(work) = &self.work {
            let result = match work.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    Err("The connection worker stopped unexpectedly.".into())
                }
                Ok(result) => result,
            };
            self.work = None;
            match result {
                Ok(Some(ConnectedRelay {
                    session,
                    relay,
                    source,
                })) => {
                    self.session = Some(session);
                    self.active_relay = Some(relay);
                    self.active_source = Some(source);
                }
                Ok(None) => self.session = None,
                Err(error) => {
                    show_window_error(Some(owner), &error);
                }
            }
            if self.closing {
                unsafe {
                    let _ = PostMessageW(Some(owner), EXIT_MESSAGE, WPARAM(0), LPARAM(0));
                }
            }
        }
        self.refresh();
    }
}

unsafe extern "system" fn directory_window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match message {
            WM_CLOSE => {
                let _ = ShowWindow(hwnd, SW_HIDE);
                LRESULT(0)
            }
            WM_COMMAND if (wparam.0 & 0xffff) == IDCANCEL.0 as usize => {
                let _ = ShowWindow(hwnd, SW_HIDE);
                LRESULT(0)
            }
            WM_COMMAND | WM_NOTIFY => GetWindow(hwnd, GW_OWNER).map_or(LRESULT(0), |owner| {
                SendMessageW(owner, message, Some(wparam), Some(lparam))
            }),
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_DESTROY {
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &tray_data(hwnd));
            PostQuitMessage(0);
        }
        return LRESULT(0);
    }
    let state = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<State>;
    // The message loop owns the RefCell until the window is destroyed.
    // A modal file dialog can re-enter this procedure while state is borrowed.
    if let Some(state) = unsafe { state.as_ref() }
        && let Ok(mut state) = state.try_borrow_mut()
    {
        match message {
            message if state.taskbar_created != 0 && message == state.taskbar_created => {
                state.tray_added = add_tray_icon(hwnd);
                if !state.tray_added && !unsafe { IsWindowVisible(hwnd) }.as_bool() {
                    let _ = unsafe { ShowWindow(hwnd, SW_SHOWMINNOACTIVE) };
                }
                return LRESULT(0);
            }
            TRAY_MESSAGE => {
                if (lparam.0 >> 16) as u16 == TRAY_ID as u16 && !state.closing {
                    match lparam.0 as u16 as u32 {
                        NIN_SELECT | NIN_KEYSELECT | WM_LBUTTONUP => show_main_window(hwnd),
                        WM_CONTEXTMENU => {
                            if let Err(error) = tray_menu(hwnd, wparam) {
                                show_main_window(hwnd);
                                show_window_error(
                                    Some(hwnd),
                                    &format!("Open the tray menu. {error}"),
                                );
                            }
                        }
                        _ => {}
                    }
                }
                return LRESULT(0);
            }
            WM_NOTIFY if wparam.0 == RELAY_LIST => {
                let notification = unsafe { (lparam.0 as *const NMHDR).as_ref() };
                if notification.is_some_and(|notice| {
                    notice.hwndFrom == state.relay_list && notice.code == LVN_ITEMCHANGED
                }) {
                    state.update_buttons();
                }
                return LRESULT(0);
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xffff;
                if id == RELAY_SOURCE && (wparam.0 >> 16) as u32 == CBN_DROPDOWN {
                    state.reload_relay_choices();
                    state.update_buttons();
                    return LRESULT(0);
                }
                if id == EXIT_APP {
                    let _ = unsafe { PostMessageW(Some(hwnd), EXIT_MESSAGE, WPARAM(0), LPARAM(0)) };
                    return LRESULT(0);
                }
                if id == SHOW_APP {
                    if !state.closing {
                        show_main_window(hwnd);
                    }
                    return LRESULT(0);
                }
                if state.closing {
                    return LRESULT(0);
                }
                if matches!(id, COUNTRY | PROCESS_PROFILE | RELAY_SOURCE)
                    && (wparam.0 >> 16) as u32 != CBN_SELCHANGE
                {
                    return LRESULT(0);
                }
                if let Err(error) = state.command(hwnd, id) {
                    let parent =
                        if matches!(id, COUNTRY | REFRESH_RELAYS | CONNECT_RELAY | EXPORT_RELAY)
                            && unsafe { IsWindowVisible(state.directory_window) }.as_bool()
                        {
                            state.directory_window
                        } else {
                            hwnd
                        };
                    show_window_error(Some(parent), &error);
                }
                return LRESULT(0);
            }
            WM_TIMER => {
                state.tick(hwnd);
                return LRESULT(0);
            }
            WM_CLOSE => {
                if !state.closing {
                    unsafe {
                        let _ = ShowWindow(state.directory_window, SW_HIDE);
                        let _ = ShowWindow(
                            hwnd,
                            if state.tray_added {
                                SW_HIDE
                            } else {
                                SW_MINIMIZE
                            },
                        );
                    }
                }
                return LRESULT(0);
            }
            EXIT_MESSAGE if state.work.is_some() || state.relay_export.is_some() => {
                state.closing = true;
                set_text(state.status, "Waiting for the VPN operation...");
                state.update_buttons();
                return LRESULT(0);
            }
            EXIT_MESSAGE if state.session.is_some() => {
                state.closing = true;
                state.disconnect();
                return LRESULT(0);
            }
            EXIT_MESSAGE => {
                state.closing = true;
                if let Err(error) = state.save() {
                    show_main_window(hwnd);
                    show_window_error(Some(hwnd), &error);
                }
                let _ = unsafe { DestroyWindow(hwnd) };
                return LRESULT(0);
            }
            _ => {}
        }
    }
    if message == WM_CLOSE {
        return LRESULT(0);
    }
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

fn launch() -> windows::core::Result<()> {
    unsafe {
        let handle = MutexHandle(CreateMutexW(None, false, w!("Local\\GateSplit.Windows"))?);
        if GetLastError() == ERROR_ALREADY_EXISTS {
            MessageBoxW(
                None,
                w!("GateSplit is already open."),
                w!("GateSplit"),
                MB_OK,
            );
            return Ok(());
        }
        let _keep_mutex = handle;
        let _ = SetProcessDPIAware();
        let dpi = GetDpiForSystem();
        let instance = HINSTANCE(GetModuleHandleW(PCWSTR::null())?.0);
        let class = w!("GateSplitMainWindow");
        register_window_class(instance, class, Some(window_proc))?;
        register_window_class(instance, DIRECTORY_CLASS, Some(directory_window_proc))?;
        let rect = window_rect(dpi, WINDOW_HEIGHT, WINDOW_STYLE_MAIN, WINDOW_EX_STYLE(0))?;
        let window = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("GateSplit"),
            WINDOW_STYLE_MAIN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right,
            rect.bottom,
            None,
            None,
            Some(instance),
            None,
        )?;
        let state = Box::new(RefCell::new(State::default()));
        if let Err(error) = state.borrow_mut().setup(Layout {
            parent: window,
            instance,
            dpi,
        }) {
            let _ = DestroyWindow(window);
            return Err(error);
        }
        SetWindowLongPtrW(
            window,
            GWLP_USERDATA,
            (&*state as *const RefCell<State>) as isize,
        );
        {
            let mut state = state.borrow_mut();
            state.taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
            if state.taskbar_created != 0 {
                let _ =
                    ChangeWindowMessageFilterEx(window, state.taskbar_created, MSGFLT_ALLOW, None);
            }
            let _ = ChangeWindowMessageFilterEx(window, TRAY_MESSAGE, MSGFLT_ALLOW, None);
            state.tray_added = add_tray_icon(window);
        }
        if SetTimer(Some(window), 1, 250, None) == 0 {
            let error = windows::core::Error::from_thread();
            let _ = DestroyWindow(window);
            return Err(error);
        }
        let _ = ShowWindow(window, SW_SHOW);
        let mut message = MSG::default();
        loop {
            match GetMessageW(&mut message, None, 0, 0).0 {
                -1 => {
                    let error = windows::core::Error::from_thread();
                    let _ = DestroyWindow(window);
                    return Err(error);
                }
                0 => return Ok(()),
                _ => {
                    if message.message == WM_KEYDOWN && message.wParam.0 == VK_RETURN.0 as usize {
                        let state = state.borrow();
                        let id = if message.hwnd == state.name {
                            Some(ADD_NAME)
                        } else if message.hwnd == state.profile_name {
                            Some(SAVE_PROFILE)
                        } else {
                            None
                        };
                        drop(state);
                        if let Some(id) = id {
                            SendMessageW(window, WM_COMMAND, Some(WPARAM(id)), None);
                            continue;
                        }
                    }
                    let root = GetAncestor(message.hwnd, GA_ROOT);
                    let directory = state.borrow().directory_window;
                    let handled = (root == window || root == directory)
                        && IsDialogMessageW(root, &message).as_bool();
                    if !handled {
                        let _ = TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
            }
        }
    }
}

pub fn run() -> Result<(), String> {
    if !unsafe { IsUserAnAdmin() }.as_bool() {
        let path: Vec<u16> = std::env::current_exe()
            .map_err(|error| error.to_string())?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let result = unsafe {
            ShellExecuteW(
                None,
                w!("runas"),
                PCWSTR(path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        return if result.0 as isize > 32 {
            Ok(())
        } else {
            Err("GateSplit needs administrator access to manage Windows VPN profiles.".into())
        };
    }
    launch().map_err(|error| format!("Open GateSplit. {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn places_relay_browser_to_the_side_or_within_the_work_area() {
        let wide = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let main = RECT {
            left: 140,
            top: 220,
            right: 744,
            bottom: 750,
        };
        assert_eq!(directory_position(main, wide, 604, 380, 12), (756, 220));
        let main = RECT {
            left: 1190,
            top: 820,
            right: 1794,
            bottom: 1350,
        };
        assert_eq!(directory_position(main, wide, 604, 380, 12), (574, 660));
        let narrow = RECT {
            left: 0,
            top: 0,
            right: 1040,
            bottom: 740,
        };
        let main = RECT {
            left: 180,
            top: 90,
            right: 784,
            bottom: 620,
        };
        assert_eq!(directory_position(main, narrow, 604, 380, 12), (180, 90));
    }

    #[test]
    #[ignore = "requires Windows desktop controls and access to VPN Gate"]
    fn filters_and_refreshes_the_live_relay_list() {
        let instance = HINSTANCE(unsafe { GetModuleHandleW(PCWSTR::null()) }.unwrap().0);
        register_window_class(instance, DIRECTORY_CLASS, Some(directory_window_proc)).unwrap();
        let parent = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!(""),
                WS_OVERLAPPED,
                0,
                0,
                588,
                623,
                None,
                None,
                Some(instance),
                None,
            )
        }
        .unwrap();
        let mut state = State::default();
        {
            state
                .setup(Layout {
                    parent,
                    instance,
                    dpi: 96,
                })
                .unwrap();
            let folder = std::env::temp_dir().join(format!("gatesplit-ui-{}", std::process::id()));
            let storage = folder.join("settings.txt");
            state.storage = Some(storage.clone());
            state.process_profiles = ProcessProfiles::default();
            state.draw_profiles();
            state.command(parent, ADD_PROFILE).unwrap();
            set_text(state.profile_name, "Games");
            state.command(parent, SAVE_PROFILE).unwrap();
            state
                .add_process(ProcessName::parse("TrGame.exe").unwrap())
                .unwrap();
            state.command(parent, RENAME_PROFILE).unwrap();
            set_text(state.profile_name, "Tales Runner");
            state.command(parent, SAVE_PROFILE).unwrap();
            unsafe {
                SendMessageW(state.profile_picker, CB_SETCURSEL, Some(WPARAM(0)), None);
            }
            state.command(parent, PROCESS_PROFILE).unwrap();
            assert_eq!(
                state.process_profiles.applications()[0].as_str(),
                "chrome.exe"
            );
            let stored = fs::read_to_string(&storage).unwrap();
            let (_, profiles) = ProcessProfiles::read(Some(&stored));
            assert_eq!(profiles.entries[4].name, "Tales Runner");
            assert_eq!(profiles.entries[4].applications[0].as_str(), "trgame.exe");
            let plain = folder.join("manual.OVPN");
            fs::write(&plain, "dev tun\n").unwrap();
            fs::write(folder.join("ignore.conf"), "dev tun\n").unwrap();
            state.local_profile_path.clear();
            state.reload_relay_choices();
            assert_eq!(state.relay_choices, std::slice::from_ref(&plain));
            for (column, width) in [56, 106, 65, 89, 58, 72, 69].into_iter().enumerate() {
                let actual = unsafe {
                    SendMessageW(
                        state.relay_list,
                        LVM_GETCOLUMNWIDTH,
                        Some(WPARAM(column)),
                        None,
                    )
                };
                assert_eq!(actual.0, width);
            }
            let await_directory = |state: &mut State| {
                let deadline = Instant::now() + Duration::from_secs(45);
                while state.directory_work.is_some() && Instant::now() < deadline {
                    state.poll_directory();
                    thread::sleep(Duration::from_millis(25));
                }
                assert!(state.directory_work.is_none());
                assert!(get_text(state.relay_status).contains("relays loaded"));
            };
            let dialog = state.directory_window;
            assert_eq!(unsafe { GetWindow(dialog, GW_OWNER) }.unwrap(), parent);
            assert!(!unsafe { IsWindowVisible(dialog) }.as_bool());
            assert!(state.directory_work.is_none());
            let mut main_before = RECT::default();
            unsafe { GetWindowRect(parent, &mut main_before) }.unwrap();
            state.command(parent, OPEN_DIRECTORY).unwrap();
            assert!(unsafe { IsWindowVisible(dialog) }.as_bool() && state.directory_work.is_some());
            let mut main_after = RECT::default();
            unsafe { GetWindowRect(parent, &mut main_after) }.unwrap();
            assert_eq!(main_before, main_after);
            await_directory(&mut state);
            assert!(state.countries.len() > 1);
            assert_eq!(state.visible_relays.len(), state.relays.len());
            let country_index = state
                .countries
                .iter()
                .position(|country| country == "Japan")
                .unwrap();
            unsafe {
                SendMessageW(
                    state.country,
                    CB_SETCURSEL,
                    Some(WPARAM(country_index + 1)),
                    None,
                );
            }
            state.command(parent, COUNTRY).unwrap();
            let country = state.selected_country().unwrap().to_owned();
            assert!(!state.visible_relays.is_empty());
            assert!(state.visible_relays.len() < state.relays.len());
            assert!(
                state
                    .visible_relays
                    .iter()
                    .all(|&index| state.relays[index].country == country)
            );
            state.select_relay_row(0);
            assert_eq!(
                state.selected_relay(),
                Some(&state.relays[state.visible_relays[0]].id)
            );
            let mut ip = [0u16; 16];
            let cell = LVITEMW {
                iSubItem: 1,
                pszText: PWSTR(ip.as_mut_ptr()),
                cchTextMax: ip.len() as i32,
                ..Default::default()
            };
            let length = unsafe {
                SendMessageW(
                    state.relay_list,
                    LVM_GETITEMTEXTW,
                    Some(WPARAM(0)),
                    Some(LPARAM(&cell as *const LVITEMW as isize)),
                )
            }
            .0 as usize;
            assert_eq!(
                String::from_utf16_lossy(&ip[..length]),
                state.selected_relay().unwrap().ip.to_string()
            );
            let cell = LVITEMW {
                iSubItem: 4,
                ..cell
            };
            let length = unsafe {
                SendMessageW(
                    state.relay_list,
                    LVM_GETITEMTEXTW,
                    Some(WPARAM(0)),
                    Some(LPARAM(&cell as *const LVITEMW as isize)),
                )
            }
            .0 as usize;
            let sessions = state.relays[state.visible_relays[0]].sessions;
            assert_eq!(
                String::from_utf16_lossy(&ip[..length]),
                sessions.map_or_else(|| "—".into(), |count| count.to_string())
            );
            let ip = state.selected_relay().unwrap().ip;
            state.command(parent, EXPORT_RELAY).unwrap();
            let deadline = Instant::now() + Duration::from_secs(45);
            while state.relay_export.is_some() && Instant::now() < deadline {
                state.tick(parent);
                thread::sleep(Duration::from_millis(25));
            }
            assert!(state.relay_export.is_none() && state.session.is_none());
            assert!(get_text(state.relay_status).contains("Relay saved"));
            let exported = state.relay_choices[0].clone();
            assert_eq!(state.relay_choices, [exported.clone(), plain.clone()]);
            assert_eq!(SavedRelay::read(&exported).unwrap().ip, ip);
            assert_eq!(
                Settings::parse(&fs::read_to_string(&storage).unwrap()).profile_path,
                exported.to_string_lossy()
            );
            state.command(parent, REFRESH_RELAYS).unwrap();
            assert!(state.directory_work.is_some());
            await_directory(&mut state);
            assert_eq!(state.selected_country(), Some(country.as_str()));
            unsafe { SendMessageW(dialog, WM_CLOSE, None, None) };
            assert!(!unsafe { IsWindowVisible(dialog) }.as_bool());
            state.command(parent, OPEN_DIRECTORY).unwrap();
            assert!(unsafe { IsWindowVisible(dialog) }.as_bool());
            assert!(state.directory_work.is_none());
            assert_eq!(state.selected_country(), Some(country.as_str()));
            state.delete_selected_relay().unwrap();
            assert!(!exported.exists());
            assert_eq!(state.relay_choices, std::slice::from_ref(&plain));
            assert_eq!(state.local_profile_path, plain.to_string_lossy());
            let other_folder = folder.join("external");
            fs::create_dir(&other_folder).unwrap();
            let other_file = other_folder.join("other.ovpn");
            fs::write(&other_file, "dev tun\n").unwrap();
            state.select_relay_file(other_file.clone()).unwrap();
            assert!(state.delete_selected_relay().is_err());
            assert!(other_file.exists());
            for path in [storage, plain, other_file, folder.join("ignore.conf")] {
                fs::remove_file(path).unwrap();
            }
            fs::remove_dir(other_folder).unwrap();
            fs::remove_dir(folder).unwrap();
        }
        unsafe { DestroyWindow(parent) }.unwrap();
    }
}
