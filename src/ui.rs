use std::{
    cell::RefCell,
    fs,
    mem::size_of,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
};

use windows::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject, HBRUSH},
        System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
        UI::{
            Controls::{Dialogs::*, EM_SETLIMITTEXT},
            HiDpi::GetDpiForSystem,
            Input::KeyboardAndMouse::{EnableWindow, SetFocus, VK_RETURN},
            Shell::{IsUserAnAdmin, ShellExecuteW},
            WindowsAndMessaging::*,
        },
    },
    core::{PCWSTR, PWSTR, w},
};

use crate::{
    profile::{Mode, ProcessName, Profile, Settings},
    routing::PolicyApi,
    vpn::{self, Session},
};

const ADD: usize = 101;
const REMOVE: usize = 102;
const CONNECT: usize = 103;
const DISCONNECT: usize = 104;
const LIST: usize = 105;
const ADD_NAME: usize = 106;
const PICK_PROFILE: usize = 107;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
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
    server: HWND,
    pick_profile: HWND,
    mode: HWND,
    name: HWND,
    list: HWND,
    add: HWND,
    add_name: HWND,
    remove: HWND,
    connect: HWND,
    disconnect: HWND,
    status: HWND,
    storage: Option<PathBuf>,
    applications: Vec<ProcessName>,
    work: Option<Receiver<Result<Option<Session>, String>>>,
    session: Option<Session>,
    availability: Option<String>,
    connected: bool,
    closing: bool,
}

impl State {
    fn setup(&mut self, layout: Layout) -> windows::core::Result<()> {
        let label = w!("STATIC");
        let button = w!("BUTTON");
        let edit = WS_TABSTOP | WS_BORDER | WINDOW_STYLE(ES_AUTOHSCROLL as u32);
        layout.control(
            label,
            "Relay profile",
            WINDOW_STYLE(0),
            0,
            [24, 22, 540, 20],
        )?;
        self.server = layout.control(w!("EDIT"), "", edit, 0, [24, 45, 417, 28])?;
        self.pick_profile = layout.control(
            button,
            "Browse profile...",
            WS_TABSTOP,
            PICK_PROFILE,
            [449, 45, 115, 28],
        )?;
        layout.control(label, "Routing mode", WINDOW_STYLE(0), 0, [24, 90, 540, 20])?;
        self.mode = layout.control(
            w!("COMBOBOX"),
            "",
            WS_TABSTOP | WS_VSCROLL | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
            0,
            [24, 113, 540, 140],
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
            [24, 157, 540, 20],
        )?;
        self.name = layout.control(w!("EDIT"), "", edit, 0, [24, 180, 338, 30])?;
        self.add_name =
            layout.control(button, "Add name", WS_TABSTOP, ADD_NAME, [370, 180, 68, 30])?;
        self.add = layout.control(
            button,
            "Add executable...",
            WS_TABSTOP,
            ADD,
            [446, 180, 118, 30],
        )?;
        self.list = layout.control(
            w!("LISTBOX"),
            "",
            WS_TABSTOP
                | WS_VSCROLL
                | WS_HSCROLL
                | WS_BORDER
                | WINDOW_STYLE((LBS_NOTIFY | LBS_NOINTEGRALHEIGHT) as u32),
            LIST,
            [24, 225, 540, 125],
        )?;
        self.remove = layout.control(button, "Remove", WS_TABSTOP, REMOVE, [24, 362, 96, 30])?;
        self.status = layout.control(
            label,
            "Checking connection...",
            WINDOW_STYLE(0),
            0,
            [24, 409, 300, 48],
        )?;
        self.disconnect = layout.control(
            button,
            "Disconnect",
            WS_TABSTOP,
            DISCONNECT,
            [336, 409, 110, 32],
        )?;
        self.connect =
            layout.control(button, "Connect", WS_TABSTOP, CONNECT, [454, 409, 110, 32])?;
        self.load();
        self.availability = PolicyApi::load().err();
        self.refresh();
        unsafe {
            SendMessageW(self.server, EM_SETLIMITTEXT, Some(WPARAM(300)), None);
            SendMessageW(self.name, EM_SETLIMITTEXT, Some(WPARAM(255)), None);
            let _ = SetFocus(Some(self.server));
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
            profile_path: get_text(self.server),
            mode: self.mode(),
            applications: self.applications.clone(),
        }
    }

    fn load(&mut self) {
        self.storage = std::env::var_os("LOCALAPPDATA")
            .map(|base| PathBuf::from(base).join("GateSplit").join("settings.txt"));
        let saved = self
            .storage
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .unwrap_or_default();
        let settings = Settings::parse(&saved);
        set_text(self.server, &settings.profile_path);
        unsafe {
            SendMessageW(
                self.mode,
                CB_SETCURSEL,
                Some(WPARAM(usize::from(settings.mode == Mode::Bypass))),
                None,
            );
        }
        self.applications = settings.applications;
        self.draw_list();
    }

    fn save(&self) -> Result<(), String> {
        let path = self
            .storage
            .as_ref()
            .ok_or("Windows did not provide a LocalAppData folder.")?;
        fs::create_dir_all(path.parent().expect("settings folder"))
            .map_err(|error| format!("Create the settings folder. {error}"))?;
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, self.settings().encode())
            .and_then(|()| fs::rename(temporary, path))
            .map_err(|error| format!("Save GateSplit settings. {error}"))
    }

    fn draw_list(&self) {
        unsafe {
            SendMessageW(self.list, LB_RESETCONTENT, None, None);
            let mut longest = 0;
            for name in &self.applications {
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

    fn selection(&self) -> Option<usize> {
        let selection = unsafe { SendMessageW(self.list, LB_GETCURSEL, None, None) }.0;
        usize::try_from(selection)
            .ok()
            .filter(|index| *index < self.applications.len())
    }

    fn add_process(&mut self, name: ProcessName) -> Result<(), String> {
        if !self.applications.contains(&name) {
            self.applications.push(name.clone());
            self.draw_list();
            self.save()?;
        }
        let index = self
            .applications
            .iter()
            .position(|application| *application == name)
            .unwrap();
        unsafe {
            SendMessageW(self.list, LB_SETCURSEL, Some(WPARAM(index)), None);
        }
        Ok(())
    }

    fn refresh(&mut self) {
        self.connected = self.session.as_ref().is_some_and(Session::running);
        let status = match (self.connected, self.session.is_some()) {
            (true, _) => "Tunnel connected. Per-process routing is unverified.",
            (false, true) => "Tunnel stopped. Disconnect to clear routing rules.",
            (false, false) => self.availability.as_deref().unwrap_or("Disconnected"),
        };
        set_text(self.status, status);
        self.update_buttons();
    }

    fn update_buttons(&self) {
        let idle = self.work.is_none();
        let editable = idle && !self.connected && self.session.is_none();
        unsafe {
            let _ = EnableWindow(self.server, editable);
            let _ = EnableWindow(self.mode, editable);
            let _ = EnableWindow(self.pick_profile, editable);
            let _ = EnableWindow(self.name, editable);
            let _ = EnableWindow(self.add, editable);
            let _ = EnableWindow(self.add_name, editable);
            let _ = EnableWindow(self.remove, editable && self.selection().is_some());
            let _ = EnableWindow(
                self.connect,
                editable && self.availability.is_none() && !self.applications.is_empty(),
            );
            let _ = EnableWindow(
                self.disconnect,
                idle && (self.connected || self.session.is_some()),
            );
        }
    }

    fn start(
        &mut self,
        operation: impl FnOnce() -> Result<Option<Session>, String> + Send + 'static,
        status: &str,
    ) {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(operation());
        });
        self.work = Some(receiver);
        set_text(self.status, status);
        self.update_buttons();
    }

    fn disconnect(&mut self) {
        if let Some(session) = self.session.take() {
            self.start(
                move || session.disconnect().map(|()| None),
                "Disconnecting...",
            );
        }
    }

    fn command(&mut self, owner: HWND, id: usize) -> Result<(), String> {
        if self.work.is_some() {
            return Ok(());
        }
        let editable = !self.connected && self.session.is_none();
        match id {
            ADD_NAME if editable => {
                self.add_process(ProcessName::parse(&get_text(self.name))?)?;
                set_text(self.name, "");
                unsafe {
                    let _ = SetFocus(Some(self.name));
                }
            }
            ADD if editable => {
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
                    set_text(self.server, &path.to_string_lossy());
                    self.save()?;
                }
            }
            REMOVE if editable => {
                if let Some(index) = self.selection() {
                    self.applications.remove(index);
                    self.draw_list();
                    self.save()?;
                }
            }
            CONNECT if editable && self.availability.is_none() => {
                let profile = Profile::new(&self.settings())?;
                self.save()?;
                self.start(
                    move || vpn::connect(profile).map(Some),
                    "Connecting to the relay...",
                );
            }
            DISCONNECT => self.disconnect(),
            _ => {}
        }
        self.update_buttons();
        Ok(())
    }

    fn tick(&mut self, owner: HWND) {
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
                Ok(session) => {
                    self.session = session;
                    if self.closing {
                        unsafe {
                            let _ = PostMessageW(Some(owner), WM_CLOSE, WPARAM(0), LPARAM(0));
                        }
                    }
                }
                Err(error) => {
                    self.closing = false;
                    show_window_error(Some(owner), &error);
                }
            }
        }
        self.refresh();
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_DESTROY {
        unsafe { PostQuitMessage(0) };
        return LRESULT(0);
    }
    let state = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<State>;
    // The message loop owns the RefCell until the window is destroyed.
    // A modal file dialog can re-enter this procedure while state is borrowed.
    if let Some(state) = unsafe { state.as_ref() }
        && let Ok(mut state) = state.try_borrow_mut()
    {
        match message {
            WM_COMMAND => {
                if let Err(error) = state.command(hwnd, wparam.0 & 0xffff) {
                    show_window_error(Some(hwnd), &error);
                }
                return LRESULT(0);
            }
            WM_TIMER => {
                state.tick(hwnd);
                return LRESULT(0);
            }
            WM_CLOSE if state.work.is_some() => {
                set_text(state.status, "Waiting for the Windows VPN operation...");
                return LRESULT(0);
            }
            WM_CLOSE if state.session.is_some() => {
                state.closing = true;
                state.disconnect();
                return LRESULT(0);
            }
            WM_CLOSE => {
                if let Err(error) = state.save() {
                    show_window_error(Some(hwnd), &error);
                }
            }
            _ => {}
        }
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
        let registration = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: HBRUSH((COLOR_WINDOW.0 as usize + 1) as *mut _),
            ..Default::default()
        };
        if RegisterClassW(&registration) == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            right: (588 * dpi / 96) as i32,
            bottom: (465 * dpi / 96) as i32,
            ..Default::default()
        };
        AdjustWindowRectEx(&mut rect, style, false, WINDOW_EX_STYLE(0))?;
        let window = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("GateSplit"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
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
        if SetTimer(Some(window), 1, 800, None) == 0 {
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
                    if message.message == WM_KEYDOWN
                        && message.wParam.0 == VK_RETURN.0 as usize
                        && message.hwnd == state.borrow().name
                    {
                        SendMessageW(window, WM_COMMAND, Some(WPARAM(ADD_NAME)), None);
                        continue;
                    }
                    if !IsDialogMessageW(window, &message).as_bool() {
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
