// Explicit compatibility boundary. A standalone copy cannot invoke administrative commands.
use crate::{policy::*, system::*};
use std::path::Path;
use windows_sys::Win32::{Foundation::*, System::Threading::*, UI::Shell::*};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Route(Route),
    Auto(bool),
    Startup(bool),
    Region,
    Lock(bool),
    Protection(bool),
    Launch,
}
impl Command {
    pub fn spec(self) -> (&'static str, &'static str, bool) {
        let cli = "GULAG.Cli.exe";
        let bridge = "GULAG.Bridge.exe";
        match self {
            Self::Route(mode) => (
                cli,
                match mode {
                    Route::Auto => "claude-route-auto",
                    Route::Proxy => "claude-route-proxy",
                    Route::Tun => "claude-route-tun",
                },
                true,
            ),
            Self::Startup(enable) => (
                bridge,
                if enable { "startup-on" } else { "startup-off" },
                true,
            ),
            Self::Auto(enable) => (
                cli,
                if enable {
                    "lab-auto-on"
                } else {
                    "lab-auto-off"
                },
                true,
            ),
            Self::Lock(active) => (cli, if active { "claude-lock" } else { "claude-tun" }, true),
            Self::Region => (bridge, "region", false),
            Self::Launch => (bridge, "launch", false),
            Self::Protection(on) => (bridge, if on { "guard-on" } else { "guard-off" }, true),
        }
    }
}
pub fn installed() -> bool {
    let root = Path::new(PROGRAM);
    std::env::current_exe().is_ok_and(|p| p == root.join("GULAG.exe"))
        && ["GULAG.Bridge.exe", "GULAG.Cli.exe"]
            .iter()
            .all(|f| root.join(f).is_file())
}
pub fn run(action: Command) -> Result<(), u32> {
    if !installed() {
        return Err(5);
    }
    let (s, g) = heartbeat();
    let pid = service("GULAG");
    let now = ticks();
    let active = s.active(now, pid);
    match action {
        Command::Launch => {
            if inspect().check(&s, &g, ticks()).is_err() {
                return Err(2);
            }
        }
        Command::Protection(true) => {
            if !s.removed(now, pid)
                && !(pid == 0 && s.mode == "Removed" && crate::startup::enabled() == Some(true))
            {
                return Err(2);
            }
        }
        Command::Region | Command::Auto(_) | Command::Startup(_) => {}
        _ if !active => return Err(2),
        _ => {}
    }
    let (file, arg, elevated) = action.spec();
    let exe = wide(&format!(r"{PROGRAM}\{file}"));
    let dir = wide(PROGRAM);
    let args = wide(arg);
    let verb = wide(if elevated { "runas" } else { "open" });
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpFile = exe.as_ptr();
        info.lpVerb = verb.as_ptr();
        info.lpParameters = args.as_ptr();
        info.lpDirectory = dir.as_ptr();
        info.nShow = if elevated { 0 } else { 1 };
        if ShellExecuteExW(&mut info) == 0 {
            return Err(GetLastError());
        }
        if info.hProcess.is_null() {
            return Err(6);
        }
        let mut code = 1;
        if WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0 {
            GetExitCodeProcess(info.hProcess, &mut code);
        }
        CloseHandle(info.hProcess);
        if code != 0 {
            return Err(code);
        }
    }
    let (after, _) = heartbeat();
    let valid = match action {
        Command::Route(r) => after.selected() == Some(r),
        Command::Protection(true) => after.active(ticks(), service("GULAG")),
        Command::Protection(false) => {
            after.mode == "Removed" && after.permit_count == 0 && after.block_count == 0
        }
        Command::Lock(v) => after.locked == v,
        Command::Auto(v) => inspect().autoconnect == v,
        Command::Startup(v) => crate::startup::enabled() == Some(v),
        _ => true,
    };
    if valid { Ok(()) } else { Err(2) }
}
