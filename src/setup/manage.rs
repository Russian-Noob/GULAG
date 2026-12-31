use super::*;
use crate::{recovery, startup, system::wide};
use std::{os::windows::fs::MetadataExt, thread::sleep, time::Duration};
use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*, UI::Shell::IsUserAnAdmin};
pub type Payload<'a> = &'a [(&'a str, &'a [u8])];
type ResultOf<T = ()> = Result<T, &'static str>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Update,
    Remove,
}
#[derive(Clone, Copy)]
pub struct Options {
    pub desktop: bool,
    pub startup: bool,
}
const SERVICES: [(&str, &str, &str); 3] = [
    ("GULAGRecovery", "Recovery", " recover"),
    ("GULAG", "Service", " protect"),
    ("GULAGLaunch", "Launch", ""),
];
const KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\GULAG";
const UNINSTALL: &str = "Uninstall.exe";
fn root() -> &'static Path {
    Path::new(PROGRAM)
}
pub fn installed() -> bool {
    root().join("GULAG.exe").is_file()
}
pub fn prerequisites() -> [bool; 4] {
    let mut links = system::Links::default();
    let _ = system::observed(&mut crate::policy::Evidence::default(), &mut links);
    [
        system::registered_package().is_some(),
        Path::new(r"C:\Program Files\INCY\incy.exe").is_file(),
        links.tunnel.is_some(),
        system::service("BFE") != 0,
    ]
}
pub(super) fn require_clear() -> ResultOf {
    if Session::open(false)
        .and_then(|db| db.absent())
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err("WFP")
    }
}
fn registry_present() -> bool {
    tool("reg.exe", &["query", KEY])
}
pub(super) fn unregister() -> bool {
    !registry_present() || tool("reg.exe", &["delete", KEY, "/f"])
}
pub(super) fn register() -> ResultOf {
    let uninstall = format!("\"{PROGRAM}\\{UNINSTALL}\" --uninstall");
    let icon = format!("{PROGRAM}\\GULAG.exe,0");
    for (name, value) in [
        ("DisplayName", "GULAG"),
        ("DisplayIcon", icon.as_str()),
        ("Publisher", "Russian-Noob"),
        ("InstallLocation", PROGRAM),
        ("UninstallString", &uninstall),
        ("DisplayVersion", env!("CARGO_PKG_VERSION")),
    ] {
        if !tool(
            "reg.exe",
            &["add", KEY, "/v", name, "/t", "REG_SZ", "/d", value, "/f"],
        ) {
            return Err("REGISTRY");
        }
    }
    Ok(())
}
pub(super) fn install_maintenance(dir: &Path) -> ResultOf {
    let exe = std::env::current_exe().map_err(|_| "SELF")?;
    let dest = dir.join(UNINSTALL);
    fs::copy(&exe, &dest).map_err(|_| "COPY")?;
    if fs::read(&exe).map_err(|_| "SELF")? != fs::read(dest).map_err(|_| "COPY")? {
        return Err("COPY");
    }
    Ok(())
}
fn desktop() -> Option<PathBuf> {
    use windows::Win32::{System::Com::CoTaskMemFree, UI::Shell::*};
    unsafe {
        let ptr = SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None).ok()?;
        let text = ptr.to_hstring();
        CoTaskMemFree(Some(ptr.0.cast()));
        Some(PathBuf::from(text.ok()?.to_os_string()))
    }
}
fn shortcut_file() -> PathBuf {
    root().join("desktop.json")
}
fn shortcut() -> Option<PathBuf> {
    let dir = desktop()?;
    let info: Option<(String, String)> = recovery::read(&shortcut_file());
    if let Some((name, hash)) = info
        && name.starts_with("GULAG")
        && name.ends_with(".lnk")
        && !name.contains(['\\', '/', ':'])
    {
        let p = dir.join(name);
        if guard::file_hash(&p).as_ref() == Some(&hash) {
            return Some(p);
        }
    }
    // Recognize a pre-0.3 shortcut only if it contains the exact GULAG icon path.
    let p = dir.join("GULAG.lnk");
    let raw = crate::snapshot::read(&p, 65536, false).ok()?;
    let expected: Vec<_> = format!(r"{PROGRAM}\GULAG.exe")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    (raw.starts_with(&[76, 0, 0, 0]) && raw.windows(expected.len()).any(|s| s == expected))
        .then_some(p)
}
pub fn has_shortcut() -> bool {
    shortcut().is_some()
}
fn set_shortcut(on: bool) -> Option<()> {
    let existing = shortcut();
    if !on {
        // Only delete a link this installer recorded and which is still unchanged.
        if let (Some(p), Some((name, hash))) = (
            existing,
            recovery::read::<(String, String)>(&shortcut_file()),
        ) && p.file_name()?.to_str()? == name
            && guard::file_hash(&p)? == hash
        {
            fs::remove_file(p).ok()?
        }
        return Some(());
    }
    if existing.is_some() {
        return Some(());
    }
    let path = desktop_link(&root().join("State"), None)?;
    let info = (path.file_name()?.to_str()?, guard::file_hash(&path)?);
    save(&shortcut_file(), &info)
}
fn safe(path: &Path, dir: bool) -> bool {
    path.symlink_metadata().is_ok_and(|m| {
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && if dir { m.is_dir() } else { m.is_file() }
    })
}
fn mode() -> ResultOf<String> {
    guard::data("mode.json")?["Mode"]
        .as_str()
        .map(String::from)
        .ok_or("MODE")
}
fn bridge(command: &str) -> ResultOf {
    if Command::new(root().join("GULAG.Bridge.exe"))
        .current_dir(root())
        .creation_flags(0x08000000)
        .arg(command)
        .status()
        .is_ok_and(|s| s.success())
    {
        Ok(())
    } else {
        Err("GUARD")
    }
}
fn stop() -> ResultOf {
    for (name, _, _) in SERVICES.iter().rev() {
        if system::service_state(name) != Some(0) {
            tool("sc.exe", &["stop", name]);
            for _ in 0..100 {
                if system::service_state(name) == Some(0) {
                    break;
                }
                sleep(Duration::from_millis(100))
            }
            if system::service_state(name) != Some(0) {
                return Err("STOP");
            }
        }
    }
    Ok(())
}
fn create_service(name: &str, file: &str, arg: &str) -> bool {
    let bin = format!("\"{PROGRAM}\\GULAG.{file}.exe\"{arg}");
    tool(
        "sc.exe",
        &[
            "create", name, "binPath=", &bin, "start=", "disabled", "depend=", "BFE",
        ],
    )
}
fn restore_services() -> ResultOf {
    for (name, file, arg) in SERVICES {
        if system::service_status(name).is_none() && !create_service(name, file, arg) {
            return Err("RECOVERY");
        }
    }
    Ok(())
}
fn restore_mode(auto: bool, running: bool, protected: bool) -> ResultOf {
    startup::set(auto || running || protected).ok_or("STARTUP")?;
    if protected && mode()? == "Removed" {
        bridge("guard-on")?
    } else if running {
        startup::start_for_protection().ok_or("STARTUP")?
    }
    if !auto {
        startup::set(false).ok_or("STARTUP")?
    }
    Ok(())
}
fn ensure_closed() -> ResultOf {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err("BUSY");
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of_val(&entry) as u32;
        let mut ok = Process32FirstW(h, &mut entry);
        let result = loop {
            if ok == 0 {
                break if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok(())
                } else {
                    Err("BUSY")
                };
            }
            let name = String::from_utf16_lossy(
                &entry.szExeFile[..entry.szExeFile.iter().position(|v| *v == 0).unwrap_or(260)],
            )
            .to_ascii_lowercase();
            if matches!(name.as_str(), "gulag.exe" | "claude.exe") {
                break Err("BUSY");
            }
            if name == "gulag.region.exe" {
                break Err("REGION");
            }
            ok = Process32NextW(h, &mut entry);
        };
        CloseHandle(h);
        result
    }
}
fn write_payload(dir: &Path, files: Payload) -> ResultOf {
    for (name, data) in files {
        let p = dir.join(name);
        fs::write(&p, data).map_err(|_| "COPY")?;
        if fs::read(&p).map_err(|_| "COPY")? != *data {
            return Err("COPY");
        }
    }
    Ok(())
}
fn swap(dir: &Path, stage: &Path, backup: &Path, names: &[&str]) -> ResultOf {
    for name in names {
        let dest = dir.join(name);
        if dest.try_exists().map_err(|_| "COPY")? {
            fs::rename(&dest, backup.join(name)).map_err(|_| "BUSY")?
        }
        fs::rename(stage.join(name), dest).map_err(|_| "COPY")?;
    }
    Ok(())
}
fn undo(dir: &Path, backup: &Path, names: &[&str]) -> ResultOf {
    for name in names.iter().rev() {
        let old = backup.join(name);
        if old.is_file() {
            let dest = dir.join(name);
            if dest.is_file() {
                fs::remove_file(&dest).map_err(|_| "RECOVERY")?
            }
            fs::rename(old, dest).map_err(|_| "RECOVERY")?;
        }
    }
    Ok(())
}
fn maintenance(action: Action, options: Options, files: Payload) -> ResultOf {
    let dir = root();
    let state = dir.join("State");
    if !safe(dir, true)
        || !safe(&state, true)
        || files.iter().any(|(name, _)| !safe(&dir.join(name), false))
    {
        return Err("UNKNOWN");
    }
    let sid = commands::sid().ok_or("SID")?;
    let owner = guard::data("owner.json").or_else(|_| guard::data("approved.json"))?;
    if owner["Sid"] != sid && owner["AutoSid"] != sid {
        return Err("OWNER");
    }
    let active = match mode()?.as_str() {
        "Removed" => false,
        "Protected" => true,
        _ => return Err("MODE"),
    };
    ensure_closed()?;
    let old_auto = startup::enabled().ok_or("UNKNOWN")?;
    let running = system::service("GULAG") != 0;
    let registered = registry_present();
    let has_uninstaller = dir.join(UNINSTALL).is_file();
    let txn = state.join(recovery::random().ok_or("IO")?);
    let stage = txn.join("new");
    let backup = txn.join("old");
    let mut names: Vec<_> = files.iter().map(|(name, _)| *name).collect();
    names.push(UNINSTALL);
    let cleanup = || {
        let _ = fs::remove_dir_all(&txn);
    };
    fs::create_dir(&txn).map_err(|_| "IO")?;
    let snapshot = txn.join("previous.reg");
    let snapshot = snapshot.to_str().ok_or("IO")?;
    if registered && !tool("reg.exe", &["export", KEY, snapshot]) {
        cleanup();
        return Err("REGISTRY");
    }
    if action == Action::Update {
        let prepared = (|| {
            fs::create_dir(&stage).map_err(|_| "IO")?;
            fs::create_dir(&backup).map_err(|_| "IO")?;
            write_payload(&stage, files)?;
            install_maintenance(&stage)
        })();
        if let Err(e) = prepared {
            cleanup();
            return Err(e);
        }
    }
    let mut switched = false;
    let mut touched = false;
    let result = (|| {
        if active {
            bridge("guard-off")?
        }
        if mode()? != "Removed" {
            return Err("MODE");
        }
        require_clear()?;
        startup::set(false).ok_or("STARTUP")?;
        stop()?;
        require_clear()?;
        if action == Action::Remove {
            for (name, _, _) in SERVICES.iter().rev() {
                if !tool("sc.exe", &["delete", name]) {
                    return Err("DELETE");
                }
            }
            touched = true;
            if !unregister() {
                return Err("REGISTRY");
            }
            let retired =
                dir.with_file_name(format!("GULAG.removed-{}", recovery::random().ok_or("IO")?));
            fs::rename(dir, &retired).map_err(|_| "BUSY")?;
            // The installed uninstaller may be running. Only schedule that file
            // and the empty, retired directory for removal at the next boot.
            if let Some((name, hash)) =
                recovery::read::<(String, String)>(&retired.join("desktop.json"))
                && name.starts_with("GULAG")
                && name.ends_with(".lnk")
                && !name.contains(['\\', '/', ':'])
                && let Some(desktop) = desktop()
            {
                let p = desktop.join(name);
                if guard::file_hash(&p) == Some(hash) {
                    let _ = fs::remove_file(p);
                }
            }
            let _ = fs::remove_dir_all(retired.join("State"));
            for name in names.iter().copied().chain([
                "status.json",
                "status.json.previous",
                "launch-status.json",
                "launch-status.json.previous",
                "first-run.json",
                "desktop.json",
                "desktop.json.previous",
            ]) {
                let file = retired.join(name);
                if fs::remove_file(&file).is_err() && file.is_file() {
                    defer_delete(&file)
                }
            }
            if fs::remove_dir(&retired).is_err() {
                defer_delete(&retired)
            }
            return Ok(());
        }
        switched = true;
        swap(dir, &stage, &backup, &names)?;
        touched = true;
        register()?;
        restore_mode(options.startup, running && options.startup, active)?;
        Ok(())
    })();
    if let Err(err) = result {
        let rollback = (|| -> ResultOf {
            if switched {
                if mode()? != "Removed" {
                    return Err("RECOVERY");
                }
                stop()?;
                undo(dir, &backup, &names)?;
                if !has_uninstaller {
                    let _ = fs::remove_file(dir.join(UNINSTALL));
                }
            }
            if action == Action::Remove {
                restore_services()?
            }
            let registry_ok = !touched
                || (unregister() && (!registered || tool("reg.exe", &["import", snapshot])));
            restore_mode(old_auto, running, active)?;
            if !registry_ok {
                return Err("RECOVERY");
            }
            Ok(())
        })();
        if rollback.is_err() {
            return Err("RECOVERY");
        }
        cleanup();
        return Err(err);
    }
    if action == Action::Update {
        cleanup()
    }
    Ok(())
}
fn defer_delete(p: &Path) {
    if let Some(name) = p.to_str() {
        unsafe {
            MoveFileExW(
                wide(name).as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            );
        }
    }
}
pub fn execute(action: Action, options: Options, files: Payload) -> ResultOf<bool> {
    if unsafe { IsUserAnAdmin() } == 0 {
        return Err("ADMIN");
    }
    let lock = Path::new(r"C:\Program Files\GULAG.setup.lock");
    use std::os::windows::fs::OpenOptionsExt;
    let _lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(lock)
        .map_err(|_| "LOCK")?;
    if files.len() != 8 || files.iter().any(|(_, data)| !data.starts_with(b"MZ")) {
        return Err("COPY");
    }
    match action {
        Action::Install => {
            if root().try_exists().unwrap_or(true)
                || registry_present()
                || SERVICES
                    .iter()
                    .any(|(name, _, _)| system::service_status(name).is_some())
            {
                return Err("UNKNOWN");
            }
            fresh(files, options)?;
        }
        Action::Update | Action::Remove => maintenance(action, options, files)?,
    }
    Ok(action == Action::Remove || set_shortcut(options.desktop).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_partial_update() {
        let dir = std::env::temp_dir().join(recovery::random().unwrap());
        let stage = dir.join("new");
        let bak = dir.join("old");
        fs::create_dir_all(&stage).unwrap();
        fs::create_dir(&bak).unwrap();
        let names = ["one", "two", "three"];
        for n in names {
            fs::write(dir.join(n), b"old").unwrap()
        }
        fs::write(stage.join("one"), b"new").unwrap();
        assert!(swap(&dir, &stage, &bak, &names).is_err());
        undo(&dir, &bak, &names).unwrap();
        for n in names {
            assert_eq!(fs::read(dir.join(n)).unwrap(), b"old")
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
