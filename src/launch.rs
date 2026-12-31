use crate::{
    policy::{Evidence, Status, ticks},
    recovery::{read, save},
    system::{self, FAMILY, PROGRAM},
};
use std::{
    mem::zeroed,
    path::Path,
    ptr::null_mut,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use windows::{
    Management::Deployment::{PackageManager, PackageStatus},
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    core::HSTRING,
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    System::{
        Diagnostics::ToolHelp::*,
        Services::{SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED},
        Threading::*,
    },
    UI::WindowsAndMessaging::*,
};
static ASLEEP: AtomicBool = AtomicBool::new(false);
static HALT: AtomicBool = AtomicBool::new(false);
static CUTOFF: AtomicU64 = AtomicU64::new(0);
static NOTIFY: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());

fn client(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let Some(version) = path
        .strip_prefix(r"c:\program files\windowsapps\claude_")
        .and_then(|v| v.strip_suffix(r"_x64__pzs8sxrjxfjjc\app\claude.exe"))
    else {
        return false;
    };
    version.split('.').count() == 4
        && version
            .split('.')
            .all(|v| v.parse::<u16>().is_ok() && v.bytes().all(|c| c.is_ascii_digit()))
}
unsafe extern "system" fn request_close(window: HWND, pid: LPARAM) -> BOOL {
    unsafe {
        let mut owner = 0;
        GetWindowThreadProcessId(window, &mut owner);
        if owner == pid as u32
            && IsWindowVisible(window) != 0
            && GetWindow(window, GW_OWNER).is_null()
        {
            PostMessageW(window, WM_CLOSE, 0, 0);
        }
    }
    1
}
pub(crate) fn close_clients(own_session: bool) -> bool {
    // Region changes allow time to save. The launch gate must react immediately.
    if !own_session {
        return close_pass(false, false).is_some();
    }
    for round in 0..4 {
        match close_pass(true, round == 0) {
            None => return false,
            Some(false) => return true,
            Some(true) => {
                std::thread::sleep(Duration::from_millis(if round == 0 { 600 } else { 100 }))
            }
        }
    }
    false
}
fn close_pass(own_session: bool, graceful: bool) -> Option<bool> {
    let mut success = true;
    let mut found = false;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut entry);
        while ok != 0 {
            let name =
                &entry.szExeFile[..entry.szExeFile.iter().position(|v| *v == 0).unwrap_or(260)];
            if String::from_utf16_lossy(name).eq_ignore_ascii_case("claude.exe") {
                if own_session {
                    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
                    let mut a = 0;
                    let mut b = 0;
                    if ProcessIdToSessionId(GetCurrentProcessId(), &mut a) == 0
                        || ProcessIdToSessionId(entry.th32ProcessID, &mut b) == 0
                    {
                        success = false;
                        break;
                    }
                    if a != b {
                        ok = Process32NextW(snap, &mut entry);
                        continue;
                    }
                }
                let h = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | 0x100000,
                    0,
                    entry.th32ProcessID,
                );
                if !h.is_null() {
                    let mut buf = [0u16; 2048];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) == 0 {
                        success = false;
                    } else if client(&String::from_utf16_lossy(&buf[..len as usize])) {
                        found = true;
                        if graceful {
                            EnumWindows(Some(request_close), entry.th32ProcessID as LPARAM);
                        } else if TerminateProcess(h, 1) == 0
                            || (own_session && WaitForSingleObject(h, 1500) != WAIT_OBJECT_0)
                        {
                            success = false
                        }
                    }
                    CloseHandle(h);
                } else {
                    success = false
                }
            }
            ok = Process32NextW(snap, &mut entry)
        }
        success &= GetLastError() == ERROR_NO_MORE_FILES;
        CloseHandle(snap);
    }
    success.then_some(found)
}
pub(crate) fn package_available() -> bool {
    let Some(package) = system::registered_package() else {
        return false;
    };
    unsafe {
        if RoInitialize(RO_INIT_MULTITHREADED).is_err() {
            return false;
        }
        let available = PackageManager::new()
            .ok()
            .and_then(|manager| {
                manager
                    .FindPackageByPackageFullName(&HSTRING::from(package))
                    .ok()
            })
            .and_then(|pkg| pkg.Status().ok())
            .is_some_and(|s| s.Disabled() == Ok(false) && s.NotAvailable() == Ok(false));
        RoUninitialize();
        available
    }
}
fn apply(open: bool) -> Option<&'static str> {
    let manager = PackageManager::new().ok()?;
    let items = manager
        .FindPackagesByPackageFamilyName(&HSTRING::from(FAMILY))
        .ok()?
        .First()
        .ok()?;
    let mut list = vec![];
    while items.HasCurrent().ok()? {
        let p = items.Current().ok()?;
        if !p.IsResourcePackage().ok()? && p.Id().ok()?.FamilyName().ok()? == FAMILY {
            list.push((p.clone(), p.Id().ok()?.FullName().ok()?));
        }
        items.MoveNext().ok()?;
    }
    let file = Path::new(PROGRAM).join("State/claude-disabled-by-guard.json");
    let mut owned: Vec<String> = if file.try_exists().ok()? {
        read(&file)?
    } else {
        vec![]
    };
    let code = crate::settings::packages(open, list.len() as i32, |op, i| {
        let (p, name) = &list[i as usize];
        let key = name.to_string();
        let ok = match op {
            0 => return p.Status().and_then(|s| s.Disabled()).map_or(-1, i32::from),
            1 => return owned.contains(&key).into(),
            2 => {
                owned.push(key);
                save(&file, &owned).is_some()
            }
            3 => manager
                .SetPackageStatus(name, PackageStatus::Disabled)
                .is_ok(),
            4 => manager
                .ClearPackageStatus(name, PackageStatus::Disabled)
                .is_ok(),
            5 => {
                owned.retain(|v| v != &key);
                save(&file, &owned).is_some()
            }
            _ => false,
        };
        if ok { 0 } else { -1 }
    });
    ["NoPackage", "Blocked", "ExternalBlock", "Allowed"]
        .get(code as usize)
        .copied()
}
fn network(s: &Status, route: &serde_json::Value) -> bool {
    let mode = route["Mode"].as_str().unwrap_or("");
    if ASLEEP.load(SeqCst)
        || !s.ready()
        || if s.automatic {
            mode != "auto"
        } else {
            mode != s.route || mode == "auto"
        }
    {
        return false;
    }
    let sid = route["Sid"].as_str();
    if mode != "tun" {
        let Some(id) = sid else { return false };
        if !id.starts_with("S-1-5-21-")
            || id.split('-').count() != 8
            || !id[9..]
                .split('-')
                .all(|v| v.parse::<u32>().is_ok() && v.bytes().all(|c| c.is_ascii_digit()))
            || !route["Pin"]
                .as_str()
                .is_some_and(|p| p.len() == 64 && p.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return false;
        }
    } else if !route["Sid"].is_null() || !route["Pin"].is_null() {
        return false;
    }
    let mut e = Evidence::default();
    system::adapters(&mut e);
    if s.route == "proxy" {
        e.proxy_settings = system::proxy(sid)
            && system::image(s.proxy_pid)
                .is_some_and(|v| v.eq_ignore_ascii_case(r"C:\Program Files\INCY\incy.exe"));
        e.listener = system::sockets().and_then(|tcp| system::proxy_listener(&tcp));
    }
    if let Some(id) = s.dns_guard
        && (e.tunnel_dns != Some(id)
            || crate::wfp::engine::Session::open(false)
                .and_then(|db| db.verify_dns(id))
                .is_err())
    {
        return false;
    }
    e.matches_route(s)
}
fn removed(pid: Option<u32>, state: Option<&Status>, now: u64) -> bool {
    match pid {
        Some(0) => true,
        Some(pid) => state.is_some_and(|s| s.removed(now, pid)),
        None => false,
    }
}
fn read_heartbeat(mut fetch: impl FnMut() -> Option<Status>) -> Option<Status> {
    // ReplaceFileW can briefly hide the pathname. Never reuse an earlier decision.
    for delay in [0, 2, 5, 10] {
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay))
        }
        if let Some(s) = fetch() {
            return Some(s);
        }
    }
    None
}
#[test]
fn heartbeat_during_replacement() {
    let mut calls = 0;
    let s = read_heartbeat(|| {
        calls += 1;
        (calls == 2).then(|| Status {
            locked: true,
            ..Default::default()
        })
    })
    .unwrap();
    assert!(s.locked);
    assert_eq!(calls, 2);
    assert!(read_heartbeat(|| None).is_none());
}
fn removed_service(status: Option<(u32, u32)>, state: Option<&Status>, now: u64) -> bool {
    match status {
        Some((SERVICE_STOPPED, _)) => removed(Some(0), state, now),
        Some((SERVICE_RUNNING | SERVICE_STOP_PENDING, pid)) if pid != 0 => {
            removed(Some(pid), state, now)
        }
        _ => false,
    }
}
#[test]
fn stopping_after_removal_does_not_relock() {
    let mut status = Status {
        mode: "Removed".into(),
        time: 100,
        service_pid: 7,
        ..Default::default()
    };
    let pending = Some((SERVICE_STOP_PENDING, 7));
    assert!(removed_service(pending, Some(&status), 101));
    assert!(!removed_service(None, Some(&status), 101));
    assert!(!removed_service(
        Some((SERVICE_STOP_PENDING, 8)),
        Some(&status),
        101
    ));
    status.mode = "Protected".into();
    assert!(!removed_service(pending, Some(&status), 101));
}
fn decision(mixed: &mut bool) -> (bool, bool) {
    let root = Path::new(PROGRAM);
    let service = system::service_status("GULAG").map(|s| (s.dwCurrentState, s.dwProcessId));
    let state = read_heartbeat(|| read(&root.join("status.json")));
    let ticket: Option<serde_json::Value> = read(&root.join("State/mode.json"));
    // A heartbeat can be published while SCM is being queried.
    let now = ticks();
    if ticket.as_ref().is_some_and(|v| v["Mode"] == "Removed")
        && removed_service(service, state.as_ref(), now)
    {
        return (true, true);
    }
    let (Some(s), Some((SERVICE_RUNNING, pid))) = (state, service) else {
        return (false, false);
    };
    if !s.active(now, pid) || !ticket.as_ref().is_some_and(|v| v["Mode"] == "Protected") {
        return (false, false);
    }
    let path = root.join("State/route.json");
    let route = if matches!(path.try_exists(), Ok(false)) {
        serde_json::json!({"Mode":"tun"})
    } else {
        read(&path).unwrap_or_default()
    };
    *mixed = s.route == "proxy"
        && s.route_issue.as_deref() == Some("PROXY_MIXED")
        && s.permit_count == 0
        && !s.locked
        && !s.drill
        && !s.update_pending
        && !ASLEEP.load(SeqCst)
        && s.time <= now
        && now - s.time < 30_000_000;
    if !network(&s, &route) {
        CUTOFF.store(ticks(), SeqCst);
        return (false, false);
    }
    (
        s.active(ticks(), pid) && s.time > CUTOFF.load(SeqCst) && !ASLEEP.load(SeqCst),
        false,
    )
}
unsafe extern "system" fn wake(
    _: *const std::ffi::c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CUTOFF.store(ticks(), SeqCst)
}
static PRIOR: Mutex<Option<(bool, bool, u64)>> = Mutex::new(None);
// This timer only defers process termination. The package is disabled
// immediately and WFP has already removed all dynamic permits.
#[derive(Default)]
struct Pause {
    armed: bool,
    since: Option<u64>,
}
impl Pause {
    fn update(&mut self, open: bool, mixed: bool, now: u64) -> bool {
        if !mixed {
            self.armed = open;
            self.since = None;
            return false;
        }
        if !self.armed {
            return false;
        }
        let start = *self.since.get_or_insert(now);
        self.armed = now >= start && now - start < 80_000_000;
        self.armed
    }
}
#[test]
fn pause_only_after_confirmed_route() {
    let mut p = Pause::default();
    assert!(!p.update(false, true, 1));
    assert!(!p.update(true, false, 2));
    assert!(p.update(false, true, 3));
    assert!(!p.update(false, true, 80_000_003));
    assert!(!p.update(false, true, 80_000_004));
    p.update(true, false, 90_000_000);
    assert!(p.update(false, true, 90_000_001));
    assert!(!p.update(false, false, 90_000_002));
    assert!(!p.update(false, true, 90_000_003));
}
fn step() {
    static PAUSE: Mutex<Pause> = Mutex::new(Pause {
        armed: false,
        since: None,
    });
    let mut mixed = false;
    let (open, removed) = decision(&mut mixed);
    let now = ticks();
    let mut pause = PAUSE.lock().unwrap();
    let was_paused = pause.since.is_some() && pause.armed;
    let paused = pause.update(open && !removed, mixed, now);
    let mut prior = PRIOR.lock().unwrap();
    if was_paused == paused
        && prior.is_some_and(|(v, r, t)| {
            v == open
                && r == removed
                && now >= t
                && now - t < if open { 30000000 } else { 10000000 }
        })
    {
        return;
    }
    if !open && !paused {
        close_clients(false);
    }
    let result = apply(open);
    if !open && (!paused || result != Some("Blocked")) {
        close_clients(false);
    }
    let state = match result {
        None => "Error",
        Some("Allowed") if removed => "Removed",
        Some(s) => s,
    };
    let saved = save(
        &Path::new(PROGRAM).join("launch-status.json"),
        &serde_json::json!({"State":state,"Time":ticks()}),
    );
    *prior = result.and(saved).map(|_| (open, removed, now));
}
extern "C" fn adapter(op: i32, v: i32) -> i32 {
    match op {
        0 => unsafe {
            if RoInitialize(RO_INIT_MULTITHREADED).is_err() {
                return -1;
            }
            let mut handle = null_mut();
            if NotifyUnicastIpAddressChange(0, Some(wake), null_mut(), 0, &mut handle) != 0 {
                RoUninitialize();
                return -1;
            }
            NOTIFY.store(handle, SeqCst);
        },
        1 => step(),
        2 => HALT.store(true, SeqCst),
        3 => {
            match v {
                4 => ASLEEP.store(true, SeqCst),
                2 | 6 | 7 | 18 => ASLEEP.store(false, SeqCst),
                _ => {}
            }
            CUTOFF.store(ticks(), SeqCst)
        }
        5 => {
            std::thread::sleep(Duration::from_millis(250));
            return HALT.load(SeqCst).into();
        }
        6 => unsafe {
            let h = NOTIFY.swap(null_mut(), SeqCst);
            if !h.is_null() {
                CancelMibChangeNotify2(h);
                RoUninitialize();
            }
        },
        _ => return -1,
    }
    0
}
pub fn dispatch() -> i32 {
    if std::env::args_os().len() != 1 || !crate::services::installed_system("GULAG.Launch.exe") {
        return 5;
    }
    crate::services::service_dispatch(2, adapter) as i32
}
#[test]
fn removal_requires_confirmed_service_state() {
    let mut s = Status {
        service_pid: 7,
        mode: "Removed".into(),
        time: 1,
        ..Default::default()
    };
    assert!(!removed(None, Some(&s), 2));
    assert!(removed(Some(0), None, 2));
    assert!(removed(Some(7), Some(&s), 2));
    assert!(!removed(Some(8), Some(&s), 2));
    assert!(!removed(Some(7), None, 2));
    s.proxy_pid = 4;
    assert!(!removed(Some(7), Some(&s), 2));
    s.proxy_pid = 0;
    s.tunnel = true;
    assert!(!removed(Some(7), Some(&s), 2));
}
#[test]
fn listener_must_be_unique_and_local() {
    let listener = |pid, ip: &str| system::Tcp {
        pid,
        local: ip.parse().unwrap(),
        peer: "0.0.0.0".parse().unwrap(),
        port: 10808,
        listen: true,
    };
    let local = |pid| listener(pid, "127.0.0.1");
    let wildcard = || listener(3, "0.0.0.0");
    assert_eq!(system::proxy_listener(&[local(7)]), Some(7));
    assert_eq!(system::proxy_listener(&[]), None);
    assert_eq!(system::proxy_listener(&[local(0)]), None);
    assert_eq!(system::proxy_listener(&[local(7), local(8)]), None);
    assert_eq!(system::proxy_listener(&[local(7), wildcard()]), None);
    assert_eq!(system::proxy_listener(&[wildcard()]), None);
}
#[test]
fn same_package_only() {
    let path = format!(
        r"C:\Program Files\WindowsApps\{}\app\Claude.exe",
        system::PACKAGE
    );
    assert!(client(&path));
    assert!(!client(&path.replace("Claude.exe", "helper.exe")));
    assert!(!client(&path.replace("pzs8", "other")));
    assert!(!client(r"C:\Other\Claude.exe"));
}
