//! Fixed installed commands. No arbitrary paths, applications or service names.
use crate::{
    guard::{self, data},
    policy::{Status, fresh, ticks},
    recovery::{self, read, save},
    rules,
    system::{self, PROGRAM, wide},
    wfp::engine::{Session, sid_string},
};
use serde_json::{Value, json};
use std::{
    mem::zeroed,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread::sleep,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::{Cryptography::*, *},
        System::{Diagnostics::ToolHelp::*, Services::*, Threading::*},
        UI::Shell::IsUserAnAdmin,
    },
    core::GUID,
};
fn state(name: &str) -> PathBuf {
    Path::new(PROGRAM).join("State").join(name)
}
pub(crate) fn sid() -> Option<String> {
    unsafe {
        let mut h = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) == 0 {
            return None;
        }
        let mut buf = [0usize; 128];
        let mut len = 0;
        let ok = GetTokenInformation(
            h,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        ) != 0;
        CloseHandle(h);
        if !ok {
            return None;
        }
        let id = sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid).ok()?;
        id.starts_with("S-1-5-21-").then_some(id)
    }
}
fn signal(code: u32) -> Option<()> {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return None;
        }
        let s = OpenServiceW(m, wide("GULAG").as_ptr(), SERVICE_USER_DEFINED_CONTROL);
        CloseServiceHandle(m);
        if s.is_null() {
            return None;
        }
        let ok = ControlService(s, code, &mut zeroed()) != 0;
        CloseServiceHandle(s);
        ok.then_some(())
    }
}
fn current() -> Option<Status> {
    let (s, _) = system::heartbeat();
    s.active(ticks(), system::service("GULAG")).then_some(s)
}
fn wait(seconds: u64, ready: impl Fn() -> bool) -> Option<()> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(seconds) {
        if ready() {
            return Some(());
        }
        sleep(Duration::from_millis(200))
    }
    None
}
fn approved() -> Option<Value> {
    let cfg = data("approved.json").ok()?;
    guard::allowed(&cfg)?;
    Some(cfg)
}
fn select(cmd: &str) -> Option<()> {
    let lock = recovery::gate()?;
    let cfg = approved()?;
    let status = current()?;
    if status.drill || status.update_pending || data("mode.json").ok()?["Mode"] != "Protected" {
        return None;
    }
    Session::open(false).ok()?.verify().ok()?;
    guard::verify_pins(&cfg).ok()?;
    let start = ticks();
    let mode = cmd.strip_prefix("claude-route-");
    if let Some(mode) = mode {
        let route = match mode {
            "tun" => json!({"Mode":"tun","Pin":null,"Sid":null}),
            "proxy" | "auto" => json!({"Mode":mode,"Pin":guard::pin()?,"Sid":sid()?}),
            _ => return None,
        };
        save(&state("route.json"), &route)?;
    } else {
        let release = cmd == "claude-tun";
        if release {
            guard::choose(&mut Status::default(), &cfg, &guard::route().ok()?).ok()?;
        }
        save(
            &state("claude-mode.json"),
            &if release { "tun-only" } else { "locked" },
        )?;
    }
    drop(lock);
    signal(202)?;
    wait(25, || {
        current().is_some_and(|s| {
            s.time > start
                && match mode {
                    Some(m) => {
                        (if m == "auto" {
                            s.automatic
                        } else {
                            !s.automatic && s.route == m
                        }) && (s.ready() || s.permit_count == 0)
                    }
                    None if cmd == "claude-lock" => s.locked && s.permit_count == 0 && !s.tunnel,
                    None => !s.locked && s.ready(),
                }
        })
    })
}
fn watch() -> Option<Value> {
    let w = data("watch.json").ok()?;
    (fresh(w["Time"].as_u64()?, ticks(), 4) && !w["Id"].as_str()?.is_empty()).then_some(w)
}
fn arm() -> Option<()> {
    if data("mode.json").ok()?["Mode"] != "Removed" || !system::inspect().package {
        return None;
    }
    if system::service_state("GULAG")? == 0 {
        crate::startup::start_for_protection()?;
        wait(10, || {
            let (s, g) = system::heartbeat();
            s.removed(ticks(), system::service("GULAG"))
                && g.state == "Removed"
                && watch().is_some()
        })?;
    }
    let lock = recovery::gate()?;
    if data("mode.json").ok()?["Mode"] != "Removed"
        || !system::heartbeat()
            .0
            .removed(ticks(), system::service("GULAG"))
        || !system::inspect().package
    {
        return None;
    }
    let backup = data("before.json").ok()?;
    if backup["NoGuardProvider"] != true
        || backup["FirewallHash"] != guard::file_hash(&state("before.wfw"))?
    {
        return None;
    }
    crate::provision::configure().ok()?;
    let cfg = guard::sync_removed()?;
    guard::verify_pins(&cfg).ok()?;
    let keys: Vec<String> = read(&state("recovery-keys.json"))?;
    let ids = recovery::parse_keys(keys)?;
    let mut expected = rules::base()?;
    for k in ids {
        let id = ((k.data1 as u128) << 96)
            | ((k.data2 as u128) << 80)
            | ((k.data3 as u128) << 64)
            | u64::from_be_bytes(k.data4) as u128;
        expected.remove(&id)?;
    }
    if !expected.is_empty() {
        return None;
    }
    let locked = match data("claude-mode.json").ok()?.as_str()? {
        "locked" => true,
        "tun-only" => false,
        _ => return None,
    };
    let id = watch()?["Id"].clone();
    let nonce = recovery::random()?;
    let start = ticks();
    let mut ticket =
        json!({"Mode":"Trial","Watch":id,"Nonce":nonce,"Start":start,"Deadline":start+1800000000});
    save(&state("mode.json"), &ticket)?;
    drop(lock);
    let ready = || {
        watch().is_some_and(|w| w["Id"] == id && w["Armed"] == nonce)
            && data("mode.json").ok().as_ref() == Some(&ticket)
            && ticks() >= start
            && ticks() < start + 1500000000
    };
    wait(12, ready)?;
    let db = Session::open(false).ok()?;
    db.install(ready).ok()?;
    db.verify().ok()?;
    wait(25, || {
        let s = system::heartbeat().0;
        s.service_pid == system::service("GULAG")
            && s.service_pid != 0
            && s.time > start
            && s.block_count == 76
            && s.mode == "Trial"
            && s.scope == "claude"
            && s.locked == locked
            && s.fault.is_none()
            && (s.ready() || !s.tunnel && s.permit_count == 0)
    })?;
    let lock = recovery::gate()?;
    if !ready() || approved()? != cfg {
        return None;
    }
    db.verify().ok()?;
    ticket["Mode"] = "Protected".into();
    ticket["Deadline"] = 0.into();
    save(&state("mode.json"), &ticket)?;
    drop(lock);
    wait(15, || {
        current().is_some_and(|s| s.locked == locked)
            && matches!(system::heartbeat().1.state.as_str(), "Allowed" | "Blocked")
    })
}
fn removal_confirmed(
    s: &Status,
    g: &crate::policy::Gate,
    pid: u32,
    now: u64,
    started: u64,
) -> bool {
    s.removed(now, pid)
        && s.time >= started
        && g.state == "Removed"
        && g.time >= s.time
        && fresh(g.time, now, 8)
}
#[test]
fn disarm_requires_new_launch_confirmation() {
    let status = Status {
        service_pid: 7,
        mode: "Removed".into(),
        time: 100,
        ..Default::default()
    };
    let mut gate = crate::policy::Gate {
        state: "Removed".into(),
        time: 99,
    };
    assert!(!removal_confirmed(&status, &gate, 7, 101, 90));
    gate.time = 101;
    assert!(removal_confirmed(&status, &gate, 7, 102, 90));
    assert!(!removal_confirmed(&status, &gate, 7, 102, 101));
    gate.state = "Blocked".into();
    assert!(!removal_confirmed(&status, &gate, 7, 102, 90));
}
fn disarm() -> Option<()> {
    let lock = recovery::gate()?;
    approved()?;
    current()?;
    Session::open(false).ok()?.verify().ok()?;
    let started = ticks();
    if !recovery::remove(lock) {
        return None;
    }
    wait(20, || {
        let (s, g) = system::heartbeat();
        removal_confirmed(&s, &g, system::service("GULAG"), ticks(), started)
            && crate::launch::package_available()
    })
}
fn stopped() -> bool {
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of_val(&p) as u32;
        let mut ok = Process32FirstW(h, &mut p);
        while ok != 0 {
            if String::from_utf16_lossy(
                &p.szExeFile[..p.szExeFile.iter().position(|v| *v == 0).unwrap_or(260)],
            )
            .eq_ignore_ascii_case("incy.exe")
            {
                CloseHandle(h);
                return false;
            }
            ok = Process32NextW(h, &mut p)
        }
        let done = GetLastError() == ERROR_NO_MORE_FILES;
        CloseHandle(h);
        done
    }
}
fn auto(enable: bool) -> Option<()> {
    if !stopped() {
        return None;
    }
    let file = PathBuf::from(std::env::var_os("APPDATA")?).join("incy/preferences.json");
    let mut bytes = crate::snapshot::read(&file, 1048576, false).ok()?;
    match crate::settings::preference(&bytes, enable) {
        0 => return Some(()),
        1.. => (),
        _ => return None,
    }
    unsafe {
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_mut_ptr(),
        };
        let mut encrypted = zeroed();
        if CryptProtectData(
            &input,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut encrypted,
        ) == 0
        {
            return None;
        }
        let path = state(&format!("preferences-{}.dpapi", ticks()));
        let result = recovery::save_bytes(
            &path,
            std::slice::from_raw_parts(encrypted.pbData, encrypted.cbData as usize),
        );
        LocalFree(encrypted.pbData.cast());
        result?;
        let mut disk = std::fs::read(path).ok()?;
        input.cbData = disk.len() as u32;
        input.pbData = disk.as_mut_ptr();
        let mut clear = zeroed();
        if CryptUnprotectData(
            &input,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut clear,
        ) == 0
        {
            return None;
        }
        let buf = std::slice::from_raw_parts_mut(clear.pbData, clear.cbData as usize);
        let valid = *buf == *bytes;
        buf.fill(0);
        LocalFree(clear.pbData.cast());
        if !valid {
            return None;
        }
    }
    crate::settings::commit(&file, &bytes, enable, stopped)
        .ok()?
        .then_some(())
}
fn activate() -> Option<()> {
    let (s, g) = system::heartbeat();
    let evidence = system::inspect();
    let (latest, gate) = system::heartbeat();
    if evidence.check(&s, &g, ticks()).ok()? != evidence.check(&latest, &gate, ticks()).ok()?
        || latest.proxy_pid != s.proxy_pid
    {
        return None;
    }
    unsafe {
        use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
        #[link(name = "ole32")]
        unsafe extern "system" {
            fn CoCreateInstance(
                class: *const GUID,
                outer: *mut std::ffi::c_void,
                ctx: u32,
                iid: *const GUID,
                ptr: *mut *mut std::ffi::c_void,
            ) -> i32;
        }
        RoInitialize(RO_INIT_MULTITHREADED).ok()?;
        let mut obj = null_mut();
        let hr = CoCreateInstance(
            &GUID::from_u128(0x45ba127d10a846ea8ab756ea9078943c),
            null_mut(),
            5,
            &GUID::from_u128(0x2e9411417f974756ba1d9decde894a3d),
            &mut obj,
        );
        let mut pid = 0;
        if hr >= 0 && !obj.is_null() {
            let table = *obj.cast::<*const *const std::ffi::c_void>();
            let call: unsafe extern "system" fn(
                *mut std::ffi::c_void,
                *const u16,
                *const u16,
                u32,
                *mut u32,
            ) -> i32 = std::mem::transmute(*table.add(3));
            let release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
                std::mem::transmute(*table.add(2));
            if call(
                obj,
                wide(&format!("{}!Claude", system::FAMILY)).as_ptr(),
                null(),
                0,
                &mut pid,
            ) < 0
            {
                pid = 0
            }
            release(obj);
        }
        RoUninitialize();
        (pid != 0).then_some(())
    }
}
pub fn diagnostics(full: bool, check: bool) -> i32 {
    let e = if full {
        system::report()
    } else {
        system::inspect()
    };
    if full {
        println!(
            "profiles={} worker_tree={} routes={:?} worker_tcp={}",
            e.profile_summary, e.worker_tree, e.routes, e.worker_tcp
        );
    }
    let (s, g) = system::heartbeat();
    let result = e.check(&s, &g, ticks());
    println!(
        "SCM={} active={} blocks={} permits={} gate={} route={} automatic={} issue={:?}",
        e.pid,
        s.active(ticks(), e.pid),
        s.block_count,
        s.permit_count,
        g.state,
        s.route,
        s.automatic,
        s.route_issue
    );
    println!(
        "INCY={} listener={:?} proxy={} tun={} dns_safe={} dns_guard={} package={} clients={} outside={} unknown={} check={:?}",
        e.incy,
        e.listener,
        e.proxy_settings,
        e.tun,
        e.dns_safe,
        e.dns_protected(&s),
        e.package,
        e.clients,
        e.outside,
        e.unknown,
        result
    );
    if check && result.is_err() { 2 } else { 0 }
}

pub fn dispatch() -> i32 {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let Ok(exe) = std::env::current_exe() else {
        return 64;
    };
    if exe.file_name().is_some_and(|v| v != "GULAG.Bridge.exe") {
        match args.as_slice() {
            [cmd, file, mac, policy] if cmd == "audit" => {
                return crate::capture::audit(file, mac, policy).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    1
                });
            }
            [cmd] if cmd == "inspect" => return diagnostics(true, false),
            [cmd, scope] if cmd == "inspect" && scope == "--claude" => {
                return diagnostics(true, false);
            }
            [cmd, scope] if cmd == "dry-run" && scope == "--claude" => {
                if let Ok((boot, persistent)) = Session::preview() {
                    println!(
                        "Claude MSIX / in-memory baseline: boot={boot} persistent={persistent}"
                    );
                    return diagnostics(true, true);
                }
                eprintln!("BASE_PREVIEW_FAILED");
                return 2;
            }
            _ => {}
        }
    }
    let [cmd] = args.as_slice() else { return 64 };
    let root = Path::new(PROGRAM);
    if exe != root.join("GULAG.Cli.exe") && exe != root.join("GULAG.Bridge.exe") {
        return 64;
    }
    if cmd == "launch" {
        return if activate().is_some() { 0 } else { 2 };
    }
    if unsafe { IsUserAnAdmin() } == 0 {
        return 5;
    }
    let result = match cmd.as_str() {
        "guard-on" => arm(),
        "guard-off" => disarm(),
        "startup-on" | "startup-off" if exe == root.join("GULAG.Bridge.exe") => {
            crate::startup::set(cmd == "startup-on")
        }
        "sync-claude" if exe == root.join("GULAG.Bridge.exe") => {
            let _lock = match recovery::gate() {
                Some(lock) => lock,
                None => return 2,
            };
            guard::sync_removed().map(|_| ())
        }
        "lab-auto-on" | "lab-auto-off" => auto(cmd.ends_with("on")),
        "claude-route-auto" | "claude-route-tun" | "claude-route-proxy" | "claude-lock"
        | "claude-tun" => select(cmd),
        _ => return 64,
    };
    if result.is_some() { 0 } else { 2 }
}
