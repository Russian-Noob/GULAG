use crate::{
    policy::ticks,
    recovery::{read, save},
    region::{region_step, zones},
    system::{self, PROGRAM, wide},
};
use serde::{Deserialize, Serialize};
use std::{
    mem::zeroed,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Globalization::GetUserDefaultGeoName,
    System::{Threading::*, Time::*},
    UI::WindowsAndMessaging::*,
};
#[derive(Serialize, Deserialize, PartialEq, Clone)]
#[serde(rename_all = "PascalCase")]
struct Profile {
    country: String,
    zone: String,
    #[serde(default)]
    no_dst: bool,
}
fn root() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("GULAG/Region"))
}
fn text(buf: &[u16]) -> String {
    String::from_utf16_lossy(&buf[..buf.iter().position(|v| *v == 0).unwrap_or(buf.len())])
}
fn valid(p: &Profile, manual: bool) -> bool {
    if !(p.country.len() == 2 && p.country.bytes().all(|v| v.is_ascii_uppercase())
        || !manual && p.country.len() == 3 && p.country.bytes().all(|v| v.is_ascii_digit()))
        || manual && p.no_dst
    {
        return false;
    }
    unsafe {
        let mut z = zeroed();
        for n in 0..1024 {
            if EnumDynamicTimeZoneInformation(n, &mut z) != 0 {
                return false;
            }
            if text(&z.TimeZoneKeyName) == p.zone {
                return true;
            }
        }
        false
    }
}
fn current() -> Option<Profile> {
    unsafe {
        let mut geo = [0; 16];
        let mut z = zeroed();
        if GetUserDefaultGeoName(geo.as_mut_ptr(), 16) <= 0
            || GetDynamicTimeZoneInformation(&mut z) == u32::MAX
        {
            return None;
        }
        Some(Profile {
            country: text(&geo),
            zone: text(&z.TimeZoneKeyName),
            no_dst: z.DynamicDaylightTimeDisabled != 0,
        })
    }
}
fn apply(p: &Profile) -> Option<()> {
    let old = current()?;
    if old == *p {
        return Some(());
    }
    if !valid(p, false) || !crate::launch::close_clients(true) {
        return None;
    }
    let flags = i32::from(old.zone != p.zone || old.no_dst != p.no_dst)
        + 2 * i32::from(old.country != p.country)
        + 4 * i32::from(p.no_dst);
    if crate::settings::region_write(
        wide(&p.country).as_ptr(),
        p.country.len() as i32,
        wide(&p.zone).as_ptr(),
        p.zone.encode_utf16().count() as i32,
        flags,
    ) != 0
    {
        return None;
    }
    (current()? == *p).then_some(())
}
pub fn configure(mode: usize, country: &str, zone: &str) -> Option<()> {
    if !crate::control::installed() || mode > 2 {
        return None;
    }
    let dir = root()?;
    std::fs::create_dir_all(&dir).ok()?;
    let manual = dir.join("manual.json");
    if mode == 1 {
        let p = Profile {
            country: country.into(),
            zone: zone.into(),
            no_dst: false,
        };
        if !valid(&p, true) {
            return None;
        }
        save(&manual, &p)?;
    } else if mode == 0 && manual.try_exists().ok()? {
        std::fs::remove_file(manual).ok()?
    }
    let mut child = std::process::Command::new(Path::new(PROGRAM).join("GULAG.Region.exe"))
        .arg(if mode == 2 { "disable" } else { "enable" })
        .creation_flags(0x08000000)
        .spawn()
        .ok()?;
    std::thread::sleep(Duration::from_millis(350));
    child
        .try_wait()
        .ok()?
        .is_none_or(|s| s.success())
        .then_some(())
}
fn target(dir: &Path) -> Result<Option<Profile>, ()> {
    let mut net = system::Links::default();
    let mut e = crate::policy::Evidence::default();
    system::observed(&mut e, &mut net);
    if e.unknown || net.tunnel.is_none() || e.routes.unwrap_or(0) == 0 || net.physical.is_empty() {
        return Ok(None);
    }
    let workers = crate::monitor::workers(false).ok_or(())?;
    if workers.len() < 2 {
        return Ok(None);
    }
    let db = crate::incy::read(
        &PathBuf::from(std::env::var_os("APPDATA").ok_or(())?).join("incy/preferences.json"),
        &PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(())?).join("incy/incy.db"),
    )
    .map_err(|_| ())?;
    if !db.tun
        || !system::sockets().ok_or(())?.iter().any(|t| {
            !t.listen
                && workers[1..].contains(&t.pid)
                && net.physical.contains(&t.local)
                && db
                    .selected
                    .iter()
                    .any(|v| v.address == t.peer.to_string() && v.port == t.port)
        })
    {
        return Ok(None);
    }
    let file = dir.join("manual.json");
    if file.try_exists().map_err(|_| ())? {
        let p = read(&file).ok_or(())?;
        if !valid(&p, true) {
            return Err(());
        }
        return Ok(Some(p));
    }
    Ok(db.profile_country.and_then(|country| {
        Some(Profile {
            zone: zones().get(country.as_str())?.to_string(),
            country,
            no_dst: false,
        })
    }))
}
static END: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn window(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == WM_ENDSESSION && w != 0 || msg == WM_CLOSE {
        END.store(true, SeqCst);
        return 0;
    }
    unsafe { DefWindowProcW(h, msg, w, l) }
}
fn watch(dir: &Path) -> Option<()> {
    let file = dir.join("original.json");
    if !file.try_exists().ok()? {
        save(&file, &current()?)?
    }
    let baseline = read(&file)?;
    if !valid(&baseline, false) {
        return None;
    }
    let state = dir.join("status.json");
    let enabled = dir.join("enabled");
    let previous: Option<serde_json::Value> = read(&state);
    let mode = previous.as_ref().and_then(|v| v["Mode"].as_str());
    let mut restoring =
        enabled.exists() || matches!(mode, Some("Applied" | "Original" | "Pending" | "Error"));
    let mut uncertain = state.exists() && !restoring && mode != Some("Off");
    let publish = |mode: &str| {
        let v = current()?;
        save(
            &state,
            &serde_json::json!({"Mode":mode,"Country":v.country,"Zone":v.zone,"Time":ticks()}),
        )
    };
    let mut last = None;
    let mut errors = 0;
    let mut prior = -1;
    let mut time = 0;
    let name = wide("GULAG.Region.Events");
    unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: Some(window),
            lpszClassName: name.as_ptr(),
            hInstance: windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(null()),
            ..zeroed()
        };
        if RegisterClassW(&class) == 0
            || CreateWindowExW(
                0,
                name.as_ptr(),
                null(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                class.hInstance,
                null(),
            )
            .is_null()
        {
            return None;
        }
    }
    while !END.load(SeqCst) {
        let success = (|| {
            let mut on = enabled.try_exists().ok()?;
            if on {
                restoring = true;
                uncertain = false
            }
            let mut desired = if on { target(dir).ok()? } else { None };
            if !enabled.try_exists().ok()? {
                on = false;
                desired = None
            }
            let step = region_step(
                on.into(),
                restoring.into(),
                uncertain.into(),
                desired.is_some().into(),
                (last == desired).into(),
                0,
                prior,
                ticks() as i64 - time,
            );
            if step & 512 != 0 {
                apply(&baseline)?
            }
            if step & 1024 != 0 && apply(desired.as_ref()?).is_none() {
                apply(&baseline)?;
                return None;
            }
            if step & 256 != 0 {
                prior = step & 255;
                publish(["Off", "Unknown", "Original", "Pending", "Applied"][prior as usize])?;
                time = ticks() as i64
            }
            last = desired;
            restoring = on;
            Some(())
        })();
        if success.is_none() {
            errors += 1;
            prior = -1;
            last = None;
            if restoring && errors >= 2 && apply(&baseline).is_some() {
                publish("Error");
            }
        } else {
            errors = 0
        }
        unsafe {
            MsgWaitForMultipleObjects(
                0,
                null(),
                0,
                if last.is_some() { 3000 } else { 4000 },
                QS_ALLINPUT,
            );
            let mut msg = zeroed();
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&msg);
            }
        }
    }
    if restoring {
        apply(&baseline)?;
        publish("Original")?
    }
    Some(())
}
pub fn dispatch() -> i32 {
    if !std::env::current_exe().is_ok_and(|p| p == Path::new(PROGRAM).join("GULAG.Region.exe")) {
        return 5;
    }
    let mut session = 0;
    unsafe {
        if windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
            GetCurrentProcessId(),
            &mut session,
        ) == 0
            || session == 0
        {
            return 5;
        }
    }
    let Some(dir) = root() else { return 1 };
    if std::fs::create_dir_all(&dir).is_err() {
        return 1;
    }
    let flag = dir.join("enabled");
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => (),
        [a] if a == "enable" => {
            if !flag.exists() && save(&flag, &1).is_none() {
                return 1;
            }
        }
        [a] if a == "disable" => {
            if flag.exists() && std::fs::remove_file(flag).is_err() {
                return 1;
            }
        }
        _ => return 64,
    }
    unsafe {
        let mutex = CreateMutexW(null(), 1, wide(r"Local\GULAG.Region.1").as_ptr());
        if mutex.is_null() {
            return 1;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(mutex);
            return 0;
        }
        let result = watch(&dir);
        ReleaseMutex(mutex);
        CloseHandle(mutex);
        i32::from(result.is_none())
    }
}
#[test]
fn profiles() {
    let mut p = Profile {
        country: "PL".into(),
        zone: "Central European Standard Time".into(),
        no_dst: false,
    };
    assert!(valid(&p, true));
    p.no_dst = true;
    assert!(!valid(&p, true));
    assert!(valid(&p, false));
    p.country = "PL\n".into();
    assert!(!valid(&p, false));
}
