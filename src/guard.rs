//! Service-side evidence and fail-closed decisions for the Claude Desktop scope.
use crate::{
    policy::{Evidence, Status, ticks},
    recovery::{read, save},
    rules,
    system::{self, PROGRAM, wide},
    wfp::engine::{Permit, Session, sid_string},
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    mem::zeroed,
    path::Path,
    ptr::null_mut,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Security::*,
    System::{Diagnostics::ToolHelp::*, Registry::*, Threading::*},
    UI::Shell::GetUserProfileDirectoryW,
};
const INCY: &str = r"C:\Program Files\INCY";
const WORKER: &str = r"C:\Program Files\INCY\app\resources\bin\incy-worker.exe";
static ASLEEP: AtomicBool = AtomicBool::new(false);
static HALT: AtomicBool = AtomicBool::new(false);
static DRILL: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static NOTIFY: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());
static LIVE: Mutex<Option<Session>> = Mutex::new(None);
static PRIOR: Mutex<Option<(Permit, bool, String)>> = Mutex::new(None);
fn hash(data: &[u8]) -> Option<String> {
    Some(
        rules::digest(data)?
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect(),
    )
}
pub(crate) fn pin() -> Option<String> {
    let root = Path::new(INCY);
    let app = root.join("app");
    if [root, app.as_path()].iter().any(|d| {
        d.symlink_metadata()
            .map_or(true, |m| m.file_type().is_symlink())
    }) {
        return None;
    }
    let jars = std::fs::read_dir(app)
        .ok()?
        .filter_map(|v| v.ok().map(|v| v.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|s| s.starts_with("incy-desktop-") && s.ends_with(".jar"))
        })
        .collect::<Vec<_>>();
    if jars.len() != 1 {
        return None;
    }
    let a = file_hash(&root.join("incy.exe"))?;
    let b = file_hash(&jars[0])?;
    hash(format!("{a}|{b}").as_bytes())
}
pub(crate) fn file_hash(file: &Path) -> Option<String> {
    use std::os::windows::fs::MetadataExt;
    use std::time::Instant;
    type Pins = std::collections::HashMap<std::path::PathBuf, ((u64, u64, u64), Instant, String)>;
    thread_local! {static CACHE:std::cell::RefCell<Pins>=Default::default();}
    let meta = || {
        let m = file.symlink_metadata().ok()?;
        if !m.is_file() || m.file_attributes() & 0x400 != 0 {
            return None;
        }
        Some((m.file_size(), m.creation_time(), m.last_write_time()))
    };
    let before = meta()?;
    CACHE.with(|db| {
        if let Some((info, when, v)) = db.borrow().get(file)
            && *info == before
            && when.elapsed().as_secs() < 60
        {
            return Some(v.clone());
        }
        let v = hash(&std::fs::read(file).ok()?)?;
        if meta()? != before {
            return None;
        }
        db.borrow_mut()
            .insert(file.to_owned(), (before, Instant::now(), v.clone()));
        Some(v)
    })
}
type Endpoints = HashSet<(String, u16)>;
fn selected(policy: &Value, inv: crate::incy::Inventory) -> Option<Endpoints> {
    let mut current = policy.clone();
    current["Allowed"] = serde_json::to_value(inv.selected).ok()?;
    allowed(&current)
}
struct Owner<'a> {
    sid: &'a str,
    proxy: bool,
    policy: &'a Value,
    peers: &'a mut Endpoints,
}
fn identity(pid: u32, image: &str, owner: Option<Owner<'_>>) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut token = null_mut();
        let good = (|| {
            let mut path = [0u16; 2048];
            let mut len = 2048;
            if QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut len) == 0
                || !String::from_utf16_lossy(&path[..len as usize]).eq_ignore_ascii_case(image)
                || OpenProcessToken(
                    h,
                    if owner.is_some() {
                        TOKEN_QUERY | TOKEN_DUPLICATE
                    } else {
                        TOKEN_QUERY
                    },
                    &mut token,
                ) == 0
            {
                return false;
            }
            let mut data = [0usize; 128];
            let mut size = 0;
            if GetTokenInformation(
                token,
                TokenUser,
                data.as_mut_ptr().cast(),
                size_of_val(&data) as u32,
                &mut size,
            ) == 0
            {
                return false;
            }
            let sid = (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let Some(Owner {
                sid: id,
                proxy,
                policy,
                peers,
            }) = owner
            else {
                return IsWellKnownSid(sid, WinLocalSystemSid) != 0;
            };
            if sid_string(sid).as_deref() != Ok(id) {
                return false;
            }
            len = 2048;
            if GetUserProfileDirectoryW(token, path.as_mut_ptr(), &mut len) == 0 || len == 0 {
                return false;
            }
            let root = String::from_utf16_lossy(&path[..len as usize - 1]);
            if ImpersonateLoggedOnUser(token) == 0 {
                return false;
            }
            let cfg: Option<Value> =
                read(&Path::new(&root).join(r"AppData\Roaming\incy\preferences.json"));
            // Read only while impersonating the pinned INCY user.
            let live = if policy.get("AutoSid").is_some() {
                crate::incy::read(
                    &Path::new(&root).join(r"AppData\Roaming\incy\preferences.json"),
                    &Path::new(&root).join(r"AppData\Local\incy\incy.db"),
                )
                .ok()
                .filter(|inv| inv.tun != proxy)
                .and_then(|inv| selected(policy, inv))
            } else {
                Some(peers.clone())
            };
            if RevertToSelf() == 0 {
                std::process::abort()
            }
            let Some(set) = live else { return false };
            *peers = set;
            cfg.is_some_and(|v| {
                if proxy {
                    crate::policy::settings(&v)
                } else {
                    v["tunnelMode"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case("tun"))
                        && v["captureSystemDns"] == true
                }
            })
        })();
        if !token.is_null() {
            CloseHandle(token);
        }
        CloseHandle(h);
        good
    }
}
fn service_image() -> bool {
    let get = |key: &str| unsafe {
        let mut buf = [0u16; 2048];
        let mut n = 4096;
        if RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(r"SYSTEM\CurrentControlSet\Services\IncyTunnel").as_ptr(),
            wide(key).as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut n,
        ) != 0
        {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..buf.iter().position(|v| *v == 0).unwrap_or(2048)])
            .to_ascii_lowercase()
    };
    let path = get("ImagePath");
    let worker = WORKER.to_ascii_lowercase();
    get("ObjectName") == "localsystem"
        && (path == worker || path.starts_with(&format!("\"{worker}\"")))
}
fn tun_owner(sid: &str, policy: &Value, peers: &mut Endpoints) -> bool {
    if system::setting(Some(sid), "ProxyEnable", true).as_deref() != Some("0")
        || system::setting(Some(sid), "AutoConfigURL", false).as_deref() != Some("")
    {
        return false;
    }
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of_val(&e) as u32;
        let mut ok = Process32FirstW(h, &mut e);
        let mut found = false;
        while ok != 0 {
            if String::from_utf16_lossy(
                &e.szExeFile[..e.szExeFile.iter().position(|v| *v == 0).unwrap_or(260)],
            )
            .eq_ignore_ascii_case("incy.exe")
                && identity(
                    e.th32ProcessID,
                    r"C:\Program Files\INCY\incy.exe",
                    Some(Owner {
                        sid,
                        proxy: false,
                        policy,
                        peers,
                    }),
                )
            {
                found = true;
                break;
            }
            ok = Process32NextW(h, &mut e)
        }
        CloseHandle(h);
        found
    }
}
pub(crate) fn allowed(v: &Value) -> Option<HashSet<(String, u16)>> {
    if v["Format"] != 2 || v["Scope"] != "selected" || rules::from_targets(&v["Targets"]).is_none()
    {
        return None;
    }
    let keys = crate::recovery::parse_keys(vec![v["TunnelId"].as_str()?.into()])?;
    if keys[0].data1 == 0 && keys[0].data2 == 0 && keys[0].data3 == 0 && keys[0].data4 == [0; 8] {
        return None;
    }
    let mut out = HashSet::new();
    for ep in v["Allowed"].as_array()? {
        let ip = ep["Address"].as_str()?;
        let port = u16::try_from(ep["Port"].as_u64()?).ok()?;
        if matches!(port, 0 | 53 | 853 | 5353 | 5355)
            || ip.contains(':')
            || !crate::incy::public_literal(ip)
            || ep["Transport"] != "TCP"
            || !matches!(
                ep["Network"].as_str()?,
                "tcp" | "raw" | "ws" | "grpc" | "httpupgrade"
            )
            || !out.insert((ip.into(), port))
        {
            return None;
        }
    }
    (1..=32).contains(&out.len()).then_some(out)
}
type Check<T> = Result<T, &'static str>;
pub(crate) fn choose(s: &mut Status, policy: &Value, route: &Value) -> Check<Permit> {
    let mode = route["Mode"]
        .as_str()
        .filter(|v| matches!(*v, "auto" | "proxy" | "tun"))
        .ok_or("BAD_ROUTE")?;
    // Keep the selected preference visible even if no transport can be verified.
    s.automatic = mode == "auto";
    s.route = if s.automatic {
        String::new()
    } else {
        mode.into()
    };
    let mut permitted = allowed(policy).ok_or("APPROVAL_INVALID")?;
    verify_pins(policy)?;
    let mut e = Evidence::default();
    let mut links = system::Links::default();
    let ips = system::observed(&mut e, &mut links);
    if e.unknown || links.physical.is_empty() {
        return Err("ADAPTER_UNKNOWN");
    }
    let proxy = mode == "proxy" || s.automatic && !e.tun;
    s.route = if proxy { "proxy" } else { "tun" }.into();
    if s.locked || s.drill || s.update_pending {
        return Err("LOCKED");
    }
    let sid = route["Sid"].as_str().unwrap_or("");
    let auto = policy.get("AutoSid").is_some();
    let sid = if auto && mode == "tun" {
        policy["AutoSid"].as_str().ok_or("BAD_ROUTE")?
    } else {
        sid
    };
    if auto
        && (policy["AutoSid"] != sid
            || pin().as_deref() != Some(policy["AutoPin"].as_str().ok_or("PROXY_IMAGE")?))
    {
        return Err("PROXY_IMAGE");
    }
    if mode != "tun" {
        if !sid.starts_with("S-1-5-21-")
            || sid.split('-').count() != 8
            || !sid[9..]
                .split('-')
                .all(|v| v.parse::<u32>().is_ok() && v.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err("BAD_ROUTE");
        }
        if s.automatic && e.tun && e.tunnel_dns.is_none() {
            return Err("DNS_UNSAFE");
        }
        if pin().as_deref() != Some(route["Pin"].as_str().ok_or("BAD_ROUTE")?) {
            return Err("PROXY_IMAGE");
        }
    }
    let tcp = system::sockets().ok_or("SOCKETS_BUSY")?;
    if proxy {
        if e.tun || !system::proxy(Some(sid)) {
            return Err("PROXY_SETTINGS");
        }
        let pid = system::proxy_listener(&tcp).ok_or("PROXY_LISTENER")?;
        if !identity(
            pid,
            r"C:\Program Files\INCY\incy.exe",
            Some(Owner {
                sid,
                proxy: true,
                policy,
                peers: &mut permitted,
            }),
        ) {
            return Err("PROXY_IMAGE");
        }
        let mut flows = HashSet::new();
        for t in tcp
            .iter()
            .filter(|t| !t.listen && t.pid == pid && !t.peer.is_loopback())
        {
            let key = (t.peer.to_string(), t.port);
            if !links.physical.contains(&t.local) || !permitted.contains(&key) {
                return Err("PROXY_TRANSPORT");
            }
            flows.insert(key);
        }
        if flows.is_empty() {
            return Err("PROXY_TRANSPORT");
        }
        s.verified_vpn_sockets = flows.len() as u32;
        s.proxy_pid = pid;
        return Ok(Permit::Proxy(sid.into()));
    }
    let (luid, index, guid) = links.tunnel.ok_or("NO_TUN")?;
    if !policy["TunnelId"]
        .as_str()
        .is_some_and(|v| v.eq_ignore_ascii_case(&guid))
        || !service_image()
    {
        return Err("TUN_CHANGED");
    }
    if (s.automatic || auto) && !tun_owner(sid, policy, &mut permitted) {
        return Err("AUTO_PENDING");
    }
    let workers = crate::monitor::workers(true).ok_or("WORKER_CHANGED")?;
    if workers.len() < 2 || !workers.iter().all(|pid| identity(*pid, WORKER, None)) {
        return Err("WORKER_CHANGED");
    }
    let active = tcp
        .iter()
        .filter(|v| !v.listen && workers[1..].contains(&v.pid) && links.physical.contains(&v.local))
        .map(|t| (t.peer.to_string(), t.port))
        .collect::<HashSet<_>>();
    s.verified_vpn_sockets = permitted.intersection(&active).count() as u32;
    let mut mask = e.routes.unwrap_or_default() as u8;
    if !ips
        .iter()
        .any(|v| matches!(v,std::net::IpAddr::V4(a) if !a.is_link_local()))
    {
        mask &= !1
    }
    if !ips
        .iter()
        .any(|v| matches!(v,std::net::IpAddr::V6(a) if !a.is_unicast_link_local()))
    {
        mask &= !2
    }
    if s.verified_vpn_sockets == 0 || mask == 0 {
        return Err("TUN_TRANSPORT");
    }
    Ok(Permit::Tunnel(luid, index, mask))
}

fn revoke() {
    LIVE.lock().unwrap().take();
    PRIOR.lock().unwrap().take();
}
fn interrupt() {
    EPOCH.fetch_add(1, SeqCst);
    revoke()
}
unsafe extern "system" fn wake(
    _: *const std::ffi::c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    interrupt()
}
pub(crate) fn data(file: &str) -> Check<Value> {
    read(&Path::new(PROGRAM).join("State").join(file)).ok_or("STATE_INVALID")
}
pub(crate) fn route() -> Check<Value> {
    if matches!(
        Path::new(PROGRAM).join("State/route.json").try_exists(),
        Ok(false)
    ) {
        Ok(serde_json::json!({"Mode":"tun"}))
    } else {
        data("route.json")
    }
}
pub(crate) mod updates;
pub(crate) fn sync_removed() -> Option<Value> {
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
    let package = system::registered_package()?;
    unsafe { RoInitialize(RO_INIT_MULTITHREADED).ok()? }
    let result = updates::sync(&package, false).ok();
    unsafe { RoUninitialize() }
    result
}
fn step(s: &mut Status, ids: &mut HashMap<u64, String>) -> Check<()> {
    let epoch = EPOCH.load(SeqCst);
    if ASLEEP.load(SeqCst) || HALT.load(SeqCst) {
        return Err("SUSPENDED");
    }
    let ticket = data("mode.json")?;
    s.mode = ticket["Mode"].as_str().ok_or("MODE_UNKNOWN")?.into();
    if s.mode == "Removed" {
        revoke();
        return Ok(());
    }
    if s.mode == "Trial" {
        let watch = data("watch.json")?;
        let time = watch["Time"].as_u64().unwrap_or_default();
        let now = ticks();
        if !crate::policy::fresh(time, now, 4)
            || ticket["Watch"] != watch["Id"]
            || ticket["Nonce"] != watch["Armed"]
            || !watch["Id"].is_string()
            || !watch["Armed"].is_string()
            || crate::engine::expired(
                0,
                1,
                1,
                ticket["Start"].as_i64().unwrap_or_default(),
                ticket["Deadline"].as_i64().unwrap_or_default(),
                now as i64,
                0,
            ) != 0
        {
            return Err("TRIAL_NOT_ARMED");
        }
    } else if s.mode != "Protected" {
        return Err("NOT_PROTECTED");
    }
    let mut cfg = data("approved.json")?;
    allowed(&cfg).ok_or("APPROVAL_INVALID")?;
    s.scope = "claude".into();
    s.update_pending = true;
    let package = updates::installed()?;
    let previous = rules::from_targets(&cfg["Targets"]).ok_or("APPROVAL_INVALID")?;
    s.update_pending = package != previous;
    if s.update_pending {
        revoke();
        if s.mode != "Protected" {
            return Err("UPDATE_PENDING");
        }
        let _lock = crate::recovery::gate().ok_or("UPDATE_BUSY")?;
        cfg = updates::sync(&package, true)?;
    }
    *ids = Session::open(false)
        .and_then(|db| db.verify_for(&package))
        .map_err(|_| "BASE_MISMATCH")?;
    s.update_pending = false;
    s.block_count = 76;
    s.locked = data("claude-mode.json").ok() != Some(serde_json::json!("tun-only"));
    s.drill = DRILL.load(SeqCst) > ticks();
    let saved = route()?;
    let permit = choose(s, &cfg, &saved)?;
    if s.automatic {
        let stamp = format!("{}|{}", saved, s.proxy_pid);
        let gate: Option<crate::policy::Gate> =
            read(&Path::new(PROGRAM).join("launch-status.json"));
        let blocked = gate
            .is_some_and(|g| g.state == "Blocked" && crate::policy::fresh(g.time, ticks(), 12))
            && system::service("GULAGLaunch") != 0;
        let mut prior = PRIOR.lock().unwrap();
        let confirmed = prior
            .as_ref()
            .is_some_and(|(p, open, key)| p == &permit && key == &stamp && (*open || blocked));
        *prior = Some((permit.clone(), confirmed, stamp));
        if !confirmed {
            return Err("AUTO_PENDING");
        }
    } else {
        PRIOR.lock().unwrap().take();
    }
    let mut guard = LIVE.lock().unwrap();
    if EPOCH.load(SeqCst) != epoch
        || HALT.load(SeqCst)
        || ASLEEP.load(SeqCst)
        || ticket != data("mode.json")?
        || saved != route()?
        || cfg != data("approved.json")?
        || data("claude-mode.json")? != "tun-only"
    {
        return Err("STATE_CHANGED");
    }
    if guard.is_none() {
        *guard = Some(Session::open(true).map_err(|_| "WFP_OPEN")?)
    }
    let dns = match &permit {
        Permit::Tunnel(id, _, _) if s.automatic => Some(*id),
        _ => None,
    };
    s.permit_count = guard
        .as_mut()
        .unwrap()
        .replace(&permit, dns, &package)
        .map_err(|_| "WFP_REPLACE")? as u32;
    s.tunnel = matches!(permit, Permit::Tunnel(..));
    s.dns_guard = dns;
    let state = Path::new(PROGRAM).join("State");
    let raw = crate::snapshot::read(&state.join("approved.json"), 1048576, false)?;
    if serde_json::from_slice::<Value>(&raw).ok() != Some(cfg) {
        return Err("STATE_CHANGED");
    }
    let stamp = hash(&raw).ok_or("HASH")?;
    let file = state.join("applied.sha256");
    if std::fs::read_to_string(&file).as_ref().ok() != Some(&stamp) {
        crate::recovery::save_bytes(&file, stamp.as_bytes()).ok_or("WRITE_FAILED")?
    }
    Ok(())
}
fn event_log(status: &mut Status, ids: &HashMap<u64, String>) {
    static LOG: Mutex<(u64, VecDeque<String>)> = Mutex::new((0, VecDeque::new()));
    let mut log = LOG.lock().unwrap();
    let (previous, rows) = &mut *log;
    if ids.is_empty() {
        *previous = 0;
        rows.clear();
        return;
    }
    let now = ticks().saturating_sub(504911232000000000);
    if *previous != 0 && *previous < now {
        match Session::open(false).and_then(|db| db.drops(ids, *previous, now)) {
            Ok(entries) => {
                for row in entries {
                    rows.push_front(row);
                    rows.truncate(80);
                }
            }
            Err(_) => status.log_error = Some("EVENTS_UNAVAILABLE".into()),
        }
    }
    *previous = now;
    status.drops = Some(rows.iter().cloned().collect());
}
fn check() -> i32 {
    let mut status = Status {
        service_pid: std::process::id(),
        ..Default::default()
    };
    let mut ids = HashMap::new();
    if let Err(reason) = step(&mut status, &mut ids) {
        LIVE.lock().unwrap().take();
        if reason != "AUTO_PENDING" || status.verified_vpn_sockets == 0 {
            PRIOR.lock().unwrap().take();
        }
        status.permit_count = 0;
        status.dns_guard = None;
        status.proxy_pid = 0;
        status.tunnel = false;
        if status.block_count != 76 {
            status.fault = Some(reason.into())
        }
        status.route_issue = Some(reason.into());
    }
    event_log(&mut status, &ids);
    status.time = ticks();
    if save(&Path::new(PROGRAM).join("status.json"), &status).is_none() {
        revoke();
        return 2;
    }
    if status.ready() && (status.automatic || status.route == "proxy") {
        1
    } else {
        2
    }
}
extern "C" fn adapter(op: i32, v: i32) -> i32 {
    match op {
        0 => unsafe {
            use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
            if RoInitialize(RO_INIT_MULTITHREADED).is_err() {
                return -1;
            }
            let mut h = null_mut();
            if NotifyUnicastIpAddressChange(0, Some(wake), null_mut(), 0, &mut h) != 0 {
                windows::Win32::System::WinRT::RoUninitialize();
                return -1;
            }
            NOTIFY.store(h, SeqCst);
        },
        1 => return check(),
        2 => {
            HALT.store(true, SeqCst);
            interrupt()
        }
        3 => {
            match v {
                4 => ASLEEP.store(true, SeqCst),
                2 | 6 | 7 | 18 => ASLEEP.store(false, SeqCst),
                _ => {}
            }
            interrupt()
        }
        4 => {
            if v == 201 {
                DRILL.store(ticks() + 250000000, SeqCst)
            }
            interrupt()
        }
        5 => {
            let epoch = EPOCH.load(SeqCst);
            for _ in 0..if v == 1500 { 5 } else { 50 } {
                if HALT.load(SeqCst) {
                    return 1;
                }
                if epoch != EPOCH.load(SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50))
            }
        }
        6 => unsafe {
            revoke();
            windows::Win32::System::WinRT::RoUninitialize();
            let h = NOTIFY.swap(null_mut(), SeqCst);
            if !h.is_null() {
                CancelMibChangeNotify2(h);
            }
        },
        _ => return -1,
    }
    0
}
pub fn dispatch() -> i32 {
    if std::env::args_os().skip(1).collect::<Vec<_>>() != ["protect"]
        || !crate::services::installed_system("GULAG.Service.exe")
    {
        return 5;
    }
    crate::services::service_dispatch(0, adapter) as i32
}
#[test]
fn preference_without_transport() {
    use crate::policy::Route;
    for (mode, expected) in [
        ("auto", Route::Auto),
        ("tun", Route::Tun),
        ("proxy", Route::Proxy),
    ] {
        let mut status = Status::default();
        let route = serde_json::json!({"Mode":mode});
        assert_eq!(
            choose(&mut status, &Value::Null, &route).err(),
            Some("APPROVAL_INVALID")
        );
        assert_eq!(status.selected(), Some(expected));
        assert!(!status.ready());
    }
}
#[test]
fn scoped_policy() {
    let mut p = serde_json::json!({"Format":2,"Scope":"selected","Targets":rules::paths(),"TunnelId":"99999999-1111-2222-3333-444444444444","Allowed":[{"Address":"1.1.1.1","Port":443,"Transport":"TCP","Network":"grpc"}]});
    assert!(allowed(&p).is_some());
    p["Allowed"][0]["Port"] = 53.into();
    assert!(allowed(&p).is_none());
    p["Allowed"][0]["Port"] = 443.into();
    p["Scope"] = "machine".into();
    assert!(allowed(&p).is_none());
}

pub(crate) fn verify_pins(policy: &Value) -> Check<()> {
    let hashes = policy["ImageHashes"].as_array().ok_or("BINARY_CHANGED")?;
    if hashes.len() != 3 {
        return Err("BINARY_CHANGED");
    }
    for (file, pin) in ["incy-worker.exe", "incycore.dll", "wintun.dll"]
        .iter()
        .zip(hashes)
    {
        if file_hash(&Path::new(WORKER).with_file_name(file)).as_deref()
            != Some(pin.as_str().ok_or("BINARY_CHANGED")?)
        {
            return Err("BINARY_CHANGED");
        }
    }
    Ok(())
}

#[test]
fn current_profile_replaces_seed() {
    let p = serde_json::json!({"Format":2,"Scope":"selected","Targets":rules::paths(),"TunnelId":"99999999-1111-2222-3333-444444444444","Allowed":[{"Address":"8.8.8.8","Port":443,"Transport":"TCP","Network":"grpc"}]});
    let inv = crate::incy::read(
        Path::new("tests/data/preferences.json"),
        Path::new("tests/data/incy.db"),
    )
    .unwrap();
    let live = selected(&p, inv).unwrap();
    assert_eq!(live.len(), 1);
    assert!(live.iter().all(|(ip, _)| ip == "1.1.1.1"));
    assert!(selected(&p, Default::default()).is_none());
}
