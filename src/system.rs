use crate::policy::*;
use std::{
    collections::HashSet,
    fs,
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Storage::Packaging::Appx::GetPackagesByPackageFamily,
    System::{Diagnostics::ToolHelp::*, Registry::*, Services::*, Threading::*},
};
pub const PACKAGE: &str = "Claude_20.3155.2.0_x64__pzs8sxrjxfjjc";
pub const FAMILY: &str = "Claude_pzs8sxrjxfjjc";
pub const SERVER: &str = "127.0.0.1:10808";
pub const PROGRAM: &str = r"C:\Program Files\GULAG";
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn string(b: &[u16]) -> String {
    String::from_utf16_lossy(&b[..b.iter().position(|x| *x == 0).unwrap_or(b.len())])
}
unsafe fn text(p: *const u16) -> String {
    unsafe {
        if p.is_null() {
            return String::new();
        }
        let mut i = 0;
        while *p.add(i) != 0 {
            i += 1
        }
        string(std::slice::from_raw_parts(p, i))
    }
}
pub fn json<T: serde::de::DeserializeOwned + Default>(path: impl AsRef<Path>) -> T {
    fs::read(path)
        .ok()
        .filter(|v| v.len() <= 1024 * 1024)
        .and_then(|b| serde_json::from_slice(b.strip_prefix(&[239, 187, 191]).unwrap_or(&b)).ok())
        .unwrap_or_default()
}
pub fn service(name: &str) -> u32 {
    service_state(name).unwrap_or_default()
}
// Only a confirmed stop has PID 0. Denied queries and transitions are unknown.
pub(crate) fn service_state(name: &str) -> Option<u32> {
    let status = service_status(name)?;
    match (status.dwCurrentState, status.dwProcessId) {
        (SERVICE_RUNNING, pid) if pid != 0 => Some(pid),
        (SERVICE_STOPPED, _) => Some(0),
        _ => None,
    }
}
pub(crate) fn service_status(name: &str) -> Option<SERVICE_STATUS_PROCESS> {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return None;
        }
        let svc = OpenServiceW(m, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        CloseServiceHandle(m);
        if svc.is_null() {
            return None;
        }
        let mut s: SERVICE_STATUS_PROCESS = zeroed();
        let mut size = 0;
        let res = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut s as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut size,
        );
        CloseServiceHandle(svc);
        (res != 0).then_some(s)
    }
}
pub fn image(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut b = [0u16; 2048];
        let mut len = b.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, b.as_mut_ptr(), &mut len);
        CloseHandle(h);
        (ok != 0).then(|| string(&b))
    }
}
fn clients(e: &mut Evidence, package: &str) -> HashSet<u32> {
    unsafe {
        let mut ids = HashSet::new();
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            e.unknown = true;
            return ids;
        }
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut p);
        if ok == 0 {
            e.unknown = true
        }
        while ok != 0 {
            if string(&p.szExeFile).eq_ignore_ascii_case("Claude.exe") {
                if image(p.th32ProcessID).is_some_and(|s| {
                    s.eq_ignore_ascii_case(&format!(
                        r"C:\Program Files\WindowsApps\{package}\app\Claude.exe"
                    ))
                }) {
                    ids.insert(p.th32ProcessID);
                } else {
                    e.unknown = true
                }
            }
            ok = Process32NextW(h, &mut p);
        }
        CloseHandle(h);
        e.clients = ids.len() as u32;
        ids
    }
}
pub(crate) fn registered_package() -> Option<String> {
    unsafe {
        let mut buf = [0u16; 2048];
        let mut len = buf.len() as u32;
        let mut ptrs = [null_mut(); 16];
        let mut count = 16;
        if GetPackagesByPackageFamily(
            wide(FAMILY).as_ptr(),
            &mut count,
            ptrs.as_mut_ptr(),
            &mut len,
            buf.as_mut_ptr(),
        ) != 0
            || count != 1
        {
            return None;
        }
        let package = text(ptrs[0]);
        crate::rules::version(&package)?;
        Some(package)
    }
}
pub(crate) fn setting(sid: Option<&str>, key: &str, integer: bool) -> Option<String> {
    unsafe {
        let mut b = [0u16; 2048];
        let mut len = 4096;
        let result = RegGetValueW(
            if sid.is_some() {
                HKEY_USERS
            } else {
                HKEY_CURRENT_USER
            },
            wide(&format!(
                r"{}Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                sid.map(|v| format!("{v}\\")).unwrap_or_default()
            ))
            .as_ptr(),
            wide(key).as_ptr(),
            if integer {
                RRF_RT_REG_DWORD
            } else {
                RRF_RT_REG_SZ
            },
            null_mut(),
            b.as_mut_ptr().cast(),
            &mut len,
        );
        match result {
            ERROR_FILE_NOT_FOUND => Some(String::new()),
            0 if integer => Some((b[0] as u32 + ((b[1] as u32) << 16)).to_string()),
            0 => Some(string(&b)),
            _ => None,
        }
    }
}
pub(crate) fn proxy(sid: Option<&str>) -> bool {
    setting(sid, "ProxyEnable", true).as_deref() == Some("1")
        && setting(sid, "ProxyServer", false).as_deref() == Some(SERVER)
        && setting(sid, "AutoConfigURL", false).as_deref() == Some("")
        && setting(sid, "ProxyOverride", false).is_some_and(|s| valid_bypass(&s))
}
unsafe fn address(p: *const u8, v6: bool) -> IpAddr {
    unsafe {
        if v6 {
            Ipv6Addr::from(p.cast::<[u8; 16]>().read_unaligned()).into()
        } else {
            Ipv4Addr::from(p.cast::<[u8; 4]>().read_unaligned()).into()
        }
    }
}
pub(crate) fn adapters(e: &mut Evidence) -> HashSet<IpAddr> {
    observed(e, &mut Links::default())
}
#[derive(Default)]
pub(crate) struct Links {
    pub physical: HashSet<IpAddr>,
    pub tunnel: Option<(u64, u32, String)>,
}
// Match the network class entry by interface GUID, independently of its display name.
fn wintun_driver(guid: &str) -> bool {
    let class =
        wide(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}");
    unsafe {
        let mut key = null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, class.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return false;
        }
        let mut matched = false;
        for i in 0..4096 {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(
                key,
                i,
                name.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            ) != 0
            {
                break;
            }
            let value = |field: &str| {
                let mut buf = [0u16; 256];
                let mut bytes = size_of_val(&buf) as u32;
                (RegGetValueW(
                    key,
                    name.as_ptr(),
                    wide(field).as_ptr(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                ) == 0)
                    .then(|| string(&buf))
            };
            if value("NetCfgInstanceId")
                .is_some_and(|id| id.eq_ignore_ascii_case(&format!("{{{guid}}}")))
            {
                matched = value("DriverDesc")
                    .is_some_and(|v| v.eq_ignore_ascii_case("Wintun Userspace Tunnel"));
                break;
            }
        }
        RegCloseKey(key);
        matched
    }
}
pub(crate) fn observed(e: &mut Evidence, links: &mut Links) -> HashSet<IpAddr> {
    unsafe {
        let mut ips = HashSet::new();
        let mut size = 32768;
        for _ in 0..3 {
            if size > 4194304 {
                break;
            }
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let mut p = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let err = GetAdaptersAddresses(0, 0, null(), p, &mut size);
            if err == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if err != 0 {
                break;
            }
            let (mut own, mut other) = (false, false);
            while let Some(n) = p.as_ref() {
                p = n.Next;
                if n.OperStatus != 1 || n.IfType == 24 {
                    continue;
                }
                let mut row: MIB_IF_ROW2 = zeroed();
                row.InterfaceLuid = n.Luid;
                let usable = GetIfEntry2(&mut row) == 0
                    && [2, 23].iter().all(|family| {
                        let mut r: MIB_IPINTERFACE_ROW = zeroed();
                        r.Family = *family;
                        r.InterfaceLuid = n.Luid;
                        let code = GetIpInterfaceEntry(&mut r);
                        code == ERROR_NOT_FOUND
                            || (code == 0
                                && r.WeakHostSend == 0
                                && r.WeakHostReceive == 0
                                && r.ForwardingEnabled == 0)
                    });
                if usable
                    && matches!(n.IfType, 6 | 71)
                    && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
                {
                    let mut a = n.FirstUnicastAddress;
                    while let Some(u) = a.as_ref() {
                        a = u.Next;
                        let p = u.Address.lpSockaddr;
                        if u.DadState == 4 && !p.is_null() && (*p).sa_family == 2 {
                            links.physical.insert(address(p.cast::<u8>().add(4), false));
                        }
                    }
                }
                if text(n.FriendlyName) == "tun_incy"
                    && text(n.Description)
                        .to_ascii_lowercase()
                        .starts_with("wintun tunnel")
                {
                    if e.tun {
                        e.unknown = true;
                        other = true;
                    }
                    e.tun = true;
                    if usable
                        && n.IfType == 53
                        && row.InterfaceAndOperStatusFlags._bitfield & 1 == 0
                        && !n.AdapterName.is_null()
                    {
                        let guid = std::ffi::CStr::from_ptr(n.AdapterName.cast())
                            .to_string_lossy()
                            .trim_matches(['{', '}'])
                            .to_ascii_lowercase();
                        if wintun_driver(&guid) {
                            links.tunnel =
                                Some((n.Luid.Value, n.Anonymous1.Anonymous.IfIndex, guid));
                        }
                    }
                    if links.tunnel.is_none() {
                        e.unknown = true;
                        continue;
                    }
                    let routes = crate::monitor::route_coverage(
                        n.Luid.Value,
                        n.Anonymous1.Anonymous.IfIndex,
                    );
                    e.routes = (routes >= 0).then_some(routes);
                    own = !n.FirstDnsServerAddress.is_null();
                    // GetBestInterfaceEx is a route lookup, not a DNS query.
                    let mut dns = n.FirstDnsServerAddress;
                    while let Some(d) = dns.as_ref() {
                        dns = d.Next;
                        let p = d.Address.lpSockaddr;
                        if p.is_null() || d.Address.iSockaddrLength < 16 {
                            own = false;
                            continue;
                        }
                        let family = (*p).sa_family;
                        if !matches!(family, 2 | 23)
                            || (family == 23 && d.Address.iSockaddrLength < 28)
                        {
                            own = false;
                            continue;
                        }
                        let ip = address(
                            p.cast::<u8>().add(if family == 23 { 8 } else { 4 }),
                            family == 23,
                        );
                        let mut best = 0;
                        let index = if family == 23 {
                            n.Ipv6IfIndex
                        } else {
                            n.Anonymous1.Anonymous.IfIndex
                        };
                        own &= !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
                            && index != 0
                            && GetBestInterfaceEx(p, &mut best) == 0
                            && best == index;
                    }
                    let mut a = n.FirstUnicastAddress;
                    while let Some(u) = a.as_ref() {
                        a = u.Next;
                        let ptr = u.Address.lpSockaddr.cast::<u8>();
                        if !ptr.is_null() {
                            let v6 = ptr.cast::<u16>().read_unaligned() == 23;
                            ips.insert(address(ptr.add(if v6 { 8 } else { 4 }), v6));
                        }
                    }
                } else {
                    other |= !n.FirstDnsServerAddress.is_null()
                }
            }
            e.dns_safe =
                crate::engine::dns_safe(own.into(), other.into(), ips.is_empty().into()) == 1;
            e.tunnel_dns = links
                .tunnel
                .as_ref()
                .filter(|_| own && !e.unknown && !ips.is_empty())
                .map(|v| v.0);
            return ips;
        }
        e.unknown = true;
        ips
    }
}
#[derive(Debug)]
pub struct Tcp {
    pub pid: u32,
    pub local: IpAddr,
    pub peer: IpAddr,
    pub port: u16,
    pub listen: bool,
}
pub fn sockets() -> Option<Vec<Tcp>> {
    unsafe {
        let mut out = vec![];
        for family in [2, 23] {
            let v6 = family == 23;
            let stride = if v6 { 56 } else { 24 };
            let mut bytes = 0;
            let err = GetExtendedTcpTable(
                null_mut(),
                &mut bytes,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if err != ERROR_INSUFFICIENT_BUFFER || !(4..33_554_432).contains(&bytes) {
                return None;
            }
            bytes += 65536;
            let mut buf = vec![0u32; (bytes as usize).div_ceil(4)];
            if GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) != 0
            {
                return None;
            }
            let count = buf[0] as usize;
            if count > (buf.len() * 4 - 4) / stride {
                return None;
            }
            for i in 0..count {
                let p = buf.as_ptr().cast::<u8>().add(4 + stride * i);
                let state = p
                    .add(if v6 { 48 } else { 0 })
                    .cast::<u32>()
                    .read_unaligned();
                if state != 2 && state != 5 {
                    continue;
                }
                let port = match (v6, state == 2) {
                    (true, true) => 20,
                    (true, false) => 44,
                    (false, true) => 8,
                    _ => 16,
                };
                out.push(Tcp {
                    pid: p.add(stride - 4).cast::<u32>().read_unaligned(),
                    local: address(p.add(if v6 { 0 } else { 4 }), v6),
                    peer: address(p.add(if v6 { 24 } else { 12 }), v6),
                    port: u16::from_be(p.add(port).cast::<u16>().read_unaligned()),
                    listen: state == 2,
                });
            }
        }
        Some(out)
    }
}
pub(crate) fn proxy_listener(tcp: &[Tcp]) -> Option<u32> {
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut listeners = tcp.iter().filter(|r| {
        r.listen
            && r.port == 10808
            && (r.local == local || r.local == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    });
    let row = listeners.next()?;
    (row.local == local && row.pid != 0 && listeners.next().is_none()).then_some(row.pid)
}
pub fn inspect() -> Evidence {
    let registered = registered_package();
    let package = registered.as_deref().unwrap_or(PACKAGE);
    let mut e = Evidence {
        pid: service("GULAG"),
        package: registered.is_some(),
        gulag_startup: crate::startup::enabled(),
        ..Default::default()
    };
    let prefs: serde_json::Value = json(
        PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default())
            .join("incy/preferences.json"),
    );
    e.incy_settings(&prefs);
    let dir =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("GULAG/Region");
    let state: serde_json::Value = json(dir.join("status.json"));
    e.region = region_text(&state, ticks());
    let manifest = fs::read_to_string(format!(
        r"C:\Program Files\WindowsApps\{package}\AppxManifest.xml"
    ))
    .unwrap_or_default();
    e.manifest_location = manifest.contains("\"location\"");
    e.full_trust = manifest.contains("runFullTrust");
    e.package &= !manifest.is_empty()
        && crate::rules::paths_for(package).iter().skip(1).all(|p| {
            use std::os::windows::fs::MetadataExt;
            fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.file_attributes() & 0x400 == 0)
        });
    let ids = clients(&mut e, package);
    let ips = adapters(&mut e);
    let Some(tcp) = sockets() else {
        e.unknown = true;
        return e;
    };
    let workers = crate::monitor::workers(false).unwrap_or_default();
    e.worker_tree = workers.len() >= 2;
    e.worker_tcp = tcp
        .iter()
        .filter(|t| {
            !t.listen
                && workers.iter().skip(1).any(|p| *p == t.pid)
                && !ips.contains(&t.local)
                && crate::incy::public_literal(&t.peer.to_string())
        })
        .count();
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if let Some(pid) = proxy_listener(&tcp) {
        e.listener = Some(pid);
        e.proxy_tcp = tcp
            .iter()
            .filter(|t| {
                !t.listen && t.pid == pid && crate::incy::public_literal(&t.peer.to_string())
            })
            .map(|t| (t.peer, t.port))
            .collect::<HashSet<_>>()
            .len();
    }
    for t in tcp.iter().filter(|t| !t.listen && ids.contains(&t.pid)) {
        if t.peer == local && t.local == local && t.port == 10808 && e.listener.is_some() {
            e.via_proxy += 1
        } else if ips.contains(&t.local) {
            e.via_tun += 1
        } else {
            e.outside += 1
        }
    }
    e
}
impl Evidence {
    fn incy_settings(&mut self, v: &serde_json::Value) {
        self.incy = v["tunnelMode"].as_str().unwrap_or("—").into();
        self.proxy_settings = settings(v) && proxy(None);
        self.startup = v["autostart"] == true;
        self.autoconnect = v["autoConnect"] == true;
    }
}
pub fn heartbeat() -> (Status, Gate) {
    let root = Path::new(PROGRAM);
    let s = json(root.join("status.json"));
    let g = if service("GULAGLaunch") != 0 {
        json(root.join("launch-status.json"))
    } else {
        Gate::default()
    };
    (s, g)
}

pub fn region_text(state: &serde_json::Value, now: u64) -> String {
    let Some(time) = state["Time"].as_u64() else {
        return "Нет данных".into();
    };
    if !fresh(time, now, 35) {
        return "Нет свежих данных".into();
    }
    match state["Mode"].as_str() {
        Some("Applied") => format!(
            "{} · {}",
            state["Country"].as_str().unwrap_or("—"),
            state["Zone"].as_str().unwrap_or("—")
        ),
        Some("Off") => "Отключено · исходные настройки".into(),
        Some("Original") => "Исходные настройки".into(),
        Some("Pending") => "Проверка профиля".into(),
        _ => "Ошибка · проверьте настройки".into(),
    }
}

// Read profile data only for a full diagnostic refresh. Do not retain endpoints.
pub fn report() -> Evidence {
    let mut e = inspect();
    let inventory = std::env::var_os("APPDATA")
        .zip(std::env::var_os("LOCALAPPDATA"))
        .ok_or("NO_PROFILE_PATH")
        .and_then(|(app, local)| {
            crate::incy::read(
                &PathBuf::from(app).join("incy/preferences.json"),
                &PathBuf::from(local).join("incy/incy.db"),
            )
        });
    e.profile_summary = match inventory {
        Ok(inv) => format!("{} · выбрано адресов {}", inv.profiles, inv.selected.len()),
        Err(code) => code.to_owned(),
    };
    e
}
