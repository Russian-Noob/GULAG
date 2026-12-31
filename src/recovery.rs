//! Native GULAGRecovery host. State is shared with the existing controller.
use crate::{
    engine::expired,
    policy::ticks,
    services, snapshot,
    system::{PROGRAM, wide},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::sleep,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        Storage::FileSystem::*,
        System::Services::*,
    },
    core::GUID,
};

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Ticket {
    mode: String,
    watch: Option<String>,
    nonce: Option<String>,
    start: i64,
    deadline: i64,
}
impl Ticket {
    fn expired(&self, id: &str, elapsed: i32) -> bool {
        let linked =
            self.watch.as_deref() == Some(id) && self.nonce.as_ref().is_some_and(|s| !s.is_empty());
        expired(
            (self.mode == "Reverting").into(),
            (self.mode == "Trial").into(),
            linked.into(),
            self.start,
            self.deadline,
            ticks() as i64,
            elapsed.into(),
        ) != 0
    }
}
pub(crate) fn read<T: serde::de::DeserializeOwned>(file: &Path) -> Option<T> {
    let b = snapshot::read(file, 1048576, false).ok()?;
    serde_json::from_slice(b.strip_prefix(&[239, 187, 191]).unwrap_or(&b)).ok()
}
pub(crate) fn random() -> Option<String> {
    let mut bytes = [0; 16];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return None;
    }
    Some(format!("{:032x}", u128::from_ne_bytes(bytes)))
}
pub(crate) fn save(file: &Path, v: &impl Serialize) -> Option<()> {
    save_bytes(file, &serde_json::to_vec(v).ok()?)
}
pub(crate) fn save_bytes(file: &Path, bytes: &[u8]) -> Option<()> {
    write_atomic(file, bytes, &mut 0)
}
// Only the guard heartbeat has a retry policy. Keep policy, backup and
// recovery writes fail-fast, including errors unrelated to sharing.
pub(crate) fn publish_status(file: &Path, v: &impl Serialize) -> Result<(), u32> {
    let bytes = serde_json::to_vec(v).map_err(|_| 0u32)?;
    let mut code = 0;
    write_atomic(file, &bytes, &mut code).ok_or(code)
}
fn write_atomic(file: &Path, bytes: &[u8], error: &mut u32) -> Option<()> {
    let tmp = file.with_file_name(format!("{}.tmp", random()?));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(&tmp)
        .ok()?;
    let result = (|| {
        f.write_all(bytes).ok()?;
        f.sync_all().ok()?;
        drop(f);
        if &*snapshot::read(&tmp, 1048576, false).ok()? != bytes {
            return None;
        }
        if file.try_exists().ok()? {
            if file.symlink_metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return None;
            }
            let path = wide(file.to_str()?);
            let backup = wide(&format!("{}.previous", file.to_str()?));
            let source = wide(tmp.to_str()?);
            if unsafe {
                ReplaceFileW(
                    path.as_ptr(),
                    source.as_ptr(),
                    backup.as_ptr(),
                    0,
                    null(),
                    null(),
                )
            } == 0
            {
                *error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                return None;
            }
        } else if unsafe { MoveFileW(wide(tmp.to_str()?).as_ptr(), wide(file.to_str()?).as_ptr()) }
            == 0
        {
            return None;
        }
        Some(())
    })();
    if result.is_none() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub(crate) fn parse_keys(keys: Vec<String>) -> Option<Vec<GUID>> {
    if keys.is_empty() || keys.len() > 1024 {
        return None;
    }
    keys.into_iter()
        .map(|k| {
            if k.len() != 36 || [8, 13, 18, 23].iter().any(|&i| k.as_bytes()[i] != b'-') {
                return None;
            }
            let s = k.replace('-', "");
            if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            Some(GUID::from_u128(u128::from_str_radix(&s, 16).ok()?))
        })
        .collect()
}
fn stop_guard() -> bool {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return false;
        }
        let svc = OpenServiceW(
            m,
            wide("GULAG").as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        );
        CloseServiceHandle(m);
        if svc.is_null() {
            return false;
        }
        let start = Instant::now();
        let mut state = std::mem::zeroed();
        let mut signalled = false;
        let stopped = loop {
            if QueryServiceStatus(svc, &mut state) == 0 {
                break false;
            }
            if state.dwCurrentState == SERVICE_STOPPED {
                break true;
            }
            if !signalled && state.dwCurrentState != SERVICE_STOP_PENDING {
                if ControlService(svc, SERVICE_CONTROL_STOP, &mut state) == 0 {
                    break false;
                }
                signalled = true;
            }
            if start.elapsed() >= Duration::from_secs(15) {
                break false;
            }
            sleep(Duration::from_millis(100))
        };
        CloseServiceHandle(svc);
        stopped
    }
}
struct Watcher {
    root: PathBuf,
    id: String,
    armed: Option<String>,
    ticket: Ticket,
    lock: Option<File>,
}
impl Watcher {
    fn load(&mut self) -> Option<()> {
        let t: Ticket = read(&self.root.join("mode.json"))?;
        if !matches!(
            t.mode.as_str(),
            "Trial" | "Protected" | "Staged" | "Removed" | "Reverting"
        ) {
            return None;
        }
        self.ticket = t;
        Some(())
    }
    fn revert(&mut self) -> i32 {
        if self.lock.is_none() {
            return -1;
        }
        services::rollback(
            |op| match op {
                0 | 4 => {
                    self.ticket.mode = if op == 0 { "Reverting" } else { "Removed" }.into();
                    if save(&self.root.join("mode.json"), &self.ticket).is_some() {
                        0
                    } else {
                        -1
                    }
                }
                1 => {
                    let Some(keys) =
                        read(&self.root.join("recovery-keys.json")).and_then(parse_keys)
                    else {
                        return -1;
                    };
                    match crate::wfp::engine::restore(&keys) {
                        0 => 0,
                        0x8032000a => 1,
                        _ => -1,
                    }
                }
                2 => {
                    sleep(Duration::from_millis(3500));
                    0
                }
                3 if stop_guard() => 0,
                _ => -1,
            },
            true,
        )
    }
    fn op(&mut self, code: i32, arg: i32) -> Option<i32> {
        match code {
            10 => {
                self.load()?;
                let mut flags = 0;
                if self.ticket.mode == "Trial" {
                    flags = 1;
                    if self.ticket.nonce != self.armed {
                        self.armed.clone_from(&self.ticket.nonce);
                        flags |= 2;
                    }
                } else {
                    self.armed = None
                }
                if matches!(self.ticket.mode.as_str(), "Trial" | "Staged" | "Removed") {
                    flags |= 8
                }
                Some(flags)
            }
            11 => Some(self.ticket.expired(&self.id, arg).into()),
            12 => {
                for _ in 0..50 {
                    if let Ok(f) = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .share_mode(0)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(self.root.join("decision.lock"))
                    {
                        if f.metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        {
                            return None;
                        }
                        self.lock = Some(f);
                        return Some(0);
                    }
                    sleep(Duration::from_millis(20))
                }
                None
            }
            13 if self.lock.is_some() => {
                self.load()?;
                Some(self.ticket.expired(&self.id, arg).into())
            }
            14 => Some(self.revert()),
            15 => {
                self.lock = None;
                Some(0)
            }
            16 => {
                if self.ticket.mode != "Trial" {
                    self.armed = None
                }
                if matches!(self.ticket.mode.as_str(), "Trial" | "Staged" | "Removed") {
                    save(
                        &self.root.join("watch.json"),
                        &serde_json::json!({"Id":self.id,"Armed":self.armed,"Time":ticks()}),
                    )?;
                }
                Some(0)
            }
            _ => None,
        }
    }
}
static WATCH: OnceLock<Mutex<Watcher>> = OnceLock::new();
static HALT: AtomicBool = AtomicBool::new(false);
extern "C" fn adapter(code: i32, arg: i32) -> i32 {
    match code {
        0 | 6 => 0,
        2 => {
            HALT.store(true, Ordering::Release);
            0
        }
        5 => {
            for _ in 0..20 {
                if HALT.load(Ordering::Acquire) {
                    return 1;
                }
                sleep(Duration::from_millis(50))
            }
            0
        }
        _ => WATCH
            .get()
            .and_then(|w| w.lock().ok()?.op(code, arg))
            .unwrap_or(-1),
    }
}
pub fn dispatch() -> i32 {
    let root = Path::new(PROGRAM);
    if std::env::args_os().skip(1).collect::<Vec<_>>() != ["recover"]
        || !services::installed_system("GULAG.Recovery.exe")
    {
        return 5;
    }
    let Some(id) = random() else { return 1 };
    if WATCH
        .set(Mutex::new(Watcher {
            root: root.join("State"),
            id,
            armed: None,
            ticket: Ticket::default(),
            lock: None,
        }))
        .is_err()
    {
        return 1;
    }
    services::service_dispatch(1, adapter) as i32
}
pub(crate) fn gate() -> Option<File> {
    let mut w = Watcher {
        root: Path::new(PROGRAM).join("State"),
        id: String::new(),
        armed: None,
        ticket: Ticket::default(),
        lock: None,
    };
    w.op(12, 0)?;
    w.lock.take()
}
pub(crate) fn remove(lock: File) -> bool {
    let mut w = Watcher {
        root: Path::new(PROGRAM).join("State"),
        id: String::new(),
        armed: None,
        ticket: Ticket::default(),
        lock: Some(lock),
    };
    w.load().is_some() && w.ticket.mode == "Protected" && w.revert() == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys() {
        assert!(parse_keys(vec![]).is_none());
        assert!(parse_keys(vec!["bad".into()]).is_none());
        assert_eq!(
            parse_keys(vec!["15d50ce2-d903-4d34-a53b-e118d7e63fb1".into()]).unwrap()[0].data1,
            0x15d50ce2
        );
    }
    #[test]
    fn heartbeat_and_recheck() {
        let dir = PathBuf::from("target").join(random().unwrap());
        fs::create_dir_all(&dir).unwrap();
        let mut w = Watcher {
            root: dir.clone(),
            id: "test".into(),
            armed: None,
            ticket: Ticket::default(),
            lock: None,
        };
        let file = dir.join("mode.json");
        save(&file,&serde_json::json!({"Mode":"Trial","Watch":"test","Nonce":"abc","Start":1,"Deadline":1800000001})).unwrap();
        assert_eq!(w.op(10, 0), Some(11));
        assert_eq!(w.op(11, 0), Some(1));
        assert_eq!(w.op(14, 0), Some(-1));
        save(&file, &serde_json::json!({"Mode":"Protected"})).unwrap();
        assert_eq!(w.op(12, 0), Some(0));
        assert_eq!(w.op(13, 0), Some(0));
        w.op(15, 0);
        w.op(16, 0);
        assert!(!dir.join("watch.json").exists());
        save(&file, &serde_json::json!({"Mode":"Staged"})).unwrap();
        assert_eq!(w.op(10, 0), Some(8));
        w.op(16, 0).unwrap();
        let v: serde_json::Value = read(&dir.join("watch.json")).unwrap();
        assert_eq!(v["Id"], "test");
        assert!(v["Armed"].is_null());
        for name in [
            "mode.json",
            "mode.json.previous",
            "decision.lock",
            "watch.json",
        ] {
            fs::remove_file(dir.join(name)).unwrap()
        }
        fs::remove_dir(dir).unwrap();
    }
}

#[test]
fn status_sharing_violation() {
    let dir = std::env::temp_dir().join(random().unwrap());
    fs::create_dir(&dir).unwrap();
    let file = dir.join("status.json");
    publish_status(&file, &1).unwrap();
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&file)
        .unwrap();
    let result = publish_status(&file, &2);
    drop(reader);
    assert_eq!(read::<u32>(&file), Some(1));
    publish_status(&file, &3).unwrap();
    assert_eq!(read::<u32>(&file), Some(3));
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(
        result,
        Err(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION)
    );
}
