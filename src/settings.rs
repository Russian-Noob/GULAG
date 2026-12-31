//! Windows package ownership and user preference transitions.
use crate::system::wide;
use std::{
    os::windows::process::CommandExt,
    process::Command,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Globalization::SetUserGeoName, System::SystemInformation::GetSystemDirectoryW,
};

type Adapter = extern "C" fn(i32, i32) -> i32;

// WinRT adapter operations: status, ownership, persist owner, disable,
// clear disabled, forget owner. Never lift another application's restriction.
pub(crate) fn packages(open: bool, count: i32, mut op: impl FnMut(i32, i32) -> i32) -> i32 {
    if count == 0 {
        return 0;
    }
    if !(1..=4096).contains(&count) {
        return -1;
    }
    let mut external = false;
    for index in 0..count {
        let mut call = |action| op(action, index);
        let disabled = call(0);
        let owned = call(1);
        if !matches!(disabled, 0 | 1) || !matches!(owned, 0 | 1) {
            return -1;
        }
        if !open {
            if disabled == 0 && ((owned == 0 && call(2) != 0) || call(3) != 0) {
                return -1;
            }
            if call(0) != 1 {
                return -1;
            }
        } else if owned == 1 {
            if (disabled == 1 && call(4) != 0) || call(0) != 0 || call(5) != 0 {
                return -1;
            }
        } else if disabled == 1 {
            external = true
        }
    }
    if !open {
        1
    } else if external {
        2
    } else {
        3
    }
}
#[unsafe(no_mangle)]
extern "C" fn package_sync(open: i32, count: i32, op: Adapter) -> i32 {
    if !matches!(open, 0 | 1) {
        return -1;
    }
    packages(open == 1, count, |a, b| {
        if (0..count).contains(&b) {
            op(a, b)
        } else {
            -1
        }
    })
}

// Return byte offset + 1, zero for an unchanged preference, negative on failure.
// Keep all unrelated content, including BOM and whitespace, byte-for-byte.
pub(crate) fn preference(data: &[u8], enable: bool) -> i32 {
    #[derive(serde::Deserialize)]
    struct Settings {
        #[serde(rename = "autoConnect")]
        auto: bool,
        #[serde(default)]
        autostart: serde_json::Value,
    }
    let raw = data.strip_prefix(&[239, 187, 191]).unwrap_or(data);
    let Ok(s) = serde_json::from_slice::<Settings>(raw) else {
        return -1;
    };
    if enable && s.autostart != true {
        return -1;
    }
    if s.auto == enable {
        return 0;
    }
    let key = br#""autoConnect""#;
    let mut hits = data
        .windows(key.len())
        .enumerate()
        .filter(|(_, w)| *w == key);
    let Some((pos, _)) = hits.next() else {
        return -2;
    };
    if hits.next().is_some() {
        return -2;
    }
    let rest = data[pos + key.len()..].trim_ascii_start();
    let Some(rest) = rest.strip_prefix(b":") else {
        return -2;
    };
    let rest = rest.trim_ascii_start();
    if !rest.starts_with(if enable {
        b"false".as_slice()
    } else {
        b"true".as_slice()
    }) {
        return -2;
    }
    let offset = raw.len() - rest.len();
    let mut changed = raw[..offset].to_vec();
    changed.extend_from_slice(if enable { b"true" } else { b"false" });
    changed.extend_from_slice(&rest[if enable { 5 } else { 4 }..]);
    let valid = serde_json::from_slice::<Settings>(&changed).is_ok_and(|v| v.auto == enable);
    changed.fill(0);
    if !valid {
        return -2;
    }
    (data.len() - rest.len() + 1) as i32
}
#[unsafe(no_mangle)]
extern "C" fn preference_offset(data: *const u8, len: i32, enable: i32) -> i32 {
    if data.is_null() || !(1..=1048576).contains(&len) || !matches!(enable, 0 | 1) {
        return -1;
    }
    preference(
        unsafe { std::slice::from_raw_parts(data, len as usize) },
        enable == 1,
    )
}
fn zone_command(zone: &str, no_dst: bool) -> Option<String> {
    if zone.is_empty()
        || zone.len() > 128
        || zone
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '/' | '\\'))
    {
        return None;
    }
    Some(format!("{zone}{}", if no_dst { "_dstoff" } else { "" }))
}
fn set_zone(arg: String) -> bool {
    let mut buf = [0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return false;
    }
    let Ok(dir) = String::from_utf16(&buf[..n]) else {
        return false;
    };
    let Ok(mut child) = Command::new(std::path::Path::new(&dir).join("tzutil.exe"))
        .args(["/s", &arg])
        .creation_flags(0x08000000)
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}
// The caller verifies the zone against Windows, saves the baseline, and closes
// the client before this operation. A failed operation triggers restoration.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn region_write(
    country: *const u16,
    n: i32,
    zone: *const u16,
    m: i32,
    flags: i32,
) -> i32 {
    if country.is_null()
        || zone.is_null()
        || !matches!(n, 2 | 3)
        || !(1..=128).contains(&m)
        || !(1..=7).contains(&flags)
    {
        return -1;
    }
    let Ok(country) =
        String::from_utf16(unsafe { std::slice::from_raw_parts(country, n as usize) })
    else {
        return -1;
    };
    if !country.bytes().all(|c| {
        if n == 2 {
            c.is_ascii_uppercase()
        } else {
            c.is_ascii_digit()
        }
    }) {
        return -1;
    }
    let Ok(zone) = String::from_utf16(unsafe { std::slice::from_raw_parts(zone, m as usize) })
    else {
        return -1;
    };
    let Some(arg) = zone_command(&zone, flags & 4 != 0) else {
        return -1;
    };
    if flags & 1 != 0 && !set_zone(arg) {
        return 1;
    }
    if flags & 2 != 0 && unsafe { SetUserGeoName(wide(&country).as_ptr()) } == 0 {
        return 2;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownership() {
        for open in [true, false] {
            for owned in [true, false] {
                for disabled in [true, false] {
                    let (mut marker, mut status) = (owned, disabled);
                    let result = packages(open, 1, |op, _| {
                        match op {
                            0 => return status.into(),
                            1 => return marker.into(),
                            2 => marker = true,
                            3 => {
                                assert!(marker);
                                status = true
                            }
                            4 => {
                                assert!(marker);
                                status = false
                            }
                            5 => {
                                assert!(!status);
                                marker = false
                            }
                            _ => panic!(),
                        }
                        0
                    });
                    assert_eq!(status, !open || (disabled && !owned));
                    assert_eq!(marker, !open && (owned || !disabled));
                    assert_eq!(
                        result,
                        if !open {
                            1
                        } else if status {
                            2
                        } else {
                            3
                        }
                    );
                }
            }
        }
    }
    #[test]
    fn package_failures() {
        assert_eq!(packages(true, 0, |_, _| panic!()), 0);
        assert_eq!(
            packages(false, 1, |op, _| match op {
                0 | 1 => 0,
                2 => -1,
                _ => panic!(),
            }),
            -1
        );
        assert_eq!(
            packages(true, 1, |op, _| match op {
                0 | 1 => 1,
                4 => 0,
                _ => panic!(),
            }),
            -1
        );
        assert_eq!(packages(true, 2, |op, i| if op == 0 { i } else { 0 }), 2);
    }
    #[test]
    fn preferences() {
        let bytes = b"\xef\xbb\xbf{\"autoConnect\" : false, \"autostart\":true}";
        let offset = preference(bytes, true);
        assert!(bytes[offset as usize - 1..].starts_with(b"false"));
        assert_eq!(preference(bytes, false), 0);
        for bad in [
            r#"{"autoConnect":false}"#,
            r#"{"autoConnect":false,"autoConnect":true,"autostart":true}"#,
            r#"{"autoConnect":false,"nested":{"autoConnect":true},"autostart":true}"#,
        ] {
            assert!(preference(bad.as_bytes(), true) < 0)
        }
    }
    #[test]
    fn zone_arguments() {
        assert_eq!(
            zone_command("Eastern Standard Time", true).unwrap(),
            "Eastern Standard Time_dstoff"
        );
        for bad in ["", "bad\0zone", "/s", "a\"b"] {
            assert!(zone_command(bad, false).is_none())
        }
    }
}

pub(crate) fn commit(
    file: &std::path::Path,
    original: &[u8],
    enable: bool,
    check: impl Fn() -> bool,
) -> std::io::Result<bool> {
    use std::{
        io::Write,
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
        ptr::null,
    };
    let pos = preference(original, enable);
    if pos <= 0 {
        return Ok(false);
    }
    let i = pos as usize - 1;
    let unchanged =
        || crate::snapshot::read(file, 1048576, false).is_ok_and(|v| &*v == original) && check();
    if !unchanged() {
        return Ok(false);
    }
    let mut random = [0u8; 16];
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            random.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Ok(false);
    }
    let temp = file.with_file_name(format!("{:032x}.tmp", u128::from_le_bytes(random)));
    let mut stream = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(&temp)?;
    let result = (|| {
        stream.write_all(&original[..i])?;
        stream.write_all(if enable { b"true" } else { b"false" })?;
        stream.write_all(&original[i + if enable { 5 } else { 4 }..])?;
        stream.sync_all()?;
        drop(stream);
        if !unchanged() {
            return Ok(false);
        }
        let path = |p: &std::path::Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        if unsafe {
            windows_sys::Win32::Storage::FileSystem::ReplaceFileW(
                path(file).as_ptr(),
                path(&temp).as_ptr(),
                null(),
                0,
                null(),
                null(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(true)
    })();
    if !matches!(result, Ok(true)) {
        let _ = std::fs::remove_file(temp);
    }
    result
}
#[unsafe(no_mangle)]
extern "C" fn preference_commit(
    file: *const u16,
    n: i32,
    data: *const u8,
    len: i32,
    enable: i32,
    check: Adapter,
) -> i32 {
    use std::os::windows::ffi::OsStringExt;
    if file.is_null()
        || !(1..32768).contains(&n)
        || data.is_null()
        || !(1..=1048576).contains(&len)
        || !matches!(enable, 0 | 1)
    {
        return -1;
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(unsafe {
        std::slice::from_raw_parts(file, n as usize)
    }));
    if !path.is_absolute() || !path.ends_with("incy/preferences.json") {
        return -1;
    }
    match commit(
        &path,
        unsafe { std::slice::from_raw_parts(data, len as usize) },
        enable == 1,
        || check(0, 0) == 0,
    ) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(_) => -1,
    }
}
#[test]
fn isolated_update() {
    let dir = std::path::PathBuf::from("target").join(format!("prefs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("preferences.json");
    let bytes = b"\xef\xbb\xbf{\"autoConnect\": false, \"autostart\":true}\r\n";
    std::fs::write(&path, bytes).unwrap();
    let calls = std::cell::Cell::new(0);
    assert!(
        !commit(&path, bytes, true, || {
            calls.set(calls.get() + 1);
            calls.get() == 1
        })
        .unwrap()
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(commit(&path, bytes, true, || true).unwrap());
    assert!(!commit(&path, bytes, true, || true).unwrap());
    let updated = std::fs::read(&path).unwrap();
    assert!(commit(&path, &updated, false, || true).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
