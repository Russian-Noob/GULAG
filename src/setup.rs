use crate::{
    commands, guard,
    policy::Status,
    recovery::save,
    system::{self, PROGRAM},
    wfp::engine::Session,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn tool(exe: &str, args: &[&str]) -> bool {
    Command::new(Path::new(r"C:\Windows\System32").join(exe))
        .creation_flags(0x08000000)
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}
fn fresh(files: Payload, options: Options) -> Result<(), &'static str> {
    let root = Path::new(PROGRAM);
    require_clear()?;
    let owner = commands::sid().ok_or("SID")?;
    let state = root.join("State");
    fs::create_dir(root).map_err(|_| "Cannot create GULAG")?;
    let mut created = Vec::new();
    let result = (|| {
        fs::create_dir(&state).map_err(|_| "State")?;
        if !tool(
            "icacls.exe",
            &[
                state.to_str().unwrap(),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        ) {
            return Err("ACL");
        }
        let backup = state.join("before.wfw");
        if !tool(
            "netsh.exe",
            &["advfirewall", "export", backup.to_str().unwrap()],
        ) {
            return Err("Firewall backup");
        }
        let hash = guard::file_hash(&backup).ok_or("Backup hash")?;
        for (name, data) in [
            (
                "before",
                json!({"NoGuardProvider":true,"FirewallHash":hash}),
            ),
            ("owner", json!({"Sid":owner})),
            ("mode", json!({"Mode":"Removed"})),
            ("claude-mode", json!("tun-only")),
        ] {
            save(&state.join(format!("{name}.json")), &data).ok_or("State write")?;
        }
        save(
            &root.join("status.json"),
            &Status {
                mode: "Removed".into(),
                ..Default::default()
            },
        )
        .ok_or("Status")?;
        save(&root.join("first-run.json"), &true).ok_or("State write")?;
        let _ = crate::provision::configure();
        for (name, data) in files {
            let path = root.join(name);
            fs::write(&path, data).map_err(|_| "Write")?;
            if fs::read(path).map_err(|_| "Read")? != *data {
                return Err("Verification failed");
            }
        }
        for (service, file, arg) in [
            ("GULAGRecovery", "Recovery", " recover"),
            ("GULAG", "Service", " protect"),
            ("GULAGLaunch", "Launch", ""),
        ] {
            let bin = format!("\"{PROGRAM}\\GULAG.{file}.exe\"{arg}");
            if !tool(
                "sc.exe",
                &[
                    "create", service, "binPath=", &bin, "start=", "disabled", "depend=", "BFE",
                ],
            ) {
                return Err("Service registration");
            }
            created.push(service);
        }
        install_maintenance(root)?;
        crate::startup::set(options.startup).ok_or("STARTUP")?;
        register()?;
        Ok(())
    })();
    if result.is_err() {
        let mut clean = unregister();
        for name in created.into_iter().rev() {
            clean &= tool("sc.exe", &["delete", name]);
        }
        if !clean || fs::remove_dir_all(root).is_err() {
            return Err("RECOVERY");
        }
    }
    result
}

// Resolve the actual Desktop known folder, including OneDrive redirection.
fn desktop_link(staging: &Path, desktop: Option<&Path>) -> Option<PathBuf> {
    use windows::Win32::System::Com::*;
    use windows::Win32::UI::Shell::*;
    use windows::core::{HSTRING, Interface};
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().ok()?;
    }
    let _apartment = Apartment;
    let folder = if let Some(dir) = desktop {
        dir.to_owned()
    } else {
        let path =
            unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None) }.ok()?;
        let dir = unsafe { path.to_hstring() };
        unsafe { CoTaskMemFree(Some(path.0.cast())) };
        PathBuf::from(dir.ok()?.to_os_string())
    };
    let exe = HSTRING::from(r"C:\Program Files\GULAG\GULAG.exe");
    let temp = staging.join(format!("{}.lnk", crate::recovery::random()?));
    let link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.ok()?;
    unsafe {
        link.SetPath(&exe).ok()?;
        link.SetWorkingDirectory(&HSTRING::from(PROGRAM)).ok()?;
        link.SetDescription(&HSTRING::from("Панель управления GULAG"))
            .ok()?;
        link.SetIconLocation(&exe, 0).ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        persist.Save(&HSTRING::from(temp.as_path()), true).ok()?;
    }
    let bytes = fs::read(&temp);
    fs::remove_file(temp).ok()?;
    let bytes = bytes.ok()?;
    // Never follow or overwrite an existing desktop item.
    use std::io::{ErrorKind, Write};
    for index in 1..=100 {
        let name = if index == 1 {
            "GULAG.lnk".into()
        } else {
            format!("GULAG ({index}).lnk")
        };
        let dest = folder.join(name);
        match fs::File::create_new(&dest) {
            Ok(mut file) => {
                file.write_all(&bytes).ok()?;
                return Some(dest);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn desktop_shortcut_preserves_existing_files() {
    let dir = std::env::temp_dir().join(crate::recovery::random().unwrap());
    fs::create_dir(&dir).unwrap();
    let first = desktop_link(&dir, Some(&dir)).unwrap();
    assert_eq!(first, dir.join("GULAG.lnk"));
    let data = fs::read(&first).unwrap();
    assert_eq!(&data[..4], &76u32.to_le_bytes());
    // LinkFlags.HasIconLocation and IconIndex in the Shell Link header.
    assert_ne!(data[20] & 0x40, 0);
    assert_eq!(&data[56..60], &0i32.to_le_bytes());
    let icon: Vec<u8> = r"C:\Program Files\GULAG\GULAG.exe"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(data.windows(icon.len()).any(|bytes| bytes == icon));
    assert_eq!(
        desktop_link(&dir, Some(&dir)).unwrap(),
        dir.join("GULAG (2).lnk")
    );
    assert_eq!(fs::read(&first).unwrap(), data);
    fs::remove_dir_all(dir).unwrap();
}

use std::os::windows::process::CommandExt;
mod manage;
pub use manage::{Action, Options, Payload, execute, has_shortcut, installed, prerequisites};
use manage::{install_maintenance, register, require_clear, unregister};
