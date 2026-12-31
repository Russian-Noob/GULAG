use crate::{
    commands, guard, incy,
    policy::{Evidence, Status},
    recovery::save,
    rules,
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
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}
pub fn install(files: &[(&str, &[u8])]) -> Result<(), &'static str> {
    let root = Path::new(PROGRAM);
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0 {
        return Err("Run as administrator");
    }
    if !matches!(root.try_exists(), Ok(false)) {
        return Err("Existing GULAG directory or access denied");
    }
    if !Session::open(false)
        .and_then(|db| db.absent())
        .unwrap_or(false)
    {
        return Err("WFP busy or GULAG already present");
    }
    let package = guard::updates::installed()?;
    if system::registered_package().as_ref() != Some(&package) {
        return Err("Claude MSIX registration required");
    }
    let keys = guard::updates::keys(&package).ok_or("KEYS")?;
    let mut links = system::Links::default();
    system::observed(&mut Evidence::default(), &mut links);
    let (_, _, guid) = links.tunnel.ok_or("Connect INCY TUN first")?;
    let prefs =
        PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA")?).join("incy/preferences.json");
    let db =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA")?).join("incy/incy.db");
    let inv = incy::read(&prefs, &db)?;
    if !inv.tun {
        return Err("Select TUN");
    }
    let sid = commands::sid().ok_or("SID")?;
    let pin = guard::pin().ok_or("INCY image")?;
    let hashes = ["incy-worker.exe", "incycore.dll", "wintun.dll"].map(|name| {
        guard::file_hash(&Path::new(r"C:\Program Files\INCY\app\resources\bin").join(name))
    });
    let cfg = json!({"Format":2,"Scope":"selected","Targets":rules::paths_for(&package),"TunnelId":guid,"Allowed":inv.selected,"AutoSid":sid,"AutoPin":pin,"ImageHashes":hashes});
    guard::allowed(&cfg).ok_or("Unsupported INCY endpoints")?;
    guard::verify_pins(&cfg)?;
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
            ("approved", cfg),
            ("route", json!({"Mode":"auto","Pin":pin,"Sid":sid})),
            ("mode", json!({"Mode":"Removed"})),
            ("claude-mode", json!("tun-only")),
            ("recovery-keys", json!(keys)),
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
        Ok(())
    })();
    if result.is_err() {
        let mut clean = true;
        for name in created.into_iter().rev() {
            clean &= tool("sc.exe", &["delete", name]);
        }
        if !clean || fs::remove_dir_all(root).is_err() {
            eprintln!("Rollback incomplete. Inspect GULAG services and directory.")
        }
    }
    result
}
