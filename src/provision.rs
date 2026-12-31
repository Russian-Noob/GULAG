//! First-run policy creation. Never replace an already provisioned profile.
use crate::{
    commands, guard, incy,
    policy::Evidence,
    recovery::save,
    rules,
    system::{self, PROGRAM},
};
use serde_json::json;
use std::path::{Path, PathBuf};
pub(crate) fn configure() -> Result<(), &'static str> {
    let root = Path::new(PROGRAM);
    let state = root.join("State");
    let pending = root.join("first-run.json");
    if !pending.try_exists().map_err(|_| "STATE")? {
        return Ok(());
    }
    if guard::data("mode.json")?["Mode"] != "Removed" {
        return Err("MODE");
    }
    let owner = commands::sid().ok_or("SID")?;
    if guard::data("owner.json")?["Sid"] != owner {
        return Err("OWNER");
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

    for (file, value) in [
        ("approved.json", cfg),
        ("route.json", json!({"Mode":"auto","Pin":pin,"Sid":sid})),
        ("recovery-keys.json", json!(keys)),
    ] {
        save(&state.join(file), &value).ok_or("STATE")?;
    }
    std::fs::remove_file(pending).map_err(|_| "STATE")
}
