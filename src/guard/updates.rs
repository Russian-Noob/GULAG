use super::*;
use std::{collections::BTreeSet, os::windows::fs::MetadataExt};
use windows::{
    ApplicationModel::PackageSignatureKind, Management::Deployment::PackageManager, core::HSTRING,
};

// Reject ambiguous inventories until Windows finishes registering the update.
pub(crate) fn installed() -> Check<String> {
    let root = Path::new(r"C:\Program Files\WindowsApps");
    let mut name = None;
    for item in std::fs::read_dir(root).map_err(|_| "PACKAGE_READ")? {
        let entry = item.map_err(|_| "PACKAGE_READ")?;
        let file = entry.file_name();
        let Some(value) = file.to_str() else { continue };
        if rules::version(value).is_some() && entry.path().join(rules::FILES[0]).is_file() {
            if name.is_some() {
                return Err("UPDATE_PENDING");
            }
            name = Some(value.to_owned());
        }
    }
    let name = name.ok_or("PACKAGE_MISSING")?;
    for file in rules::paths_for(&name).iter().skip(1) {
        let meta = std::fs::symlink_metadata(file).map_err(|_| "PACKAGE_MISSING")?;
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
            return Err("PACKAGE_INVALID");
        }
    }
    Ok(name)
}

fn signed(name: &str) -> Option<()> {
    let manager = PackageManager::new().ok()?;
    let family = HSTRING::from(system::FAMILY);
    let packages = manager
        .FindPackagesByPackageFamilyName(&family)
        .ok()?
        .First()
        .ok()?;
    let mut found = false;
    while packages.HasCurrent().ok()? {
        let p = packages.Current().ok()?;
        let id = p.Id().ok()?;
        if !p.IsResourcePackage().ok()? && id.FullName().ok()? == name {
            if found
                || p.IsDevelopmentMode().ok()?
                || p.SignatureKind().ok()? != PackageSignatureKind::Developer
                || id.FamilyName().ok()? != family
                || id.Name().ok()? != "Claude"
            {
                return None;
            }
            found = true;
        }
        packages.MoveNext().ok()?;
    }
    found.then_some(())
}
pub(crate) fn keys(package: &str) -> Option<BTreeSet<String>> {
    Some(
        rules::base_for(package)?
            .keys()
            .map(|k| {
                let hex = format!("{k:032x}");
                format!(
                    "{}-{}-{}-{}-{}",
                    &hex[..8],
                    &hex[8..12],
                    &hex[12..16],
                    &hex[16..20],
                    &hex[20..]
                )
            })
            .collect(),
    )
}
fn sync_inner(package: &str, active: bool) -> Option<Value> {
    let root = Path::new(PROGRAM).join("State");
    let mode = data("mode.json").ok()?;
    if mode["Mode"] != if active { "Protected" } else { "Removed" } {
        return None;
    }
    let mut cfg = data("approved.json").ok()?;
    allowed(&cfg)?;
    let old = rules::from_targets(&cfg["Targets"])?;
    let old_keys = keys(old)?;
    let new_keys = keys(package)?;
    let all_keys = old_keys.union(&new_keys).cloned().collect::<BTreeSet<_>>();
    let stored: Vec<String> = read(&root.join("recovery-keys.json"))?;
    let stored = stored
        .into_iter()
        .map(|key| key.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    if stored != old_keys && stored != all_keys && stored != new_keys {
        return None;
    }
    let session = Session::open(false).ok()?;
    if !active && !session.absent().ok()? {
        return None;
    }
    if old == package && stored == new_keys {
        return Some(cfg);
    }
    if rules::version(package)? < rules::version(old)? || installed().ok()? != package {
        return None;
    }
    signed(package)?;
    if old != package {
        // Keep both key sets recoverable across a crash between WFP and file commits.
        if stored != all_keys {
            save(&root.join("recovery-keys.json"), &all_keys)?;
        }
        if active {
            session.migrate(old, package).ok()?;
            session.verify_for(package).ok()?;
        } else {
            Session::preview().ok()?;
        }
        if installed().ok()? != package || data("mode.json").ok()? != mode {
            return None;
        }
        cfg["Targets"] = serde_json::json!(rules::paths_for(package));
        save(&root.join("approved.json"), &cfg)?;
    }
    save(&root.join("recovery-keys.json"), &new_keys)?;
    Some(cfg)
}
pub(super) fn sync(package: &str, active: bool) -> Check<Value> {
    sync_inner(package, active).ok_or("UPDATE_PENDING")
}
#[test]
fn versioned_keys() {
    let old = system::PACKAGE;
    let new = "Claude_20.10192.1.0_x64__pzs8sxrjxfjjc";
    let keys1 = keys(old).unwrap();
    let keys2 = keys(new).unwrap();
    assert_eq!(keys1.len(), 152);
    assert_eq!(keys2.len(), 152);
    assert_eq!(keys1.intersection(&keys2).count(), 8);
    assert_eq!(keys1.union(&keys2).count(), 296);
    assert!(rules::version(new) > rules::version(old));
    let mut targets = serde_json::json!(rules::paths_for(new));
    assert_eq!(rules::from_targets(&targets), Some(new));
    targets[3] = serde_json::json!(rules::paths_for(old)[3]);
    assert!(rules::from_targets(&targets).is_none());
    assert!(rules::version("Claude_20.10192.1.0_x64__other").is_none());
}
