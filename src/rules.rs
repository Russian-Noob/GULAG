use crate::system::{FAMILY, PACKAGE};
use std::collections::BTreeMap;
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
pub const FILES: [&str; 9] = [
    r"app\Claude.exe",
    r"app\resources\cowork-svc.exe",
    r"app\resources\claude-ssh-proxy.exe",
    r"app\resources\claude-ssh-broker.exe",
    r"app\resources\claude-ssh-askpass.exe",
    r"app\resources\claude-make-data-folder.exe",
    r"app\resources\chrome-native-host.exe",
    r"app\resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe",
    r"app\resources\app.asar.unpacked\node_modules\node-pty\prebuilds\win32-x64\conpty\OpenConsole.exe",
];
pub(crate) fn version(package: &str) -> Option<[u16; 4]> {
    let value = package
        .strip_prefix("Claude_")?
        .strip_suffix("_x64__pzs8sxrjxfjjc")?;
    let parts = value
        .split('.')
        .map(|s| {
            if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            s.parse::<u16>().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    parts.try_into().ok()
}
pub(crate) fn paths_for(package: &str) -> Vec<String> {
    std::iter::once(format!("@{FAMILY}"))
        .chain(
            FILES
                .iter()
                .map(|p| format!(r"C:\Program Files\WindowsApps\{package}\{p}")),
        )
        .collect()
}
pub(crate) fn from_targets(targets: &serde_json::Value) -> Option<&str> {
    let package = targets[1]
        .as_str()?
        .strip_prefix(r"C:\Program Files\WindowsApps\")?
        .split('\\')
        .next()?;
    version(package)?;
    (*targets == serde_json::json!(paths_for(package))).then_some(package)
}
pub fn paths() -> Vec<String> {
    paths_for(&crate::system::registered_package().unwrap_or_else(|| PACKAGE.into()))
}
pub fn digest(b: &[u8]) -> Option<[u8; 32]> {
    let mut d = [0; 32];
    let result = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            b.as_ptr(),
            b.len().try_into().ok()?,
            d.as_mut_ptr(),
            32,
        )
    };
    (result == 0).then_some(d)
}
pub fn key(id: &str) -> Option<u128> {
    let d = digest(format!("IncyNetworkGuard/v1/{id}").as_bytes())?;
    Some(u128::from_be_bytes(d[..16].try_into().ok()?))
}
#[derive(Clone, Debug)]
pub struct Rule {
    pub boot: bool,
    pub v6: bool,
    pub receive: bool,
    pub app: usize,
    pub tail: bool,
}
pub fn base() -> Option<BTreeMap<u128, Rule>> {
    base_for(&crate::system::registered_package().unwrap_or_else(|| PACKAGE.into()))
}
pub(crate) fn base_for(package: &str) -> Option<BTreeMap<u128, Rule>> {
    version(package)?;
    let mut out = BTreeMap::new();
    let targets = paths_for(package);
    for boot in [true, false] {
        for receive in [true, false] {
            for v6 in [true, false] {
                for (app, path) in targets.iter().enumerate() {
                    for tail in [false, true] {
                        if app == 0 && tail {
                            continue;
                        }
                        let id = format!(
                            "{} {}{} Deny|||0|{}{}",
                            if boot { "Boot" } else { "Persistent" },
                            if receive { "Receive" } else { "Connect" },
                            if v6 { 6 } else { 4 },
                            path,
                            if tail {
                                format!("|msix-tail:{}", FILES[app - 1])
                            } else {
                                String::new()
                            }
                        );
                        if out
                            .insert(
                                key(&id)?,
                                Rule {
                                    boot,
                                    receive,
                                    v6,
                                    app,
                                    tail,
                                },
                            )
                            .is_some()
                        {
                            return None;
                        }
                    }
                }
            }
        }
    }
    Some(out)
}
