use crate::{
    region,
    snapshot::{self, Result},
    sqlite,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    ffi::OsString,
    net::IpAddr,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};
const MB: usize = 1024 * 1024;

#[derive(Default, Serialize, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Inventory {
    pub tun: bool,
    pub auto_connect: bool,
    pub auto_start: bool,
    pub profile_country: Option<String>,
    pub profiles: usize,
    pub unresolved: usize,
    pub unsupported: usize,
    pub selected: Vec<Endpoint>,
    pub candidates: Vec<Endpoint>,
}
#[derive(Clone, Serialize, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
    pub network: String,
    pub transport: &'static str,
}
pub fn public_literal(value: &str) -> bool {
    if value.len() > 45 {
        return false;
    }
    let Ok(ip) = value.parse::<IpAddr>() else {
        return false;
    };
    if ip.to_string() != value {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224.., ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 168, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3ff0..=0x3fff, ..]
                )
        }
    }
}
// .NET Framework accepts historic numeric forms in IPAddress.TryParse, then
// rejects them on canonical spelling. This affects counters only, never grants.
fn legacy_literal(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if s.contains(':') {
        let v = s
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(s);
        return v
            .split('%')
            .next()
            .is_some_and(|v| v.parse::<std::net::Ipv6Addr>().is_ok());
    }
    let mut parts = s.split('.').peekable();
    let mut left = 32;
    while let Some(p) = parts.next() {
        if p.is_empty() {
            return false;
        }
        let (digits, radix) =
            if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                (hex, 16)
            } else if p.starts_with('0') {
                (p, 8)
            } else {
                (p, 10)
            };
        if digits.starts_with('+') {
            return false;
        }
        let Ok(value) = u64::from_str_radix(digits, radix) else {
            return false;
        };
        if parts.peek().is_none() {
            return value < (1u64 << left);
        }
        if left <= 8 || value > 255 {
            return false;
        }
        left -= 8;
    }
    false
}

fn object(text: &str) -> Result<Value> {
    fn shallow(v: &Value, d: u8) -> bool {
        d <= 48
            && match v {
                Value::Object(o) => o
                    .iter()
                    .all(|(k, v)| !k.eq_ignore_ascii_case("__type") && shallow(v, d + 1)),
                Value::Array(a) => a.iter().all(|v| shallow(v, d + 1)),
                _ => true,
            }
    }
    let v: Value = serde_json::from_str(text).map_err(|_| "JSON_INVALID")?;
    if v.is_object() && shallow(&v, 1) {
        Ok(v)
    } else {
        Err("JSON_INVALID")
    }
}
fn add(list: &mut Vec<Endpoint>, ep: &Endpoint) {
    if !list
        .iter()
        .any(|e| e.port == ep.port && e.address == ep.address)
    {
        list.push(ep.clone())
    }
}
// INCY's fragmentation helper dials the original server. Never infer a
// destination from an arbitrary outbound chain or from an observed socket.
fn direct_dialer(outs: &[Value], dialer: &Value) -> bool {
    if dialer.is_null() {
        return true;
    }
    let Some(tag) = dialer.as_str().filter(|v| !v.trim().is_empty()) else {
        return false;
    };
    let mut matches = outs.iter().filter(|ob| ob["tag"] == tag);
    let Some(helper) = matches.next() else {
        return false;
    };
    if matches.next().is_some() || helper["protocol"] != "freedom" {
        return false;
    }
    let only = |v: &Value, keys: &[&str]| {
        v.as_object()
            .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str())))
    };
    let settings = &helper["settings"];
    let stream = &helper["streamSettings"];
    only(helper, &["tag", "protocol", "settings", "streamSettings"])
        && only(settings, &["fragment"])
        && settings["fragment"].is_object()
        && (stream.is_null()
            || (only(stream, &["sockopt"])
                && (stream["sockopt"].is_null()
                    || only(
                        &stream["sockopt"],
                        &[
                            "tcpKeepAliveIdle",
                            "tcpKeepAliveInterval",
                            "tcpUserTimeout",
                            "customSockopt",
                        ],
                    ))))
}
pub(crate) fn tcp_network(network: &str) -> bool {
    matches!(
        network,
        "tcp" | "raw" | "ws" | "grpc" | "httpupgrade" | "xhttp"
    )
}
// Separate download transports may use another server or another dialer.
// Only admit the single-server form of XHTTP.
fn single_xhttp(stream: &Value) -> bool {
    let x = &stream["xhttpSettings"];
    let extra = &x["extra"];
    (x.is_null() || x.is_object())
        && (extra.is_null() || extra.is_object())
        && x["downloadSettings"].is_null()
        && extra["downloadSettings"].is_null()
        && stream["downloadSettings"].is_null()
        && (x["mode"].is_null()
            || matches!(
                x["mode"].as_str(),
                Some("auto" | "packet-up" | "stream-up" | "stream-one")
            ))
}
impl Inventory {
    fn profile(&mut self, text: &str, hit: bool) -> Result<()> {
        self.profiles += 1;
        if self.profiles > 1024 {
            return Err("PROFILE_LIMIT");
        }
        let cfg = object(text)?;
        let outs = cfg["outbounds"]
            .as_array()
            .filter(|v| (1..=64).contains(&v.len()))
            .ok_or("OUTBOUND_FORMAT")?;
        for ob in outs {
            if !ob.is_object() {
                return Err("OUTBOUND_FORMAT");
            }
            let key = match ob["protocol"].as_str() {
                Some("freedom" | "blackhole" | "dns" | "direct" | "block") => continue,
                Some("trojan") => "servers",
                Some("vmess" | "vless") => "vnext",
                _ => {
                    self.unsupported += 1;
                    continue;
                }
            };
            let stream = &ob["streamSettings"];
            if !ob["proxySettings"].is_null()
                || !direct_dialer(outs, &stream["sockopt"]["dialerProxy"])
            {
                self.unsupported += 1;
                continue;
            }
            let targets = ob["settings"][key]
                .as_array()
                .filter(|v| (1..=16).contains(&v.len()))
                .ok_or("ENDPOINT_FORMAT")?;
            for target in targets {
                let address = target["address"].as_str().ok_or("ENDPOINT_FORMAT")?;
                let port = target["port"]
                    .as_u64()
                    .filter(|p| (1..=65535).contains(p))
                    .ok_or("ENDPOINT_FORMAT")? as u16;
                if address.parse::<IpAddr>().is_err() {
                    if legacy_literal(address) {
                        self.unsupported += 1;
                    } else {
                        self.unresolved += 1;
                    }
                    continue;
                }
                let network = stream["network"].as_str().unwrap_or("");
                if !tcp_network(network)
                    || (network == "xhttp" && !single_xhttp(stream))
                    || matches!(port, 53 | 853 | 5353 | 5355)
                    || !public_literal(address)
                {
                    self.unsupported += 1;
                    continue;
                }
                let ep = Endpoint {
                    address: address.into(),
                    port,
                    network: network.into(),
                    transport: "TCP",
                };
                add(&mut self.candidates, &ep);
                if hit {
                    add(&mut self.selected, &ep)
                }
                if self.candidates.len() > 2048 {
                    return Err("CANDIDATE_LIMIT");
                }
            }
        }
        Ok(())
    }
}
pub fn read(prefs: &Path, db: &Path) -> Result<Inventory> {
    checked_profile(prefs, db).map(|(_, inv)| inv)
}
pub(crate) fn checked_profile(prefs: &Path, db: &Path) -> Result<(Value, Inventory)> {
    let bytes = snapshot::read(prefs, MB, false)?;
    let cfg = object(
        std::str::from_utf8(&bytes)
            .map_err(|_| "JSON_INVALID")?
            .trim_start_matches('\u{feff}'),
    )?;
    let selected = cfg["selectedServerId"]
        .as_str()
        .filter(|s| !s.is_empty() && s.encode_utf16().count() <= 256)
        .ok_or("NO_SELECTED_PROFILE")?;
    let mut inv = Inventory {
        tun: cfg["tunnelMode"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("tun")),
        auto_connect: cfg["autoConnect"] == true,
        auto_start: cfg["autostart"] == true,
        ..Default::default()
    };
    let mut count = 0;
    sqlite::profiles(&mut snapshot::database(db)?, |id, text, name| {
        let hit = id == selected;
        if hit {
            count += 1;
            if cfg["lastConnectedServerId"] == selected {
                inv.profile_country = name.and_then(region::country)
            }
        }
        inv.profile(text, hit)
    })?;
    if count != 1 || inv.selected.is_empty() {
        return Err("NO_SELECTED_ENDPOINT");
    }
    if *bytes != *snapshot::read(prefs, MB, false)? {
        return Err("SETTINGS_CHANGED");
    }
    Ok((cfg, inv))
}
unsafe fn path(p: *const u16, n: i32) -> Result<PathBuf> {
    if p.is_null() || !(1..=32767).contains(&n) {
        return Err("INPUT_SIZE");
    }
    Ok(OsString::from_wide(unsafe { std::slice::from_raw_parts(p, n as usize) }).into())
}
#[unsafe(no_mangle)]
extern "C" fn inventory_read(
    prefs: *const u16,
    n: i32,
    db: *const u16,
    m: i32,
    out: *mut u8,
    len: i32,
) -> i32 {
    // Both strings are pinned LPWStr inputs. Return only normalized public endpoints and counts.
    let result = (|| unsafe { read(&path(prefs, n)?, &path(db, m)?) })();
    crate::output(out, len, result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal() {
        for value in [
            "127.0.0.1",
            "1.01.01.01",
            "239.1.1.1",
            "198.51.100.1",
            "::1",
            "fc00::1",
            "::ffff:1.1.1.1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            assert!(!public_literal(value))
        }
        assert!(public_literal("2606:4700:4700::1111"));
    }
    #[test]
    fn legacy_classification_never_grants() {
        for value in [
            "0",
            "123",
            "127.1",
            "0x1010101",
            "1.01.01.01",
            "16777217",
            "[2001:db8::1]",
            "fe80::1%12",
        ] {
            assert!(legacy_literal(value));
            assert!(!public_literal(value));
            let mut inv = Inventory::default();
            let ob = serde_json::json!({"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":value,"port":443}]},"streamSettings":{"network":"tcp"}}]});
            inv.profile(&ob.to_string(), true).unwrap();
            assert_eq!((inv.unsupported, inv.unresolved), (1, 0));
            assert!(inv.selected.is_empty() && inv.candidates.is_empty());
        }
        for value in [
            "node.invalid",
            "4294967296",
            "256.0.0.0",
            "1.1.1.1.1",
            "08",
            "",
        ] {
            assert!(!legacy_literal(value))
        }
    }
    #[test]
    fn fragment_dials_original_endpoint() {
        use serde_json::json;
        let mut cfg = json!({"outbounds":[
            {"protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443}]},"streamSettings":{"network":"grpc","sockopt":{"dialerProxy":"FRAGMENT"}}},
            {"tag":"FRAGMENT","protocol":"freedom","settings":{"fragment":{"length":"10-20"}},"streamSettings":{"sockopt":{"tcpKeepAliveIdle":30}}}
        ]});
        let read = |cfg: &Value| {
            let mut inv = Inventory::default();
            inv.profile(&cfg.to_string(), true).unwrap();
            inv.selected
        };
        let peers = read(&cfg);
        assert_eq!(peers.len(), 1);
        assert_eq!((peers[0].address.as_str(), peers[0].port), ("1.1.1.1", 443));
        cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = json!(53);
        assert!(read(&cfg).is_empty());
    }
    #[test]
    fn reject_unsafe_dialers() {
        use serde_json::json;
        let tag = json!("fragment");
        let helper = json!({"tag":"fragment","protocol":"freedom","settings":{"fragment":{}}});
        assert!(!direct_dialer(&[], &tag));
        assert!(!direct_dialer(&[helper.clone(), helper.clone()], &tag));
        for (ptr, value) in [
            ("/protocol", json!("trojan")),
            ("/settings", json!({"fragment":{},"redirect":"8.8.8.8:443"})),
            ("/tag", json!("other")),
        ] {
            let mut bad = helper.clone();
            *bad.pointer_mut(ptr).unwrap() = value;
            assert!(!direct_dialer(&[bad], &tag));
        }
        let mut cycle = helper;
        cycle["streamSettings"] = json!({"sockopt":{"dialerProxy":"fragment"}});
        assert!(!direct_dialer(&[cycle], &tag));
    }
    #[test]
    fn profiles() {
        let mut inv = Inventory::default();
        for (addr, port) in [
            ("1.1.1.1", 443),
            ("1.1.1.1", 443),
            ("127.0.0.1", 443),
            ("host.invalid", 443),
            ("8.8.8.8", 853),
        ] {
            let v = serde_json::json!({"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":addr,"port":port}]},"streamSettings":{"network":"ws"}}]});
            inv.profile(&v.to_string(), true).unwrap();
        }
        assert_eq!(
            (
                inv.profiles,
                inv.selected.len(),
                inv.unsupported,
                inv.unresolved
            ),
            (5, 1, 2, 1)
        );
        assert_eq!(
            inv.profile(r#"{"outbounds":null}"#, true),
            Err("OUTBOUND_FORMAT")
        );
        assert_eq!(inv.profile(r#"{"__type":"x"}"#, true), Err("JSON_INVALID"));
    }
    #[test]
    fn fixture() {
        let dir = Path::new("tests/data");
        let inv = read(&dir.join("preferences.json"), &dir.join("incy.db")).unwrap();
        assert_eq!(
            (inv.profiles, inv.selected.len(), inv.candidates.len()),
            (2, 1, 2)
        );
        assert_eq!(inv.profile_country.as_deref(), Some("PL"));
        assert!(inv.tun && inv.auto_connect && !inv.auto_start);
        assert_eq!(inv.selected[0].address, "1.1.1.1");
        assert!(
            !serde_json::to_string(&inv)
                .unwrap()
                .contains("synthetic-value")
        );
    }
}

#[test]
fn xhttp_single_server_only() {
    use serde_json::json;
    let mut cfg = json!({"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":7443}]},"streamSettings":{"network":"xhttp","security":"reality","sockopt":{"dialerProxy":"FRAGMENT"},"xhttpSettings":{"mode":"auto","extra":{"xmux":{}}}}},{"tag":"FRAGMENT","protocol":"freedom","settings":{"fragment":{}}}]});
    let read = |v: &Value| {
        let mut inv = Inventory::default();
        inv.profile(&v.to_string(), true).unwrap();
        inv.selected
    };
    let peers = read(&cfg);
    assert_eq!(peers.len(), 1);
    assert_eq!((peers[0].network.as_str(), peers[0].port), ("xhttp", 7443));
    for invalid in [
        json!({"extra":{"downloadSettings":{}}}),
        json!({"downloadSettings":{}}),
        json!({"mode":"unknown"}),
        json!({"extra":"unparsed"}),
    ] {
        cfg["outbounds"][0]["streamSettings"]["xhttpSettings"] = invalid;
        assert!(read(&cfg).is_empty());
    }
}
