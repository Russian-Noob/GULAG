use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn ticks() -> u64 {
    621355968000000000
        + (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            / 100) as u64
}
pub fn fresh(time: u64, now: u64, seconds: u64) -> bool {
    time != 0
        && now
            .checked_sub(time)
            .is_some_and(|age| age < seconds * 10_000_000)
}
#[derive(Default, Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Status {
    pub service_pid: u32,
    #[serde(default)]
    pub status_write_retries: u64,
    pub block_count: u32,
    pub permit_count: u32,
    pub verified_vpn_sockets: u32,
    pub locked: bool,
    pub update_pending: bool,
    pub drill: bool,
    #[serde(deserialize_with = "nullable")]
    pub scope: String,
    pub mode: String,
    pub time: u64,
    pub tunnel: bool,
    pub automatic: bool,
    #[serde(deserialize_with = "nullable")]
    pub route: String,
    pub proxy_pid: u32,
    pub route_issue: Option<String>,
    pub fault: Option<String>,
    pub drops: Option<Vec<String>>,
    pub log_error: Option<String>,
    pub dns_guard: Option<u64>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Gate {
    pub state: String,
    pub time: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    #[default]
    Auto,
    Tun,
    Proxy,
}
impl Route {
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "Авто",
            Self::Tun => "TUN",
            Self::Proxy => "Системный прокси",
        }
    }
}
impl Status {
    pub fn active(&self, now: u64, pid: u32) -> bool {
        pid != 0
            && pid == self.service_pid
            && self.scope == "claude"
            && self.mode == "Protected"
            && self.block_count == 76
            && self.fault.is_none()
            && fresh(self.time, now, 8)
    }
    pub fn removed(&self, now: u64, pid: u32) -> bool {
        pid != 0
            && self.service_pid == pid
            && self.mode == "Removed"
            && !self.tunnel
            && self.proxy_pid == 0
            && self.fault.is_none()
            && self.block_count == 0
            && self.permit_count == 0
            && fresh(self.time, now, 8)
    }
    pub fn selected(&self) -> Option<Route> {
        if self.automatic {
            Some(Route::Auto)
        } else {
            self.effective()
        }
    }
    pub fn effective(&self) -> Option<Route> {
        match self.route.as_str() {
            "proxy" => Some(Route::Proxy),
            "tun" => Some(Route::Tun),
            _ => None,
        }
    }
    pub fn ready(&self) -> bool {
        if self.locked
            || self.drill
            || self.update_pending
            || self.fault.is_some()
            || self.route_issue.is_some()
            || self.verified_vpn_sockets == 0
        {
            return false;
        }
        match self.effective() {
            Some(Route::Proxy) => !self.tunnel && self.proxy_pid > 0 && self.permit_count == 1,
            Some(Route::Tun) => {
                self.tunnel && self.proxy_pid == 0 && matches!(self.permit_count, 2 | 4)
            }
            _ => false,
        }
    }
}
#[derive(Default, Clone, Debug)]
pub struct Evidence {
    pub pid: u32,
    pub proxy_settings: bool,
    pub listener: Option<u32>,
    pub tun: bool,
    pub dns_safe: bool,
    pub tunnel_dns: Option<u64>,
    pub package: bool,
    pub unknown: bool,
    pub outside: u32,
    pub via_proxy: u32,
    pub via_tun: u32,
    pub clients: u32,
    pub autoconnect: bool,
    pub startup: bool,
    pub gulag_startup: Option<bool>,
    pub manifest_location: bool,
    pub full_trust: bool,
    pub incy: String,
    pub region: String,
    pub profile_summary: String,
    pub worker_tree: bool,
    pub worker_tcp: usize,
    pub proxy_tcp: usize,
    pub routes: Option<i32>,
}
impl Evidence {
    pub fn dns_protected(&self, s: &Status) -> bool {
        self.dns_safe
            || (self.tunnel_dns.is_some_and(|id| id != 0)
                && self.tunnel_dns == s.dns_guard
                && s.tunnel
                && s.ready())
    }
    pub(crate) fn matches_route(&self, s: &Status) -> bool {
        if self.unknown || self.outside != 0 || !s.ready() {
            return false;
        }
        match s.effective() {
            Some(Route::Proxy) => {
                self.proxy_settings
                    && self.listener == Some(s.proxy_pid)
                    && !self.tun
                    && self.via_tun == 0
            }
            Some(Route::Tun) => {
                self.tun && self.via_proxy == 0 && (!s.automatic || self.dns_protected(s))
            }
            _ => false,
        }
    }
    pub fn check(&self, s: &Status, gate: &Gate, now: u64) -> Result<Route, &'static str> {
        if !s.active(now, self.pid) {
            return Err("Нет подтверждения защиты");
        }
        if s.locked {
            return Err("Сеть закрыта вручную");
        }
        if s.drill {
            return Err("Проверка потери VPN");
        }
        if s.update_pending || !self.package {
            return Err("Проверьте версию Claude");
        }
        if s.route_issue.as_deref() == Some("DNS_UNSAFE") {
            return Err("DNS вне TUN");
        }
        if !s.ready() {
            return Err("Маршрут не подтверждён");
        }
        if !fresh(gate.time, now, 12) || gate.state != "Allowed" {
            return Err("Запуск заблокирован");
        }
        if self.outside > 0 || self.unknown {
            return Err("Маршрут Claude не подтверждён");
        }
        s.effective()
            .filter(|_| self.matches_route(s))
            .ok_or("Проверьте подключение INCY")
    }
}
#[derive(Default)]
pub struct Transition {
    last: Option<(Route, u32)>,
    open: bool,
}
impl Transition {
    pub fn observe(&mut self, candidate: Option<(Route, u32)>, blocked: bool) -> bool {
        if self.last != candidate || candidate.is_none() {
            self.last = candidate;
            self.open = false;
            return false;
        }
        self.open |= blocked;
        self.open
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ticket {
    pub mode: String,
    pub start: u64,
    pub deadline: u64,
    pub nonce: Option<String>,
    pub watch: Option<String>,
}
impl Ticket {
    pub fn rollback(&self, watch: &str, now: u64, elapsed_ms: u64) -> bool {
        self.mode == "Reverting"
            || self.mode == "Trial"
                && (watch.is_empty()
                    || self.watch.as_deref() != Some(watch)
                    || self.nonce.as_ref().is_none_or(String::is_empty)
                    || self.start == 0
                    || self.start > now
                    || self.deadline.checked_sub(self.start) != Some(1_800_000_000)
                    || now >= self.deadline
                    || elapsed_ms >= 180000)
    }
}
pub fn valid_bypass(items: &str) -> bool {
    items.to_ascii_lowercase().split(';').all(|item| {
        matches!(
            item,
            "" | "localhost" | "<local>" | "127.*" | "10.*" | "192.168.*"
        ) || (16..32).any(|x| item == format!("172.{x}.*"))
    })
}
pub fn settings(v: &serde_json::Value) -> bool {
    v["tunnelMode"] == "SYSTEM_PROXY"
        && v["socksPort"] == 10808
        && v["globalProxy"] == true
        && v["perAppProxyEnabled"] == false
        && v["allowLanViaProxy"] == false
}

fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}
