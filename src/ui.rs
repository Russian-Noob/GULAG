use crate::canvas::*;
use gulag_rust::control::{self, Command};
use gulag_rust::{policy::*, system::*};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use windows_sys::Win32::Graphics::Gdi::*;
const TABS: [&str; 4] = ["Подключения", "Блокировки", "Диагностика", "Приватность"];
const STARTUP: (i32, i32, i32, i32) = (6, 507, 94, 74);
const BUTTONS: [(i32, i32, i32, i32); 7] = [
    (685, 273, 107, 34),
    (130, 543, 137, 42),
    (278, 543, 165, 42),
    (454, 543, 146, 42),
    (611, 543, 181, 42),
    (444, 36, 140, 36),
    (596, 30, 196, 48),
];
const ROUTES: [Route; 3] = [Route::Auto, Route::Tun, Route::Proxy];
const REGIONS: [&str; 3] = [
    "Автоматически по профилю INCY",
    "Выбрать вручную на время VPN",
    "Вернуть исходные настройки",
];
#[derive(Serialize, Deserialize, Clone)]
pub struct Settings {
    route: Route,
    locked: bool,
    guard: bool,
    auto: bool,
    region: usize,
    #[serde(default)]
    country: String,
    #[serde(default)]
    zone: String,
}
#[derive(Deserialize)]
struct Item {
    id: String,
    name: String,
}
#[derive(Default)]
struct Picker {
    countries: Vec<Item>,
    zones: Vec<Item>,
    country: String,
    zone: String,
    top: usize,
}
impl Picker {
    fn begin(&mut self, local: &Settings) {
        if self.countries.is_empty() {
            let names: Vec<(String, String)> =
                serde_json::from_str(include_str!("../assets/regions.json")).unwrap();
            self.countries = names
                .into_iter()
                .map(|(id, name)| Item { id, name })
                .collect();
            self.zones = serde_json::from_str(include_str!("../assets/zones.json")).unwrap();
        }
        self.country.clone_from(&local.country);
        self.zone.clone_from(&local.zone);
    }
    fn items(&self, which: i32) -> (&[Item], &str) {
        if which == 8 {
            (&self.countries, &self.country)
        } else {
            (&self.zones, &self.zone)
        }
    }
    fn label(&self, which: i32) -> Option<&str> {
        let (items, selected) = self.items(which);
        items
            .iter()
            .find(|i| i.id == selected)
            .map(|i| i.name.as_str())
    }
    fn select(&mut self, which: i32, index: usize) {
        let Some(id) = self.items(which).0.get(index).map(|v| v.id.clone()) else {
            return;
        };
        if which == 8 {
            self.zone = gulag_rust::region::zones()
                .get(id.as_str())
                .copied()
                .unwrap_or_default()
                .into();
            self.country = id;
        } else {
            self.zone = id
        }
    }
}
pub struct Ui {
    picker: Picker,
    live: bool,
    polling: Option<std::thread::JoinHandle<Evidence>>,
    pending: Option<std::thread::JoinHandle<Result<(), u32>>>,
    message: String,
    pub c: Canvas,
    s: Status,
    g: Gate,
    e: Evidence,
    page: usize,
    offset: usize,
    hover: i32,
    pub dialog: i32,
    choice: usize,
    local: Settings,
    config: PathBuf,
    updated: String,
    error: bool,
    startup_target: bool,
}
fn inside((x, y): (i32, i32), (l, t, w, h): (i32, i32, i32, i32)) -> bool {
    x >= l && x < l + w && y >= t && y < t + h
}
fn yes(v: bool) -> String {
    if v { "Да" } else { "Нет" }.into()
}
impl Ui {
    pub fn new(c: Canvas) -> Self {
        let e = report();
        let (s, g) = heartbeat();
        let config = std::env::current_exe()
            .unwrap_or_default()
            .with_file_name("rust-profile.json");
        let local = std::fs::read(&config)
            .ok()
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .filter(|v| v.region < 3)
            .unwrap_or(Settings {
                route: s.selected().unwrap_or_default(),
                locked: s.locked,
                guard: true,
                auto: e.autoconnect,
                region: 0,
                country: String::new(),
                zone: String::new(),
            });
        let mut v = Self {
            picker: Picker::default(),
            live: control::installed(),
            polling: None,
            pending: None,
            message: String::new(),
            c,
            s,
            g,
            e,
            page: 0,
            offset: 0,
            hover: -1,
            dialog: 0,
            choice: 0,
            local,
            config,
            updated: String::new(),
            error: false,
            startup_target: false,
        };
        v.clock();
        v.sync_live();
        v
    }
    fn clock(&mut self) {
        let t = unsafe {
            let mut t = std::mem::zeroed();
            windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
            t
        };
        self.updated = format!(
            "Обновлено в {:02}:{:02}:{:02}",
            t.wHour, t.wMinute, t.wSecond
        )
    }
    fn sync_live(&mut self) {
        if !self.live {
            return;
        }
        self.local.guard = self.s.mode != "Removed";
        self.local.locked = self.s.locked;
        self.local.auto = self.e.autoconnect;
        self.local.route = self.s.selected().unwrap_or_default();
    }
    fn dispatch(&mut self, cmd: Command) {
        self.dialog = 0;
        self.message = "Проверка…".into();
        self.pending = Some(std::thread::spawn(move || control::run(cmd)));
    }
    pub fn refresh(&mut self, full: bool) {
        let finished = self.pending.as_ref().is_some_and(|p| p.is_finished());
        if finished {
            let result = self.pending.take().unwrap().join().unwrap_or(Err(1));
            self.message = match result {
                Ok(()) => "Операция завершена".into(),
                Err(1223) => "Отменено".into(),
                Err(code) => format!("Операция не подтверждена · {code}"),
            };
        }
        let full = full || finished;
        (self.s, self.g) = heartbeat();
        if self.polling.as_ref().is_some_and(|p| p.is_finished()) {
            self.e = self
                .polling
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| Evidence {
                    unknown: true,
                    ..Default::default()
                });
            self.clock();
        }
        if full && self.polling.is_none() {
            self.polling = Some(std::thread::spawn(report));
        }
        self.e.pid = service("GULAG");
        if self.live {
            self.e.gulag_startup = gulag_rust::startup::enabled();
        }
        if self.dialog == 0 {
            self.sync_live()
        }
        self.offset = self.offset.min(self.rows().len().saturating_sub(6))
    }
    fn model(&self) -> &'static str {
        if !self.local.guard {
            return "Модель выключена";
        }
        if self.local.locked {
            return "Закрыто вручную";
        }
        let route = match self.local.route {
            Route::Auto if self.e.tun => Route::Tun,
            Route::Auto => Route::Proxy,
            r => r,
        };
        if route == Route::Tun && self.local.route == Route::Auto && !self.e.dns_protected(&self.s)
        {
            return "Закрыто · DNS вне TUN";
        }
        if self.e.check(&self.s, &self.g, ticks()) != Ok(route) {
            return "Нет подтверждения маршрута";
        }
        match route {
            Route::Tun => "Только TUN",
            _ => "Только прокси",
        }
    }
    fn protection_off(&self) -> bool {
        self.s.removed(ticks(), self.e.pid)
            || (self.live && self.e.pid == 0 && self.s.mode == "Removed")
    }
    fn rows(&self) -> Vec<(String, String)> {
        let (s, e) = (&self.s, &self.e);
        let proxy = s.route == "proxy";
        let via = if proxy { e.via_proxy } else { e.via_tun };
        let outside = e.outside + if proxy { e.via_tun } else { e.via_proxy };
        let active = s.active(ticks(), e.pid);
        match self.page {
            0 if self.protection_off() => {
                vec![
                    ("Служба GULAG", "Защита выключена".into()),
                    ("Сеть Claude", "GULAG не ограничивает подключения".into()),
                ]
            }
            0 if !active => vec![
                (
                    "Служба GULAG",
                    if e.pid == 0 {
                        "Не запущена"
                    } else {
                        "Нет актуальных данных"
                    }
                    .into(),
                ),
                ("Сеть Claude", "Нет подтверждённых разрешений".into()),
            ],
            0 => vec![
                (
                    "Запуск Claude",
                    if !fresh(self.g.time, ticks(), 12)
                        || !matches!(self.g.state.as_str(), "Allowed" | "Blocked")
                    {
                        "Нет подтверждения"
                    } else if self.e.check(s, &self.g, ticks()).is_ok() {
                        "Разрешён"
                    } else {
                        "Заблокирован"
                    }
                    .into(),
                ),
                (
                    "Claude.exe",
                    if !active || !s.ready() {
                        "Сеть не подтверждена"
                    } else if proxy {
                        "Только 127.0.0.1:10808"
                    } else {
                        "Только через TUN"
                    }
                    .into(),
                ),
                (
                    "Известные EXE помощников",
                    if active {
                        "Прямой доступ закрыт"
                    } else {
                        "Нет подтверждения"
                    }
                    .into(),
                ),
                (
                    "Подтверждённые адреса VPN",
                    s.verified_vpn_sockets.to_string(),
                ),
                ("Остальные приложения", "Без правил GULAG".into()),
                (
                    "Фильтры по данным службы",
                    format!(
                        "{} постоянных  ·  {} временных",
                        s.block_count, s.permit_count
                    ),
                ),
            ],
            1 => {
                let mut rows = vec![];
                if self.s.log_error.is_some() {
                    rows.push(("Журнал WFP".into(), "Нет доступа к событиям".into()));
                }
                rows.extend(
                    self.s
                        .drops
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|v| (v, "Заблокировано".into())),
                );
                return rows;
            }
            2 => {
                let mut rows = vec![];
                if !self.live {
                    rows.extend([
                        ("Маршрут стенда", self.local.route.name().into()),
                        ("Решение модели", self.model().into()),
                        ("Автоподключение стенда", yes(self.local.auto)),
                        (
                            "Регион стенда",
                            if self.local.region == 1 {
                                format!("{} · {}", self.local.country, self.local.zone)
                            } else {
                                REGIONS[self.local.region].into()
                            },
                        ),
                    ]);
                }
                rows.extend([
                    ("Регион VPN", e.region.clone()),
                    ("Режим INCY", e.incy.clone()),
                    (
                        "Системный прокси INCY",
                        if e.proxy_settings {
                            SERVER
                        } else {
                            "Не подтверждён"
                        }
                        .into(),
                    ),
                    (
                        "PID слушателя",
                        e.listener.map_or("Нет".into(), |x| x.to_string()),
                    ),
                    ("Внешние узлы прокси", format!("{} TCP", e.proxy_tcp)),
                    ("IncyTunnel → incy-worker", yes(e.worker_tree)),
                    ("Внешние TCP incy-worker", e.worker_tcp.to_string()),
                    (
                        "Маршруты через TUN",
                        e.routes.map_or("Нет данных".into(), |mask| {
                            format!(
                                "IPv4  {}     IPv6  {}",
                                yes(mask & 1 != 0),
                                yes(mask & 2 != 0)
                            )
                        }),
                    ),
                    ("Профили INCY", e.profile_summary.clone()),
                    ("Сетевые адреса Claude", "Не выводятся".into()),
                    (
                        "После передачи в INCY",
                        "Внешний маршрут не проверен".into(),
                    ),
                    ("Предпросмотр фильтров", "152 · по приложению".into()),
                    ("Интерфейс tun_incy", yes(e.tun)),
                    ("Защита DNS через TUN", yes(e.dns_protected(s))),
                    ("Автоподключение INCY", yes(e.autoconnect)),
                    ("Автозапуск INCY", yes(e.startup)),
                    ("PID службы", e.pid.to_string()),
                    (
                        "Причина блокировки",
                        s.route_issue.clone().unwrap_or_else(|| "—".into()),
                    ),
                    ("Сбой службы", s.fault.clone().unwrap_or_else(|| "—".into())),
                ]);
                rows
            }
            _ => vec![
                (
                    if proxy {
                        "Claude.exe  ·  TCP через прокси"
                    } else {
                        "Claude.exe  ·  TCP через TUN"
                    },
                    if e.unknown {
                        "Нет данных".into()
                    } else if e.clients == 0 {
                        "Клиент закрыт".into()
                    } else {
                        via.to_string()
                    },
                ),
                (
                    "TCP вне маршрута",
                    if e.unknown {
                        "Нет данных".into()
                    } else {
                        outside.to_string()
                    },
                ),
                ("Геолокация в манифесте", yes(e.manifest_location)),
                ("Полное доверие Windows", yes(e.full_trust)),
                ("Системный DNS Windows", "Возможны запросы вне VPN".into()),
                ("Внешний IP и регион", "Внешний адрес не проверяется".into()),
                ("Данные устройства и аккаунта", "Вне контроля GULAG".into()),
            ],
        }
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }
    pub fn scroll(&mut self, by: i32) {
        if matches!(self.dialog, 8 | 9) {
            let limit = self.picker.items(self.dialog).0.len().saturating_sub(8);
            self.picker.top = self
                .picker
                .top
                .saturating_add_signed(by as isize)
                .min(limit);
            return;
        }
        if self.dialog == 0 {
            self.offset = self
                .offset
                .saturating_add_signed(by as isize)
                .min(self.rows().len().saturating_sub(6))
        }
    }
    pub fn hit(&self, p: (i32, i32)) -> i32 {
        if self.dialog > 0 {
            if self.dialog == 7 {
                if inside(p, (208, 174, 400, 58)) {
                    return 40;
                }
                if inside(p, (208, 296, 400, 58)) {
                    return 41;
                }
            }
            if matches!(self.dialog, 8 | 9) {
                for i in 0..8 {
                    if inside(p, (208, 118 + i * 40, 400, 39)) {
                        return 50 + i;
                    }
                }
                if inside(p, (208, 452, 80, 40)) {
                    return 60;
                }
                if inside(p, (528, 452, 80, 40)) {
                    return 61;
                }
                return if inside(p, (290, 503, 126, 43)) {
                    21
                } else {
                    -1
                };
            }
            if inside(p, (426, 503, 181, 43)) {
                return 22;
            }
            if inside(p, (290, 503, 126, 43)) {
                return 21;
            }
            if matches!(self.dialog, 1 | 3) {
                for i in 0..3 {
                    if inside(p, (208, 141 + 93 * i, 400, 86)) {
                        return 30 + i;
                    }
                }
            }
            return -1;
        }
        for i in 0..4 {
            if inside(p, (4, 111 + i * 87, 98, 78)) {
                return i;
            }
        }
        if self.live && inside(p, STARTUP) {
            return 17;
        }
        BUTTONS
            .iter()
            .position(|&b| inside(p, b))
            .map_or(-1, |i| 10 + i as i32)
    }
    pub fn move_to(&mut self, id: i32) -> bool {
        let changed = self.hover != id;
        self.hover = id;
        changed
    }
    pub fn click(&mut self, id: i32) {
        if self.pending.is_some() {
            return;
        }
        if self.live && id == 22 && self.dialog == 6 && self.protection_off() {
            self.dialog = 0;
            return;
        }
        if self.live && id == 22 && !matches!(self.dialog, 3 | 7) {
            let cmd = match self.dialog {
                1 => Command::Route(ROUTES[self.choice]),
                2 => Command::Auto(!self.local.auto),
                4 => Command::Lock(!self.local.locked),
                5 => Command::Protection(!self.local.guard),
                6 => Command::Launch,
                10 => Command::Startup(self.startup_target),
                _ => return,
            };
            self.dispatch(cmd);
            return;
        }
        match id {
            0..=3 => {
                self.page = id as usize;
                self.offset = 0
            }
            10 => self.refresh(true),
            17 if self.live => {
                self.startup_target = self.e.gulag_startup != Some(true);
                self.dialog = 10;
            }
            11..=16 => {
                self.error = false;
                self.dialog = id - 10;
                self.choice = if id == 11 {
                    ROUTES
                        .iter()
                        .position(|r| *r == self.local.route)
                        .unwrap_or(0)
                } else {
                    self.local.region
                }
            }
            21 => {
                self.dialog = match self.dialog {
                    8 | 9 => 7,
                    7 => 3,
                    _ => 0,
                }
            }
            40 | 41 if self.dialog == 7 => {
                self.dialog = id - 32;
                let (items, selected) = self.picker.items(self.dialog);
                self.picker.top = items
                    .iter()
                    .position(|v| v.id == selected)
                    .unwrap_or(0)
                    .min(items.len().saturating_sub(8));
            }
            50..=57 if matches!(self.dialog, 8 | 9) => {
                self.picker
                    .select(self.dialog, self.picker.top + (id - 50) as usize);
                self.dialog = 7;
                self.error = false;
            }
            60 | 61 if matches!(self.dialog, 8 | 9) => self.scroll(if id == 60 { -8 } else { 8 }),
            22 if self.dialog == 3 && self.choice == 1 => {
                self.picker.begin(&self.local);
                self.dialog = 7;
            }
            22 => {
                let mut next = self.local.clone();
                match self.dialog {
                    1 => next.route = ROUTES[self.choice],
                    2 => next.auto = !next.auto,
                    3 => next.region = self.choice,
                    7 => {
                        if self.picker.label(8).is_none() || self.picker.label(9).is_none() {
                            self.error = true;
                            return;
                        }
                        next.region = 1;
                        next.country.clone_from(&self.picker.country);
                        next.zone.clone_from(&self.picker.zone);
                    }
                    4 => next.locked = !next.locked,
                    5 => next.guard = !next.guard,
                    _ => {
                        self.dialog = 0;
                        return;
                    }
                }
                if self.live {
                    self.local = next.clone();
                    self.dialog = 0;
                    self.pending = Some(std::thread::spawn(move || {
                        gulag_rust::regional::configure(next.region, &next.country, &next.zone)
                            .ok_or(2)
                    }));
                    return;
                }
                if std::fs::write(&self.config, serde_json::to_vec_pretty(&next).unwrap()).is_ok() {
                    self.local = next;
                    self.page = 2;
                    self.offset = 0;
                    self.dialog = 0
                } else {
                    self.error = true
                }
            }
            30..=32 => self.choice = (id - 30) as usize,
            _ => {}
        }
    }
    fn button(&self, id: i32, b: (i32, i32, i32, i32), title: &str, primary: bool) {
        let c = &self.c;
        let (x, y, w, h) = b;
        let selected = self.hover == id;
        c.rect(
            x,
            y,
            w,
            h,
            h / 2,
            if primary {
                ACCENT
            } else if selected {
                TINT
            } else {
                LINE
            },
        );
        if !primary && !selected {
            c.rect(x + 1, y + 1, w - 2, h - 2, h / 2 - 1, SURFACE)
        }
        c.label(
            title,
            x,
            y,
            w,
            h,
            13,
            if primary { DARK } else { INK },
            true,
            DT_CENTER,
        );
    }
    pub fn draw(&self) {
        let c = &self.c;
        let s = &self.s;
        let e = &self.e;
        let proxy = s.route == "proxy";
        let active = s.active(ticks(), e.pid);
        c.rect(0, 0, W, H, 0, PAPER);
        c.rect(0, 0, 106, H, 0, SURFACE);
        c.img(25, 11, 56);
        c.label("GULAG", 0, 68, 106, 23, 15, INK, true, DT_CENTER);
        for (i, t) in TABS.iter().enumerate() {
            let y = 118 + i as i32 * 87;
            let chosen = self.page == i;
            let col = if chosen { ACCENT } else { MUTED };
            if chosen || self.hover == i as i32 {
                c.rect(22, y, 62, 34, 17, if chosen { 0x293956 } else { LINE })
            }
            match i {
                0 => {
                    for (x, v) in [(45, 10), (56, 21)] {
                        c.rect(x, y + v, 9, 8, 4, col);
                        c.rect(x + 2, y + v + 2, 5, 4, 2, SURFACE);
                    }
                    c.line(&[(52, y + 13), (61, y + 13), (61, y + 18)], col, 2);
                    c.line(&[(57, y + 24), (48, y + 24), (48, y + 20)], col, 2)
                }
                1 => {
                    c.rect(42, y + 6, 22, 22, 11, col);
                    c.rect(
                        44,
                        y + 8,
                        18,
                        18,
                        9,
                        if chosen { 0x293956 } else { SURFACE },
                    );
                    c.line(&[(46, y + 10), (61, y + 25)], col, 2)
                }
                2 => c.line(
                    &[
                        (41, y + 17),
                        (47, y + 17),
                        (51, y + 8),
                        (55, y + 25),
                        (59, y + 14),
                        (65, y + 14),
                    ],
                    col,
                    2,
                ),
                _ => {
                    c.rect(47, y + 6, 12, 16, 6, col);
                    c.rect(49, y + 8, 8, 12, 4, SURFACE);
                    c.rect(44, y + 14, 18, 13, 3, col);
                    c.rect(46, y + 16, 14, 9, 1, SURFACE);
                    c.rect(52, y + 19, 2, 4, 1, col)
                }
            }
            c.label(t, 0, y + 36, 106, 23, 12, col, chosen, DT_CENTER)
        }
        if self.live {
            let (x, y, w, h) = STARTUP;
            c.rect(x, y, w, h, 14, if self.hover == 17 { TINT } else { LINE });
            c.label("Автозапуск", x, y + 5, w, 21, 12, INK, true, DT_CENTER);
            let (text, color) = match e.gulag_startup {
                Some(true) => ("Включён", ACCENT),
                Some(false) => ("Выключен", MUTED),
                None => ("Проверить", AMBER),
            };
            c.label(text, x, y + 26, w, 18, 12, color, true, DT_CENTER);
            c.rect(34, y + 48, 38, 19, 10, color);
            c.rect(
                if e.gulag_startup == Some(true) {
                    54
                } else {
                    36
                },
                y + 50,
                16,
                15,
                8,
                PAPER,
            );
        }
        c.label(
            if self.live {
                "GULAG · Rust"
            } else {
                "Rust  ·  наблюдение"
            },
            131,
            12,
            300,
            18,
            12,
            MUTED,
            true,
            0,
        );
        c.label("Claude Desktop", 130, 30, 306, 35, 26, INK, true, 0);
        c.label(
            if self.live && self.protection_off() {
                "Защита выключена · запуск через меню «Пуск»"
            } else {
                e.check(s, &self.g, ticks())
                    .err()
                    .unwrap_or("Системный DNS может работать вне VPN")
            },
            131,
            66,
            410,
            22,
            13,
            AMBER,
            true,
            0,
        );
        for x in [130, 466] {
            c.rect(x, 106, 326, 105, 20, SURFACE)
        }
        c.label("Защита GULAG", 148, 118, 260, 20, 13, MUTED, true, 0);
        c.label(
            if active {
                "Защита включена"
            } else if self.protection_off() {
                "Защита выключена"
            } else {
                "Нет подтверждения"
            },
            148,
            141,
            303,
            29,
            20,
            if active { ACCENT } else { INK },
            true,
            0,
        );
        c.label(
            if self.protection_off() {
                "Сеть без ограничений GULAG"
            } else if !active {
                "Проверьте службу"
            } else if s.locked {
                "Закрыто вручную"
            } else if s.route_issue.as_deref() == Some("DNS_UNSAFE") {
                "Сеть закрыта · DNS вне TUN"
            } else if !s.ready() {
                "Claude · сеть закрыта"
            } else if proxy {
                "Claude · только прокси"
            } else {
                "Claude · только TUN"
            },
            148,
            173,
            290,
            23,
            13,
            MUTED,
            false,
            0,
        );
        c.label(
            &format!(
                "{}{}",
                if s.automatic { "Авто · " } else { "" },
                if proxy {
                    "Системный прокси INCY"
                } else {
                    "Туннель INCY"
                }
            ),
            484,
            118,
            296,
            20,
            13,
            MUTED,
            true,
            0,
        );
        c.label(
            if self.protection_off() {
                "Без защиты GULAG"
            } else if !active || !s.ready() {
                "Доступ закрыт"
            } else if proxy {
                "Прокси подтверждён"
            } else {
                "Маршруты активны"
            },
            484,
            141,
            290,
            29,
            20,
            ACCENT,
            true,
            0,
        );
        c.label(
            &if proxy {
                format!("{}   /   PID {}", SERVER, s.proxy_pid)
            } else if e.tun {
                "tun_incy".into()
            } else {
                "Ожидание tun_incy".into()
            },
            484,
            173,
            282,
            23,
            13,
            MUTED,
            false,
            0,
        );
        c.rect(130, 220, 662, 40, 16, TINT);
        c.label(
            if e.outside > 0 {
                "Обнаружены соединения вне маршрута"
            } else if !self.message.is_empty() {
                &self.message
            } else if self.live && self.protection_off() {
                "Автозапуск управляет службами. Для защиты Claude включите защиту GULAG."
            } else if self.live {
                "При потере VPN GULAG закрывает Claude. Несохранённые данные могут пропасть."
            } else {
                "Режим наблюдения. Настройки стенда не изменяют действующую защиту."
            },
            148,
            221,
            630,
            38,
            13,
            ACCENT,
            true,
            0,
        );
        c.label(TABS[self.page], 131, 268, 218, 41, 20, INK, true, 0);
        c.label(&self.updated, 351, 279, 172, 21, 12, MUTED, false, DT_RIGHT);
        let rows = self.rows();
        if rows.len() > 6 {
            c.label(
                &format!(
                    "{}–{} из {}   ·   PgDn",
                    self.offset + 1,
                    (self.offset + 6).min(rows.len()),
                    rows.len()
                ),
                526,
                269,
                148,
                40,
                11,
                MUTED,
                false,
                DT_RIGHT,
            )
        }
        c.rect(130, 314, 662, 211, 20, SURFACE);
        if rows.is_empty() {
            c.label(
                "Нет доступных событий GULAG",
                149,
                362,
                613,
                32,
                18,
                INK,
                true,
                0,
            )
        }
        for (i, (k, v)) in rows.iter().skip(self.offset).take(6).enumerate() {
            let y = 320 + i as i32 * 33;
            c.label(k, 147, y, 269, 32, 13, MUTED, false, 0);
            c.label(v, 418, y, 356, 32, 13, INK, true, DT_RIGHT);
            if i < 5 && self.offset + i + 1 < rows.len() {
                c.line(&[(147, y + 33), (774, y + 33)], LINE, 1)
            }
        }
        for (i, title) in [
            "Обновить",
            "Режим сети",
            "Автоподключение",
            "Регион VPN",
            if self.local.locked {
                "Открыть сеть"
            } else {
                "Закрыть сеть"
            },
            if self.live {
                if self.local.guard {
                    "Включено"
                } else {
                    "Выключено"
                }
            } else if self.local.guard {
                "Стенд включён"
            } else {
                "Стенд отключён"
            },
            if self.live && !self.protection_off() {
                "Запустить Claude"
            } else {
                "Проверить запуск"
            },
        ]
        .iter()
        .enumerate()
        {
            self.button(10 + i as i32, BUTTONS[i], title, i == 6)
        }
        if self.dialog > 0 {
            self.modal()
        }
    }
    fn modal(&self) {
        let c = &self.c;
        c.rect(181, 36, 454, 530, 27, LINE);
        c.rect(182, 37, 452, 528, 26, PAPER);
        c.img(207, 60, 44);
        let title = [
            "",
            "Режим сети Claude",
            "Настройки входа",
            "Регион и часовой пояс",
            "Сеть Claude",
            if self.live {
                "Защита GULAG"
            } else {
                "Защита стенда"
            },
            "Проверка запуска",
            "Настройка региона",
            "Страна",
            "Часовой пояс",
            "Автозапуск GULAG",
        ][self.dialog as usize];
        c.label(title, 265, 54, 350, 55, 22, INK, true, 0);
        if matches!(self.dialog, 8 | 9) {
            let (items, selected) = self.picker.items(self.dialog);
            for (i, item) in items.iter().skip(self.picker.top).take(8).enumerate() {
                let y = 118 + i as i32 * 40;
                let active = item.id == selected;
                let name = if self.dialog == 8 {
                    format!("{}  ·  {}", item.name, item.id)
                } else {
                    item.name.clone()
                };
                c.rect(
                    208,
                    y,
                    400,
                    38,
                    10,
                    if active {
                        TINT
                    } else if self.hover == 50 + i as i32 {
                        LINE
                    } else {
                        SURFACE
                    },
                );
                c.label(
                    &name,
                    223,
                    y,
                    370,
                    38,
                    14,
                    if active { ACCENT } else { INK },
                    active,
                    0,
                );
            }
            self.button(60, (208, 452, 80, 40), "↑", false);
            self.button(61, (528, 452, 80, 40), "↓", false);
            c.label(
                &format!(
                    "{}–{} из {}",
                    self.picker.top + 1,
                    self.picker.top + 8,
                    items.len()
                ),
                293,
                452,
                230,
                40,
                14,
                MUTED,
                false,
                DT_CENTER,
            );
            self.button(21, (290, 503, 126, 43), "Назад", false);
            return;
        } else if self.dialog == 7 {
            for (i, name) in ["Страна", "Часовой пояс"].iter().enumerate() {
                let y = 174 + i as i32 * 122;
                c.label(name, 210, y - 34, 380, 28, 15, MUTED, true, 0);
                c.rect(
                    208,
                    y,
                    400,
                    58,
                    16,
                    if self.hover == 40 + i as i32 {
                        TINT
                    } else {
                        SURFACE
                    },
                );
                c.label(
                    self.picker.label(8 + i as i32).unwrap_or("Выбрать…"),
                    225,
                    y,
                    338,
                    58,
                    15,
                    INK,
                    true,
                    0,
                );
                c.line(&[(573, y + 26), (579, y + 32), (585, y + 26)], ACCENT, 2);
            }
            c.label(
                "Пояс можно уточнить после выбора страны.",
                210,
                366,
                395,
                55,
                14,
                MUTED,
                false,
                DT_WORDBREAK,
            );
        } else if matches!(self.dialog, 1 | 3) {
            for i in 0..3 {
                let y = 141 + 93 * i as i32;
                let selected = self.choice == i;
                c.rect(208, y, 400, 86, 18, if selected { TINT } else { SURFACE });
                c.rect(
                    225,
                    y + 18,
                    16,
                    16,
                    8,
                    if selected { ACCENT } else { MUTED },
                );
                c.rect(227, y + 20, 12, 12, 6, SURFACE);
                if selected {
                    c.rect(229, y + 22, 8, 8, 4, ACCENT)
                }
                let (name, note) = if self.dialog == 1 {
                    (
                        ["Авто · по режиму INCY", "TUN", "Системный прокси"][i],
                        [
                            "В TUN блокирует DNS вне туннеля.",
                            "Системный DNS может работать вне VPN.",
                            "Только TCP к 127.0.0.1:10808.",
                        ][i],
                    )
                } else {
                    (
                        REGIONS[i],
                        if self.live {
                            "При смене региона Claude закроется."
                        } else {
                            "Профиль стенда · без изменений Windows"
                        },
                    )
                };
                c.label(
                    name,
                    253,
                    y + 10,
                    345,
                    30,
                    15,
                    if selected { ACCENT } else { INK },
                    true,
                    0,
                );
                c.label(note, 253, y + 44, 340, 38, 13, MUTED, false, DT_WORDBREAK);
            }
        } else {
            let msg = match self.dialog {
                10 if self.startup_target => "Включить автозапуск трёх служб GULAG при загрузке Windows?\n\nТекущий режим защиты сохранится. Для включения защиты используйте отдельную кнопку.",
                10 => "Отключить автозапуск трёх служб GULAG?\n\nСлужбы продолжат работать до остановки. Если защита включена, после перезагрузки постоянные правила могут блокировать Claude.",
                6 if self.live && self.protection_off() => "Защита GULAG выключена. Claude можно открыть из меню «Пуск».",
                6 if !self.live=>self.model(),
                2 if self.live=>if self.local.auto{"Выключить автоподключение INCY при входе?"}else{"Включить автоподключение INCY при входе?"},
                4 if self.live=>if self.local.locked{"Разрешить доступ только по проверенному маршруту?"}else{"Закрыть сеть и завершить Claude? Сохраните работу перед продолжением."},
                5 if self.live && !self.local.guard && self.e.pid==0 && self.e.gulag_startup!=Some(true) => "Службы остановлены. Чтобы запустить защиту, сначала включите автозапуск GULAG.",
                5 if self.live && !self.local.guard && std::path::Path::new(gulag_rust::system::PROGRAM).join("first-run.json").exists() => "Первая настройка. Установите Claude и INCY, подключите TUN с захватом DNS. Нажмите для проверки и включения защиты.",
                5 if self.live=>if self.local.guard{"Отключить защиту? Claude сможет подключаться напрямую."}else{"Восстановить защиту Claude?"},
                6 if self.live=>self.e.check(&self.s,&self.g,ticks()).err().unwrap_or("Запустить Claude? Системный DNS может работать вне VPN. Claude доступны язык, регион и часовой пояс. При потере VPN GULAG закроет Claude."),
                2 => {
                    if self.local.auto {
                        "Выключить автоподключение в профиле стенда?"
                    } else {
                        "Включить автоподключение в профиле стенда?"
                    }
                }
                4 => {
                    if self.local.locked {
                        "Разрешить выбранный маршрут в модели?"
                    } else {
                        "Закрыть сеть в модели до ручного разрешения?"
                    }
                }
                5 => "Переключить моделирование защиты? Правила Windows и службы не изменятся.",
                _ => self
                    .e
                    .check(&self.s, &self.g, ticks())
                    .err()
                    .unwrap_or("Службы подтвердили маршрут. Стенд не запускает Claude."),
            };
            c.label(msg, 211, 158, 391, 225, 17, INK, false, DT_WORDBREAK)
        }
        c.label(
            if self.dialog == 10 {
                "Windows запросит права администратора."
            } else if self.live {
                "Проверьте параметры перед подтверждением."
            } else if self.dialog == 7
                && self.error
                && (self.picker.label(8).is_none() || self.picker.label(9).is_none())
            {
                "Выберите страну и часовой пояс."
            } else if self.error {
                "Не удалось сохранить профиль"
            } else {
                "Стенд Rust не меняет сеть, INCY и настройки Windows."
            },
            209,
            430,
            394,
            58,
            14,
            AMBER,
            false,
            DT_WORDBREAK,
        );
        self.button(21, (290, 503, 126, 43), "Отмена", false);
        self.button(
            22,
            (426, 503, 181, 43),
            if self.dialog == 10 {
                if self.startup_target {
                    "Включить"
                } else {
                    "Отключить"
                }
            } else if self.live && self.dialog == 6 && self.protection_off() {
                "Понятно"
            } else if self.live {
                "Подтвердить"
            } else if self.dialog == 3 && self.choice == 1 {
                "Далее"
            } else if self.dialog == 6 {
                "Понятно"
            } else {
                "Сохранить в стенде"
            },
            true,
        )
    }
    pub fn snapshots(&mut self) {
        self.live = false;
        for page in 0..4 {
            self.page = page;
            self.draw();
            self.c.save(&format!("page-{page}.bmp")).unwrap()
        }
        for id in 1..=6 {
            self.click(10 + id);
            self.draw();
            self.c.save(&format!("dialog-{id}.bmp")).unwrap();
            self.click(21)
        }
        self.click(13);
        self.click(31);
        self.click(22);
        let idx = self
            .picker
            .countries
            .iter()
            .position(|v| v.id == "PL")
            .unwrap();
        self.picker.select(8, idx);
        for id in 7..=9 {
            if id > 7 {
                self.click(id + 32)
            }
            self.draw();
            self.c.save(&format!("dialog-{id}.bmp")).unwrap();
            if id > 7 {
                self.click(21)
            }
        }
        self.dialog = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standalone_interaction() {
        let mut ui = Ui::new(Canvas::new(std::ptr::null_mut(), 1.0));
        assert!(!ui.live);
        assert_eq!(ui.hit((53, 540)), -1);
        ui.live = true;
        for enabled in [false, true] {
            ui.e.gulag_startup = Some(enabled);
            ui.click(ui.hit((53, 540)));
            assert_eq!(ui.dialog, 10);
            assert_eq!(ui.startup_target, !enabled);
            ui.draw();
            ui.click(21);
            assert_eq!(ui.dialog, 0);
        }
        ui.live = false;
        let path = std::env::current_dir()
            .unwrap()
            .join(format!("target/test-panel-{}.json", std::process::id()));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert!(!path.exists());
        ui.config = path.clone();
        for page in 0..4 {
            ui.click(ui.hit((52, 145 + 87 * page)));
            assert_eq!(ui.page, page as usize);
            ui.draw();
        }
        let prior = ui.local.clone();
        for (i, &(x, y, w, h)) in BUTTONS.iter().enumerate().skip(1) {
            ui.click(ui.hit((x + w / 2, y + h / 2)));
            assert_eq!(ui.dialog, i as i32);
            ui.click(ui.hit((315, 523)));
            assert_eq!(ui.dialog, 0);
            assert!(!path.exists());
        }
        for i in [1, 2, 3, 4, 5, 6] {
            ui.click(10 + i);
            if i == 1 || i == 3 {
                ui.click(ui.hit((222, 340)))
            }
            ui.click(ui.hit((500, 520)));
            assert!(ui.pending.is_none());
            assert_eq!(ui.dialog, 0);
        }
        let next: Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(next.route, Route::Proxy);
        assert_eq!(next.region, 2);
        assert_ne!(next.guard, prior.guard);
        assert_ne!(next.locked, prior.locked);
        assert_ne!(next.auto, prior.auto);
        ui.click(13);
        ui.click(31);
        ui.click(22);
        assert_eq!(ui.dialog, 7);
        ui.click(ui.hit((240, 200)));
        let index = ui
            .picker
            .countries
            .iter()
            .position(|v| v.id == "PL")
            .unwrap();
        ui.scroll(-500);
        ui.scroll(index as i32);
        ui.click(ui.hit((230, 122)));
        assert_eq!(ui.picker.zone, "Central European Standard Time");
        ui.click(ui.hit((240, 310)));
        assert_eq!(ui.dialog, 9);
        ui.click(21);
        ui.click(22);
        let manual: Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(manual.country, "PL");
        assert_eq!(manual.region, 1);
        assert_eq!(manual.zone, "Central European Standard Time");
        ui.click(2);
        ui.scroll(100);
        assert_eq!(ui.offset, ui.rows().len() - 6);
        ui.scroll(-100);
        assert_eq!(ui.offset, 0);
    }
}
