use super::{Action, Options, VERSION, canvas::*, setup};
use gulag_rust::system::{PROGRAM, wide};
use std::{
    cell::RefCell,
    mem::zeroed,
    path::Path,
    process::Command,
    ptr::{null, null_mut},
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::*, Gdi::*},
    System::{LibraryLoader::GetModuleHandleW, Threading::*},
    UI::{HiDpi::*, Shell::*, WindowsAndMessaging::*},
};
const GREEN: u32 = 0xb3d493;
const RED: u32 = 0x8687fa;
const SAND: u32 = 0x333237;
const CHECK: i32 = 1;
const AUTO: i32 = 2;
const BACK: i32 = 3;
const GO: i32 = 4;
const REMOVE: i32 = 5;
thread_local! {static STATE:RefCell<Option<Wizard>>=const{RefCell::new(None)};}
#[derive(PartialEq, Clone, Copy)]
enum Page {
    Ready,
    Busy,
    Done,
    Error(u32),
}
struct Wizard {
    c: Canvas,
    action: Action,
    page: Page,
    opts: Options,
    checks: [bool; 4],
    job: Option<JoinHandle<u32>>,
    hover: i32,
    focus: i32,
    frame: i32,
    warning: bool,
    remove_only: bool,
    pending: bool,
    protected: bool,
}
fn elevate(action: Action, opts: Options) -> u32 {
    let Ok(exe) = std::env::current_exe() else {
        return 21;
    };
    let op = match action {
        Action::Install => "install",
        Action::Update => "update",
        Action::Remove => "remove",
    };
    let flags = u8::from(opts.desktop) + 2 * u8::from(opts.startup);
    let args = wide(&format!("--apply {op} {flags}"));
    let file = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    let dir = wide(r"C:\Windows\System32");
    unsafe {
        let mut info: SHELLEXECUTEINFOW = zeroed();
        info.cbSize = size_of_val(&info) as u32;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = args.as_ptr();
        info.lpDirectory = dir.as_ptr();
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return GetLastError();
        }
        if info.hProcess.is_null() {
            return 21;
        }
        let mut code = 21;
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        code
    }
}
fn error_text(code: u32) -> &'static str {
    match code {
        11 | 5 => "Нет прав администратора. Используйте учётную запись владельца установки.",
        12 => "Сохраните работу и закройте Claude и панель GULAG. Затем повторите попытку.",
        13 => {
            "Отключите управление регионом в GULAG и закройте помощник региона. Проверьте восстановление часового пояса."
        }
        14 => {
            "Не удалось подтвердить предыдущую установку. Проверьте учётную запись, каталог GULAG и его службы."
        }
        15 => "Другой установщик уже работает. Дождитесь его завершения.",
        16 => {
            "Не удалось подтвердить снятие защиты. Проверьте состояние GULAG и фильтров WFP. Не удаляйте каталог State вручную."
        }
        17 => {
            "Откат не завершён. Сохраните каталог State и проверьте состояние служб. Не запускайте Claude до проверки защиты."
        }
        18 => {
            "Не удалось сохранить резервную копию брандмауэра. Проверьте службы Windows и свободное место."
        }
        19 => {
            "Службы Windows не готовы. Проверьте их состояние и дождитесь завершения предыдущих операций."
        }
        20 => "Windows не смогла обновить запись приложения в параметрах системы.",
        1223 => "Запрос прав администратора отменён. Изменения не внесены.",
        24 => "Не удалось запустить панель. Откройте GULAG.exe в папке установки.",
        _ => {
            "Не удалось завершить операцию. Проверьте права на каталог и свободное место на диске."
        }
    }
}
impl Wizard {
    fn new(c: Canvas, remove: bool, preview: bool) -> Self {
        let installed = !preview && setup::installed();
        let action = if remove {
            Action::Remove
        } else if installed {
            Action::Update
        } else {
            Action::Install
        };
        let protected = installed && gulag_rust::system::heartbeat().0.mode != "Removed";
        Self {
            c,
            action,
            page: Page::Ready,
            opts: Options {
                desktop: !installed || setup::has_shortcut(),
                startup: installed && gulag_rust::startup::enabled() == Some(true),
            },
            checks: if preview {
                [true, true, false, true]
            } else {
                setup::prerequisites()
            },
            job: None,
            hover: 0,
            focus: 0,
            frame: 0,
            warning: false,
            remove_only: remove,
            pending: false,
            protected,
        }
    }
    fn title(&self) -> &'static str {
        match self.action {
            Action::Install => "Установка GULAG",
            Action::Update => "Обновление GULAG",
            Action::Remove => "Удаление GULAG",
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn label(&self, t: &str, x: i32, y: i32, w: i32, sz: i32, color: u32, bold: bool) {
        self.c.label(t, x, y, w, 30, sz, color, bold, DT_LEFT);
    }
    fn paragraph(&self, t: &str, y: i32, h: i32) {
        self.c
            .label(t, 278, y, 492, h, 16, MUTED, false, DT_WORDBREAK);
    }
    fn button(&self, id: i32, t: &str, x: i32, w: i32, primary: bool) {
        let color = if self.action == Action::Remove && self.page == Page::Ready {
            RED
        } else {
            ACCENT
        };
        let bg = if primary {
            if self.hover == id { INK } else { color }
        } else if self.hover == id {
            LINE
        } else {
            SAND
        };
        if self.focus == id {
            self.c.rect(x - 3, 516, w + 6, 54, 13, INK)
        }
        self.c.rect(x, 519, w, 48, 10, bg);
        self.c.label(
            t,
            x,
            519,
            w,
            48,
            16,
            if primary { DARK } else { INK },
            true,
            DT_CENTER,
        );
    }
    fn choice(&self, id: i32, y: i32, on: bool, t: &str) {
        let c = &self.c;
        let border = if on || self.hover == id || self.focus == id {
            ACCENT
        } else {
            MUTED
        };
        c.rect(280, y + 4, 22, 22, 5, border);
        if on {
            c.line(&[(285, y + 15), (289, y + 19), (297, y + 10)], DARK, 2)
        } else {
            c.rect(282, y + 6, 18, 18, 4, PAPER)
        }
        self.label(t, 315, y, 452, 16, INK, false);
    }
    fn draw(&self) {
        let c = &self.c;
        c.rect(0, 0, W, H, 0, PAPER);
        c.rect(0, 0, 234, H, 0, SURFACE);
        c.img(30, 34, 62);
        c.label("GULAG", 31, 111, 190, 43, 33, INK, true, DT_LEFT);
        self.label(
            &format!("Windows x64   /   {VERSION}"),
            32,
            155,
            190,
            14,
            MUTED,
            false,
        );
        let step = match self.page {
            Page::Ready => 0,
            Page::Busy | Page::Error(_) => 1,
            Page::Done => 2,
        };
        let op = match self.action {
            Action::Install => "Установка",
            Action::Update => "Обновление",
            Action::Remove => "Удаление",
        };
        for (i, t) in ["Параметры", op, "Готово"].iter().enumerate() {
            let y = 255 + i as i32 * 62;
            let color = if i <= step { ACCENT } else { MUTED };
            if i != 2 {
                c.rect(45, y + 32, 2, 28, 0, LINE)
            }
            c.rect(31, y, 30, 30, 15, if i == step { ACCENT } else { LINE });
            c.label(
                &(i + 1).to_string(),
                31,
                y,
                30,
                30,
                14,
                if i == step { DARK } else { color },
                true,
                DT_CENTER,
            );
            self.label(
                t,
                75,
                y,
                154,
                16,
                if i == step { INK } else { MUTED },
                i == step,
            );
        }
        self.label("RUST   /   WFP", 32, 530, 178, 13, MUTED, true);
        let title = match self.page {
            Page::Done => match self.action {
                Action::Install => "GULAG установлен",
                Action::Update => "GULAG обновлён",
                Action::Remove => "GULAG удалён",
            },
            Page::Error(_) => "Нужна проверка",
            _ => self.title(),
        };
        c.label(title, 277, 36, 502, 50, 31, INK, true, DT_LEFT);
        c.rect(278, 490, 494, 1, 0, LINE);
        match self.page {
            Page::Ready if self.action != Action::Remove => {
                let update = self.action == Action::Update;
                self.paragraph(if update{"Настройки и политика сохранятся. Закройте Claude и панель GULAG перед обновлением."}else{"Проверка компонентов выполнена. Подключить TUN можно позже, перед первым включением защиты."},92,58);
                c.rect(278, 154, 494, 152, 14, SURFACE);
                for (i, (name, yes, no)) in [
                    ("Claude Desktop", "Установлен", "Установите до запуска"),
                    ("INCY", "Установлен", "Установите до запуска"),
                    ("Туннель INCY", "Подключён", "Настроить позже"),
                    ("Служба фильтрации Windows", "Работает", "Нужна служба BFE"),
                ]
                .iter()
                .enumerate()
                {
                    let y = 162 + i as i32 * 35;
                    let ok = self.checks[i];
                    c.rect(296, y + 11, 8, 8, 4, if ok { GREEN } else { AMBER });
                    self.label(name, 316, y, 238, 15, INK, false);
                    c.label(
                        if ok { yes } else { no },
                        548,
                        y,
                        206,
                        30,
                        14,
                        if ok { GREEN } else { AMBER },
                        false,
                        DT_RIGHT,
                    );
                }
                self.choice(
                    CHECK,
                    323,
                    self.opts.desktop,
                    "Создать ярлык на рабочем столе",
                );
                self.choice(
                    AUTO,
                    365,
                    self.opts.startup,
                    "Запускать службы при загрузке Windows",
                );
                self.label(PROGRAM, 279, 410, 487, 15, MUTED, false);
                if update {
                    c.label(
                        "На время обновления защита будет снята.",
                        278,
                        444,
                        350,
                        28,
                        14,
                        AMBER,
                        false,
                        DT_LEFT,
                    );
                    c.label(
                        "Удалить",
                        655,
                        444,
                        115,
                        28,
                        15,
                        if self.hover == REMOVE || self.focus == REMOVE {
                            INK
                        } else {
                            RED
                        },
                        true,
                        DT_RIGHT,
                    );
                } else {
                    self.label(
                        "Защита включается отдельно в панели GULAG.",
                        278,
                        443,
                        493,
                        14,
                        AMBER,
                        false,
                    )
                }
                self.button(BACK, "Отмена", 405, 142, false);
                self.button(
                    GO,
                    if update {
                        "Обновить"
                    } else {
                        "Установить"
                    },
                    565,
                    207,
                    true,
                )
            }
            Page::Ready => {
                self.paragraph("Закройте панель GULAG и Claude. Если включена смена региона, отключите её до удаления.",101,76);
                c.rect(278, 189, 494, 178, 12, SURFACE);
                self.label("Будут удалены", 300, 205, 430, 18, INK, true);
                for (i, t) in [
                    "Программа и три службы Windows",
                    "Правила защиты и настройки в папке GULAG",
                    "Ярлык установщика и запись в параметрах Windows",
                ]
                .iter()
                .enumerate()
                {
                    self.label(t, 300, 247 + 34 * i as i32, 458, 15, MUTED, false);
                }
                self.paragraph("После удаления Claude сможет работать без ограничений GULAG. INCY и Claude останутся на компьютере.",394,85);
                self.button(
                    BACK,
                    if self.remove_only {
                        "Отмена"
                    } else {
                        "Назад"
                    },
                    405,
                    142,
                    false,
                );
                self.button(GO, "Удалить GULAG", 565, 207, true)
            }
            Page::Busy => {
                self.paragraph("Подтвердите запрос Windows, если он появится. Не выключайте компьютер до завершения операции.",109,91);
                c.rect(278, 242, 494, 7, 3, LINE);
                let offset = (self.frame % 120 - 60).abs() * 6;
                c.rect(278 + offset, 242, 134, 7, 3, ACCENT);
                self.label(
                    "Ожидание завершения операции…",
                    278,
                    275,
                    492,
                    17,
                    INK,
                    true,
                );
                self.paragraph("Мастер проверяет состояние служб и файлов. При ошибке замены он попытается восстановить предыдущую версию.",340,95);
            }
            Page::Done => {
                let removed = self.action == Action::Remove;
                let t = if removed {
                    "Службы и запись приложения удалены. Windows может завершить очистку файлов после перезагрузки."
                } else if self.pending {
                    "Для первой настройки установите Claude Desktop и INCY, подключите TUN с захватом DNS и включите защиту в панели GULAG."
                } else if self.action == Action::Update && self.protected {
                    "Настройки сохранены. Защита снова включена. Проверьте состояние маршрута в панели GULAG."
                } else {
                    "Готово к работе. Включите автозапуск служб и защиту в панели GULAG, когда будете готовы."
                };
                c.rect(278, 127, 68, 68, 34, GREEN);
                c.line(&[(296, 161), (307, 172), (329, 149)], DARK, 5);
                self.paragraph(t, 229, 114);
                if self.warning {
                    self.paragraph(
                        "Не удалось создать ярлык. Откройте GULAG.exe в папке установки.",
                        345,
                        70,
                    )
                }
                if !removed {
                    self.label(PROGRAM, 278, 431, 482, 16, INK, false);
                    self.button(BACK, "Закрыть", 405, 142, false)
                }
                self.button(
                    GO,
                    if removed {
                        "Готово"
                    } else {
                        "Запустить GULAG"
                    },
                    565,
                    207,
                    true,
                );
            }
            Page::Error(code) => {
                self.label(
                    &format!("Код операции   /   {code}"),
                    278,
                    118,
                    490,
                    16,
                    RED,
                    true,
                );
                self.paragraph(error_text(code), 177, 167);
                self.button(BACK, "Закрыть", 405, 142, false);
                self.button(GO, "К параметрам", 565, 207, true)
            }
        }
    }
    fn hit(&self, x: i32, y: i32) -> i32 {
        if self.page == Page::Busy {
            return 0;
        }
        if (519..567).contains(&y) {
            if (565..772).contains(&x) {
                return GO;
            }
            if (405..547).contains(&x)
                && !(self.page == Page::Done && self.action == Action::Remove)
            {
                return BACK;
            }
        }
        if self.page == Page::Ready && self.action != Action::Remove && (278..773).contains(&x) {
            if (320..356).contains(&y) {
                return CHECK;
            }
            if (362..399).contains(&y) {
                return AUTO;
            }
            if self.action == Action::Update && x >= 655 && (440..476).contains(&y) {
                return REMOVE;
            }
        }
        0
    }
    fn click(&mut self, id: i32) -> bool {
        if self.page == Page::Busy {
            return false;
        }
        self.focus = 0;
        if id == BACK {
            if self.action == Action::Remove && !self.remove_only && self.page == Page::Ready {
                self.action = Action::Update;
                return false;
            }
            return true;
        }
        match (self.page, id) {
            (Page::Ready, CHECK) => self.opts.desktop = !self.opts.desktop,
            (Page::Ready, AUTO) => self.opts.startup = !self.opts.startup,
            (Page::Ready, REMOVE) => self.action = Action::Remove,
            (Page::Ready, GO) => {
                let action = self.action;
                let opts = self.opts;
                self.page = Page::Busy;
                self.job = Some(thread::spawn(move || elevate(action, opts)));
            }
            (Page::Error(_), GO) => {
                self.checks = setup::prerequisites();
                self.page = Page::Ready;
            }
            (Page::Done, GO) => {
                if self.action != Action::Remove
                    && Command::new(Path::new(PROGRAM).join("GULAG.exe"))
                        .current_dir(PROGRAM)
                        .spawn()
                        .is_err()
                {
                    self.page = Page::Error(24);
                    return false;
                }
                return true;
            }
            _ => {}
        }
        false
    }
    fn timer(&mut self) {
        self.frame = (self.frame + 1) % 120;
        if self.job.as_ref().is_some_and(|job| job.is_finished()) {
            let code = self.job.take().unwrap().join().unwrap_or(21);
            self.warning = code == 10;
            self.pending = Path::new(PROGRAM).join("first-run.json").exists();
            self.page = if code == 0 || code == 10 {
                Page::Done
            } else {
                Page::Error(code)
            };
        }
    }
}
unsafe extern "system" fn handle(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        if msg == WM_ERASEBKGND {
            return 1;
        }
        if !matches!(
            msg,
            WM_PAINT | WM_MOUSEMOVE | WM_LBUTTONUP | WM_KEYDOWN | WM_CLOSE | WM_TIMER
        ) {
            return DefWindowProcW(h, msg, w, l);
        }
        STATE.with(|slot| {
            let Ok(mut state) = slot.try_borrow_mut() else {
                return 0;
            };
            let Some(ui) = state.as_mut() else {
                return DefWindowProcW(h, msg, w, l);
            };
            let close = match msg {
                WM_CLOSE => ui.page != Page::Busy,
                WM_PAINT => {
                    let mut p = zeroed();
                    let dc = BeginPaint(h, &mut p);
                    ui.draw();
                    ui.c.blit(dc);
                    EndPaint(h, &p);
                    return 0;
                }
                WM_TIMER => {
                    if ui.page != Page::Busy {
                        return 0;
                    }
                    ui.timer();
                    false
                }
                WM_MOUSEMOVE | WM_LBUTTONUP => {
                    let id = ui.hit(
                        (l as i16 as f64 / ui.c.scale) as i32,
                        ((l >> 16) as i16 as f64 / ui.c.scale) as i32,
                    );
                    if msg == WM_MOUSEMOVE {
                        if id != 0 {
                            SetCursor(LoadCursorW(null_mut(), IDC_HAND));
                        }
                        if ui.hover == id {
                            return 0;
                        }
                        ui.hover = id;
                        false
                    } else {
                        ui.click(id)
                    }
                }
                WM_KEYDOWN => match w {
                    27 => ui.click(BACK),
                    9 => {
                        let list: &[i32] = match (ui.page, ui.action) {
                            (Page::Ready, Action::Update) => &[CHECK, AUTO, REMOVE, BACK, GO],
                            (Page::Ready, Action::Install) => &[CHECK, AUTO, BACK, GO],
                            (Page::Done, Action::Remove) => &[GO],
                            _ => &[BACK, GO],
                        };
                        ui.focus = list[(list
                            .iter()
                            .position(|v| *v == ui.focus)
                            .map_or(0, |v| v + 1))
                            % list.len()];
                        false
                    }
                    13 | 32 if l & (1 << 30) == 0 => {
                        ui.click(if ui.focus == 0 && ui.action != Action::Remove {
                            GO
                        } else {
                            ui.focus
                        })
                    }
                    _ => return 0,
                },
                _ => false,
            };
            if close {
                DestroyWindow(h);
            } else {
                InvalidateRect(h, null(), 0);
            }
            0
        })
    }
}
pub fn run(remove: bool, preview: bool) {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        let scale = if preview {
            1.0
        } else {
            (GetDpiForSystem() as f64 / 96.0)
                .min((GetSystemMetrics(SM_CYSCREEN) - 90) as f64 / H as f64)
                .max(0.65)
        };
        let class = register(Some(handle));
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: (W as f64 * scale).round() as i32,
            bottom: (H as f64 * scale).round() as i32,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("GULAG   ·   Мастер установки").as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - width) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - height) / 2,
            width,
            height,
            null_mut(),
            null_mut(),
            GetModuleHandleW(null()),
            null(),
        );
        if window.is_null() {
            std::process::exit(1)
        }
        DwmSetWindowAttribute(window, 20, (&1i32 as *const i32).cast(), 4);
        let mut ui = Wizard::new(Canvas::new(window, scale), remove, preview);
        if preview {
            ui.opts.desktop = true;
            ui.opts.startup = false;

            for (name, action, page) in [
                ("install", Action::Install, Page::Ready),
                ("update", Action::Update, Page::Ready),
                ("remove", Action::Remove, Page::Ready),
                ("busy", Action::Install, Page::Busy),
                ("done", Action::Install, Page::Done),
                ("error", Action::Install, Page::Error(12)),
            ] {
                ui.action = action;
                ui.page = page;
                ui.draw();
                ui.c.save(&format!("setup-{name}.bmp")).unwrap();
            }
            return;
        }
        STATE.with(|s| s.replace(Some(ui)));
        SetTimer(window, 1, 60, None);
        ShowWindow(window, SW_SHOW);
        let mut msg = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        STATE.with(|s| s.take());
    }
}
