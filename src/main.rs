#![windows_subsystem = "windows"]
mod canvas;
mod ui;
use canvas::*;
use std::{
    cell::RefCell,
    mem::zeroed,
    ptr::{null, null_mut},
};
use ui::Ui;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::*, Gdi::*},
    UI::{HiDpi::*, WindowsAndMessaging::*},
};
thread_local! {static STATE:RefCell<Option<Ui>>=const{RefCell::new(None)};}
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
            WM_PAINT | WM_MOUSEMOVE | WM_LBUTTONUP | WM_TIMER | WM_KEYDOWN | WM_MOUSEWHEEL
        ) {
            return DefWindowProcW(h, msg, w, l);
        }
        STATE.with(|storage| {
            let Ok(mut guard) = storage.try_borrow_mut() else {
                return DefWindowProcW(h, msg, w, l);
            };
            let Some(ui) = guard.as_mut() else {
                return DefWindowProcW(h, msg, w, l);
            };
            match msg {
                WM_PAINT => {
                    let mut p = zeroed();
                    let dc = BeginPaint(h, &mut p);
                    ui.draw();
                    ui.c.blit(dc);
                    EndPaint(h, &p);
                    return 0;
                }
                WM_TIMER => ui.refresh(w == 2),
                WM_KEYDOWN => match w {
                    27 => ui.dialog = 0,
                    33 => ui.scroll(-6),
                    34 => ui.scroll(6),
                    116 => ui.refresh(true),
                    49..=52 if ui.dialog == 0 => ui.click(w as i32 - 49),
                    _ => return 0,
                },
                WM_MOUSEWHEEL => ui.scroll(if (w >> 16) as i16 > 0 { -1 } else { 1 }),
                _ => {
                    let id = ui.hit((
                        ((l as i16) as f64 / ui.c.scale) as i32,
                        (((l >> 16) as i16) as f64 / ui.c.scale) as i32,
                    ));
                    if msg == WM_MOUSEMOVE {
                        if !ui.move_to(id) {
                            return 0;
                        }
                    } else {
                        ui.click(id)
                    }
                }
            }
            InvalidateRect(h, null(), 0);
            0
        })
    }
}
fn main() {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        let args: Vec<_> = std::env::args().collect();
        let capture = args.iter().any(|a| a == "--capture");
        let scale = if capture {
            1.0
        } else {
            GetDpiForSystem() as f64 / 96.0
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
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            gulag_rust::system::wide("GULAG · Rust").as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - w) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - h) / 2,
            w,
            h,
            null_mut(),
            null_mut(),
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(null()),
            null(),
        );
        if window.is_null() {
            std::process::exit(1)
        }
        DwmSetWindowAttribute(window, 20, (&1i32 as *const i32).cast(), 4);
        let mut ui = Ui::new(Canvas::new(window, scale));
        if capture {
            ui.snapshots();
            return;
        }
        STATE.with(|v| v.replace(Some(ui)));
        SetTimer(window, 1, 1000, None);
        SetTimer(window, 2, 15000, None);
        ShowWindow(window, SW_SHOWNOACTIVATE);
        let mut message = zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        STATE.with(|v| v.take());
    }
}
