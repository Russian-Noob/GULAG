use gulag_rust::system::wide;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{Foundation::*, Graphics::Gdi::*, UI::WindowsAndMessaging::*};
pub const PAPER: u32 = 0x191718;
pub const SURFACE: u32 = 0x272425;
pub const ACCENT: u32 = 0x84b6ff;
pub const INK: u32 = 0xe8f0f8;
pub const MUTED: u32 = 0xb4bbc4;
pub const TINT: u32 = 0x283042;
pub const DARK: u32 = 0x141d2f;
pub const LINE: u32 = 0x3f3f43;
pub const AMBER: u32 = 0x9cc9ff;
pub const W: i32 = 816;
pub const H: i32 = 602;
pub struct Canvas {
    pub dc: HDC,
    bmp: HBITMAP,
    old: HGDIOBJ,
    pub scale: f64,
    pub icon: HICON,
}
pub fn logo(size: i32) -> HICON {
    unsafe {
        LoadImageW(
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(null()),
            101_usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            0,
        )
    }
}
impl Canvas {
    pub fn z(&self, n: i32) -> i32 {
        (n as f64 * self.scale).round() as i32
    }
    pub fn new(h: HWND, scale: f64) -> Self {
        unsafe {
            let screen = GetDC(h);
            let dc = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(
                screen,
                (W as f64 * scale).ceil() as i32,
                (H as f64 * scale).ceil() as i32,
            );
            let old = SelectObject(dc, bmp);
            ReleaseDC(h, screen);
            SetBkMode(dc, TRANSPARENT as i32);
            Self {
                dc,
                bmp,
                old,
                scale,
                icon: logo((56.0 * scale) as i32),
            }
        }
    }
    pub fn rect(&self, x: i32, y: i32, w: i32, h: i32, r: i32, c: u32) {
        unsafe {
            let brush = CreateSolidBrush(c);
            let old = SelectObject(self.dc, brush);
            let pen = SelectObject(self.dc, GetStockObject(NULL_PEN));
            RoundRect(
                self.dc,
                self.z(x),
                self.z(y),
                self.z(x + w) + 1,
                self.z(y + h) + 1,
                self.z(2 * r),
                self.z(2 * r),
            );
            SelectObject(self.dc, pen);
            SelectObject(self.dc, old);
            DeleteObject(brush);
        }
    }
    pub fn line(&self, pts: &[(i32, i32)], color: u32, width: i32) {
        unsafe {
            let pen = CreatePen(PS_SOLID, self.z(width), color);
            let old = SelectObject(self.dc, pen);
            let p: Vec<_> = pts
                .iter()
                .map(|(x, y)| POINT {
                    x: self.z(*x),
                    y: self.z(*y),
                })
                .collect();
            Polyline(self.dc, p.as_ptr(), p.len() as i32);
            SelectObject(self.dc, old);
            DeleteObject(pen);
        }
    }
    pub fn img(&self, x: i32, y: i32, n: i32) {
        unsafe {
            DrawIconEx(
                self.dc,
                self.z(x),
                self.z(y),
                self.icon,
                self.z(n),
                self.z(n),
                0,
                null_mut(),
                DI_NORMAL,
            );
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn label(
        &self,
        s: &str,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        sz: i32,
        c: u32,
        bold: bool,
        align: u32,
    ) {
        unsafe {
            let font = CreateFontW(
                -self.z(sz),
                0,
                0,
                0,
                if bold { 700 } else { 400 },
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                wide("Segoe UI").as_ptr(),
            );
            let old = SelectObject(self.dc, font);
            SetTextColor(self.dc, c);
            let mut r = RECT {
                left: self.z(x),
                top: self.z(y),
                right: self.z(x + w),
                bottom: self.z(y + h),
            };
            let fmt = if align == DT_WORDBREAK {
                align
            } else {
                align | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS
            };
            DrawTextW(self.dc, wide(s).as_ptr(), -1, &mut r, fmt | DT_NOPREFIX);
            SelectObject(self.dc, old);
            DeleteObject(font);
        }
    }
    pub fn blit(&self, out: HDC) {
        unsafe {
            BitBlt(out, 0, 0, self.z(W), self.z(H), self.dc, 0, 0, SRCCOPY);
        }
    }
    pub fn save(&self, name: &str) -> std::io::Result<()> {
        let (w, h) = (self.z(W), self.z(H));
        let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
        info.bmiHeader.biSize = 40;
        info.bmiHeader.biWidth = w;
        info.bmiHeader.biHeight = h;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let n = (w * h * 4) as usize;
        let mut b = vec![0u8; n + 54];
        b[..2].copy_from_slice(b"BM");
        for (offset, num) in [
            (2, n as i32 + 54),
            (10, 54),
            (14, 40),
            (18, w),
            (22, h),
            (26, 2097153),
            (34, n as i32),
        ] {
            b[offset..offset + 4].copy_from_slice(&num.to_le_bytes());
        }
        unsafe {
            SelectObject(self.dc, self.old);
            let rows = GetDIBits(
                self.dc,
                self.bmp,
                0,
                h as u32,
                b[54..].as_mut_ptr().cast(),
                &mut info,
                DIB_RGB_COLORS,
            );
            SelectObject(self.dc, self.bmp);
            if rows != h {
                return Err(std::io::Error::last_os_error());
            }
        }
        std::fs::write(name, b)
    }
}
impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.old);
            DeleteObject(self.bmp);
            DeleteDC(self.dc);
            DestroyIcon(self.icon);
        }
    }
}
pub fn register(proc: WNDPROC) -> Vec<u16> {
    let name = wide("GulagRustPanel");
    unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: proc,
            lpszClassName: name.as_ptr(),
            hInstance: windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(null()),
            hIcon: logo(48),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            ..std::mem::zeroed()
        };
        RegisterClassW(&class);
    }
    name
}
