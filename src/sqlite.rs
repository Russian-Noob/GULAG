//! Restricted interface to the Windows SQLite runtime.
use crate::snapshot::Result;
use std::{
    ffi::{CStr, c_void},
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Foundation::{FreeLibrary, HMODULE},
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    },
    core::w,
};
type Handle = *mut c_void;
struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
macro_rules! api{
    ($($name:ident($($arg:ty),*) -> $ret:ty;)*)=>{
        struct Api{
            $($name:unsafe extern "C" fn($($arg),*)->$ret,)*
            _lib:Library,
        }
        impl Api{
            fn load()->Result<Self>{
                unsafe{
                    let handle=LoadLibraryExW(w!("winsqlite3.dll"),null_mut(),LOAD_LIBRARY_SEARCH_SYSTEM32);
                    if handle.is_null(){return Err("WINDOWS_API_UNAVAILABLE")}
                    let lib=Library(handle);
                    Ok(Self{
                        $($name:std::mem::transmute::<unsafe extern "system" fn()->isize,unsafe extern "C" fn($($arg),*)->$ret>(
                            GetProcAddress(handle,concat!("sqlite3_",stringify!($name),"\0").as_ptr()).ok_or("WINDOWS_API_UNAVAILABLE")?
                        ),)*
                        _lib:lib,
                    })
                }
            }
        }
    }
}
api! {
    open_v2(*const i8,*mut Handle,i32,Handle)->i32;
    deserialize(Handle,*const i8,*mut u8,i64,i64,u32)->i32;
    close(Handle)->i32;
    exec(Handle,*const i8,Handle,Handle,Handle)->i32;
    prepare_v2(Handle,*const i8,i32,*mut Handle,Handle)->i32;
    step(Handle)->i32;
    finalize(Handle)->i32;
    column_text(Handle,i32)->*const u8;
    column_bytes(Handle,i32)->i32;
    limit(Handle,i32,i32)->i32;
}
struct Db<'a>(&'a Api, Handle);
impl Drop for Db<'_> {
    fn drop(&mut self) {
        if !self.1.is_null() {
            unsafe {
                (self.0.close)(self.1);
            }
        }
    }
}
struct Statement<'a>(&'a Api, Handle);
impl Drop for Statement<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.0.finalize)(self.1);
        }
    }
}
impl Statement<'_> {
    // Query only TEXT expressions. The view is consumed before step/finalize.
    fn column(&self, col: i32, limit: i32) -> Result<&str> {
        unsafe {
            let p = (self.0.column_text)(self.1, col);
            let n = (self.0.column_bytes)(self.1, col);
            if p.is_null() || !(1..=limit).contains(&n) {
                return Err("DB_COLUMN");
            }
            std::str::from_utf8(std::slice::from_raw_parts(p, n as usize)).map_err(|_| "DB_COLUMN")
        }
    }
}
impl Db<'_> {
    fn each(&self, sql: &CStr, mut row: impl FnMut(&Statement<'_>) -> Result<()>) -> Result<()> {
        let mut p = null_mut();
        if unsafe { (self.0.prepare_v2)(self.1, sql.as_ptr(), -1, &mut p, null_mut()) } != 0
            || p.is_null()
        {
            return Err("DB_SCHEMA");
        }
        let stmt = Statement(self.0, p);
        loop {
            match unsafe { (self.0.step)(p) } {
                100 => row(&stmt)?,
                101 => return Ok(()),
                _ => return Err("DB_READ"),
            }
        }
    }
}

pub(crate) fn profiles(
    data: &mut [u8],
    mut row: impl FnMut(&str, &str, Option<&str>) -> Result<()>,
) -> Result<()> {
    let api = Api::load()?;
    let mut db = Db(&api, null_mut());
    // data stays exclusively borrowed until db closes; SQLite has READONLY, not FREEONCLOSE.
    unsafe {
        if (api.open_v2)(c":memory:".as_ptr(), &mut db.1, 6, null_mut()) != 0 {
            return Err("SQLITE_OPEN");
        }
        let len = data.len() as i64;
        if (api.deserialize)(db.1, c"main".as_ptr(), data.as_mut_ptr(), len, len, 4) != 0 {
            return Err("SQLITE_MEMORY");
        }
        (api.limit)(db.1, 0, 2 * 1024 * 1024);
        if (api.exec)(db.1,c"PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cell_size_check=ON;".as_ptr(),null_mut(),null_mut(),null_mut())!=0{return Err("SQLITE_READONLY")}
    }
    let mut ok = false;
    db.each(c"PRAGMA quick_check(1)", |s| {
        if s.column(0, 32)? != "ok" {
            return Err("DB_INTEGRITY");
        }
        ok = true;
        Ok(())
    })?;
    if !ok {
        return Err("DB_INTEGRITY");
    }
    db.each(c"SELECT s.id,s.fullConfigJson,coalesce(nullif(s.name,''),'-') FROM servers s JOIN subscriptions sub ON sub.id=s.subscriptionId WHERE sub.isEnabled=1 LIMIT 1025",
        |s|row(s.column(0,256)?,s.column(1,1024*1024)?,s.column(2,8192).ok()))
}
