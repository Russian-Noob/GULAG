//! Read-only, bounded SQLite snapshot. No SQLite handle ever sees the user's file.
use std::{
    fs::{File, OpenOptions},
    io::Read,
    ops::{Deref, DerefMut},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
pub(crate) type Result<T> = std::result::Result<T, &'static str>;
const LIMIT: usize = 64 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct Bytes(Vec<u8>);
impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl Drop for Bytes {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
    }
}
fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}
pub(crate) fn read(path: &Path, limit: usize, optional: bool) -> Result<Bytes> {
    let mut f = match open(path) {
        Ok(f) => f,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Bytes::default());
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err("ACCESS_DENIED"),
        _ => return Err("IO_UNAVAILABLE"),
    };
    let m = f.metadata().map_err(|_| "IO_UNAVAILABLE")?;
    if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("REPARSE_POINT");
    }
    let size = m.len() as usize;
    if size > limit || (!optional && size == 0) {
        return Err("INPUT_SIZE");
    }
    let mut bytes = Bytes(vec![0; size]);
    f.read_exact(&mut bytes).map_err(|_| "INPUT_CHANGED")?;
    if f.metadata().map_err(|_| "INPUT_CHANGED")?.len() != m.len() {
        return Err("INPUT_CHANGED");
    }
    Ok(bytes)
}
fn number(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn sum(data: &[u8], little: bool, (mut a, mut b): (u32, u32)) -> (u32, u32) {
    let word = |i: u32| if little { i.swap_bytes() } else { i };
    for pair in data.as_chunks::<8>().0 {
        a = a.wrapping_add(word(number(pair, 0))).wrapping_add(b);
        b = b.wrapping_add(word(number(pair, 4))).wrapping_add(a);
    }
    (a, b)
}
pub(crate) fn compose(main: &[u8], wal: &[u8]) -> Result<Bytes> {
    if !(512..=LIMIT).contains(&main.len()) || !main.starts_with(b"SQLite format 3\0") {
        return Err("DB_FORMAT");
    }
    let size = match u16::from_be_bytes([main[16], main[17]]) {
        1 => 65536,
        n => n as usize,
    };
    if size < 512
        || !size.is_power_of_two()
        || !main.len().is_multiple_of(size)
        || !matches!(main[18], 1 | 2)
        || main[18] != main[19]
    {
        return Err("DB_PAGE_SIZE");
    }
    let (mut pages, mut end) = (main.len() / size, 0);
    if !wal.is_empty() {
        if main[18] != 2
            || !(32..=LIMIT).contains(&wal.len())
            || number(wal, 0) & !1 != 0x377f0682
            || number(wal, 4) != 3007000
            || number(wal, 8) as usize != size
        {
            return Err("WAL_HEADER");
        }
        let little = wal[3] == 0x82;
        let mut acc = sum(&wal[..24], little, (0, 0));
        if acc != (number(wal, 24), number(wal, 28)) {
            return Err("WAL_HEADER_SUM");
        }
        for (i, f) in wal[32..].chunks(24 + size).enumerate() {
            if f.len() != 24 + size {
                return Err("WAL_PARTIAL");
            }
            if f[8..16] != wal[16..24] {
                if end == 0 {
                    return Err("WAL_SALT");
                }
                break;
            }
            acc = sum(&f[24..], little, sum(&f[..8], little, acc));
            if acc != (number(f, 16), number(f, 20)) {
                return Err("WAL_FRAME_SUM");
            }
            let (n, count) = (number(f, 0) as usize, number(f, 4) as usize);
            if n == 0 || n > LIMIT / size || count > LIMIT / size {
                return Err("WAL_FRAME_RANGE");
            }
            if count != 0 {
                pages = count;
                end = i + 1
            }
        }
        if end == 0 {
            return Err("WAL_NO_COMMIT");
        }
    }
    let mut db = Bytes(vec![0; pages * size]);
    let take = main.len().min(db.len());
    db[..take].copy_from_slice(&main[..take]);
    for f in wal
        .get(32..)
        .unwrap_or_default()
        .chunks_exact(size + 24)
        .take(end)
    {
        let page = number(f, 0) as usize;
        if page <= pages {
            db[(page - 1) * size..page * size].copy_from_slice(&f[24..])
        }
    }
    db[18..20].fill(1);
    Ok(db)
}
pub(crate) fn database(file: &Path) -> Result<Bytes> {
    let sidecar = |suffix: &str| {
        let mut p = file.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    let wal = sidecar("-wal");
    let rollback = || sidecar("-journal").try_exists().unwrap_or(true);
    if rollback() {
        return Err("DB_ROLLBACK_JOURNAL");
    }
    let data = read(file, LIMIT, false)?;
    let log = read(&wal, LIMIT, true)?;
    if *data != *read(file, LIMIT, false)? || *log != *read(&wal, LIMIT, true)? || rollback() {
        return Err("DB_BUSY");
    }
    compose(&data, &log)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(dst: &mut [u8], i: usize, n: u32) {
        dst[i..i + 4].copy_from_slice(&n.to_be_bytes())
    }
    #[test]
    fn transactions() {
        let mut db = vec![0; 512];
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..20].copy_from_slice(&[2, 0, 2, 2]);
        for little in [true, false] {
            let mut wal = vec![0; 32];
            put(&mut wal, 0, if little { 0x377f0682 } else { 0x377f0683 });
            put(&mut wal, 4, 3007000);
            put(&mut wal, 8, 512);
            let mut acc = sum(&wal[..24], little, (0, 0));
            put(&mut wal, 24, acc.0);
            put(&mut wal, 28, acc.1);
            for (p, n, marker) in [(2, 0, 7), (1, 2, 8), (2, 0, 9)] {
                let mut f = vec![0; 536];
                put(&mut f, 0, p);
                put(&mut f, 4, n);
                f[124] = marker;
                acc = sum(&f[24..], little, sum(&f[..8], little, acc));
                put(&mut f, 16, acc.0);
                put(&mut f, 20, acc.1);
                wal.extend(f);
            }
            assert_eq!(compose(&db, &wal[..568]).err(), Some("WAL_NO_COMMIT"));
            assert_eq!(compose(&db, &wal[..569]).err(), Some("WAL_PARTIAL"));
            let copy = compose(&db, &wal).unwrap();
            assert_eq!(
                (copy.len(), copy[100], copy[612], copy[18]),
                (1024, 8, 7, 1)
            );
            wal[100] ^= 1;
            assert_eq!(compose(&db, &wal).err(), Some("WAL_FRAME_SUM"));
            wal[24] ^= 1;
            assert_eq!(compose(&db, &wal).err(), Some("WAL_HEADER_SUM"));
        }
    }
}
