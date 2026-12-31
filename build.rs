// Generate one AMD64 COFF .rsrc section. Works with both MinGW and MSVC,
// without requiring a separately installed Windows resource compiler.
use std::{env, fs, path::PathBuf};
fn word(buf: &mut [u8], at: usize, n: u16) {
    buf[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn dword(buf: &mut [u8], at: usize, n: usize) {
    buf[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
}
fn directory(buf: &mut Vec<u8>, n: usize) -> usize {
    let start = buf.len();
    buf.resize(start + 16 + 8 * n, 0);
    word(buf, start + 14, n as u16);
    start + 16
}
fn child(buf: &mut Vec<u8>, entry: usize, id: usize, count: usize) -> usize {
    let offset = buf.len();
    dword(buf, entry, id);
    dword(buf, entry + 4, offset | 0x80000000);
    directory(buf, count)
}
fn main() {
    println!("cargo:rerun-if-changed=assets/GULAG.ico");
    assert_eq!(env::var("CARGO_CFG_TARGET_ARCH").unwrap(), "x86_64");
    let ico = include_bytes!("assets/GULAG.ico");
    assert_eq!(ico[..4], [0, 0, 1, 0]);
    let n = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!((1..=256).contains(&n));
    let mut section = vec![];
    let root = directory(&mut section, 2);
    let icons = child(&mut section, root, 3, n); // RT_ICON
    let groups = child(&mut section, root + 8, 14, 1); // RT_GROUP_ICON
    let mut group = ico[..6].to_vec();
    let mut images = vec![];
    for (i, e) in ico[6..6 + 16 * n].as_chunks::<16>().0.iter().enumerate() {
        let size = u32::from_le_bytes(e[8..12].try_into().unwrap()) as usize;
        let pos = u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize;
        images.push(&ico[pos..pos + size]);
        group.extend_from_slice(&e[..12]);
        group.extend((i as u16 + 1).to_le_bytes());
    }
    images.push(&group);
    let mut relocs = vec![];
    for (i, image) in images.into_iter().enumerate() {
        let lang = if i < n {
            child(&mut section, icons + 8 * i, i + 1, 1)
        } else {
            child(&mut section, groups, 101, 1)
        };
        let data = section.len();
        dword(&mut section, lang + 4, data); // language neutral
        section.resize(data + 16, 0);
        dword(&mut section, data, data + 16);
        dword(&mut section, data + 4, image.len());
        section.extend(image);
        section.resize(section.len().next_multiple_of(4), 0);
        relocs.extend((data as u32).to_le_bytes());
        relocs.extend(0u32.to_le_bytes()); // section symbol
        relocs.extend(3u16.to_le_bytes()); // IMAGE_REL_AMD64_ADDR32NB
    }
    let mut obj = vec![0; 60];
    word(&mut obj, 0, 0x8664);
    word(&mut obj, 2, 1);
    dword(&mut obj, 8, 60 + section.len() + relocs.len());
    dword(&mut obj, 12, 1);
    obj[20..25].copy_from_slice(b".rsrc");
    dword(&mut obj, 36, section.len());
    dword(&mut obj, 40, 60);
    dword(&mut obj, 44, 60 + section.len());
    word(&mut obj, 52, (n + 1) as u16);
    dword(&mut obj, 56, 0x40300040); // read-only, aligned initialized data
    obj.extend(section);
    obj.extend(relocs);
    let symbol = obj.len();
    obj.resize(symbol + 18, 0);
    obj[symbol..symbol + 5].copy_from_slice(b".rsrc");
    word(&mut obj, symbol + 12, 1);
    obj[symbol + 16] = 3;
    obj.extend(4u32.to_le_bytes()); // empty string table
    let path = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("gulag-icon.obj");
    fs::write(&path, obj).unwrap();
    for bin in ["gulag-rust", "setup"] {
        println!("cargo:rustc-link-arg-bin={bin}={}", path.display());
    }
}
