//! Offline classic Ethernet PCAP. Inspect only the first 128 captured bytes.
use std::{
    collections::HashSet,
    io::{Read, Seek, SeekFrom},
    net::Ipv4Addr,
    path::Path,
};
const SHORT: u64 = 1;
const OTHER: u64 = 2;
const ARP: u64 = 4;
const IPV6: u64 = 8;
const DHCP: u64 = 16;
const DNS: u64 = 32;
const TCP: u64 = 64;

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn number(b: &[u8], i: usize, little: bool) -> u32 {
    let n = u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
    if little { n.swap_bytes() } else { n }
}
fn header(b: &[u8]) -> i64 {
    let little = match number(b, 0, true) {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        _ => return -1,
    };
    if number(b, 4, little) != if little { 0x40002 } else { 0x20004 } {
        return -2;
    }
    if number(b, 20, little) != 1 {
        return -3;
    }
    (i64::from(number(b, 16, little)) << 1) | i64::from(little)
}
fn record(b: &[u8], format: i64) -> u64 {
    let little = format & 1 != 0;
    let cap = number(b, 8, little);
    let orig = number(b, 12, little);
    if orig == 0 || cap > 262144 || cap > orig || i64::from(cap) > format >> 1 {
        return 0;
    }
    (u64::from(orig) << 32) | u64::from(cap)
}
// Low byte contains counters. For TCP only, bits 8..23 carry the destination
// port and bits 24..55 carry IPv4 octets for the approval lookup in the host.
fn frame(b: &[u8], size: u32) -> u64 {
    if b.len() < 14 {
        return SHORT;
    }
    let mut kind = word(b, 12);
    let mut o = 14;
    for _ in 0..2 {
        if !matches!(kind, 0x8100 | 0x88a8) {
            break;
        }
        if b.len() < o + 4 {
            return SHORT;
        }
        kind = word(b, o + 2);
        o += 4;
    }
    match kind {
        0x0806 => return if b.len() >= o + 28 { ARP } else { SHORT },
        0x86dd => return IPV6 | OTHER,
        0x0800 => (),
        _ => return OTHER,
    }
    if b.len() < o + 20 || b[o] >> 4 != 4 {
        return SHORT;
    }
    let ihl = usize::from(b[o] & 15) * 4;
    let total = usize::from(word(b, o + 2));
    if ihl < 20 || total < ihl || o + total > size as usize || b.len() < o + ihl {
        return SHORT;
    }
    let proto = b[o + 9];
    if word(b, o + 6) & 0x3fff != 0 || !matches!(proto, 6 | 17) {
        return OTHER;
    }
    let min = if proto == 6 { 20 } else { 8 };
    let p = o + ihl;
    if total < ihl + min || b.len() < p + min {
        return SHORT;
    }
    let len = if proto == 6 {
        usize::from(b[p + 12] >> 4) * 4
    } else {
        usize::from(word(b, p + 4))
    };
    if len < min || len > total - ihl || (proto == 17 && len != total - ihl) {
        return SHORT;
    }
    let port = word(b, p + 2);
    let dns = if matches!(port, 53 | 853 | 5353 | 5355) {
        DNS
    } else {
        0
    };
    let dest = number(b, o + 16, false);
    if proto == 6 {
        return TCP | dns | (u64::from(port) << 8) | (u64::from(dest) << 24);
    }
    let ip = std::net::Ipv4Addr::from(dest);
    if word(b, p) == 68 && port == 67 && (ip.is_private() || ip.is_broadcast()) {
        return DHCP;
    }
    OTHER | dns
}

fn source(mac: &str) -> Result<[u8; 6], &'static str> {
    let m = mac.replace([':', '-'], "");
    if m.len() != 12 || !m.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("MAC_FORMAT");
    }
    let mut address = [0; 6];
    for (i, b) in address.iter_mut().enumerate() {
        *b = u8::from_str_radix(&m[i * 2..i * 2 + 2], 16).map_err(|_| "MAC_FORMAT")?;
    }
    if address == [0; 6] || address[0] & 1 != 0 {
        return Err("MAC_UNICAST_REQUIRED");
    }
    Ok(address)
}

#[derive(Default)]
struct Counts {
    packets: u64,
    client: u64,
    arp: u64,
    dhcp: u64,
    approved: u64,
    outside: u64,
    v6: u64,
    dns: u64,
    incomplete: u64,
}
impl Counts {
    fn code(&self) -> i32 {
        if self.incomplete > 0 || self.client == 0 {
            2
        } else if self.outside > 0 {
            3
        } else {
            0
        }
    }
}
fn scan(
    mut stream: impl Read + Seek,
    mac: [u8; 6],
    expected: &HashSet<(String, u16)>,
) -> Result<Counts, &'static str> {
    let mut c = Counts::default();
    let mut b = [0u8; 128];
    let length = stream.seek(SeekFrom::End(0)).map_err(|_| "PCAP_READ")?;
    stream.rewind().map_err(|_| "PCAP_READ")?;
    stream
        .read_exact(&mut b[..24])
        .map_err(|_| "PCAP_TRUNCATED")?;
    let format = match header(&b) {
        -1 => return Err("PCAP_CLASSIC_REQUIRED"),
        -2 => return Err("PCAP_VERSION"),
        -3 => return Err("PCAP_ETHERNET_REQUIRED"),
        v => v,
    };
    let mut remaining = length.checked_sub(24).ok_or("PCAP_TRUNCATED")?;
    while remaining > 0 {
        stream
            .read_exact(&mut b[..16])
            .map_err(|_| "PCAP_TRUNCATED")?;
        let sizes = record(&b, format);
        if sizes == 0 {
            return Err("PCAP_SIZE");
        }
        let included = sizes as u32;
        let original = (sizes >> 32) as u32;
        remaining = remaining
            .checked_sub(16 + u64::from(included))
            .ok_or("PCAP_TRUNCATED")?;
        let n = (included as usize).min(b.len());
        stream
            .read_exact(&mut b[..n])
            .map_err(|_| "PCAP_TRUNCATED")?;
        if included as usize > n {
            stream
                .seek(SeekFrom::Current(i64::from(included) - n as i64))
                .map_err(|_| "PCAP_READ")?;
        }
        c.packets += 1;
        if n < 14 {
            c.incomplete += 1;
            continue;
        }
        if b[6..12] != mac {
            continue;
        }
        c.client += 1;
        let flags = frame(&b[..n], original);
        c.incomplete += u64::from(included != original) + u64::from(flags & SHORT != 0);
        c.arp += u64::from(flags & ARP != 0);
        c.dhcp += u64::from(flags & DHCP != 0);
        c.outside += u64::from(flags & OTHER != 0);
        c.v6 += u64::from(flags & IPV6 != 0);
        c.dns += u64::from(flags & DNS != 0);
        if flags & TCP != 0 {
            let key = (
                Ipv4Addr::from((flags >> 24) as u32).to_string(),
                (flags >> 8) as u16,
            );
            if expected.contains(&key) {
                c.approved += 1
            } else {
                c.outside += 1
            }
        }
    }
    Ok(c)
}

pub(crate) fn audit(file: &str, mac: &str, approval: &str) -> Result<i32, &'static str> {
    let policy = crate::recovery::read(Path::new(approval)).ok_or("APPROVAL_READ")?;
    let expected = crate::guard::allowed(&policy).ok_or("APPROVAL_INVALID")?;
    let mac = source(mac)?;
    let stream = std::fs::File::open(file).map_err(|_| "PCAP_OPEN")?;
    if !stream.metadata().is_ok_and(|m| m.is_file()) {
        return Err("PCAP_FILE");
    }
    let c = scan(stream, mac, &expected)?;
    println!("Classic PCAP / one source MAC / no application attribution");
    println!(
        "Packets={} Client={} ARP={} DHCP={} ApprovedDestinations={}",
        c.packets, c.client, c.arp, c.dhcp, c.approved
    );
    println!(
        "OutsideList={} IPv6={} IPv4NameServicePorts={} Incomplete={}",
        c.outside, c.v6, c.dns, c.incomplete
    );
    Ok(c.code())
}

// P/Invoke supplies a pinned byte array and its actual length on each call.
#[unsafe(no_mangle)]
extern "C" fn capture_header(data: *const u8, len: i32) -> i64 {
    if data.is_null() || len != 24 {
        return -1;
    }
    header(unsafe { std::slice::from_raw_parts(data, 24) })
}
#[unsafe(no_mangle)]
extern "C" fn capture_record(data: *const u8, len: i32, format: i64) -> u64 {
    if data.is_null() || len != 16 {
        return 0;
    }
    record(unsafe { std::slice::from_raw_parts(data, 16) }, format)
}
#[unsafe(no_mangle)]
extern "C" fn capture_frame(data: *const u8, len: i32, size: u32) -> u64 {
    if data.is_null() || !(14..=128).contains(&len) {
        return SHORT;
    }
    frame(
        unsafe { std::slice::from_raw_parts(data, len as usize) },
        size,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_stream() {
        use std::io::Cursor;
        let mac = source("02:00:00:00:00:01").unwrap();
        for bad in ["000000000000", "01-00-00-00-00-01", "bad"] {
            assert!(source(bad).is_err())
        }
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        let mut packet = [0u8; 160];
        packet[6..12].copy_from_slice(&mac);
        packet[12] = 8;
        packet[14] = 0x45;
        packet[17] = 40;
        packet[23] = 6;
        packet[30..34].copy_from_slice(&[1, 2, 3, 4]);
        packet[36..38].copy_from_slice(&443u16.to_be_bytes());
        packet[46] = 0x50;
        for _ in 0..2 {
            bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 160, 0, 0, 0, 160, 0, 0, 0]);
            bytes.extend_from_slice(&packet);
        }
        let approved = HashSet::from([("1.2.3.4".into(), 443)]);
        let result = scan(Cursor::new(&bytes), mac, &approved).unwrap();
        assert_eq!((result.code(), result.approved), (0, 2));
        assert_eq!(
            scan(Cursor::new(&bytes), mac, &HashSet::new())
                .unwrap()
                .code(),
            3
        );
        assert_eq!(
            scan(Cursor::new(&bytes), [2; 6], &approved).unwrap().code(),
            2
        );
        bytes.pop();
        assert_eq!(
            scan(Cursor::new(&bytes), mac, &approved).err(),
            Some("PCAP_TRUNCATED")
        );
    }
    #[test]
    fn tagged_tcp() {
        let mut b = [0u8; 62];
        b[12..22].copy_from_slice(&[0x88, 0xa8, 0, 0, 0x81, 0, 0, 0, 8, 0]);
        b[22] = 0x45;
        b[25] = 40;
        b[31] = 6;
        b[38..42].copy_from_slice(&[1, 2, 3, 4]);
        b[45] = 53;
        b[54] = 0x50;
        for n in 0..62 {
            assert_eq!(frame(&b[..n], 62), SHORT)
        }
        assert_eq!(frame(&b, 62), TCP | DNS | (53 << 8) | (0x01020304 << 24));
        b[28] = 0x20;
        assert_eq!(frame(&b, 62), OTHER);
    }
    #[test]
    fn malformed_lengths() {
        for n in 0..=128 {
            let mut b = [0u8; 128];
            for v in 0..=255 {
                b.fill(v);
                b[12] = 8;
                b[13] = 0;
                b[14] = 0x40 | (v & 15);
                b[23] = if v & 1 == 0 { 6 } else { 17 };
                frame(&b[..n], u32::MAX);
            }
        }
        let mut b = [0; 16];
        b[12..].fill(255);
        assert_eq!(record(&b, 1), 0xffffffff00000000);
        b[8] = 1;
        assert_eq!(record(&b, 1), 0);
    }
}
