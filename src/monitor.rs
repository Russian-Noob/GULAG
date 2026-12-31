//! Network snapshots for the Windows service hosts. All queries are read-only.
use crate::system::{self, Tcp};
use std::{
    mem::{size_of, zeroed},
    net::IpAddr,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
    System::{Diagnostics::ToolHelp::*, RemoteDesktop::ProcessIdToSessionId},
};

#[derive(Default)]
struct Coverage(u8);
impl Coverage {
    fn add(&mut self, prefix: u8, first: u8) {
        self.0 |= match (prefix, first) {
            (0, _) => 3,
            (1, 0) => 1,
            (1, 128) => 2,
            _ => 0,
        }
    }
    fn complete(&self) -> bool {
        self.0 == 3
    }
}

fn coverage(table: &[MIB_IPFORWARD_ROW2], luid: u64, index: u32) -> i32 {
    let (mut v4, mut v6) = (Coverage::default(), Coverage::default());
    for r in table {
        // Family discriminates the SOCKADDR_INET union.
        unsafe {
            if r.InterfaceLuid.Value != luid || r.InterfaceIndex != index || r.ValidLifetime == 0 {
                continue;
            }
            let d = &r.DestinationPrefix;
            match d.Prefix.si_family {
                AF_INET => v4.add(
                    d.PrefixLength,
                    d.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()[0],
                ),
                AF_INET6 => v6.add(d.PrefixLength, d.Prefix.Ipv6.sin6_addr.u.Byte[0]),
                _ => {}
            }
        }
    }
    i32::from(v4.complete()) + 2 * i32::from(v6.complete())
}
#[unsafe(no_mangle)]
pub(crate) extern "C" fn route_coverage(luid: u64, index: u32) -> i32 {
    unsafe {
        let mut table = null_mut();
        if GetIpForwardTable2(0, &mut table) != 0 || table.is_null() {
            return -1;
        }
        let n = (*table).NumEntries as usize;
        let result = if n > 100000 {
            -2
        } else {
            coverage(
                std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast(), n),
                luid,
                index,
            )
        };
        FreeMibTable(table.cast());
        result
    }
}

// 40 bytes per record. Pid and port are host-order, IP octets in network order.
fn encode(row: &Tcp, b: &mut [u8]) {
    b.fill(0);
    b[..4].copy_from_slice(&row.pid.to_le_bytes());
    b[4..6].copy_from_slice(&row.port.to_le_bytes());
    b[6] = if row.local.is_ipv4() { 4 } else { 16 };
    b[7] = u8::from(row.listen);
    for (offset, addr) in [(8, row.local), (24, row.peer)] {
        match addr {
            IpAddr::V4(ip) => b[offset..offset + 4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => b[offset..offset + 16].copy_from_slice(&ip.octets()),
        }
    }
}
#[unsafe(no_mangle)]
extern "C" fn tcp_rows(out: *mut u8, len: i32) -> i32 {
    let Some(rows) = system::sockets() else {
        return -1;
    };
    let size = rows.len() * 40;
    if size > 96 * 1024 * 1024 || len < 0 || out.is_null() {
        return -1;
    }
    if size <= len as usize {
        let bytes = unsafe { std::slice::from_raw_parts_mut(out, size) };
        for (row, b) in rows.iter().zip(bytes.as_chunks_mut::<40>().0) {
            encode(row, b)
        }
    }
    size as i32
}

pub(crate) fn workers(require_session: bool) -> Option<Vec<u32>> {
    let parent = system::service("IncyTunnel");
    if parent == 0 {
        return Some(vec![]);
    }
    let mut found = false;
    let mut unavailable = false;
    let mut ids = vec![parent];
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut p);
        while ok != 0 {
            let n = p
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(p.szExeFile.len());
            if (p.th32ProcessID == parent || p.th32ParentProcessID == parent)
                && String::from_utf16_lossy(&p.szExeFile[..n])
                    .eq_ignore_ascii_case("incy-worker.exe")
            {
                let mut session = 0;
                if require_session && ProcessIdToSessionId(p.th32ProcessID, &mut session) == 0 {
                    unavailable = true;
                } else if session == 0 {
                    if p.th32ProcessID == parent {
                        found = true
                    } else {
                        ids.push(p.th32ProcessID)
                    }
                }
            }
            ok = Process32NextW(h, &mut p);
        }
        let done = GetLastError() == ERROR_NO_MORE_FILES;
        CloseHandle(h);
        if !done || unavailable {
            return None;
        }
    }
    if !found || ids.len() < 2 || system::service("IncyTunnel") != parent {
        ids.clear()
    }
    Some(ids)
}
#[unsafe(no_mangle)]
extern "C" fn worker_ids(out: *mut u32, len: i32) -> i32 {
    let Some(ids) = workers(true) else { return -1 };
    if out.is_null() || len < 0 || ids.len() > len as usize {
        return -1;
    }
    unsafe { std::ptr::copy_nonoverlapping(ids.as_ptr(), out, ids.len()) }
    ids.len() as i32
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes() {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
        row.InterfaceIndex = 7;
        row.InterfaceLuid.Value = 5;
        row.ValidLifetime = 1;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        assert_eq!(coverage(&[row], 5, 7), 1);
        assert_eq!(coverage(&[row], 6, 7), 0);
        row.DestinationPrefix.PrefixLength = 1;
        let mut hi = row;
        hi.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = 128;
        assert_eq!(coverage(&[row, row], 5, 7), 0);
        assert_eq!(coverage(&[row, hi], 5, 7), 1);
        hi.ValidLifetime = 0;
        assert_eq!(coverage(&[row, hi], 5, 7), 0);
        row.DestinationPrefix.PrefixLength = 0;
        row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
        assert_eq!(coverage(&[row], 5, 7), 2);
    }
    #[test]
    fn tcp_layout() {
        let mut buf = [0xff; 40];
        encode(
            &Tcp {
                pid: 42,
                port: 10808,
                listen: true,
                local: "127.0.0.1".parse().unwrap(),
                peer: "0.0.0.0".parse().unwrap(),
            },
            &mut buf,
        );
        assert_eq!(buf[..12], [42, 0, 0, 0, 56, 42, 4, 1, 127, 0, 0, 1]);
        assert_eq!(buf[12..], [0; 28]);
    }
}
