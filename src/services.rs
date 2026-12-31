//! One SCM dispatcher per service process. Managed callbacks supply the
//! platform adapters retained during migration. No registration or installation.
use std::{
    ffi::c_void,
    ptr::null_mut,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicPtr, Ordering::SeqCst},
    },
    time::Instant,
};
use windows_sys::Win32::{Foundation::GetLastError, System::Services::*};
pub mod startup;
type Call = extern "C" fn(i32, i32) -> i32;
struct Host {
    role: i32,
    call: Call,
    name: Vec<u16>,
}
static HOST: OnceLock<Host> = OnceLock::new();
static HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static CONTROLS: std::sync::Mutex<()> = std::sync::Mutex::new(());
static STOP: AtomicBool = AtomicBool::new(false);
fn report(h: &Host, state: u32, error: u32) -> bool {
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwWin32ExitCode: error,
        ..unsafe { std::mem::zeroed() }
    };
    if state == SERVICE_RUNNING {
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        if h.role != 1 {
            status.dwControlsAccepted |= SERVICE_ACCEPT_POWEREVENT
        }
    } else if state != SERVICE_STOPPED {
        status.dwWaitHint = 10000;
        status.dwCheckPoint = 1
    }
    unsafe { SetServiceStatus(HANDLE.load(SeqCst), &status) != 0 }
}
unsafe extern "system" fn control(code: u32, event: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    let Some(h) = HOST.get() else { return 1062 };
    let _lock = CONTROLS.lock().unwrap();
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if !STOP.swap(true, SeqCst) {
                report(h, SERVICE_STOP_PENDING, 0);
                (h.call)(2, 0);
            }
        }
        SERVICE_CONTROL_INTERROGATE => {}
        SERVICE_CONTROL_POWEREVENT if h.role != 1 && !STOP.load(SeqCst) => {
            if (h.call)(3, event as i32) < 0 {
                return 1;
            }
        }
        201 | 202 if h.role == 0 && !STOP.load(SeqCst) => {
            if (h.call)(4, code as i32) < 0 {
                return 1;
            }
        }
        _ => return 120,
    }
    0
}

// Watch adapter flags: trial, nonce changed, reserved, heartbeat eligible.
// All destructive operations require a second expiration check under the gate.
fn recovery(call: impl Fn(i32, i32) -> i32, armed: &mut Option<Instant>) {
    let flags = call(10, 0);
    if flags < 0 {
        return;
    }
    if flags & 1 == 0 {
        *armed = None
    } else if flags & 2 != 0 {
        *armed = Some(Instant::now())
    }
    let elapsed = || armed.map_or(0, |t| t.elapsed().as_millis().min(i32::MAX as u128) as i32);
    let expired = call(11, elapsed());
    if expired < 0 {
        return;
    }
    if expired == 1 {
        if call(12, 0) != 0 {
            return;
        }
        let verified = call(13, elapsed());
        let success = verified == 0 || (verified == 1 && call(14, 0) == 0);
        call(15, 0);
        if !success {
            return;
        }
    }
    if flags & 8 != 0 || expired == 1 {
        call(16, 0);
    }
}
pub(crate) fn rollback(mut op: impl FnMut(i32) -> i32, can_stop: bool) -> i32 {
    if op(0) != 0 {
        return -1;
    }
    let mut result = op(1);
    if result == 1 {
        if op(2) != 0 {
            return -1;
        }
        result = op(1);
        if result == 1 && can_stop && op(3) == 0 {
            result = op(1)
        }
    }
    if result == 0 { op(4) } else { -1 }
}
#[unsafe(no_mangle)]
extern "C" fn recovery_revert(call: Call, can_stop: i32) -> i32 {
    rollback(|op| call(op, 0), can_stop == 1)
}
fn run(h: &Host) -> bool {
    let mut armed = None;
    while !STOP.load(SeqCst) {
        let delay = match h.role {
            1 => {
                recovery(|a, b| (h.call)(a, b), &mut armed);
                1000
            }
            2 => {
                if (h.call)(1, 0) < 0 {
                    return false;
                }
                250
            }
            _ => match (h.call)(1, 0) {
                0 => continue,
                1 => 1500,
                2 => 2500,
                _ => return false,
            },
        };
        match (h.call)(5, delay) {
            0 => {}
            1 => return true,
            _ => return false,
        }
    }
    true
}
unsafe extern "system" fn main_service(_: u32, _: *mut *mut u16) {
    let Some(h) = HOST.get() else { return };
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(h.name.as_ptr(), Some(control), null_mut()) };
    if handle.is_null() {
        return;
    }
    HANDLE.store(handle, SeqCst);
    let ok = report(h, SERVICE_START_PENDING, 0)
        && (h.call)(0, 0) == 0
        && report(h, SERVICE_RUNNING, 0)
        && run(h);
    let _lock = CONTROLS.lock().unwrap();
    STOP.store(true, SeqCst);
    let clean = (h.call)(6, 0) == 0;
    report(h, SERVICE_STOPPED, if ok && clean { 0 } else { 1064 });
}
#[unsafe(no_mangle)]
pub(crate) extern "C" fn service_dispatch(role: i32, call: Call) -> u32 {
    let name = match role {
        0 => "GULAG",
        1 => "GULAGRecovery",
        2 => "GULAGLaunch",
        _ => return 87,
    };
    if HOST
        .set(Host {
            role,
            call,
            name: crate::system::wide(name),
        })
        .is_err()
    {
        return 1056;
    }
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: HOST.get().unwrap().name.as_ptr().cast_mut(),
            lpServiceProc: Some(main_service),
        },
        unsafe { std::mem::zeroed() },
    ];
    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            GetLastError()
        } else {
            0
        }
    }
}
pub(crate) fn installed_system(name: &str) -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Security::*,
        System::{RemoteDesktop::ProcessIdToSessionId, Threading::*},
    };
    if !std::env::current_exe()
        .is_ok_and(|p| p == std::path::Path::new(crate::system::PROGRAM).join(name))
    {
        return false;
    }
    unsafe {
        let mut session = 1;
        let mut token = null_mut();
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0
            || session != 0
            || OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
        {
            return false;
        }
        let mut data = [0usize; 128];
        let mut size = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut size,
        ) != 0
            && IsWellKnownSid(
                (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                WinLocalSystemSid,
            ) != 0;
        CloseHandle(token);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_ticks() {
        extern "C" fn adapter(op: i32, v: i32) -> i32 {
            match op {
                1 => 2,
                10 => 8,
                11 | 16 => 0,
                5 if matches!(v, 2500 | 1000 | 250) => 1,
                _ => -1,
            }
        }
        for role in 0..3 {
            assert!(run(&Host {
                role,
                call: adapter,
                name: vec![]
            }));
        }
        assert_eq!(service_dispatch(3, adapter), 87);
    }
    #[test]
    fn rollback_order() {
        for (stop, expected) in [(true, vec![0, 1, 2, 1, 3, 1, 4]), (false, vec![0, 1, 2, 1])] {
            let mut seen = vec![];
            let mut busy = 2;
            let r = rollback(
                |op| {
                    seen.push(op);
                    if op == 1 && busy > 0 {
                        busy -= 1;
                        1
                    } else {
                        0
                    }
                },
                stop,
            );
            assert_eq!(seen, expected);
            assert_eq!(r == 0, stop);
        }
        for fail in [0, 1, 2, 3, 4] {
            let mut seen = vec![];
            let r = rollback(
                |op| {
                    seen.push(op);
                    if op == fail {
                        -1
                    } else if op == 1 && fail != 4 {
                        1
                    } else {
                        0
                    }
                },
                true,
            );
            assert_eq!(r, -1);
            assert_eq!(seen.last(), Some(&fail));
        }
    }
    #[test]
    fn recheck_under_lock() {
        for verified in [-1, 0, 1] {
            let ops = std::cell::RefCell::new(vec![]);
            recovery(
                |op, _| {
                    ops.borrow_mut().push(op);
                    match op {
                        10 => 11,
                        11 => 1,
                        13 => verified,
                        _ => 0,
                    }
                },
                &mut None,
            );
            let ops = ops.into_inner();
            assert_eq!(ops.contains(&14), verified == 1);
            assert!(ops.contains(&15));
            assert_eq!(ops.contains(&16), verified >= 0);
        }
    }
}
