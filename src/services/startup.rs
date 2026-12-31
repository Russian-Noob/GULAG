use crate::system::wide;
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Services::*;

const NAMES: [&str; 3] = ["GULAGRecovery", "GULAG", "GULAGLaunch"];

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn open(access: u32) -> Option<Vec<Handle>> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return None;
    }
    let manager = Handle(manager);
    NAMES
        .iter()
        .map(|name| {
            let service = unsafe { OpenServiceW(manager.0, wide(name).as_ptr(), access) };
            (!service.is_null()).then(|| Handle(service))
        })
        .collect()
}

fn start_type(service: &Handle) -> Option<u32> {
    // SCM limits QUERY_SERVICE_CONFIGW, including its strings, to 8 KiB.
    let mut buffer = [0usize; 8192 / size_of::<usize>()];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut needed = 0;
    unsafe {
        if QueryServiceConfigW(service.0, config, size_of_val(&buffer) as u32, &mut needed) == 0 {
            return None;
        }
        Some((*config).dwStartType)
    }
}

pub fn enabled() -> Option<bool> {
    let handles = open(SERVICE_QUERY_CONFIG)?;
    let types = handles.iter().map(start_type).collect::<Option<Vec<_>>>()?;
    if types.iter().all(|&kind| kind == SERVICE_AUTO_START) {
        Some(true)
    } else if types
        .iter()
        .all(|&kind| kind == SERVICE_DISABLED || kind == SERVICE_DEMAND_START)
    {
        Some(false)
    } else {
        None
    }
}

fn change(service: &Handle, kind: u32) -> bool {
    unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            kind,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        ) != 0
    }
}

pub(crate) fn set(enable: bool) -> Option<()> {
    let _lock = crate::recovery::gate()?;
    let handles = open(SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)?;
    let previous = handles.iter().map(start_type).collect::<Option<Vec<_>>>()?;
    let target = if enable {
        SERVICE_AUTO_START
    } else {
        SERVICE_DISABLED
    };
    let mut changed = Vec::new();
    for (index, service) in handles.iter().enumerate() {
        if previous[index] == target {
            continue;
        }
        if !change(service, target) {
            for i in changed.into_iter().rev() {
                change(&handles[i], previous[i]);
            }
            return None;
        }
        changed.push(index);
    }
    if handles.iter().all(|h| start_type(h) == Some(target)) {
        return Some(());
    }
    for i in changed.into_iter().rev() {
        change(&handles[i], previous[i]);
    }
    None
}

// Only an explicit request to enable protection starts stopped services.
pub(crate) fn start_for_protection() -> Option<()> {
    let services = open(SERVICE_START | SERVICE_QUERY_STATUS)?;
    for (name, handle) in NAMES.iter().zip(services) {
        if crate::system::service_state(name)? == 0
            && unsafe { StartServiceW(handle.0, 0, null()) } == 0
        {
            return None;
        }
        let started = std::time::Instant::now();
        while crate::system::service(name) == 0 {
            if started.elapsed().as_secs() >= 10 {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Some(())
}
