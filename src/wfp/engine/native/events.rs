use super::*;
use std::collections::HashMap;
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
};

struct Cursor(HANDLE, HANDLE);
impl Drop for Cursor {
    fn drop(&mut self) {
        unsafe {
            FwpmNetEventDestroyEnumHandle0(self.0, self.1);
        }
    }
}
fn timestamp(t: u64) -> FILETIME {
    FILETIME {
        dwLowDateTime: t as u32,
        dwHighDateTime: (t >> 32) as u32,
    }
}
fn describe(ids: &HashMap<u64, String>, id: u64, time: FILETIME, protocol: u8) -> Option<String> {
    let label = ids.get(&id)?;
    let mut utc: SYSTEMTIME = unsafe { zeroed() };
    let mut local: SYSTEMTIME = unsafe { zeroed() };
    unsafe {
        if FileTimeToSystemTime(&time, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(null(), &utc, &mut local) == 0
        {
            return None;
        }
    }
    let proto = match protocol {
        6 => "TCP",
        17 => "UDP",
        _ => "IP",
    };
    Some(format!(
        "{:02}:{:02}:{:02}   {label}   {proto}",
        local.wHour, local.wMinute, local.wSecond
    ))
}
impl Session {
    // Read only the existing event buffer. Never enable Windows event collection.
    pub(crate) fn drops(
        &self,
        ids: &HashMap<u64, String>,
        start: u64,
        end: u64,
    ) -> Result<Vec<String>> {
        unsafe {
            let mut option = Owned(null_mut());
            ok(FwpmEngineGetOption0(
                self.h,
                FWPM_ENGINE_COLLECT_NET_EVENTS,
                &mut option.0,
            ))?;
            let value = option.0.as_ref().ok_or(INVALID)?;
            if value.r#type != FWP_UINT32 || value.Anonymous.uint32 == 0 {
                return Err(DENIED);
            }
            let range = FWPM_NET_EVENT_ENUM_TEMPLATE0 {
                startTime: timestamp(start),
                endTime: timestamp(end),
                numFilterConditions: 0,
                filterCondition: null_mut(),
            };
            let mut handle = null_mut();
            ok(FwpmNetEventCreateEnumHandle0(self.h, &range, &mut handle))?;
            let cursor = Cursor(self.h, handle);
            let mut events = Owned(null_mut());
            let mut count = 0;
            ok(FwpmNetEventEnum0(
                self.h,
                cursor.1,
                512,
                &mut events.0,
                &mut count,
            ))?;
            if count == 0 {
                return Ok(Vec::new());
            }
            if count > 512 || events.0.is_null() {
                return Err(INVALID);
            }
            let mut rows = vec![];
            for ptr in slice::from_raw_parts(events.0, count as usize) {
                let Some(ev) = ptr.as_ref() else { continue };
                if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
                    continue;
                }
                let time = ev.header.timeStamp;
                let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
                if !(start..end).contains(&ticks) {
                    continue;
                }
                if let Some(drop) = ev.Anonymous.classifyDrop.as_ref()
                    && let Some(text) = describe(ids, drop.filterId, time, ev.header.ipProtocol)
                {
                    rows.push((ticks, text));
                }
            }
            rows.sort_by_key(|r| r.0);
            Ok(rows.into_iter().map(|(_, text)| text).collect())
        }
    }
}
#[test]
fn scoped_drop_labels() {
    let ids = HashMap::from([(123, "Claude MSIX · Connect IPv4".into())]);
    let t = timestamp(133500000000000000);
    assert_eq!(describe(&ids, 124, t, 6), None);
    for (number, proto) in [(6, "TCP"), (17, "UDP"), (1, "IP")] {
        let line = describe(&ids, 123, t, number).unwrap();
        assert!(line.ends_with(&format!("Claude MSIX · Connect IPv4   {proto}")));
    }
}
