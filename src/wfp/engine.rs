//! Synchronous WFP bridge. Filter buffers are borrowed from NativeArena for
//! one call. Objects returned by BFE are freed before leaving Rust.
use super::*;
use std::{cell::Cell, mem::zeroed, slice};
const INVALID: u32 = 87;
const DENIED: u32 = 5;
const MISMATCH: u32 = 13;
const FILTER_MISSING: u32 = 0x80320003;
thread_local! {static ACTIVE:Cell<HANDLE>=const{Cell::new(null_mut())};}
fn writable(h: HANDLE) -> bool {
    !h.is_null() && ACTIVE.get() == h
}
struct Owned<T>(*mut T);
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut T).cast()) }
        }
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_open(key: *const GUID, dynamic: i32, out: *mut HANDLE) -> u32 {
    if key.is_null() || out.is_null() || !matches!(dynamic, 0 | 1) {
        return INVALID;
    }
    unsafe {
        let session = FWPM_SESSION0 {
            sessionKey: *key,
            flags: dynamic as u32,
            txnWaitTimeoutInMSec: 4000,
            ..zeroed()
        };
        FwpmEngineOpen0(null(), 10, null(), &session, out)
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_close(h: HANDLE) -> u32 {
    if h.is_null() || writable(h) {
        return INVALID;
    }
    unsafe { FwpmEngineClose0(h) }
}
fn transaction(mut api: impl FnMut(u8) -> u32, work: impl FnOnce() -> u32) -> u32 {
    let begin = api(0);
    if begin != 0 {
        return begin;
    }
    let mut status = work();
    if status == 0 {
        status = api(1)
    }
    if status != 0 {
        api(2);
    }
    status
}
#[unsafe(no_mangle)]
extern "C" fn wfp_transaction(h: HANDLE, callback: extern "C" fn(i32, i32) -> i32) -> u32 {
    transact(h, || callback(0, 0) as u32)
}
fn transact(h: HANDLE, work: impl FnOnce() -> u32) -> u32 {
    if h.is_null()
        || !ACTIVE.get().is_null()
        || !std::env::current_exe().is_ok_and(|p| {
            p.parent()
                .is_some_and(|d| d == std::path::Path::new(crate::system::PROGRAM))
        })
    {
        return DENIED;
    }
    transaction(
        |step| unsafe {
            match step {
                0 => FwpmTransactionBegin0(h, 0),
                1 => FwpmTransactionCommit0(h),
                _ => FwpmTransactionAbort0(h),
            }
        },
        || {
            ACTIVE.set(h);
            let code = work();
            ACTIVE.set(null_mut());
            code
        },
    )
}
#[unsafe(no_mangle)]
extern "C" fn wfp_exists(h: HANDLE, exists: *mut i32) -> u32 {
    if h.is_null() || exists.is_null() {
        return INVALID;
    }
    unsafe {
        let mut p = Owned(null_mut());
        let present = match FwpmProviderGetByKey0(h, &PROVIDER, &mut p.0) {
            0 => true,
            0x80320005 => false,
            e => return e,
        };
        let mut s = Owned(null_mut());
        match FwpmSubLayerGetByKey0(h, &SUB, &mut s.0) {
            0 => {
                if !present
                    || !s
                        .0
                        .as_ref()
                        .and_then(|v| v.providerKey.as_ref())
                        .is_some_and(|v| equal(*v, PROVIDER))
                {
                    return DENIED;
                }
            }
            0x80320007 => {
                if present {
                    return MISMATCH;
                }
            }
            e => return e,
        }
        *exists = present.into();
        0
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_create_base(h: HANDLE) -> u32 {
    if !writable(h) {
        return DENIED;
    }
    unsafe {
        let mut name = crate::system::wide("GULAG");
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        };
        let mut provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: display,
            flags: 1,
            ..zeroed()
        };
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: SUB,
            displayData: display,
            flags: 1,
            providerKey: &mut provider.providerKey,
            weight: 0xf000,
            ..zeroed()
        };
        let code = FwpmProviderAdd0(h, &provider, null_mut());
        if code != 0 {
            return code;
        }
        FwpmSubLayerAdd0(h, &sub, null_mut())
    }
}
fn owned(f: &FWPM_FILTER0) -> bool {
    equal(f.subLayerKey, SUB)
        && unsafe { f.providerKey.as_ref().is_some_and(|k| equal(*k, PROVIDER)) }
}
fn valid(f: &FWPM_FILTER0, dynamic: bool) -> bool {
    owned(f)
        && f.numFilterConditions <= 32
        && (f.numFilterConditions == 0 || !f.filterCondition.is_null())
        && if dynamic {
            (f.flags == 0 && f.action.r#type == FWP_ACTION_PERMIT && f.numFilterConditions > 0)
                || native::dns_filter(f)
        } else {
            matches!(f.flags, 1 | 2)
                && (f.action.r#type == FWP_ACTION_BLOCK
                    || f.action.r#type == FWP_ACTION_PERMIT && f.numFilterConditions > 0)
        }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_add(h: HANDLE, filter: *const FWPM_FILTER0, dynamic: i32) -> u32 {
    if !writable(h) {
        return DENIED;
    }
    unsafe {
        let Some(f) = filter.as_ref() else {
            return INVALID;
        };
        if !matches!(dynamic, 0 | 1) || !valid(f, dynamic == 1) {
            return INVALID;
        }
        let mut id = 0;
        FwpmFilterAdd0(h, f, null_mut(), &mut id)
    }
}
fn same(a: &FWPM_FILTER_CONDITION0, b: &FWPM_FILTER_CONDITION0) -> bool {
    if !equal(a.fieldKey, b.fieldKey)
        || a.matchType != b.matchType
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return false;
    }
    unsafe {
        let (x, y) = (a.conditionValue.Anonymous, b.conditionValue.Anonymous);
        match a.conditionValue.r#type {
            FWP_UINT8 => x.uint8 == y.uint8,
            FWP_UINT16 => x.uint16 == y.uint16,
            FWP_UINT32 => x.uint32 == y.uint32,
            FWP_UINT64 => x
                .uint64
                .as_ref()
                .zip(y.uint64.as_ref())
                .is_some_and(|(l, r)| l == r),
            FWP_BYTE_BLOB_TYPE | FWP_SECURITY_DESCRIPTOR_TYPE => {
                let Some((l, r)) = x.byteBlob.as_ref().zip(y.byteBlob.as_ref()) else {
                    return false;
                };
                l.size == r.size
                    && (1..=65536).contains(&l.size)
                    && !l.data.is_null()
                    && !r.data.is_null()
                    && slice::from_raw_parts(l.data, l.size as usize)
                        == slice::from_raw_parts(r.data, r.size as usize)
            }
            _ => false,
        }
    }
}
fn compare(actual: &FWPM_FILTER0, expected: &FWPM_FILTER0) -> u32 {
    if !owned(actual)
        || !owned(expected)
        || !equal(actual.filterKey, expected.filterKey)
        || !equal(actual.layerKey, expected.layerKey)
        || actual.flags & 0x23 != expected.flags
        || actual.action.r#type != expected.action.r#type
    {
        return MISMATCH;
    }
    let n = actual.numFilterConditions as usize;
    if n > 32 || actual.numFilterConditions != expected.numFilterConditions {
        return INVALID;
    }
    if n == 0 {
        return 0;
    }
    if actual.filterCondition.is_null() || expected.filterCondition.is_null() {
        return INVALID;
    }
    let mut used = 0u32;
    let (left, right) = unsafe {
        (
            slice::from_raw_parts(actual.filterCondition, n),
            slice::from_raw_parts(expected.filterCondition, n),
        )
    };
    for a in left {
        let Some(i) = right
            .iter()
            .enumerate()
            .position(|(i, b)| used & (1 << i) == 0 && same(a, b))
        else {
            return MISMATCH;
        };
        used |= 1 << i;
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn wfp_compare(actual: *const FWPM_FILTER0, expected: *const FWPM_FILTER0) -> u32 {
    unsafe {
        match actual.as_ref().zip(expected.as_ref()) {
            Some((a, b)) => compare(a, b),
            None => INVALID,
        }
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_verify(h: HANDLE, expected: *const FWPM_FILTER0, id: *mut u64) -> u32 {
    if h.is_null() || expected.is_null() || id.is_null() {
        return INVALID;
    }
    unsafe {
        let mut f = Owned(null_mut());
        let code = FwpmFilterGetByKey0(h, &(*expected).filterKey, &mut f.0);
        if code != 0 {
            return code;
        }
        let Some(actual) = f.0.as_ref() else {
            return INVALID;
        };
        let result = compare(actual, &*expected);
        if result == 0 {
            *id = actual.filterId
        }
        result
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_remove(h: HANDLE, key: *const GUID, dynamic: i32) -> u32 {
    if !writable(h) {
        return DENIED;
    }
    if key.is_null() || !matches!(dynamic, 0 | 1) {
        return INVALID;
    }
    unsafe {
        let mut f = Owned(null_mut());
        let code = FwpmFilterGetByKey0(h, key, &mut f.0);
        if code == FILTER_MISSING && dynamic == 0 {
            return 0;
        }
        if code != 0 {
            return code;
        }
        let Some(actual) = f.0.as_ref() else {
            return INVALID;
        };
        if !owned(actual)
            || !equal(actual.filterKey, *key)
            || !matches!((dynamic, actual.flags & 3), (0, 1 | 2) | (1, 0))
        {
            return DENIED;
        }
        FwpmFilterDeleteByKey0(h, key)
    }
}
#[unsafe(no_mangle)]
extern "C" fn wfp_remove_base(h: HANDLE, keys: *const GUID, n: i32) -> u32 {
    if !writable(h) {
        return DENIED;
    }
    if keys.is_null() || !(1..=1024).contains(&n) {
        return INVALID;
    }
    let mut exists = 0;
    let code = wfp_exists(h, &mut exists);
    if code != 0 || exists == 0 {
        return code;
    }
    unsafe {
        for key in slice::from_raw_parts(keys, n as usize) {
            let code = wfp_remove(h, key, 0);
            if code != 0 {
                return code;
            }
        }
        let code = FwpmSubLayerDeleteByKey0(h, &SUB);
        if code != 0 {
            return code;
        }
        FwpmProviderDeleteByKey0(h, &PROVIDER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commit_or_abort() {
        for (begin, work, commit, expected, trace) in [
            (0, 0, 0, 0, vec![0, 1]),
            (5, 0, 0, 5, vec![0]),
            (0, 13, 0, 13, vec![0, 2]),
            (0, 0, 87, 87, vec![0, 1, 2]),
        ] {
            let mut steps = vec![];
            let status = transaction(
                |op| {
                    steps.push(op);
                    [begin, commit, 0][op as usize]
                },
                || {
                    assert_eq!(begin, 0);
                    work
                },
            );
            assert_eq!(steps, trace);
            assert_eq!(status, expected);
        }
    }
    #[test]
    fn condition_multiset() {
        let mut provider = PROVIDER;
        let mut f: FWPM_FILTER0 = unsafe { zeroed() };
        f.providerKey = &mut provider;
        f.subLayerKey = SUB;
        f.action.r#type = FWP_ACTION_PERMIT;
        assert!(!valid(&f, true));
        let mut port: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        port.conditionValue.r#type = FWP_UINT16;
        port.conditionValue.Anonymous.uint16 = 10808;
        let mut proto = port;
        proto.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        proto.conditionValue.r#type = FWP_UINT8;
        proto.conditionValue.Anonymous.uint8 = 6;
        let mut a = [port, proto];
        let mut b = [proto, port];
        f.numFilterConditions = 2;
        f.filterCondition = a.as_mut_ptr();
        let mut g = f;
        g.filterCondition = b.as_mut_ptr();
        assert!(valid(&f, true));
        assert!(!valid(&f, false));
        assert_eq!(compare(&f, &g), 0);
        b[0] = port;
        assert_ne!(compare(&f, &g), 0);
        b[0] = proto;
        b[1].conditionValue.Anonymous.uint16 = 80;
        g.filterCondition = b.as_mut_ptr();
        assert_ne!(compare(&f, &g), 0);
        g.numFilterConditions = 33;
        assert!(!valid(&g, true));
    }
    #[test]
    fn no_writes_outside_transaction() {
        let fake = std::ptr::dangling_mut();
        assert_eq!(wfp_remove_base(fake, &SUB, 1), DENIED);
        assert_eq!(wfp_add(fake, null(), 1), DENIED);
        assert_eq!(wfp_create_base(fake), DENIED);
        assert_eq!(wfp_remove(fake, &SUB, 0), DENIED);
    }
}

fn update(old: &[GUID], next: &[FWPM_FILTER0], mut op: impl FnMut(u8, usize) -> u32) -> u32 {
    for (i, key) in old.iter().enumerate() {
        if !next.iter().any(|f| equal(*key, f.filterKey)) {
            let code = op(0, i);
            if code != 0 {
                return code;
            }
        }
    }
    for (i, f) in next.iter().enumerate() {
        if !old.iter().any(|key| equal(*key, f.filterKey)) {
            let code = op(1, i);
            if code != 0 {
                return code;
            }
        }
    }
    for i in 0..next.len() {
        let code = op(2, i);
        if code != 0 {
            return code;
        }
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn wfp_replace(
    h: HANDLE,
    old: *const GUID,
    n: i32,
    next: *const FWPM_FILTER0,
    m: i32,
) -> u32 {
    if !(0..=1024).contains(&n)
        || !(0..=1024).contains(&m)
        || (n > 0 && old.is_null())
        || (m > 0 && next.is_null())
    {
        return INVALID;
    }
    let old = if n == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(old, n as usize) }
    };
    let next = if m == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(next, m as usize) }
    };
    for (i, f) in next.iter().enumerate() {
        if !valid(f, true)
            || next[..i]
                .iter()
                .any(|prev| equal(prev.filterKey, f.filterKey))
        {
            return INVALID;
        }
    }
    let apply = || {
        update(old, next, |op, i| match op {
            0 => wfp_remove(h, &old[i], 1),
            1 => wfp_add(h, &next[i], 1),
            _ => wfp_verify(h, &next[i], &mut 0u64),
        })
    };
    if old.len() == next.len() && old.iter().zip(next).all(|(k, f)| equal(*k, f.filterKey)) {
        apply()
    } else {
        transact(h, apply)
    }
}
#[test]
fn dynamic_changes() {
    let old = [GUID::from_u128(1), GUID::from_u128(2)];
    let next = [2, 3].map(|i| FWPM_FILTER0 {
        filterKey: GUID::from_u128(i),
        ..unsafe { zeroed() }
    });
    let mut trace = vec![];
    assert_eq!(
        update(&old, &next, |op, i| {
            trace.push((op, i));
            0
        }),
        0
    );
    assert_eq!(trace, [(0, 0), (1, 1), (2, 0), (2, 1)]);
    assert_eq!(
        update(&old, &next, |op, _| if op == 0 { 5 } else { panic!() }),
        5
    );
    assert_eq!(
        update(&old, &[], |op, _| {
            assert_eq!(op, 0);
            0
        }),
        0
    );
}

pub(crate) fn restore(keys: &[GUID]) -> u32 {
    if keys.is_empty() || keys.len() > 1024 {
        return INVALID;
    }
    let mut h = null_mut();
    let code = wfp_open(&GUID::from_u128(0), 0, &mut h);
    if code != 0 {
        return code;
    }
    let mut result = transact(h, || wfp_remove_base(h, keys.as_ptr(), keys.len() as i32));
    if result == 0 {
        let mut present = 0;
        result = wfp_exists(h, &mut present);
        if present != 0 {
            result = MISMATCH
        }
    }
    wfp_close(h);
    result
}

mod native;
pub(crate) use native::dns_filter;
pub(crate) use native::{Permit, Session, sid_string};
