//! Scoped ALE plans. All pointees stay allocated until verification/commit.
mod events;
use super::*;
use crate::{
    rules,
    system::{FAMILY, wide},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{Authorization::*, FreeSid, Isolation::DeriveAppContainerSidFromAppContainerName},
};
type Result<T> = std::result::Result<T, u32>;
fn ok(code: u32) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(code) }
}
fn app_id(path: &str) -> Result<Vec<u8>> {
    unsafe {
        let mut b = Owned(null_mut());
        ok(FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut b.0))?;
        let blob = b.0.as_ref().ok_or(INVALID)?;
        if blob.data.is_null() || !(8..=65536).contains(&blob.size) || blob.size % 2 != 0 {
            return Err(INVALID);
        }
        let raw = slice::from_raw_parts(blob.data, blob.size as usize);
        let words = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect::<Vec<_>>();
        if words.last() != Some(&0) || words[..words.len() - 1].contains(&0) {
            return Err(INVALID);
        }
        let name = String::from_utf16(&words[..words.len() - 1])
            .map_err(|_| INVALID)?
            .to_lowercase();
        if !name.starts_with(r"\device\") {
            return Err(INVALID);
        }
        Ok(utf(&name))
    }
}
fn utf(s: &str) -> Vec<u8> {
    wide(s).into_iter().flat_map(u16::to_le_bytes).collect()
}
pub(crate) fn sid_string(sid: *mut std::ffi::c_void) -> Result<String> {
    unsafe {
        let mut p = null_mut();
        if ConvertSidToStringSidW(sid, &mut p) == 0 {
            return Err(INVALID);
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1
        }
        let s = String::from_utf16_lossy(slice::from_raw_parts(p, n));
        LocalFree(p.cast());
        Ok(s)
    }
}
fn family() -> Result<String> {
    unsafe {
        let mut p = null_mut();
        if DeriveAppContainerSidFromAppContainerName(wide(FAMILY).as_ptr(), &mut p) != 0 {
            return Err(INVALID);
        }
        let r = sid_string(p);
        FreeSid(p);
        r
    }
}
fn descriptor(sid: &str) -> Result<Vec<u8>> {
    if !sid.starts_with("S-1-") || !sid[4..].bytes().all(|v| v == b'-' || v.is_ascii_digit()) {
        return Err(INVALID);
    }
    unsafe {
        let mut p = null_mut();
        let mut size = 0;
        let s = wide(&format!("O:SYG:SYD:(A;;0x1;;;{sid})"));
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), 1, &mut p, &mut size)
            == 0
        {
            return Err(INVALID);
        }
        let data = slice::from_raw_parts(p.cast::<u8>(), size as usize).to_vec();
        LocalFree(p);
        canonical_descriptor(data)
    }
}
// RawSecurityDescriptor.GetBinaryForm writes owner, group, then DACL.
// The fixed SDDL above has two 12-byte SYSTEM SIDs and no SACL.
fn canonical_descriptor(mut data: Vec<u8>) -> Result<Vec<u8>> {
    if data.len() < 52 || data[..4] != [1, 0, 4, 128] || data[12..16] != [0; 4] {
        return Err(INVALID);
    }
    let offset = |n: usize| u32::from_le_bytes(data[n..n + 4].try_into().unwrap()) as usize;
    let (owner, group, acl) = (offset(4), offset(8), offset(16));
    if (owner, group, acl) == (20, 32, 44) {
        return Ok(data);
    }
    if (owner, group, acl) != (data.len() - 24, data.len() - 12, 20)
        || usize::from(u16::from_le_bytes([data[22], data[23]])) + 20 != owner
    {
        return Err(INVALID);
    }
    data[20..].rotate_right(24);
    for (pos, value) in [(4, 20u32), (8, 32), (16, 44)] {
        data[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    Ok(data)
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Permit {
    Tunnel(u64, u32, u8),
    Proxy(String),
}
struct Plan {
    label: Option<String>,
    provider: Box<GUID>,
    weight: Box<u64>,
    luid: Box<u64>,
    bytes: Vec<Vec<u8>>,
    blobs: Vec<FWP_BYTE_BLOB>,
    fields: Vec<FWPM_FILTER_CONDITION0>,
    name: Vec<u16>,
    filter: FWPM_FILTER0,
}
impl Plan {
    fn new(key: u128, layer: usize, flags: u32) -> Self {
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.filterKey = GUID::from_u128(key);
        filter.flags = flags;
        filter.layerKey = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ][layer];
        filter.subLayerKey = SUB;
        filter.action.r#type = if flags == 0 {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        Self {
            label: None,
            provider: Box::new(PROVIDER),
            weight: Box::new(if flags == 0 { 1000 } else { 1 }),
            luid: Box::new(0),
            bytes: vec![],
            blobs: Vec::with_capacity(2),
            fields: vec![],
            name: wide("GULAG"),
            filter,
        }
    }
    fn field(&mut self, k: GUID, t: i32, m: i32, v: FWP_CONDITION_VALUE0_0) {
        let mut f: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        f.fieldKey = k;
        f.matchType = m;
        f.conditionValue.r#type = t;
        f.conditionValue.Anonymous = v;
        self.fields.push(f)
    }
    fn blob(&mut self, k: GUID, t: i32, m: i32, mut data: Vec<u8>) {
        assert!(self.blobs.len() < 2);
        self.blobs.push(FWP_BYTE_BLOB {
            size: data.len() as u32,
            data: data.as_mut_ptr(),
        });
        self.bytes.push(data);
        let p = self.blobs.last_mut().unwrap() as *mut _;
        self.field(k, t, m, FWP_CONDITION_VALUE0_0 { byteBlob: p });
    }
    fn raw(&mut self) -> FWPM_FILTER0 {
        self.filter.displayData.name = self.name.as_mut_ptr();
        self.filter.providerKey = &mut *self.provider;
        self.filter.weight.r#type = FWP_UINT64;
        self.filter.weight.Anonymous.uint64 = &mut *self.weight;
        self.filter.filterCondition = self.fields.as_mut_ptr();
        self.filter.numFilterConditions = self.fields.len() as u32;
        self.filter
    }
}
fn base() -> Result<Vec<Plan>> {
    let package =
        crate::system::registered_package().unwrap_or_else(|| crate::system::PACKAGE.into());
    base_for(&package)
}
fn base_for(package: &str) -> Result<Vec<Plan>> {
    let paths = rules::paths_for(package);
    let sd = descriptor(&family()?)?;
    let apps = paths
        .iter()
        .skip(1)
        .map(|p| app_id(p))
        .collect::<Result<Vec<_>>>()?;
    rules::base_for(package)
        .ok_or(INVALID)?
        .into_iter()
        .map(|(key, r)| {
            let mut p = Plan::new(
                key,
                r.v6 as usize + 2 * r.receive as usize,
                if r.boot { 2 } else { 1 },
            );
            if !r.boot {
                let app = if r.app == 0 {
                    "Claude MSIX"
                } else {
                    rules::FILES[r.app - 1].rsplit('\\').next().unwrap()
                };
                let layer = if r.receive { "Receive" } else { "Connect" };
                let ip = if r.v6 { 6 } else { 4 };
                p.label = Some(format!("{app} · {layer} IPv{ip}"));
            }
            if r.app == 0 {
                p.blob(
                    GUID::from_u128(0x81bc78fb_f28d_4886_a604_6acc261f261b),
                    14,
                    0,
                    sd.clone(),
                )
            } else if r.tail {
                p.blob(
                    FWPM_CONDITION_ALE_APP_ID,
                    12,
                    11,
                    utf(&format!(
                        r"__pzs8sxrjxfjjc\{}",
                        rules::FILES[r.app - 1].to_lowercase()
                    )),
                )
            } else {
                p.blob(FWPM_CONDITION_ALE_APP_ID, 12, 0, apps[r.app - 1].clone())
            }
            Ok(p)
        })
        .collect()
}
const DNS_PORTS: [u16; 4] = [53, 853, 5353, 5355];
fn dns_plans(luid: u64) -> Result<Vec<Plan>> {
    if luid == 0 {
        return Err(INVALID);
    }
    let mut plans = vec![];
    for layer in 0..2 {
        for port in DNS_PORTS {
            for protocol in [6u8, 17] {
                let key = rules::key(&format!("GULAG DNS guard {luid}/{layer}/{protocol}/{port}"))
                    .ok_or(INVALID)?;
                let mut p = Plan::new(key, layer, 0);
                p.name = wide("GULAG DNS outside TUN");
                p.filter.action.r#type = FWP_ACTION_BLOCK;
                *p.luid = luid;
                let ptr = &mut *p.luid as *mut u64;
                p.field(
                    FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                    FWP_UINT64,
                    FWP_MATCH_NOT_EQUAL,
                    FWP_CONDITION_VALUE0_0 { uint64: ptr },
                );
                p.field(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0_0 { uint8: protocol },
                );
                p.field(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0_0 { uint16: port },
                );
                plans.push(p);
            }
        }
    }
    Ok(plans)
}
pub(crate) fn dns_filter(f: &FWPM_FILTER0) -> bool {
    if !owned(f)
        || f.flags != 0
        || f.action.r#type != FWP_ACTION_BLOCK
        || f.numFilterConditions != 3
        || f.filterCondition.is_null()
        || !(equal(f.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4)
            || equal(f.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V6))
    {
        return false;
    }
    unsafe {
        let fields = slice::from_raw_parts(f.filterCondition, 3);
        fields.iter().any(|c| {
            equal(c.fieldKey, FWPM_CONDITION_IP_NEXTHOP_INTERFACE)
                && c.matchType == FWP_MATCH_NOT_EQUAL
                && c.conditionValue.r#type == FWP_UINT64
                && c.conditionValue
                    .Anonymous
                    .uint64
                    .as_ref()
                    .is_some_and(|v| *v != 0)
        }) && fields.iter().any(|c| {
            equal(c.fieldKey, FWPM_CONDITION_IP_PROTOCOL)
                && c.matchType == FWP_MATCH_EQUAL
                && c.conditionValue.r#type == FWP_UINT8
                && matches!(c.conditionValue.Anonymous.uint8, 6 | 17)
        }) && fields.iter().any(|c| {
            equal(c.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT)
                && c.matchType == FWP_MATCH_EQUAL
                && c.conditionValue.r#type == FWP_UINT16
                && DNS_PORTS.contains(&c.conditionValue.Anonymous.uint16)
        })
    }
}
fn dynamic(mode: &Permit, package: &str) -> Result<Vec<Plan>> {
    let path = &rules::paths_for(package)[1];
    let app = app_id(path)?;
    let mut plans = vec![];
    match mode {
        Permit::Proxy(sid) => {
            let key = rules::key(&format!(
                "Dynamic Connect4 Proxy||127.0.0.1|10808|{path}|proxy-user:{sid}"
            ))
            .ok_or(INVALID)?;
            let mut p = Plan::new(key, 0, 0);
            p.blob(FWPM_CONDITION_ALE_APP_ID, 12, 0, app);
            p.blob(FWPM_CONDITION_ALE_USER_ID, 14, 0, descriptor(sid)?);
            p.field(
                FWPM_CONDITION_FLAGS,
                FWP_UINT32,
                6,
                FWP_CONDITION_VALUE0_0 { uint32: 1 },
            );
            p.field(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                0,
                FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
            );
            p.field(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                0,
                FWP_CONDITION_VALUE0_0 { uint8: 6 },
            );
            p.field(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                0,
                FWP_CONDITION_VALUE0_0 { uint16: 10808 },
            );
            plans.push(p)
        }
        Permit::Tunnel(luid, index, mask) => {
            if *luid == 0 || *index == 0 || !(1..=3).contains(mask) {
                return Err(INVALID);
            }
            for layer in 0..4 {
                if mask & (1 << (layer % 2)) == 0 {
                    continue;
                }
                let role = if layer < 2 { "Connect" } else { "Receive" };
                let version = if layer % 2 == 0 { 4 } else { 6 };
                let key = rules::key(&format!(
                    "Dynamic {role}{version} Tunnel|{luid}/{index}||0|{path}"
                ))
                .ok_or(INVALID)?;
                let mut p = Plan::new(key, layer, 0);
                p.blob(FWPM_CONDITION_ALE_APP_ID, 12, 0, app.clone());
                *p.luid = *luid;
                let ptr = &mut *p.luid as *mut u64;
                p.field(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_UINT64,
                    0,
                    FWP_CONDITION_VALUE0_0 { uint64: ptr },
                );
                if layer < 2 {
                    p.field(
                        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                        FWP_UINT64,
                        0,
                        FWP_CONDITION_VALUE0_0 { uint64: ptr },
                    )
                }
                plans.push(p)
            }
        }
    }
    Ok(plans)
}
pub(crate) struct Session {
    h: HANDLE,
    keys: Vec<GUID>,
    dynamic: bool,
}
// The engine handle has no thread affinity. All use, including close, is serialized by LIVE.
unsafe impl Send for Session {}
impl Drop for Session {
    fn drop(&mut self) {
        wfp_close(self.h);
    }
}
impl Session {
    pub(crate) fn preview() -> Result<(usize, usize)> {
        let mut plans = base()?;
        if plans.iter_mut().any(|plan| !valid(&plan.raw(), false)) {
            return Err(INVALID);
        }
        let boot = plans
            .iter()
            .filter(|plan| plan.filter.flags == FWPM_FILTER_FLAG_BOOTTIME)
            .count();
        let counts = (boot, plans.len() - boot);
        if counts != (76, 76) {
            return Err(MISMATCH);
        }
        Ok(counts)
    }
    pub(crate) fn open(dynamic: bool) -> Result<Self> {
        let mut h = null_mut();
        ok(wfp_open(&GUID::from_u128(0), dynamic.into(), &mut h))?;
        Ok(Self {
            h,
            keys: vec![],
            dynamic,
        })
    }
    pub(crate) fn verify(&self) -> Result<std::collections::HashMap<u64, String>> {
        let package = crate::system::registered_package().ok_or(INVALID)?;
        self.verify_for(&package)
    }
    pub(crate) fn verify_for(
        &self,
        package: &str,
    ) -> Result<std::collections::HashMap<u64, String>> {
        let mut exists = 0;
        ok(wfp_exists(self.h, &mut exists))?;
        if exists != 1 {
            return Err(MISMATCH);
        }
        let mut plans = base_for(package)?;
        if plans.len() != 152 {
            return Err(MISMATCH);
        }
        let mut ids = std::collections::HashMap::new();
        for plan in &mut plans {
            let mut id = 0;
            ok(wfp_verify(self.h, &plan.raw(), &mut id))?;
            if let Some(label) = plan.label.take() {
                ids.insert(id, label);
            }
        }
        if ids.len() != 76 {
            return Err(MISMATCH);
        }
        Ok(ids)
    }
    pub(crate) fn verify_dns(&self, luid: u64) -> Result<()> {
        for mut plan in dns_plans(luid)? {
            ok(wfp_verify(self.h, &plan.raw(), &mut 0))?;
        }
        Ok(())
    }
    pub(crate) fn replace(
        &mut self,
        permit: &Permit,
        dns: Option<u64>,
        package: &str,
    ) -> Result<usize> {
        if !self.dynamic {
            return Err(INVALID);
        }
        let mut plans = dynamic(permit, package)?;
        let count = plans.len();
        if let Some(luid) = dns {
            if !matches!(permit,Permit::Tunnel(id,_,_) if *id==luid) {
                return Err(INVALID);
            }
            plans.extend(dns_plans(luid)?);
        }
        let filters = plans.iter_mut().map(Plan::raw).collect::<Vec<_>>();
        ok(wfp_replace(
            self.h,
            self.keys.as_ptr(),
            self.keys.len() as i32,
            filters.as_ptr(),
            filters.len() as i32,
        ))?;
        self.keys = filters.iter().map(|v| v.filterKey).collect();
        Ok(count)
    }
}
#[test]
fn dns_guard_scope() {
    assert!(dns_plans(0).is_err());
    let mut plans = dns_plans(123).unwrap();
    assert_eq!(plans.len(), 16);
    for plan in &mut plans {
        let f = plan.raw();
        assert!(valid(&f, true) && dns_filter(&f));
        assert!(!valid(&f, false));
        plan.fields[0].matchType = FWP_MATCH_EQUAL;
        assert!(!valid(&plan.raw(), true));
        plan.fields[0].matchType = FWP_MATCH_NOT_EQUAL;
        plan.fields[2].conditionValue.Anonymous.uint16 = 443;
        assert!(!valid(&plan.raw(), true));
    }
}
#[test]
fn legacy_descriptor_layout() {
    for id in [family().unwrap(), "S-1-5-21-1-2-3-1000".into()] {
        let b = descriptor(&id).unwrap();
        assert_eq!(
            &b[..20],
            &[
                1, 0, 4, 128, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0
            ]
        );
        assert_eq!(&b[20..32], &b[32..44]);
        assert_eq!(
            b.len(),
            44 + usize::from(u16::from_le_bytes([b[46], b[47]]))
        );
        assert_eq!(canonical_descriptor(b.clone()).unwrap(), b);
    }
    assert!(canonical_descriptor(vec![0; 100]).is_err());
}
#[test]
fn scoped_filter_integrity() {
    let mut plans = base().unwrap();
    assert_eq!(plans.len(), 152);
    for p in &mut plans {
        let expected = p.raw();
        assert_eq!(compare(&expected, &expected), 0);
        let mut actual = expected;
        actual.providerKey = null_mut();
        assert_ne!(compare(&actual, &expected), 0);
        actual = expected;
        actual.flags |= FWPM_FILTER_FLAG_DISABLED;
        assert_ne!(compare(&actual, &expected), 0);
        actual = expected;
        actual.action.r#type = FWP_ACTION_PERMIT;
        assert_ne!(compare(&actual, &expected), 0);
        actual = expected;
        actual.numFilterConditions = 0;
        assert_ne!(compare(&actual, &expected), 0);
        actual = expected;
        let mut field = unsafe { *expected.filterCondition };
        field.fieldKey = GUID::from_u128(0);
        actual.filterCondition = &mut field;
        assert_ne!(compare(&actual, &expected), 0);
    }
}
#[test]
fn offline_plans() {
    assert_eq!(Session::preview(), Ok((76, 76)));
    let mut plans = base().unwrap();
    assert_eq!(plans.len(), 152);
    assert_eq!(plans.iter().filter(|p| p.label.is_some()).count(), 76);
    for p in &mut plans {
        assert!(valid(&p.raw(), false))
    }
    for mask in [1, 2, 3] {
        let mut v = dynamic(
            &Permit::Tunnel(123, 1, mask),
            &crate::system::registered_package().unwrap(),
        )
        .unwrap();
        assert_eq!(v.len(), if mask == 3 { 4 } else { 2 });
        for p in &mut v {
            assert!(valid(&p.raw(), true))
        }
    }
    let mut p = dynamic(
        &Permit::Proxy("S-1-5-21-1-2-3-1000".into()),
        &crate::system::registered_package().unwrap(),
    )
    .unwrap();
    assert_eq!(p[0].raw().numFilterConditions, 6);
}

impl Session {
    pub(crate) fn absent(&self) -> Result<bool> {
        let mut exists = 0;
        ok(wfp_exists(self.h, &mut exists))?;
        Ok(exists == 0)
    }
    pub(crate) fn migrate(&self, old: &str, new: &str) -> Result<()> {
        if self.dynamic {
            return Err(INVALID);
        }
        let previous = rules::base_for(old).ok_or(INVALID)?;
        let mut plans = base_for(new)?;
        if plans.len() != 152 || previous.len() != 152 {
            return Err(MISMATCH);
        }
        let mut old_keys = previous
            .keys()
            .map(|k| GUID::from_u128(*k))
            .collect::<Vec<_>>();
        let filters = plans.iter_mut().map(Plan::raw).collect::<Vec<_>>();
        // Validate common filters before replacing only the version-specific keys.
        ok(transact(self.h, || {
            for f in &filters {
                if old_keys.iter().any(|key| equal(*key, f.filterKey)) {
                    let code = wfp_verify(self.h, f, &mut 0);
                    if code != 0 {
                        return code;
                    }
                }
            }
            for f in &filters {
                if !old_keys.iter().any(|key| equal(*key, f.filterKey)) {
                    let mut current = Owned(null_mut());
                    let code = unsafe { FwpmFilterGetByKey0(self.h, &f.filterKey, &mut current.0) };
                    if code == 0 {
                        let code = wfp_verify(self.h, f, &mut 0);
                        if code != 0 {
                            return code;
                        }
                        continue;
                    }
                    if code != FILTER_MISSING {
                        return code;
                    }
                    let code = wfp_add(self.h, f, 0);
                    if code != 0 {
                        return code;
                    }
                }
            }
            old_keys.retain(|k| !filters.iter().any(|f| equal(*k, f.filterKey)));
            for k in &old_keys {
                let code = wfp_remove(self.h, k, 0);
                if code != 0 {
                    return code;
                }
            }
            for f in &filters {
                let code = wfp_verify(self.h, f, &mut 0);
                if code != 0 {
                    return code;
                }
            }
            0
        }))
    }
    pub(crate) fn install(&self, ready: impl Fn() -> bool) -> Result<()> {
        if self.dynamic {
            return Err(INVALID);
        }
        let mut plans = base()?;
        if plans.len() != 152 {
            return Err(MISMATCH);
        }
        ok(transact(self.h, || {
            let mut exists = 0;
            let code = wfp_exists(self.h, &mut exists);
            if code != 0 {
                return code;
            }
            if exists != 0 {
                return DENIED;
            }
            let code = wfp_create_base(self.h);
            if code != 0 {
                return code;
            }
            for plan in &mut plans {
                let f = plan.raw();
                let code = wfp_add(self.h, &f, 0);
                if code != 0 {
                    return code;
                }
                let code = wfp_verify(self.h, &f, &mut 0);
                if code != 0 {
                    return code;
                }
            }
            if ready() { 0 } else { DENIED }
        }))
    }
}
