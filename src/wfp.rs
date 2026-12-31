use serde::Serialize;
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*},
    core::GUID,
};

const PROVIDER: GUID = GUID::from_u128(0x15d50ce2_d903_4d34_a53b_e118d7e63fb1);
const SUB: GUID = GUID::from_u128(0x8e5f87b5_1f12_4049_9916_1c9a7c40d6e0);
fn equal(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
#[derive(Default, Serialize, Debug)]
pub struct Audit {
    pub dns_blocks: u32,
    pub boot: u32,
    pub persistent: u32,
    pub proxy: u32,
    pub tunnel: u32,
    pub unexpected: u32,
    pub missing: u32,
}
struct Reader(HANDLE, HANDLE);
impl Drop for Reader {
    fn drop(&mut self) {
        unsafe {
            if !self.1.is_null() {
                FwpmFilterDestroyEnumHandle0(self.0, self.1);
            }
            if !self.0.is_null() {
                FwpmEngineClose0(self.0);
            }
        }
    }
}
unsafe fn classify(
    f: &FWPM_FILTER0,
    a: &mut Audit,
    plan: &mut std::collections::BTreeMap<u128, crate::rules::Rule>,
) {
    unsafe {
        let provider = f.providerKey.as_ref().is_some_and(|k| equal(*k, PROVIDER));
        let sub = equal(f.subLayerKey, SUB);
        if !provider && !sub {
            return;
        }
        let ale = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];
        if !provider
            || !sub
            || !ale.iter().any(|k| equal(f.layerKey, *k))
            || f.filterCondition.is_null()
            || f.numFilterConditions > 12
            || f.flags & 32 != 0
        {
            a.unexpected += 1;
            return;
        }
        let fields = std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize);
        if engine::dns_filter(f) {
            a.dns_blocks += 1;
            return;
        }
        let has = |id| fields.iter().any(|c| equal(c.fieldKey, id));
        let app = has(FWPM_CONDITION_ALE_APP_ID);
        if f.action.r#type == FWP_ACTION_BLOCK
            && fields.len() == 1
            && (app || has(GUID::from_u128(0x81bc78fb_f28d_4886_a604_6acc261f261b)))
        {
            let k = f.filterKey;
            let id = (k.data1 as u128) << 96
                | (k.data2 as u128) << 80
                | (k.data3 as u128) << 64
                | u64::from_be_bytes(k.data4) as u128;
            let Some(r) = plan.remove(&id) else {
                a.unexpected += 1;
                return;
            };
            if !equal(f.layerKey, ale[2 * r.receive as usize + r.v6 as usize])
                || (r.app > 0) != app
                || r.boot != (f.flags & 3 == 2)
                || fields[0].matchType != if r.tail { 11 } else { 0 }
            {
                a.unexpected += 1;
                return;
            }
            match f.flags & 3 {
                1 => a.persistent += 1,
                2 => a.boot += 1,
                _ => a.unexpected += 1,
            }
            return;
        }
        if f.action.r#type == FWP_ACTION_PERMIT && app && f.flags & 3 == 0 {
            let value = |id, ty, num, op| {
                fields.iter().any(|c| {
                    equal(c.fieldKey, id)
                        && c.matchType == op
                        && c.conditionValue.r#type == ty
                        && match ty {
                            FWP_UINT8 => c.conditionValue.Anonymous.uint8 as u32 == num,
                            FWP_UINT16 => c.conditionValue.Anonymous.uint16 as u32 == num,
                            FWP_UINT32 => c.conditionValue.Anonymous.uint32 == num,
                            _ => false,
                        }
                })
            };
            if equal(f.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                && fields.len() == 6
                && has(FWPM_CONDITION_ALE_USER_ID)
                && value(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, 0x7f000001, 0)
                && value(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 10808, 0)
                && value(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, 6, 0)
                && value(FWPM_CONDITION_FLAGS, FWP_UINT32, 1, 6)
            {
                a.proxy += 1;
                return;
            }
            let connect = ale[..2].iter().any(|k| equal(f.layerKey, *k));
            if fields.len() == if connect { 3 } else { 2 }
                && has(FWPM_CONDITION_IP_LOCAL_INTERFACE)
                && (!connect || has(FWPM_CONDITION_IP_NEXTHOP_INTERFACE))
            {
                a.tunnel += 1;
                return;
            }
        }
        a.unexpected += 1;
    }
}
pub fn audit() -> Result<Audit, u32> {
    unsafe {
        let mut reader = Reader(null_mut(), null_mut());
        let err = FwpmEngineOpen0(null(), 10, null(), null(), &mut reader.0);
        if err != 0 {
            return Err(err);
        }
        let err = FwpmFilterCreateEnumHandle0(reader.0, null(), &mut reader.1);
        if err != 0 {
            return Err(err);
        }
        let mut a = Audit::default();
        let mut plan = crate::rules::base().ok_or(13u32)?;
        loop {
            let mut data = null_mut();
            let mut count = 0;
            let err = FwpmFilterEnum0(reader.0, reader.1, 256, &mut data, &mut count);
            if err != 0 {
                return Err(err);
            }
            for i in 0..count {
                classify(&**data.add(i as usize), &mut a, &mut plan)
            }
            if !data.is_null() {
                FwpmFreeMemory0((&mut data as *mut *mut *mut FWPM_FILTER0).cast());
            }
            if count == 0 {
                break;
            }
        }
        a.missing = plan.len() as u32;
        Ok(a)
    }
}

pub(crate) mod engine;

pub fn verify_installed() -> Result<usize, u32> {
    engine::Session::open(false)?.verify().map(|ids| ids.len())
}
