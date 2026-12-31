// Scalar ABI only. No strings, ownership or allocations cross the runtime boundary.
// Each call rejects malformed input. Flags are Win32 BOOL (32-bit) from P/Invoke.
use crate::policy::{Status, fresh};
#[unsafe(no_mangle)]
pub extern "C" fn route_ready(
    route: i32,
    problem: i32,
    locked: i32,
    drill: i32,
    update: i32,
    fault: i32,
    verified: i32,
    tunnel: i32,
    pid: i32,
    permits: i32,
) -> i32 {
    if verified <= 0
        || pid < 0
        || permits < 0
        || [problem, locked, drill, update, fault]
            .iter()
            .any(|&v| v != 0)
        || !matches!(tunnel, 0 | 1)
    {
        return 0;
    }
    let s = Status {
        route: match route {
            1 => "tun",
            2 => "proxy",
            _ => return 0,
        }
        .into(),
        verified_vpn_sockets: verified as u32,
        tunnel: tunnel == 1,
        proxy_pid: pid as u32,
        permit_count: permits as u32,
        ..Default::default()
    };
    s.ready().into()
}
#[unsafe(no_mangle)]
pub extern "C" fn allow_launch(
    connected: i32,
    claude: i32,
    protected: i32,
    time: i64,
    after: i64,
    now: i64,
    ready: i32,
    count: i32,
) -> i32 {
    (connected == 1
        && claude == 1
        && protected == 1
        && ready == 1
        && time > 0
        && time > after
        && now >= time
        && fresh(time as u64, now as u64, 8)
        && count == 76)
        .into()
}
#[unsafe(no_mangle)]
pub extern "C" fn expired(
    reverting: i32,
    trial: i32,
    linked: i32,
    start: i64,
    deadline: i64,
    now: i64,
    elapsed: i64,
) -> i32 {
    (reverting != 0
        || trial != 0
            && (linked != 1
                || start <= 0
                || deadline > 3155378975999999999
                || now < start
                || now >= deadline
                || deadline.checked_sub(start) != Some(1_800_000_000)
                || !(0..180000).contains(&elapsed)))
    .into()
}
#[unsafe(no_mangle)]
pub extern "C" fn dns_safe(tunnel: i32, other: i32, unsupported: i32) -> i32 {
    (tunnel == 1 && other == 0 && unsupported == 0).into()
}
#[unsafe(no_mangle)]
pub extern "C" fn confirm(present: i32, same: i32, open: i32, blocked: i32) -> i32 {
    (present == 1 && same == 1 && (open == 1 || blocked == 1)).into()
}
#[unsafe(no_mangle)]
pub extern "C" fn proxy_allowed(
    verified: i32,
    selected: i32,
    sid: i32,
    approved: i32,
    physical: i32,
    tunnel: i32,
    exact: i32,
) -> i32 {
    (verified == 1
        && selected == 1
        && sid == 1
        && approved == 1
        && physical == 1
        && tunnel == 0
        && exact == 1)
        .into()
}
#[unsafe(no_mangle)]
pub extern "C" fn tunnel_mask(
    pinned: i32,
    worker: i32,
    tree: i32,
    physical: i32,
    adapter: i32,
    transport: i32,
    v4: i32,
    v6: i32,
) -> i32 {
    if [pinned, worker, tree, physical, adapter, transport]
        .iter()
        .all(|v| *v == 1)
    {
        i32::from(v4 == 1) + 2 * i32::from(v6 == 1)
    } else {
        0
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn region_connected(
    selected: i32,
    worker: i32,
    adapter: i32,
    physical: i32,
    v4: i32,
    v6: i32,
    matched: i32,
) -> i32 {
    (selected == 1
        && worker == 1
        && adapter == 1
        && physical == 1
        && (v4 == 1 || v6 == 1)
        && matched == 1)
        .into()
}
// 19 scoped identities x 2 IP families x 2 lifetimes x 2 ALE directions.
// bits 0..3 = target, bit 4 = suffix, bit 5 = receive, bit 6 = persistent, bit 7 = v6.
#[unsafe(no_mangle)]
pub extern "C" fn rule_at(index: i32) -> i32 {
    if !(0..152).contains(&index) {
        return -1;
    }
    let item = index % 19;
    ((index / 19) << 5) | ((item + 1) / 2) | if item != 0 && item % 2 == 0 { 16 } else { 0 }
}
