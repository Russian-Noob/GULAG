use gulag_rust::{
    control::{self, Command},
    engine::*,
    policy::*,
    rules, system,
};
use std::collections::BTreeSet;
fn valid() -> (Evidence, Status, Gate) {
    let s = Status {
        service_pid: 12,
        scope: "claude".into(),
        block_count: 76,
        time: 1000,
        mode: "Protected".into(),
        verified_vpn_sockets: 1,
        permit_count: 1,
        route: "proxy".into(),
        proxy_pid: 25,
        automatic: true,
        ..Default::default()
    };
    let g = Gate {
        state: "Allowed".into(),
        time: 1000,
    };
    let e = Evidence {
        pid: 12,
        package: true,
        proxy_settings: true,
        listener: Some(25),
        ..Default::default()
    };
    (e, s, g)
}
#[test]
fn dns_guard_requires_matching_tunnel() {
    let (mut e, mut s, g) = valid();
    s.tunnel = true;
    s.route = "tun".into();
    s.proxy_pid = 0;
    s.permit_count = 2;
    e.tun = true;
    e.tunnel_dns = Some(27);
    assert!(e.check(&s, &g, 1001).is_err());
    s.dns_guard = Some(27);
    assert_eq!(e.check(&s, &g, 1001), Ok(Route::Tun));
    for changed in [None, Some(0), Some(28)] {
        e.tunnel_dns = changed;
        assert!(e.check(&s, &g, 1001).is_err());
    }
}
#[test]
fn auto_route_evidence_matrix() {
    for proxy in [false, true] {
        let (mut e, mut s, g) = valid();
        if !proxy {
            s.route = "tun".into();
            s.tunnel = true;
            s.proxy_pid = 0;
            s.permit_count = 2;
        }
        for mask in 0u32..1024 {
            let flag = |bit: u32| mask & (1u32 << bit) != 0;
            e.tun = flag(0);
            e.dns_safe = flag(1);
            e.proxy_settings = flag(2);
            e.listener = Some(if flag(3) { 25 } else { 99 });
            e.unknown = flag(4);
            e.outside = flag(5).into();
            e.via_proxy = flag(6).into();
            e.via_tun = flag(7).into();
            e.package = !flag(8);
            e.pid = if flag(9) { 13 } else { 12 };
            let expected = mask & 0x330 == 0
                && if proxy {
                    mask & 0x8d == 0x0c
                } else {
                    mask & 0x43 == 0x03
                };
            assert_eq!(
                e.check(&s, &g, 1001).is_ok(),
                expected,
                "proxy={proxy} mask={mask}"
            );
        }
    }
}
#[test]
fn proxy() {
    let (e, s, g) = valid();
    assert_eq!(e.check(&s, &g, 1001), Ok(Route::Proxy))
}
#[test]
fn failures() {
    let (e, s, g) = valid();
    for i in 0..23 {
        let (mut v, mut a) = (e.clone(), s.clone());
        match i {
            0 => v.unknown = true,
            1 => v.tun = true,
            2 => v.listener = None,
            3 => v.listener = Some(24),
            4 => v.package = false,
            5 => v.via_tun = 1,
            6 => v.pid += 1,
            7 => v.outside = 1,
            8 => v.proxy_settings = false,
            9 => a.locked = true,
            10 => a.tunnel = true,
            11 => a.update_pending = true,
            12 => a.drill = true,
            13 => a.permit_count = 2,
            14 => a.fault = Some("IO".into()),
            15 => a.route_issue = Some("AUTO_PENDING".into()),
            16 => a.mode = "Removed".into(),
            17 => a.scope = "machine".into(),
            18 => a.block_count = 75,
            19 => a.verified_vpn_sockets = 0,
            20 => a.route = "other".into(),
            21 => a.time = 1002,
            _ => a.proxy_pid = 0,
        }
        assert!(v.check(&a, &g, 1001).is_err(), "condition {i}")
    }
}
#[test]
fn tun() {
    let (mut e, mut s, g) = valid();
    e.tun = true;
    s.route = "tun".into();
    s.tunnel = true;
    s.proxy_pid = 0;
    s.permit_count = 2;
    assert!(e.check(&s, &g, 1001).is_err());
    e.dns_safe = true;
    assert_eq!(e.check(&s, &g, 1001), Ok(Route::Tun));
    e.via_proxy = 1;
    assert!(e.check(&s, &g, 1001).is_err())
}
#[test]
fn gate() {
    let (e, s, mut g) = valid();
    g.time = 1100;
    assert!(e.check(&s, &g, 1001).is_err());
    g.time = 1000;
    g.state = "Blocked".into();
    assert!(e.check(&s, &g, 1001).is_err())
}
#[test]
fn epoch() {
    assert!(ticks() > 621355968000000000);
    assert!(!fresh(0, 0, 8));
    assert!(fresh(1, 80_000_000, 8));
    assert!(!fresh(1, 80_000_001, 8));
    assert!(!fresh(2, 1, 8))
}
#[test]
fn recovery() {
    let trial = Ticket {
        mode: "Trial".into(),
        start: 100,
        deadline: 1800000100,
        nonce: Some("n".into()),
        watch: Some("w".into()),
    };
    assert!(!trial.rollback("w", 101, 10));
    assert!(trial.rollback("w", 101, 180000));
    assert!(trial.rollback("v", 101, 1));
    assert!(trial.rollback("w", 99, 1));
    assert_eq!(expired(0, 1, 1, 100, 1800000100, 100, 1), 0);
    for (s, d, n, elapsed) in [
        (100, 1800000100, 100, 180000),
        (0, 1800000000, 1, 1),
        (100, 1800000100, 99, 1),
        (100, 1800000100, 1800000100, 1),
        (1, i64::MAX, 2, 1),
    ] {
        assert_eq!(expired(0, 1, 1, s, d, n, elapsed), 1)
    }
    assert_eq!(expired(1, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(expired(0, 0, 0, 0, 0, 0, 0), 0)
}
#[test]
fn transition() {
    let mut state = Transition::default();
    for pid in [1, 2, 3] {
        let key = Some((Route::Proxy, pid));
        assert!(!state.observe(key, true));
        assert!(!state.observe(key, false));
        assert!(state.observe(key, true));
        assert!(state.observe(key, false));
    }
    assert!(!state.observe(None, true))
}
#[test]
fn all_abi_combinations() {
    for bits in 0..256 {
        let b = |j: i32| (bits >> j) & 1;
        assert_eq!(
            tunnel_mask(b(0), b(1), b(2), b(3), b(4), b(5), b(6), b(7)),
            if bits & 63 == 63 { bits >> 6 } else { 0 }
        );
        assert_eq!(
            proxy_allowed(b(0), b(1), b(2), b(3), b(4), b(5), b(6)),
            i32::from(bits & 127 == 95)
        );
        assert_eq!(dns_safe(b(0), b(1), b(2)), i32::from(bits & 7 == 1));
        assert_eq!(
            confirm(b(0), b(1), b(2), b(3)),
            i32::from(bits & 3 == 3 && bits & 12 != 0)
        );
        assert_eq!(
            region_connected(b(0), b(1), b(2), b(3), b(4), b(5), b(6)),
            i32::from(bits & 79 == 79 && bits & 48 != 0)
        )
    }
}
#[test]
fn launch_matrix() {
    assert_eq!(allow_launch(1, 1, 1, 90, 89, 91, 1, 76), 1);
    assert_eq!(allow_launch(1, 1, 1, 90, 90, 91, 1, 76), 0);
    for n in 0..500 {
        assert_eq!(allow_launch(1, 1, 1, 90, 0, 91, 1, n), i32::from(n == 76))
    }
}
#[test]
fn route_matrix() {
    for n in -1..9 {
        assert_eq!(
            route_ready(1, 0, 0, 0, 0, 0, 1, 1, 0, n),
            i32::from(n == 2 || n == 4)
        );
        assert_eq!(route_ready(2, 0, 0, 0, 0, 0, 1, 0, 2, n), i32::from(n == 1))
    }
}
#[test]
fn exact_scope() {
    let map = rules::base().unwrap();
    assert_eq!(map.len(), 152);
    let mut set = BTreeSet::new();
    for r in map.values() {
        set.insert((r.boot, r.v6, r.receive, r.tail, r.app));
    }
    assert_eq!(set.len(), 152);
    for i in 0..152 {
        let b = rule_at(i);
        assert!(set.remove(&(
            b & 64 == 0,
            b & 128 != 0,
            b & 32 != 0,
            b & 16 != 0,
            (b & 15) as usize
        )))
    }
    assert!(set.is_empty());
    assert_eq!(rule_at(-1), -1);
    assert_eq!(rule_at(152), -1);
    assert_eq!(rules::paths().len(), 10)
}
#[test]
fn bypass() {
    assert!(valid_bypass(
        "localhost;127.*;10.*;172.31.*;<local>;192.168.*"
    ));
    for v in ["*", "localhost;*", "172.32.*", "172.15.*", "<local>;*.com"] {
        assert!(!valid_bypass(v))
    }
}
#[test]
fn incy() {
    let mut v = serde_json::json!({"tunnelMode":"SYSTEM_PROXY","socksPort":10808,"globalProxy":true,"perAppProxyEnabled":false,"allowLanViaProxy":false});
    assert!(settings(&v));
    v["socksPort"] = "10808".into();
    assert!(!settings(&v))
}
#[test]
fn standalone_cannot_change_system() {
    assert!(!control::installed());
    for action in [
        Command::Protection(false),
        Command::Lock(true),
        Command::Launch,
        Command::Auto(true),
        Command::Startup(true),
        Command::Startup(false),
        Command::Region,
        Command::Route(Route::Proxy),
    ] {
        assert_eq!(control::run(action), Err(5))
    }
}
#[test]
fn native_readonly() {
    let e = system::inspect();
    assert_eq!(e.pid, system::service("GULAG"));
    assert!(system::sockets().is_some());
    assert!(system::image(std::process::id()).is_some())
}

#[test]
fn restored_and_removed() {
    use gulag_rust::{policy::Status, system::region_text};
    let now = 700_000_000;
    let mut s = Status {
        service_pid: 7,
        mode: "Removed".into(),
        time: now,
        ..Default::default()
    };
    assert!(s.removed(now, 7));
    assert!(!s.removed(now, 8));
    assert!(!s.removed(now + 80_000_000, 7));
    s.permit_count = 1;
    assert!(!s.removed(now, 7));
    let state = serde_json::json!({"Time":now,"Country":"PL","Zone":"Central European Standard Time","Mode":"Applied"});
    assert_eq!(
        region_text(&state, now),
        "PL · Central European Standard Time"
    );
    assert_eq!(region_text(&state, now - 1), "Нет свежих данных");
    assert_eq!(region_text(&state, now + 360_000_000), "Нет свежих данных");
}
