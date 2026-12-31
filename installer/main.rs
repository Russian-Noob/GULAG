#![windows_subsystem = "windows"]
use gulag_rust::setup::{self, Action, Options, Payload};
#[allow(dead_code)]
#[path = "../src/canvas.rs"]
mod canvas;
mod wizard;
use std::process::exit;
macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!(env!("GULAG_PAYLOAD"), "/", $name, ".exe")).as_slice()
    };
}
const FILES: Payload<'static> = &[
    ("GULAG.exe", file!("gulag-rust")),
    ("GULAG.Service.exe", file!("guard")),
    ("GULAG.Recovery.exe", file!("recovery")),
    ("GULAG.Launch.exe", file!("launch")),
    ("GULAG.Region.exe", file!("region")),
    ("GULAG.Cli.exe", file!("cli")),
    ("GULAG.Bridge.exe", file!("cli")),
    ("inspect.exe", file!("inspect")),
];

const VERSION: &str = env!("CARGO_PKG_VERSION");
fn apply(action: Action, options: Options) -> u32 {
    match setup::execute(action, options, FILES) {
        Ok(true) => 0,
        Ok(false) => 10,
        Err(code) => match code {
            "ADMIN" => 11,
            "BUSY" => 12,
            "REGION" => 13,
            "UNKNOWN" | "OWNER" | "SID" => 14,
            "LOCK" => 15,
            "GUARD" | "MODE" | "MODE_UNKNOWN" | "WFP" => 16,
            "RECOVERY" => 17,
            "Firewall backup" | "Backup hash" => 18,
            "STARTUP" | "STOP" | "Service registration" | "DELETE" => 19,
            "REGISTRY" => 20,
            _ => 21,
        },
    }
}
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => wizard::run(false, false),
        [a] if a == "--uninstall" => wizard::run(true, false),
        [a] if a == "--preview" => wizard::run(false, true),
        [a] if a == "--version" => println!("GULAG {VERSION}"),
        [a] if a == "--verify" => {
            for (name, data) in FILES {
                assert!(data.starts_with(b"MZ"));
                println!(
                    "{}  {name}",
                    gulag_rust::rules::digest(data)
                        .unwrap()
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>()
                );
            }
        }
        [a] if a == "--install" => exit(apply(
            Action::Install,
            Options {
                desktop: true,
                startup: false,
            },
        ) as i32),
        [a, op, flags] if a == "--apply" => {
            let action = match op.as_str() {
                "install" => Action::Install,
                "update" => Action::Update,
                "remove" => Action::Remove,
                _ => exit(64),
            };
            let bits = match flags.as_str() {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                _ => exit(64),
            };
            exit(apply(
                action,
                Options {
                    desktop: bits & 1 != 0,
                    startup: bits & 2 != 0,
                },
            ) as i32)
        }
        _ => exit(64),
    }
}
