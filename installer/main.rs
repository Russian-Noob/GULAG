macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!(env!("GULAG_PAYLOAD"), "/", $name, ".exe")).as_slice()
    };
}
fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--version")) {
        println!("GULAG {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let files = [
        ("GULAG.exe", file!("gulag-rust")),
        ("GULAG.Service.exe", file!("guard")),
        ("GULAG.Recovery.exe", file!("recovery")),
        ("GULAG.Launch.exe", file!("launch")),
        ("GULAG.Region.exe", file!("region")),
        ("GULAG.Cli.exe", file!("cli")),
        ("GULAG.Bridge.exe", file!("cli")),
        ("inspect.exe", file!("inspect")),
    ];
    for (name, data) in files {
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
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [arg] if arg == "--verify" => (),
        [arg] if arg == "--install" => match gulag_rust::setup::install(&files) {
            Ok(()) => println!(
                "Installed. Start C:\\Program Files\\GULAG\\GULAG.exe. Protection and startup are OFF."
            ),
            Err(e) => {
                eprintln!("Setup failed: {e}");
                std::process::exit(1)
            }
        },
        _ => println!(
            "Run in elevated PowerShell with --install. Use --verify to list embedded files."
        ),
    }
}
