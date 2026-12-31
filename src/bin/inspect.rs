use gulag_rust::{commands, wfp};
fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "inspect".into());
    if command == "verify-base" {
        match wfp::verify_installed() {
            Ok(n) => println!("verified {n} persistent + 76 boot"),
            Err(code) => {
                println!("verification error {code}");
                std::process::exit(2)
            }
        }
        return;
    }
    if command == "wfp" {
        match wfp::audit() {
            Ok(a) => {
                let body = serde_json::to_string(&a).unwrap();
                println!("{body}");
                if std::env::args().nth(2).as_deref() == Some("report") {
                    std::fs::write(
                        std::env::current_exe()
                            .unwrap()
                            .with_file_name("audit.json"),
                        body,
                    )
                    .unwrap();
                }
                if a.missing != 0 || a.unexpected != 0 || a.boot != 76 || a.persistent != 76 {
                    std::process::exit(2)
                }
            }
            Err(e) => {
                eprintln!("WFP {e}");
                std::process::exit(1)
            }
        }
        return;
    }
    if !matches!(command.as_str(), "inspect" | "report" | "check") {
        std::process::exit(64)
    }
    std::process::exit(commands::diagnostics(
        command == "report",
        command == "check",
    ))
}
