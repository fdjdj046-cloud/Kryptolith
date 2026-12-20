#![forbid(unsafe_code)]
use kryptolith_protocol::KmsClient;
use std::path::Path;
use zeroize::Zeroizing;
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    if a.is_empty() || a[0] == "--help" {
        println!("Kryptolith KMS 1.0.0-rc.1\n  status <https-origin> <ca.pem>\n  audit <https-origin> <ca.pem>\n  rotate <https-origin> <ca.pem> <expected-version>\nAdmin token requested interactively. On timeout, check status before retry.");
        return Ok(());
    }
    if !matches!(
        (a[0].as_str(), a.len()),
        ("status" | "audit", 3) | ("rotate", 4)
    ) {
        return Err("Invalid arguments; see --help".into());
    }
    let client = KmsClient::connect(
        &a[1],
        Path::new(&a[2]),
        Zeroizing::new(rpassword::prompt_password("KMS admin token: ")?),
    )?;
    let value = match a[0].as_str() {
        "status" => serde_json::to_value(client.status()?)?,
        "audit" => serde_json::to_value(client.audit()?)?,
        "rotate" => serde_json::to_value(client.rotate(a[3].parse()?)?)?,
        _ => unreachable!(),
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("KMS: {e}");
        std::process::exit(1)
    }
}
