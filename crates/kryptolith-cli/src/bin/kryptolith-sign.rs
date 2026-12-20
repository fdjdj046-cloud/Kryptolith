#![forbid(unsafe_code)]
use kryptolith_integrity as integrity;
use kryptolith_protocol::ManagedClient;
use std::{io, path::Path};
use zeroize::Zeroizing;
fn secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}
fn usage() {
    println!(
        "Kryptolith Sign 1.0.0-rc.1
  keygen <new-key.kkey>
  public <key.kkey> <new-public.kpub>
  sign <file> <key.kkey> <new-manifest.ksig>
  verify <file> <manifest.ksig> <trusted-public.kpub>
  issue-offline <key.kkey> <new-license.klic> <product> <subject> <days>
  issue-online <key.kkey> <new-license.klic> <product> <subject> <days> <server-id>
  verify-offline <license.klic> <trusted-public.kpub> <product> <subject>
  verify-online <license.klic> <trusted-public.kpub> <product> <subject> <https-origin> <ca.pem>
Passwords/tokens prompted, no overwrite. Online issuance additionally requires admin registration."
    );
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let p = |i: usize| Path::new(&a[i]);
    match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => {
            let first = secret("New issuer password: ")?;
            let second = secret("Confirm issuer password: ")?;
            if *first != *second {
                return Err("Passwords differ".into());
            }
            integrity::generate_key(p(1), first.as_bytes())?;
            println!("Encrypted signing key created. Back up key and password securely.");
        }
        Some("public") if a.len() == 3 => {
            integrity::export_public(p(1), p(2), secret("Issuer password: ")?.as_bytes())?;
            println!("Public key exported");
        }
        Some("sign") if a.len() == 4 => {
            let n =
                integrity::sign_file(p(1), p(2), p(3), secret("Issuer password: ")?.as_bytes())?;
            println!("Signed {n} bytes");
        }
        Some("verify") if a.len() == 4 => {
            let n = integrity::verify_file(p(1), p(2), p(3))?;
            println!("Verified {n} bytes");
        }
        Some(cmd @ ("issue-offline" | "issue-online"))
            if a.len() == if cmd == "issue-online" { 7 } else { 6 } =>
        {
            let server = if cmd == "issue-online" {
                let mut b = [0; 16];
                hex::decode_to_slice(&a[6], &mut b)?;
                Some(b)
            } else {
                None
            };
            let c = integrity::issue_license(
                p(1),
                p(2),
                secret("Issuer password: ")?.as_bytes(),
                integrity::Issue {
                    product: &a[3],
                    subject: &a[4],
                    days: a[5].parse()?,
                    server,
                },
            )?;
            println!(
                "License ID: {}\nExpires (Unix UTC): {}",
                hex::encode(c.id),
                c.expires
            );
            if server.is_some() {
                println!("Online license not active until local admin registers it.");
            }
        }
        Some("verify-offline") if a.len() == 5 => {
            let v = integrity::verify_offline_license(p(1), p(2), &a[3], &a[4])?;
            println!(
                "Valid offline license: {} (expiry {})",
                hex::encode(v.claims.id),
                v.claims.expires
            );
        }
        Some("verify-online") if a.len() == 7 => {
            let client = ManagedClient::connect(&a[5], p(6), secret("User token: ")?)?;
            let v = client.verify_online_license(p(1), p(2), &a[3], &a[4])?;
            println!("Valid online license: {}", hex::encode(v.claims.id));
        }
        None | Some("--help" | "-h") => usage(),
        _ => {
            usage();
            return Err("Invalid arguments".into());
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("Signing/license operation failed: {e}");
        std::process::exit(1)
    }
}
