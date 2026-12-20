#![forbid(unsafe_code)]
use kryptolith_device as device;
use kryptolith_integrity as integrity;
use kryptolith_protocol::ManagedClient;
use std::{io, path::Path};
use zeroize::Zeroizing;
fn secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}
fn open(provider: &str, locator: &str) -> io::Result<Box<dyn device::DeviceSigner>> {
    let password = if provider == "software" {
        secret("Device password: ")?
    } else {
        Zeroizing::new(String::new())
    };
    device::open_provider(provider, locator, password.as_bytes())
}
fn help() {
    println!("Kryptolith Device 1.0.0-rc.1
  keygen <new-device.kdkey>                    # software lab key
  windows-create <kryptolith-name>           # Windows Platform Crypto Provider
  export <provider> <key-locator> <new-device.kdev>
  issue-offline <issuer.kkey> <device.kdev> <new-license.klic> <product> <subject> <days>
  issue-online <issuer.kkey> <device.kdev> <new-license.klic> <product> <subject> <days> <server-id>
  verify-offline <license.klic> <trusted.kpub> <product> <subject> <provider> <key-locator>
  verify-online <license.klic> <trusted.kpub> <product> <subject> <provider> <key-locator> <https-origin> <ca.pem>
Providers: software (encrypted file), windows-tpm (key name), linux-tpm (existing context file).
No automatic fallback. TPM support requires independent testing on compatible hardware.
Online issue requires local device and license registration.");
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let p = |i: usize| Path::new(&a[i]);
    match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => {
            let password = secret("New device password: ")?;
            let confirm = secret("Confirm device password: ")?;
            if *password != *confirm {
                return Err("Passwords differ".into());
            }
            device::generate_software(p(1), password.as_bytes())?;
            println!("Software device key created. Copyable; not a TPM key.");
        }
        Some("windows-create") if a.len() == 2 => {
            let signer = device::create_windows_device(&a[1])?;
            println!("Platform key ID: {}", hex::encode(signer.public().id()));
        }
        Some("export") if a.len() == 4 => {
            let signer = open(&a[1], &a[2])?;
            println!(
                "Device ID: {}",
                hex::encode(device::export_public(&*signer, p(3))?)
            );
        }
        Some(cmd @ ("issue-offline" | "issue-online"))
            if a.len() == if cmd == "issue-online" { 8 } else { 7 } =>
        {
            let server = if cmd == "issue-online" {
                let mut b = [0; 16];
                hex::decode_to_slice(&a[7], &mut b)?;
                Some(b)
            } else {
                None
            };
            let public = device::read_public(p(2))?;
            let c = integrity::issue_bound_license(
                p(1),
                p(3),
                secret("Issuer password: ")?.as_bytes(),
                integrity::Issue {
                    product: &a[4],
                    subject: &a[5],
                    days: a[6].parse()?,
                    server,
                },
                &public,
            )?;
            println!(
                "License ID: {}\nDevice ID: {}\nExpires (UTC Unix): {}",
                hex::encode(c.id),
                hex::encode(public.id()),
                c.expires
            );
        }
        Some("verify-offline") if a.len() == 7 => {
            let signer = open(&a[5], &a[6])?;
            let v = integrity::verify_bound_offline(p(1), p(2), &a[3], &a[4], &*signer)?;
            println!(
                "Valid device-bound offline license: {}",
                hex::encode(v.claims.id)
            );
        }
        Some("verify-online") if a.len() == 9 => {
            let signer = open(&a[5], &a[6])?;
            let client = ManagedClient::connect(&a[7], p(8), secret("User token: ")?)?;
            let v = client.verify_bound_online(p(1), p(2), &a[3], &a[4], &*signer)?;
            println!(
                "Valid device-bound online license: {}",
                hex::encode(v.claims.id)
            );
        }
        None | Some("--help" | "-h") => help(),
        _ => {
            help();
            return Err("Invalid arguments".into());
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("Device operation failed: {e}");
        std::process::exit(1)
    }
}
