#![forbid(unsafe_code)]
use kryptolith_update as update;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
fn usage() {
    println!(
        "Kryptolith Update 1.0.0-rc.1 — explicit local verification and staging
  keygen <new-key.krelkey>
  public <key.krelkey> <new-public.krelpub>
  fingerprint <public.krelpub>
  prepare <payload-dir> <new-manifest> <target> <version> <sequence> <issued-utc> <expires-utc>
  sign <manifest> <payload-dir> <key.krelkey> <new-signature>
  init <new-state.sqlite> <client|server> <baseline-version> <baseline-seq> <pub1> <pub2> <pub3>
  status <state.sqlite>
  check <state.sqlite> <manifest> <payload-dir> <sig1> <sig2> [sig3]
  stage <state.sqlite> <manifest> <payload-dir> <new-stage-dir> <sig1> <sig2> [sig3]
  verify-staged <state.sqlite> <stage-dir>

Target: client/server-linux/windows-x86_64/aarch64 (e.g. client-linux-x86_64).
Timestamps: Unix UTC seconds. Two distinct signatures from three pinned release keys.
Compare public-key fingerprints via a trusted independent channel before init.
State must be kept in a protected directory; no automatic installation or launch."
    );
}
fn secret(prompt: &str) -> update::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}
fn run() -> update::Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let p = |i: usize| Path::new(&a[i]);
    let paths = |i: usize| a[i..].iter().map(PathBuf::from).collect::<Vec<_>>();
    let v = match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => {
            let password = secret("New release key password: ")?;
            let again = secret("Confirm release key password: ")?;
            if *password != *again {
                return Err("Passwords differ".into());
            }
            update::keygen(p(1), password.as_bytes())?;
            println!("Encrypted release key created. Keep offline.");
            return Ok(());
        }
        Some("public") if a.len() == 3 => {
            serde_json::json!({"fingerprint":update::export_public(p(1),p(2),secret("Release key password: ")?.as_bytes())?})
        }
        Some("fingerprint") if a.len() == 2 => {
            serde_json::json!({"fingerprint":update::public_fingerprint(p(1))?})
        }
        Some("prepare") if a.len() == 8 => serde_json::to_value(update::prepare(
            p(1),
            p(2),
            &a[3],
            &a[4],
            a[5].parse()?,
            a[6].parse()?,
            a[7].parse()?,
        )?)?,
        Some("sign") if a.len() == 5 => {
            serde_json::json!({"fingerprint":update::sign(p(1),p(2),p(3),p(4),secret("Release key password: ")?.as_bytes())?})
        }
        Some("init") if a.len() == 8 => serde_json::to_value(update::init(
            p(1),
            &update::target_for(&a[2])?,
            &a[3],
            a[4].parse()?,
            &paths(5),
        )?)?,
        Some("status") if a.len() == 2 => serde_json::to_value(update::status(p(1))?)?,
        Some("check") if matches!(a.len(), 6 | 7) => {
            serde_json::to_value(update::check(p(1), p(2), p(3), &paths(4))?)?
        }
        Some("stage") if matches!(a.len(), 7 | 8) => {
            serde_json::to_value(update::stage(p(1), p(2), p(3), &paths(5), p(4))?)?
        }
        Some("verify-staged") if a.len() == 3 => {
            serde_json::to_value(update::verify_staged(p(1), p(2))?)?
        }
        None | Some("--help" | "-h") => {
            usage();
            return Ok(());
        }
        _ => {
            usage();
            return Err("Invalid arguments".into());
        }
    };
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
fn main() {
    if let Err(err) = run() {
        eprintln!("Update: {err}");
        std::process::exit(1)
    }
}
