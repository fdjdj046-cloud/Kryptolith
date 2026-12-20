#![forbid(unsafe_code)]
use axum_server::tls_rustls::RustlsConfig;
use kryptolith_kms::Role;
use kryptolith_server::{
    backup_quorum, backup_vault_source, initialize_source, protect_existing, provision_source,
    restore_quorum, restore_vault, restore_vault_hardware, router, upgrade, RootSource, Vault,
};
use std::{env, fs::File, io::BufReader, net::SocketAddr, path::Path, sync::Arc};
use zeroize::Zeroizing;

fn usage() {
    println!("Kryptolith Server 1.0.0-rc.1 — local TLS development server\n\n  kryptolith-server init <db> <new-kek-file>\n  kryptolith-server add-user <db> <kek-file> <user-id>\n  kryptolith-server rotate-token <db> <kek-file> <user-id>\n  kryptolith-server identity <db> <kek-file>\n  kryptolith-server device-register <db> <kek-file> <subject> <device.kdev>\n  kryptolith-server device-revoke <db> <kek-file> <device-id>\n  kryptolith-server device-list <db> <kek-file>\n  kryptolith-server license-register <db> <kek-file> <license> <trusted-public-key>\n  kryptolith-server license-revoke <db> <kek-file> <license-id>\n  kryptolith-server kms-upgrade <db> <root-key>\n  kryptolith-server kms-admin-add <db> <root-key> <admin-id> <operator|auditor>\n  kryptolith-server kms-admin-rotate-token <db> <root-key> <admin-id>\n  kryptolith-server kms-admin-revoke <db> <root-key> <admin-id>\n  kryptolith-server kms-rotate-local <db> <root-key> <expected-version>\n  kryptolith-server kms-backup <db> <root-key> <new-backup.kbackup>\n  kryptolith-server kms-restore <backup.kbackup> <new-directory>\n  kryptolith-server serve <db> <kek-file> <certificate.pem> <tls-key.pem> <loopback:port>\n\n  kryptolith-server hardware-tpm-id <persistent-handle>\n  kryptolith-server hardware-pkcs11-id <absolute-module> <slot-id> <object-id-hex>\n  kryptolith-server --hardware <trusted-config.json> root-protect <db> <old-raw-root> <new-envelope.kroot>\n  kryptolith-server [--hardware <trusted-config.json>] root-status <db> <root-path>\n  kryptolith-server [--hardware <trusted-config.json>] kms-backup-quorum <db> <root-path> <new-backup> <new-share1> <new-share2>\n  kryptolith-server [--hardware <trusted-config.json>] kms-restore-quorum <backup> <new-directory> <share1> <share2>\n\nFor init, serve, admin, backup and restore, optional prefix --hardware <trusted-config.json> selects the hardware provider explicitly; use .kroot envelope instead of raw root. No fallback. For restore it selects destination provider.\nOnly loopback binding is supported by this experimental version. Keep separate backups of DB and KEK.");
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Server error: {e}");
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = env::args().skip(1).collect();
    let protector = if args.first().map(String::as_str) == Some("--hardware") {
        if args.len() < 3 {
            return Err("Missing hardware configuration or command".into());
        }
        let config = kryptolith_hwroot::Config::read(Path::new(&args[1]))?;
        let pin = if config.requires_pin() {
            Some(Zeroizing::new(rpassword::prompt_password(
                "PKCS#11 user PIN: ",
            )?))
        } else {
            None
        };
        let provider = config.provider(pin)?;
        args.drain(..2);
        Some(provider)
    } else {
        None
    };
    let root = |path: usize| match protector.as_deref() {
        Some(p) => RootSource::Hardware {
            envelope: Path::new(&args[path]),
            protector: p,
        },
        None => RootSource::Software(Path::new(&args[path])),
    };

    match args.first().map(String::as_str) {
        Some("init") if args.len() == 3 => {
            initialize_source(Path::new(&args[1]), &root(2))?;
            println!("Initialized new vault. Create and verify recovery backup before use; preserve root source separately.");
        }
        Some(cmd @ ("add-user" | "rotate-token")) if args.len() == 4 => {
            let token = provision_source(
                Path::new(&args[1]),
                &root(2),
                &args[3],
                cmd == "rotate-token",
            )?;
            // One-time output to local operator, not to the server's request logs.
            println!(
                "User: {}\nToken (save securely; shown once):\n{}",
                args[3], &*token
            );
        }
        Some("identity") if args.len() == 3 => {
            let vault = Vault::open_source(Path::new(&args[1]), &root(2))?;
            println!("{}", hex::encode(vault.identity()));
        }
        Some("device-register") if args.len() == 5 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            println!(
                "Device registered: {}",
                hex::encode(v.register_device(&args[3], Path::new(&args[4]))?)
            );
        }
        Some("device-revoke") if args.len() == 4 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            let mut id = [0; 32];
            hex::decode_to_slice(&args[3], &mut id)?;
            v.revoke_device(id)?;
            println!("Device revoked for future online checks");
        }
        Some("device-list") if args.len() == 3 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            for (id, subject, revoked) in v.list_devices()? {
                println!(
                    "{id} {subject} {}",
                    if revoked { "revoked" } else { "active" }
                );
            }
        }
        Some("license-register") if args.len() == 5 => {
            let vault = Vault::open_source(Path::new(&args[1]), &root(2))?;
            let id = vault.register_license(Path::new(&args[3]), Path::new(&args[4]))?;
            println!("License registered: {}", hex::encode(id));
        }
        Some("license-revoke") if args.len() == 4 => {
            let vault = Vault::open_source(Path::new(&args[1]), &root(2))?;
            let mut id = [0; 16];
            hex::decode_to_slice(&args[3], &mut id)?;
            vault.revoke_license(id)?;
            println!("License revoked for future online checks");
        }
        Some("kms-upgrade") if args.len() == 3 => {
            if protector.is_some() {
                return Err(
                    "Legacy upgrade requires explicit software source before hardware binding"
                        .into(),
                );
            }
            println!(
                "Upgraded {} existing keys; container files unchanged",
                upgrade(Path::new(&args[1]), Path::new(&args[2]))?
            );
        }
        Some("kms-admin-add") if args.len() == 5 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            let role = Role::parse(&args[4]).ok_or("Unknown role")?;
            println!(
                "KMS admin token (shown once):\n{}",
                &*v.kms_admin_add(&args[3], role)?
            );
        }
        Some("kms-admin-rotate-token") if args.len() == 4 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            println!(
                "KMS admin token (shown once):\n{}",
                &*v.kms_admin_rotate(&args[3])?
            );
        }
        Some("kms-admin-revoke") if args.len() == 4 => {
            Vault::open_source(Path::new(&args[1]), &root(2))?.kms_admin_revoke(&args[3])?;
            println!("KMS administrator revoked");
        }
        Some("kms-rotate-local") if args.len() == 4 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&v.kms_rotate_local(args[3].parse()?)?)?
            );
        }
        Some("kms-backup") if args.len() == 4 => {
            let password = Zeroizing::new(rpassword::prompt_password("New backup password: ")?);
            let confirm = Zeroizing::new(rpassword::prompt_password("Confirm backup password: ")?);
            if *password != *confirm {
                return Err("Passwords differ".into());
            }
            let len = backup_vault_source(
                Path::new(&args[1]),
                &root(2),
                Path::new(&args[3]),
                password.as_bytes(),
            )?;
            println!("Encrypted backup created ({len} database bytes)");
        }
        Some("kms-restore") if args.len() == 3 => {
            let password = Zeroizing::new(rpassword::prompt_password("Backup password: ")?);
            let len = match protector.as_deref() {
                Some(p) => restore_vault_hardware(
                    Path::new(&args[1]),
                    Path::new(&args[2]),
                    password.as_bytes(),
                    p,
                )?,
                None => restore_vault(
                    Path::new(&args[1]),
                    Path::new(&args[2]),
                    password.as_bytes(),
                )?,
            };
            println!("Restored {len} database bytes into NEW private directory. Keep original backup; verify restored vault before use.");
        }
        Some("hardware-tpm-id") if args.len() == 2 && protector.is_none() => {
            println!(
                "Observed TPM public identity (verify independently): {}",
                kryptolith_hwroot::inspect_tpm(&args[1])?
            );
        }
        Some("hardware-pkcs11-id") if args.len() == 4 && protector.is_none() => {
            let pin = Zeroizing::new(rpassword::prompt_password("PKCS#11 user PIN: ")?);
            println!(
                "Observed token public identity (verify independently): {}",
                kryptolith_hwroot::inspect_pkcs11(
                    Path::new(&args[1]),
                    args[2].parse()?,
                    &args[3],
                    pin
                )?
            );
        }
        Some("root-protect") if args.len() == 4 => {
            let p = protector
                .as_deref()
                .ok_or("Explicit --hardware configuration required")?;
            protect_existing(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Path::new(&args[3]),
                p,
            )?;
            println!("Hardware binding committed. Original raw root preserved; verify hardware open and recovery before storing raw root offline. No software fallback.");
        }
        Some("root-status") if args.len() == 3 => {
            let v = Vault::open_source(Path::new(&args[1]), &root(2))?;
            println!("{}", serde_json::to_string_pretty(&v.root_protection())?);
        }
        Some("kms-backup-quorum") if args.len() == 6 => {
            let len = backup_quorum(
                Path::new(&args[1]),
                &root(2),
                Path::new(&args[3]),
                Path::new(&args[4]),
                Path::new(&args[5]),
            )?;
            println!("Encrypted backup created ({len} bytes); two distinct share files. Separate custodians. Both required; no password printed.");
        }
        Some("kms-restore-quorum") if args.len() == 5 => {
            let len = restore_quorum(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Path::new(&args[3]),
                Path::new(&args[4]),
                protector.as_deref(),
            )?;
            println!("Restored {len} bytes to NEW directory. Review historical access/revocation state before use.");
        }
        Some("serve") if args.len() == 6 => {
            let addr: SocketAddr = args[5].parse()?;
            if !addr.ip().is_loopback() {
                return Err("Only loopback binding is supported in v1.0 RC1".into());
            }
            // v1.0 RC1 intentionally uses classical TLS 1.3; PQ negotiation is not claimed.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(&args[3])?))
                .collect::<Result<Vec<_>, _>>()?;
            let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(&args[4])?))?
                .ok_or("Missing TLS private key")?;
            let tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(certs, key)?;
            let config = RustlsConfig::from_config(Arc::new(tls));
            let vault = Arc::new(Vault::open_source(Path::new(&args[1]), &root(2))?);
            // No provider session or PIN retained in the long-running server.
            drop(protector);
            println!("Kryptolith Server listening on https://{addr} (TLS 1.3, loopback)");
            axum_server::bind_rustls(addr, config)
                .serve(router(vault).into_make_service())
                .await?;
        }
        None | Some("--help") | Some("-h") => usage(),
        _ => {
            usage();
            return Err("Invalid arguments".into());
        }
    }
    Ok(())
}
