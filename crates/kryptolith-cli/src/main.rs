#![forbid(unsafe_code)]
use kryptolith_core::ManagedKeyProvider;
use kryptolith_protocol::ManagedClient;
use std::{env, io, path::PathBuf, process::ExitCode};
use zeroize::Zeroizing;

fn usage() {
    println!("Kryptolith 1.0.0-rc.1 — experimental Offline & Managed file protection\n\nUSAGE:\n  kryptolith encrypt <source-file> <new-container.krypt>\n  kryptolith decrypt <container.krypt> <new-output-file>\n  kryptolith managed-encrypt <https://localhost:port> <ca.pem> <source> <output>\n  kryptolith managed-decrypt <https://localhost:port> <ca.pem> <container> <output>\n  kryptolith grant <https://localhost:port> <ca.pem> <container> <user>\n  kryptolith revoke <https://localhost:port> <ca.pem> <container> <user>\n  kryptolith revoke-id <https://localhost:port> <ca.pem> <container-id-hex> <user>\n  kryptolith commit <https://localhost:port> <ca.pem> <container>\n  kryptolith --version\n\nOnly explicitly selected regular files. Originals are preserved. No overwrite.\nPasswords are prompted on the terminal, never taken from command-line arguments.\nNot yet independently audited. Keep backups.");
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        usage();
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("Kryptolith {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args[0].to_string_lossy().starts_with("managed-")
        || ["grant", "revoke", "revoke-id", "commit"]
            .iter()
            .any(|a| args[0] == *a)
    {
        return managed(&args);
    }
    if args.len() != 3 || !(args[0] == "encrypt" || args[0] == "decrypt") {
        usage();
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid command").into());
    }
    let input = PathBuf::from(&args[1]);
    let output = PathBuf::from(&args[2]);
    let encrypting = args[0] == "encrypt";
    if encrypting {
        eprintln!("Use a strong, unique passphrase and keep an independent backup.");
    }
    let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    if encrypting {
        if password.chars().count() < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose at least 12 characters; a longer random passphrase is recommended",
            )
            .into());
        }
        let repeated = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
        if *repeated != *password {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "Passwords do not match").into(),
            );
        }
    }
    let size = if encrypting {
        kryptolith_core::encrypt_file(&input, &output, password.as_bytes())?
    } else {
        kryptolith_core::decrypt_file(&input, &output, password.as_bytes())?
    };
    println!("Success: {size} bytes. Original preserved.");
    Ok(())
}

fn managed(args: &[std::ffi::OsString]) -> Result<(), Box<dyn std::error::Error>> {
    let cmd = args[0].to_str().ok_or("Invalid command")?;
    let expected = if cmd == "commit" { 4 } else { 5 };
    if args.len() != expected
        || !matches!(
            cmd,
            "managed-encrypt" | "managed-decrypt" | "grant" | "revoke" | "revoke-id" | "commit"
        )
    {
        usage();
        return Err("Invalid Managed command".into());
    }
    let base = args[1].to_str().ok_or("Invalid URL")?;
    let token = Zeroizing::new(rpassword::prompt_password("User token: ")?);
    let provider = ManagedClient::connect(base, &PathBuf::from(&args[2]), token)?;
    let input = PathBuf::from(&args[3]);
    match cmd {
        "managed-encrypt" => {
            eprintln!("Managed mode trusts the local server with the file key. Keep original and independent backups.");
            let result =
                kryptolith_core::encrypt_managed(&input, &PathBuf::from(&args[4]), &provider)?;
            println!("Container: {}", hex::encode(result.id));
            if !result.committed {
                return Err("Ciphertext saved, commit not confirmed. Owner can recover; retry the commit command with this container. Original preserved.".into());
            }
            println!("Success: {} bytes. Original preserved.", result.bytes);
        }
        "managed-decrypt" => {
            let bytes =
                kryptolith_core::decrypt_managed(&input, &PathBuf::from(&args[4]), &provider)?;
            println!("Success: {bytes} bytes. Original preserved.");
        }
        "revoke-id" => {
            let mut id = [0u8; 16];
            hex::decode_to_slice(args[3].to_str().ok_or("Invalid container ID")?, &mut id)
                .map_err(|_| "Invalid container ID")?;
            provider.revoke(id, args[4].to_str().ok_or("Invalid user")?)?;
            println!("Managed operation confirmed by server.");
        }
        "grant" | "revoke" | "commit" => {
            let id = kryptolith_core::managed_container_id(&input, &provider)?;
            match cmd {
                "grant" => provider.grant(id, args[4].to_str().ok_or("Invalid user")?)?,
                "revoke" => provider.revoke(id, args[4].to_str().ok_or("Invalid user")?)?,
                _ => provider.commit(id)?,
            }
            println!("Managed operation confirmed by server.");
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
