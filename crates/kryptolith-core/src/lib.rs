#![forbid(unsafe_code)]
//! Explicit, one-file Offline operations. No in-place changes or automatic execution.
use kryptolith_crypto as crypto;
use kryptolith_format as format;
use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::{Builder, NamedTempFile};
use zeroize::Zeroizing;

fn crypt_err(err: crypto::CryptoError) -> io::Error {
    let kind = match err {
        crypto::CryptoError::Authentication => io::ErrorKind::InvalidData,
        crypto::CryptoError::InvalidPassword | crypto::CryptoError::InvalidLength => {
            io::ErrorKind::InvalidInput
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn open_input(path: &Path) -> io::Result<File> {
    // Refuse obvious symlinks, directories, sockets and special files. Not a complete defense
    // against concurrent path replacement by another privileged/local user.
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Input must be a regular file, not a symlink",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Input must be a regular file",
        ));
    }
    Ok(file)
}

fn destination(path: &Path) -> io::Result<PathBuf> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing output filename"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if !parent.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Output directory is not a directory",
        ));
    }
    let out = parent.join(file_name);
    match fs::symlink_metadata(&out) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Output already exists; choose a different file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(out),
        Err(e) => Err(e),
    }
}

// Created only after validating output path. Never remove any existing destination.
fn temporary(out: &Path) -> io::Result<NamedTempFile> {
    Builder::new()
        .prefix(".kryptolith-")
        .tempfile_in(out.parent().expect("resolved output"))
}

fn publish(mut tmp: NamedTempFile, out: &Path) -> io::Result<()> {
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;
    // Does not overwrite, including if another process created destination after preflight.
    // On failure the returned temporary file gets dropped and removed on a best-effort basis.
    let _persisted = tmp.persist_noclobber(out).map_err(|e| e.error)?;
    Ok(())
}

pub fn encrypt_file(input: &Path, output: &Path, password: &[u8]) -> io::Result<u64> {
    let file = open_input(input)?;
    let size = file.metadata()?.len();
    let name = input.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "Input name is not valid UTF-8")
    })?;
    let metadata = format::Metadata {
        original_name: name.to_owned(),
        original_size: size,
    };
    let metadata = Zeroizing::new(metadata.encode()?);
    let out = destination(output)?;
    let dek = crypto::Key::generate().map_err(crypt_err)?;
    let (stream, stream_header) = crypto::EncryptStream::new(&dek).map_err(crypt_err)?;
    let mut header = format::Header::new(
        crypto::random().map_err(crypt_err)?,
        stream_header,
        crypto::random().map_err(crypt_err)?,
        crypto::random().map_err(crypt_err)?,
    );
    let kek = crypto::Key::derive(password, &header.salt()).map_err(crypt_err)?;
    let wrapped =
        crypto::wrap(&dek, &kek, &header.nonce(), &header.wrap_aad()).map_err(crypt_err)?;
    header.set_wrapped_key(wrapped);
    drop(kek);
    drop(dek);

    encrypt_stream(file, &out, size, &metadata, header.as_bytes(), stream)
}

fn encrypt_stream(
    file: File,
    out: &Path,
    size: u64,
    metadata: &[u8],
    aad: &[u8],
    mut stream: crypto::EncryptStream,
) -> io::Result<u64> {
    let mut tmp = temporary(out)?;
    tmp.write_all(aad)?;
    format::write_frame(
        &mut tmp,
        &stream
            .push(&metadata[..], aad, crypto::Tag::Message)
            .map_err(crypt_err)?,
    )?;
    // Read directly into the wiped plaintext buffer, not through an
    // extra BufReader allocation that would retain plaintext after drop.
    let mut file = file;
    let mut block = Zeroizing::new(vec![0u8; format::CHUNK_SIZE]);
    let mut total = 0u64;
    loop {
        let n = match file.read(&mut block[..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| invalid("File size overflow"))?;
        if total > size {
            return Err(invalid(
                "Input changed during encryption; original preserved",
            ));
        }
        let ciphertext = stream
            .push(&block[..n], aad, crypto::Tag::Message)
            .map_err(crypt_err)?;
        format::write_frame(&mut tmp, &ciphertext)?;
    }
    if total != size {
        return Err(invalid(
            "Input size changed during encryption; original preserved",
        ));
    }
    format::write_frame(
        &mut tmp,
        &stream
            .push(b"", aad, crypto::Tag::Final)
            .map_err(crypt_err)?,
    )?;
    drop(stream);
    // Drop input handle before persisting, which also helps Windows.
    drop(file);
    publish(tmp, out)?;
    Ok(total)
}

pub fn decrypt_file(input: &Path, output: &Path, password: &[u8]) -> io::Result<u64> {
    let file = open_input(input)?;
    let mut file = BufReader::new(file);
    let out = destination(output)?;
    let header = format::Header::read(&mut file)?;
    let kek = crypto::Key::derive(password, &header.salt()).map_err(crypt_err)?;
    let dek = crypto::unwrap(
        &header.wrapped_key(),
        &kek,
        &header.nonce(),
        &header.wrap_aad(),
    )
    .map_err(crypt_err)?;
    drop(kek);

    let stream = crypto::DecryptStream::new(&dek, &header.stream_header()).map_err(crypt_err)?;
    drop(dek);
    decrypt_stream(file, &out, header.as_bytes(), stream)
}

fn decrypt_stream(
    file: BufReader<File>,
    out: &Path,
    aad: &[u8],
    stream: crypto::DecryptStream,
) -> io::Result<u64> {
    let mut tmp = temporary(out)?;
    let total = consume_stream(file, aad, stream, &mut tmp)?;
    publish(tmp, out)?;
    Ok(total)
}

/// Authenticates every frame and its final tag. A sink supports validation without plaintext output.
fn consume_stream(
    mut file: BufReader<File>,
    aad: &[u8],
    mut stream: crypto::DecryptStream,
    mut sink: impl Write,
) -> io::Result<u64> {
    let metadata_frame = format::read_frame(&mut file, format::METADATA_MAX)?;
    let (raw_metadata, tag) = stream.pull(&metadata_frame, aad).map_err(crypt_err)?;
    if tag != crypto::Tag::Message {
        return Err(invalid("Missing encrypted metadata"));
    }
    let expected = format::Metadata::decode(&raw_metadata[..])?.original_size;
    drop(raw_metadata);

    let mut total = 0u64;
    loop {
        let frame = format::read_frame(&mut file, format::CHUNK_SIZE)?;
        let (plain, tag) = stream.pull(&frame, aad).map_err(crypt_err)?;
        match tag {
            crypto::Tag::Final => {
                if total != expected {
                    return Err(invalid("Authenticated size mismatch"));
                }
                format::require_eof(&mut file)?;
                break;
            }
            crypto::Tag::Message => {
                if plain.is_empty() {
                    return Err(invalid("Unexpected empty data frame"));
                }
                total = total
                    .checked_add(plain.len() as u64)
                    .ok_or_else(|| invalid("File size overflow"))?;
                if total > expected {
                    return Err(invalid("Authenticated size mismatch"));
                }
                sink.write_all(&plain[..])?;
            }
        }
    }
    drop(stream);
    drop(file);
    Ok(total)
}

/// Explicitly configured, authenticated key provider. Managed never falls back to Offline.
pub trait ManagedKeyProvider {
    fn server_id(&self) -> [u8; 16];
    fn create(&self, id: [u8; 16]) -> io::Result<crypto::Key>;
    fn commit(&self, id: [u8; 16]) -> io::Result<()>;
    fn access(&self, id: [u8; 16]) -> io::Result<crypto::Key>;
}

pub struct ManagedResult {
    pub id: [u8; 16],
    pub bytes: u64,
    /// False means local ciphertext was published, but server commit was not confirmed.
    pub committed: bool,
}

pub fn encrypt_managed(
    input: &Path,
    output: &Path,
    provider: &impl ManagedKeyProvider,
) -> io::Result<ManagedResult> {
    let file = open_input(input)?;
    let size = file.metadata()?.len();
    let name = input.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "Input name is not valid UTF-8")
    })?;
    let metadata = Zeroizing::new(
        format::Metadata {
            original_name: name.to_owned(),
            original_size: size,
        }
        .encode()?,
    );
    let out = destination(output)?;
    let id = crypto::random().map_err(crypt_err)?;
    let dek = provider.create(id)?;
    let (stream, stream_header) = crypto::EncryptStream::new(&dek).map_err(crypt_err)?;
    drop(dek);
    let header = format::ManagedHeader::new(id, stream_header, provider.server_id());
    let bytes = encrypt_stream(file, &out, size, &metadata, header.as_bytes(), stream)?;
    let committed = provider.commit(id).is_ok();
    Ok(ManagedResult {
        id,
        bytes,
        committed,
    })
}

pub fn decrypt_managed(
    input: &Path,
    output: &Path,
    provider: &impl ManagedKeyProvider,
) -> io::Result<u64> {
    let mut file = BufReader::new(open_input(input)?);
    let out = destination(output)?;
    let header = format::ManagedHeader::read(&mut file)?;
    if header.server_id() != provider.server_id() {
        return Err(invalid("Container belongs to a different trusted server"));
    }
    let dek = provider.access(header.id())?;
    let stream = crypto::DecryptStream::new(&dek, &header.stream_header()).map_err(crypt_err)?;
    drop(dek);
    decrypt_stream(file, &out, header.as_bytes(), stream)
}

/// Verify the entire selected file before using its ID in a state-changing command.
pub fn managed_container_id(
    input: &Path,
    provider: &impl ManagedKeyProvider,
) -> io::Result<[u8; 16]> {
    let mut file = BufReader::new(open_input(input)?);
    let header = format::ManagedHeader::read(&mut file)?;
    if header.server_id() != provider.server_id() {
        return Err(invalid("Container belongs to a different trusted server"));
    }
    let dek = provider.access(header.id())?;
    let stream = crypto::DecryptStream::new(&dek, &header.stream_header()).map_err(crypt_err)?;
    drop(dek);
    consume_stream(file, header.as_bytes(), stream, io::sink())?;
    Ok(header.id())
}
