#![forbid(unsafe_code)]
//! Strict, bounded offline KRYPT-V1 encoding. Structural validity is not authentication.
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 8] = b"KRYPT01\0";
pub const HEADER_LEN: usize = 147;
pub const WRAP_OFFSET: usize = 99;
pub const CHUNK_SIZE: usize = 1024 * 1024;
pub const STREAM_OVERHEAD: usize = 17;
pub const METADATA_MAX: usize = 4096;
const DOMAIN: &[u8] = b"KRYPT-V1:offline-wrap\0";

fn bad(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// An offline header. Fixed size; no untrusted KDF parameters or variable allocation.
pub struct Header {
    bytes: [u8; HEADER_LEN],
}

impl Header {
    pub fn new(id: [u8; 16], stream: [u8; 24], salt: [u8; 16], nonce: [u8; 24]) -> Self {
        let mut bytes = [0; HEADER_LEN];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes()); // version
        bytes[10..12].copy_from_slice(&1u16.to_le_bytes()); // suite
        bytes[12] = 1; // offline
        bytes[14..18].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        bytes[18..34].copy_from_slice(&id);
        bytes[34..58].copy_from_slice(&stream);
        bytes[58] = 1; // fixed Argon2id profile
        bytes[59..75].copy_from_slice(&salt);
        bytes[75..99].copy_from_slice(&nonce);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; HEADER_LEN]) -> io::Result<Self> {
        if &bytes[..8] != MAGIC {
            return Err(bad("Not a Kryptolith container"));
        }
        if bytes[8..10] != 1u16.to_le_bytes() || bytes[10..12] != 1u16.to_le_bytes() {
            return Err(bad("Unsupported format or cipher suite"));
        }
        if bytes[12] != 1 {
            return Err(bad(
                "Not an Offline container; use the explicit Managed command",
            ));
        }
        if bytes[13] != 0 || bytes[14..18] != (HEADER_LEN as u32).to_le_bytes() || bytes[58] != 1 {
            return Err(bad("Unsupported header flags, length or KDF profile"));
        }
        Ok(Self { bytes })
    }

    pub fn read(mut reader: impl Read) -> io::Result<Self> {
        let mut bytes = [0u8; HEADER_LEN];
        reader.read_exact(&mut bytes)?;
        Self::from_bytes(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.bytes
    }
    pub fn stream_header(&self) -> [u8; 24] {
        self.bytes[34..58].try_into().expect("fixed layout")
    }
    pub fn salt(&self) -> [u8; 16] {
        self.bytes[59..75].try_into().expect("fixed layout")
    }
    pub fn nonce(&self) -> [u8; 24] {
        self.bytes[75..99].try_into().expect("fixed layout")
    }
    pub fn wrapped_key(&self) -> [u8; 48] {
        self.bytes[99..147].try_into().expect("fixed layout")
    }
    pub fn set_wrapped_key(&mut self, wrapped: [u8; 48]) {
        self.bytes[99..147].copy_from_slice(&wrapped);
    }

    /// The AEAD wrap excludes its own ciphertext. Stream AAD uses ALL header bytes.
    pub fn wrap_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(DOMAIN.len() + WRAP_OFFSET);
        aad.extend_from_slice(DOMAIN);
        aad.extend_from_slice(&self.bytes[..WRAP_OFFSET]);
        aad
    }
}

pub const MANAGED_HEADER_LEN: usize = 74;

/// Managed header contains no DEK and no network endpoint.
pub struct ManagedHeader {
    bytes: [u8; MANAGED_HEADER_LEN],
}
impl ManagedHeader {
    pub fn new(id: [u8; 16], stream: [u8; 24], server_id: [u8; 16]) -> Self {
        let mut bytes = [0; MANAGED_HEADER_LEN];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        bytes[10..12].copy_from_slice(&1u16.to_le_bytes());
        bytes[12] = 2;
        bytes[14..18].copy_from_slice(&(MANAGED_HEADER_LEN as u32).to_le_bytes());
        bytes[18..34].copy_from_slice(&id);
        bytes[34..58].copy_from_slice(&stream);
        bytes[58..74].copy_from_slice(&server_id);
        Self { bytes }
    }
    pub fn read(mut reader: impl Read) -> io::Result<Self> {
        let mut bytes = [0; MANAGED_HEADER_LEN];
        reader.read_exact(&mut bytes)?;
        if &bytes[..8] != MAGIC
            || bytes[8..10] != 1u16.to_le_bytes()
            || bytes[10..12] != 1u16.to_le_bytes()
            || bytes[12] != 2
            || bytes[13] != 0
            || bytes[14..18] != (MANAGED_HEADER_LEN as u32).to_le_bytes()
        {
            return Err(bad("Not a supported Managed container"));
        }
        Ok(Self { bytes })
    }
    pub fn as_bytes(&self) -> &[u8; MANAGED_HEADER_LEN] {
        &self.bytes
    }
    pub fn id(&self) -> [u8; 16] {
        self.bytes[18..34].try_into().expect("fixed layout")
    }
    pub fn stream_header(&self) -> [u8; 24] {
        self.bytes[34..58].try_into().expect("fixed layout")
    }
    pub fn server_id(&self) -> [u8; 16] {
        self.bytes[58..74].try_into().expect("fixed layout")
    }
}

pub struct Metadata {
    pub original_name: String, // display only; never used as output path
    pub original_size: u64,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '\0') || c.is_control())
}

impl Metadata {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if !valid_name(&self.original_name) {
            return Err(bad("Unsupported file name"));
        }
        let name = self.original_name.as_bytes();
        let mut bytes = Vec::with_capacity(10 + name.len());
        bytes.extend_from_slice(&self.original_size.to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(name);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !(10..=METADATA_MAX).contains(&bytes.len()) {
            return Err(bad("Invalid metadata length"));
        }
        let size = u64::from_le_bytes(bytes[..8].try_into().expect("checked length"));
        let name_len =
            u16::from_le_bytes(bytes[8..10].try_into().expect("checked length")) as usize;
        if bytes.len() != 10 + name_len {
            return Err(bad("Invalid name length"));
        }
        let name = std::str::from_utf8(&bytes[10..]).map_err(|_| bad("Invalid UTF-8 metadata"))?;
        if !valid_name(name) {
            return Err(bad("Invalid file name metadata"));
        }
        Ok(Self {
            original_name: name.to_owned(),
            original_size: size,
        })
    }
}

/// Read exactly one bounded ciphertext frame. EOF before FINAL is always an error.
pub fn read_frame(mut reader: impl Read, max_plaintext: usize) -> io::Result<Vec<u8>> {
    if max_plaintext > CHUNK_SIZE {
        return Err(bad("Invalid frame limit"));
    }
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let len = u32::from_le_bytes(size) as usize;
    if !(STREAM_OVERHEAD..=max_plaintext + STREAM_OVERHEAD).contains(&len) {
        return Err(bad("Invalid frame length"));
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn write_frame(mut writer: impl Write, bytes: &[u8]) -> io::Result<()> {
    if !(STREAM_OVERHEAD..=CHUNK_SIZE + STREAM_OVERHEAD).contains(&bytes.len()) {
        return Err(bad("Invalid frame length"));
    }
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(bytes)
}

pub fn require_eof(mut reader: impl Read) -> io::Result<()> {
    let mut tail = [0; 1];
    match reader.read_exact(&mut tail) {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(err) => Err(err),
        Ok(()) => Err(bad("Trailing bytes after FINAL")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_header_layout() {
        let mut h = Header::new([1; 16], [2; 24], [3; 16], [4; 24]);
        h.set_wrapped_key([5; 48]);
        assert_eq!(h.as_bytes().len(), 147);
        let parsed = Header::from_bytes(*h.as_bytes()).unwrap();
        assert_eq!(parsed.wrapped_key(), [5; 48]);
        assert_eq!(parsed.salt(), [3; 16]);
        assert_eq!(parsed.nonce(), [4; 24]);
        assert_eq!(parsed.stream_header(), [2; 24]);
        assert_eq!(parsed.wrap_aad(), h.wrap_aad());
    }

    #[test]
    fn rejects_unknown_profiles() {
        let h = Header::new([0; 16], [0; 24], [0; 16], [0; 24]);
        for offset in [0, 8, 10, 12, 13, 14, 58] {
            let mut bytes = *h.as_bytes();
            bytes[offset] ^= 0x40;
            assert!(Header::from_bytes(bytes).is_err());
        }
    }

    #[test]
    fn metadata_validation_and_frame_limits() {
        let m = Metadata {
            original_name: "test.exe".into(),
            original_size: 42,
        };
        let decoded = Metadata::decode(&m.encode().unwrap()).unwrap();
        assert_eq!(decoded.original_name, m.original_name);
        assert_eq!(decoded.original_size, 42);
        assert!(Metadata {
            original_name: "../outside".into(),
            original_size: 0
        }
        .encode()
        .is_err());
        assert!(Metadata::decode(&[0; 9]).is_err());
        assert!(read_frame(&u32::MAX.to_le_bytes()[..], CHUNK_SIZE).is_err());
        assert!(require_eof(&[1][..]).is_err());
    }
}

#[cfg(test)]
mod rc1_tests;
