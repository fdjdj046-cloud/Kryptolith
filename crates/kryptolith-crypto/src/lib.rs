//! Narrow safe API over libsodium Secretstream and AEAD, plus RustCrypto Argon2id.
//! All native FFI is confined to this crate; no custom crypto primitive.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use libsodium_sys as ffi;
use std::{fmt, mem::MaybeUninit, ptr, sync::OnceLock};
use zeroize::Zeroizing;

const MAX_BLOCK: usize = 1024 * 1024;
const OVERHEAD: usize = 17;

#[derive(Debug)]
pub enum CryptoError {
    Initialization,
    InvalidPassword,
    InvalidLength,
    Authentication,
    Operation,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Initialization => "Cryptographic library initialization failed",
            Self::InvalidPassword => "Password must contain 1–1024 UTF-8 bytes",
            Self::InvalidLength => "Invalid cryptographic input length",
            Self::Authentication => {
                "Authentication failed (incorrect password or altered container)"
            }
            Self::Operation => "Cryptographic operation failed",
        })
    }
}
impl std::error::Error for CryptoError {}

pub type Result<T> = std::result::Result<T, CryptoError>;
type NativeState = ffi::crypto_secretstream_xchacha20poly1305_state;

fn initialize() -> Result<()> {
    static INITIALIZED: OnceLock<bool> = OnceLock::new();
    // sodium_init is called once. Confirm compiled state layout matches the linked library.
    let ok = INITIALIZED.get_or_init(|| unsafe {
        ffi::sodium_init() >= 0
            && ffi::crypto_secretstream_xchacha20poly1305_statebytes()
                == std::mem::size_of::<NativeState>()
    });
    if *ok {
        Ok(())
    } else {
        Err(CryptoError::Initialization)
    }
}

pub struct Key(Zeroizing<[u8; 32]>);

pub fn random<const N: usize>() -> Result<[u8; N]> {
    initialize()?;
    let mut bytes = [0; N];
    // SAFETY: bytes is a writable allocation of N bytes, valid for the duration of this call.
    unsafe { ffi::randombytes_buf(bytes.as_mut_ptr().cast(), N) };
    Ok(bytes)
}

impl Key {
    /// Explicit import/export boundary for the TLS key service. Never log the result.
    pub fn from_secret(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn generate() -> Result<Self> {
        initialize()?;
        let mut bytes = Zeroizing::new([0; 32]);
        // SAFETY: the initialized library writes exactly 32 bytes to this owned key buffer.
        unsafe { ffi::crypto_secretstream_xchacha20poly1305_keygen(bytes.as_mut_ptr()) };
        Ok(Self(bytes))
    }

    pub fn derive(password: &[u8], salt: &[u8; 16]) -> Result<Self> {
        if password.is_empty() || password.len() > 1024 {
            return Err(CryptoError::InvalidPassword);
        }
        let params = Params::new(65_536, 3, 4, Some(32)).map_err(|_| CryptoError::Operation)?;
        // Argon2's allocating helper drops its working Vec without wiping it.
        // Own the 64 MiB block allocation explicitly and wipe it on return,
        // including the error path. This does not guarantee that stack,
        // allocator, swap or native copies have disappeared.
        let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
        let algorithm = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0; 32]);
        algorithm
            .hash_password_into_with_memory(password, salt, &mut key[..], &mut blocks[..])
            .map_err(|_| CryptoError::Operation)?;
        Ok(Self(key))
    }
}

/// Authenticated wrap of an independent 32-byte DEK using the derived KEK.
pub fn wrap(dek: &Key, kek: &Key, nonce: &[u8; 24], aad: &[u8]) -> Result<[u8; 48]> {
    initialize()?;
    let mut out = [0; 48];
    let mut len = 0u64;
    // SAFETY: sodium expects 32-byte keys, 24-byte nonce, 32+16-byte output and valid AAD.
    let rc = unsafe {
        ffi::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.as_mut_ptr(),
            &mut len,
            dek.0.as_ptr(),
            32,
            aad.as_ptr(),
            aad.len() as u64,
            ptr::null(),
            nonce.as_ptr(),
            kek.0.as_ptr(),
        )
    };
    if rc == 0 && len == 48 {
        Ok(out)
    } else {
        Err(CryptoError::Operation)
    }
}

pub fn unwrap(bytes: &[u8; 48], kek: &Key, nonce: &[u8; 24], aad: &[u8]) -> Result<Key> {
    initialize()?;
    let mut key = Zeroizing::new([0; 32]);
    let mut len = 0u64;
    // SAFETY: ciphertext is exactly 48 bytes and output capacity is 32 bytes; all inputs live.
    let rc = unsafe {
        ffi::crypto_aead_xchacha20poly1305_ietf_decrypt(
            key.as_mut_ptr(),
            &mut len,
            ptr::null_mut(),
            bytes.as_ptr(),
            48,
            aad.as_ptr(),
            aad.len() as u64,
            nonce.as_ptr(),
            kek.0.as_ptr(),
        )
    };
    if rc == 0 && len == 32 {
        Ok(Key(key))
    } else {
        Err(CryptoError::Authentication)
    }
}

struct State(Box<MaybeUninit<NativeState>>);
impl State {
    fn new() -> Self {
        Self(Box::new(MaybeUninit::zeroed()))
    }
    fn ptr(&mut self) -> *mut NativeState {
        self.0.as_mut_ptr()
    }
}
impl Drop for State {
    fn drop(&mut self) {
        // SAFETY: allocation is live, writable, and sized for the native state; no initialized Rust
        // value is read. Wipe even when initialization failed. This is best effort, not a dump defense.
        unsafe { ffi::sodium_memzero(self.ptr().cast(), std::mem::size_of::<NativeState>()) };
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tag {
    Message,
    Final,
}
impl Tag {
    fn native(self) -> u8 {
        match self {
            Self::Message => 0,
            Self::Final => 3,
        }
    }
}

pub struct EncryptStream {
    state: State,
    finalized: bool,
}
impl EncryptStream {
    pub fn new(key: &Key) -> Result<(Self, [u8; 24])> {
        initialize()?;
        let mut state = State::new();
        let mut header = [0; 24];
        // SAFETY: native state pointer is aligned and allocated, header/key have required sizes.
        let rc = unsafe {
            ffi::crypto_secretstream_xchacha20poly1305_init_push(
                state.ptr(),
                header.as_mut_ptr(),
                key.0.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(CryptoError::Operation);
        }
        Ok((
            Self {
                state,
                finalized: false,
            },
            header,
        ))
    }

    pub fn push(&mut self, data: &[u8], aad: &[u8], tag: Tag) -> Result<Vec<u8>> {
        if self.finalized || data.len() > MAX_BLOCK || (tag == Tag::Final && !data.is_empty()) {
            return Err(CryptoError::InvalidLength);
        }
        let mut out = vec![0; data.len() + OVERHEAD];
        let empty = [0u8];
        let data_ptr = if data.is_empty() {
            empty.as_ptr()
        } else {
            data.as_ptr()
        };
        let mut len = 0u64;
        // SAFETY: initialized and exclusive state. Output has message+17 bytes; all lengths bounded.
        let rc = unsafe {
            ffi::crypto_secretstream_xchacha20poly1305_push(
                self.state.ptr(),
                out.as_mut_ptr(),
                &mut len,
                data_ptr,
                data.len() as u64,
                aad.as_ptr(),
                aad.len() as u64,
                tag.native(),
            )
        };
        if rc != 0 || len != out.len() as u64 {
            self.finalized = true;
            return Err(CryptoError::Operation);
        }
        self.finalized = tag == Tag::Final;
        Ok(out)
    }
}

pub struct DecryptStream {
    state: State,
    finalized: bool,
}
impl DecryptStream {
    pub fn new(key: &Key, header: &[u8; 24]) -> Result<Self> {
        initialize()?;
        let mut state = State::new();
        // SAFETY: native state allocation and fixed-size header/key live for this call.
        let rc = unsafe {
            ffi::crypto_secretstream_xchacha20poly1305_init_pull(
                state.ptr(),
                header.as_ptr(),
                key.0.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(CryptoError::Authentication);
        }
        Ok(Self {
            state,
            finalized: false,
        })
    }

    pub fn pull(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Tag)> {
        if self.finalized || !(OVERHEAD..=MAX_BLOCK + OVERHEAD).contains(&ciphertext.len()) {
            return Err(CryptoError::InvalidLength);
        }
        let expected = ciphertext.len() - OVERHEAD;
        let mut out = Zeroizing::new(vec![0; expected.max(1)]);
        let mut len = 0u64;
        let mut tag = 0u8;
        // SAFETY: exclusive initialized state and output capacity exactly ciphertext-17 bytes.
        // Allocate one valid byte even for a zero-byte plaintext.
        let rc = unsafe {
            ffi::crypto_secretstream_xchacha20poly1305_pull(
                self.state.ptr(),
                out.as_mut_ptr(),
                &mut len,
                &mut tag,
                ciphertext.as_ptr(),
                ciphertext.len() as u64,
                aad.as_ptr(),
                aad.len() as u64,
            )
        };
        if rc != 0 || len != expected as u64 {
            self.finalized = true;
            return Err(CryptoError::Authentication);
        }
        out.truncate(expected);
        match tag {
            0 => Ok((out, Tag::Message)),
            3 if out.is_empty() => {
                self.finalized = true;
                Ok((out, Tag::Final))
            }
            _ => {
                self.finalized = true;
                Err(CryptoError::Authentication)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn argon2id_reference_vector() {
        // Public test input, cross-checked against argon2-cffi/libargon2 25.1.0.
        let salt = std::array::from_fn(|i| i as u8);
        let key = Key::derive(b"Kryptolith public test vector", &salt).unwrap();
        let expected = [
            0x58, 0x86, 0x20, 0xc9, 0xf4, 0xd9, 0x86, 0xaf, 0xcd, 0x94, 0xd5, 0xd3, 0x2e, 0xf8,
            0xb8, 0x06, 0x33, 0xea, 0x34, 0xb3, 0xe0, 0x34, 0x7d, 0x42, 0x5f, 0xad, 0x85, 0x09,
            0x87, 0x52, 0xa2, 0x5f,
        ];
        assert_eq!(&key.0[..], &expected);
    }

    #[test]
    fn auth_and_final() {
        let key = Key::generate().unwrap();
        let (mut push, header) = EncryptStream::new(&key).unwrap();
        let data = push.push(b"data", b"aad", Tag::Message).unwrap();
        let final_frame = push.push(b"", b"aad", Tag::Final).unwrap();
        assert!(push.push(b"x", b"aad", Tag::Message).is_err());
        let mut pull = DecryptStream::new(&key, &header).unwrap();
        assert_eq!(&pull.pull(&data, b"aad").unwrap().0[..], b"data");
        assert_eq!(pull.pull(&final_frame, b"aad").unwrap().1, Tag::Final);
        assert!(pull.pull(&data, b"aad").is_err());
        let mut rejected = DecryptStream::new(&key, &header).unwrap();
        assert!(rejected.pull(&data, b"wrong aad").is_err());
    }
}

/// Ed25519 secret material is never returned through the signing interface.
/// Expanded key copies are zeroized on drop (best effort).
pub struct SigningKey {
    secret: Zeroizing<[u8; 64]>,
    public: [u8; 32],
}
impl SigningKey {
    pub fn from_seed(seed: &Key) -> Result<Self> {
        initialize()?;
        let mut secret = Zeroizing::new([0; 64]);
        let mut public = [0; 32];
        // SAFETY: libsodium Ed25519 expects 32-byte seed/public, 64-byte secret.
        let rc = unsafe {
            ffi::crypto_sign_seed_keypair(public.as_mut_ptr(), secret.as_mut_ptr(), seed.0.as_ptr())
        };
        if rc != 0 {
            return Err(CryptoError::Operation);
        }
        Ok(Self { secret, public })
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        initialize()?;
        let mut signature = [0; 64];
        let mut len = 0u64;
        // SAFETY: fixed-size writable output, initialized secret and live input.
        let rc = unsafe {
            ffi::crypto_sign_detached(
                signature.as_mut_ptr(),
                &mut len,
                message.as_ptr(),
                message.len() as u64,
                self.secret.as_ptr(),
            )
        };
        if rc == 0 && len == 64 {
            Ok(signature)
        } else {
            Err(CryptoError::Operation)
        }
    }
}
pub fn verify_signature(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    initialize()?;
    // SAFETY: fixed-size signature/public input and valid message slice.
    if unsafe {
        ffi::crypto_sign_verify_detached(
            signature.as_ptr(),
            message.as_ptr(),
            message.len() as u64,
            public.as_ptr(),
        )
    } == 0
    {
        Ok(())
    } else {
        Err(CryptoError::Authentication)
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;
    #[test]
    fn ed25519_rfc8032_vector_one() {
        let seed = Key::from_secret(Zeroizing::new([
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ]));
        let key = SigningKey::from_seed(&seed).unwrap();
        let public = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let expected = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
            0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
            0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
            0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        assert_eq!(key.public_key(), public);
        assert_eq!(key.sign(b"").unwrap(), expected);
        verify_signature(&public, b"", &expected).unwrap();
        assert!(verify_signature(&public, b"x", &expected).is_err());
    }
}
