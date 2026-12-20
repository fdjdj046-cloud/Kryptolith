//! Narrow C ABI for the local Studio GUI. The caller must observe the C header contract.
//! No one gets raw DEK bytes through this boundary.
use kryptolith_core::ManagedKeyProvider;
use kryptolith_protocol::ManagedClient;
use std::{
    io,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
};
use zeroize::Zeroizing;

const ABI: u32 = 1;
const TEXT_MAX: usize = 32768;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KSlice {
    pub data: *const u8,
    pub len: usize,
}
#[repr(C)]
pub struct KRequest {
    pub abi_version: u32,
    pub operation: u32,
    pub input: KSlice,
    pub output: KSlice,
    pub credential: KSlice,
    pub server_url: KSlice,
    pub ca_path: KSlice,
    pub subject: KSlice,
}
#[repr(C)]
#[derive(Default)]
pub struct KResult {
    pub bytes: u64,
    pub id: [u8; 16],
    pub id_kind: u8,
    pub pending: u8,
    pub reserved: [u8; 6],
}

fn fail(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

unsafe fn text(s: &KSlice, limit: usize) -> io::Result<&str> {
    if s.len > limit || (s.len != 0 && s.data.is_null()) {
        return Err(fail("Invalid input buffer length"));
    }
    if s.len == 0 {
        return Ok("");
    }
    // SAFETY: caller provides readable memory as specified by the C ABI contract; checked bounds.
    let bytes = unsafe { slice::from_raw_parts(s.data, s.len) };
    if bytes.contains(&0) {
        return Err(fail("Embedded NUL is not supported"));
    }
    str::from_utf8(bytes).map_err(|_| fail("Input must be UTF-8"))
}
fn required(s: &str) -> io::Result<&str> {
    if s.is_empty() {
        Err(fail("Required field is empty"))
    } else {
        Ok(s)
    }
}

unsafe fn execute(r: &KRequest, result: &mut KResult) -> io::Result<()> {
    // All buffers copied/referenced only during this call.
    let source = unsafe { text(&r.input, TEXT_MAX) }?;
    let target = unsafe { text(&r.output, TEXT_MAX) }?;
    let secret = Zeroizing::new(unsafe { text(&r.credential, 1024) }?.to_owned());
    let url = unsafe { text(&r.server_url, 2048) }?;
    let ca = unsafe { text(&r.ca_path, TEXT_MAX) }?;
    let subject = unsafe { text(&r.subject, 32) }?;
    match r.operation {
        1 | 2 => {
            let source = Path::new(required(source)?);
            let target = Path::new(required(target)?);
            if r.operation == 1 {
                if secret.chars().count() < 12 {
                    return Err(fail("Choose at least 12 password characters"));
                }
                result.bytes = kryptolith_core::encrypt_file(source, target, secret.as_bytes())?;
            } else {
                result.bytes = kryptolith_core::decrypt_file(source, target, secret.as_bytes())?;
            }
        }
        3..=9 => {
            let provider =
                ManagedClient::connect(required(url)?, Path::new(required(ca)?), secret)?;
            match r.operation {
                3 => {
                    let value = kryptolith_core::encrypt_managed(
                        Path::new(required(source)?),
                        Path::new(required(target)?),
                        &provider,
                    )?;
                    result.bytes = value.bytes;
                    result.id = value.id;
                    result.id_kind = 1;
                    result.pending = u8::from(!value.committed);
                }
                4 => {
                    result.bytes = kryptolith_core::decrypt_managed(
                        Path::new(required(source)?),
                        Path::new(required(target)?),
                        &provider,
                    )?
                }
                5 | 6 | 7 => {
                    let id = kryptolith_core::managed_container_id(
                        Path::new(required(source)?),
                        &provider,
                    )?;
                    match r.operation {
                        5 => provider.grant(id, required(subject)?)?,
                        6 => provider.revoke(id, required(subject)?)?,
                        _ => provider.commit(id)?,
                    }
                    result.id = id;
                    result.id_kind = 1;
                }
                8 => {
                    result.id = provider.server_id();
                    result.id_kind = 2;
                }
                9 => {
                    let mut id = [0; 16];
                    hex::decode_to_slice(required(source)?, &mut id)
                        .map_err(|_| fail("Invalid container ID"))?;
                    provider.revoke(id, required(subject)?)?;
                    result.id = id;
                    result.id_kind = 1;
                }
                _ => unreachable!(),
            }
        }
        _ => return Err(fail("Unsupported operation")),
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn kryptolith_abi_version() -> u32 {
    ABI
}

/// # Safety
/// Caller must supply correctly aligned, non-overlapping, valid request/result and error buffers,
/// and valid readable underlying slices for the duration of the call. See kryptolith.h.
#[no_mangle]
pub unsafe extern "C" fn kryptolith_run(
    r: *const KRequest,
    out: *mut KResult,
    err: *mut u8,
    cap: usize,
) -> i32 {
    if err.is_null() || !(1..=4096).contains(&cap) {
        return 3;
    }
    // SAFETY: valid caller-supplied error buffer, nonoverlapping by contract; initialize NUL.
    unsafe { ptr::write(err, 0) };
    if r.is_null() || out.is_null() || !r.is_aligned() || !out.is_aligned() {
        unsafe { write_error(err, cap, "Invalid request/result pointer") };
        return 3;
    }
    // SAFETY: caller supplies these valid aligned objects without overlap.
    let r = unsafe { &*r };
    unsafe { ptr::write(out, KResult::default()) };
    if r.abi_version != ABI || !(1..=9).contains(&r.operation) {
        unsafe { write_error(err, cap, "Unsupported ABI version or operation") };
        return 3;
    }
    let mut result = KResult::default();
    let action = catch_unwind(AssertUnwindSafe(|| unsafe { execute(r, &mut result) }));
    match action {
        Ok(Ok(())) => {
            let status = if result.pending != 0 { 2 } else { 0 };
            unsafe { ptr::write(out, result) };
            if status == 2 {
                unsafe {
                    write_error(err,cap,"Ciphertext saved; server commit not confirmed. Owner can recover and retry commit.")
                };
            }
            status
        }
        Ok(Err(e)) => {
            unsafe { write_error(err, cap, &e.to_string()) };
            1
        }
        Err(_) => {
            unsafe { write_error(err, cap, "Unexpected internal error") };
            1
        }
    }
}

unsafe fn write_error(ptr: *mut u8, cap: usize, message: &str) {
    let mut len = message.len().min(cap - 1);
    while !message.is_char_boundary(len) {
        len -= 1;
    }
    // SAFETY: caller provides cap writable bytes; len < cap and source is a distinct Rust str.
    unsafe {
        std::ptr::copy_nonoverlapping(message.as_ptr(), ptr, len);
        std::ptr::write(ptr.add(len), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn as_slice(s: &str) -> KSlice {
        KSlice {
            data: s.as_ptr(),
            len: s.len(),
        }
    }
    #[test]
    fn rejects_bad_abi_and_null() {
        let empty = as_slice("");
        let mut r = KRequest {
            abi_version: 99,
            operation: 1,
            input: empty,
            output: empty,
            credential: empty,
            server_url: empty,
            ca_path: empty,
            subject: empty,
        };
        let mut out = KResult::default();
        let mut err = [0; 128];
        assert_eq!(
            unsafe { kryptolith_run(&r, &mut out, err.as_mut_ptr(), err.len()) },
            3
        );
        assert_eq!(
            unsafe { kryptolith_run(ptr::null(), &mut out, err.as_mut_ptr(), err.len()) },
            3
        );
        r.abi_version = 1;
        r.input = KSlice {
            data: ptr::null(),
            len: 1,
        };
        assert_eq!(
            unsafe { kryptolith_run(&r, &mut out, err.as_mut_ptr(), err.len()) },
            1
        );
    }
    #[test]
    fn offline_roundtrip_via_abi() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("a.bin");
        let enc = dir.path().join("a.krypt");
        let dst = dir.path().join("out.bin");
        std::fs::write(&source, b"test").unwrap();
        let empty = as_slice("");
        let passwd = as_slice("public test credential");
        let mut r = KRequest {
            abi_version: 1,
            operation: 1,
            input: as_slice(source.to_str().unwrap()),
            output: as_slice(enc.to_str().unwrap()),
            credential: passwd,
            server_url: empty,
            ca_path: empty,
            subject: empty,
        };
        let mut out = KResult::default();
        let mut err = [0; 1024];
        assert_eq!(
            unsafe { kryptolith_run(&r, &mut out, err.as_mut_ptr(), err.len()) },
            0
        );
        assert_eq!(out.bytes, 4);
        r.operation = 2;
        r.input = as_slice(enc.to_str().unwrap());
        r.output = as_slice(dst.to_str().unwrap());
        assert_eq!(
            unsafe { kryptolith_run(&r, &mut out, err.as_mut_ptr(), err.len()) },
            0
        );
        assert_eq!(std::fs::read(dst).unwrap(), b"test");
    }
}

/// Additive signing ABI v1, independent of the existing file SDK ABI.
#[repr(C)]
pub struct KSigningRequest {
    pub abi_version: u32,
    pub operation: u32,
    pub days: u32,
    pub reserved: u32,
    pub input: KSlice,
    pub document: KSlice,
    pub key: KSlice,
    pub output: KSlice,
    pub credential: KSlice,
    pub product: KSlice,
    pub subject: KSlice,
    pub server_id: KSlice,
    pub server_url: KSlice,
    pub ca_path: KSlice,
}

unsafe fn execute_signing(r: &KSigningRequest, result: &mut KResult) -> io::Result<()> {
    use kryptolith_integrity as integrity;
    let input = unsafe { text(&r.input, TEXT_MAX) }?;
    let document = unsafe { text(&r.document, TEXT_MAX) }?;
    let key = unsafe { text(&r.key, TEXT_MAX) }?;
    let output = unsafe { text(&r.output, TEXT_MAX) }?;
    let secret = Zeroizing::new(unsafe { text(&r.credential, 1024) }?.to_owned());
    let product = unsafe { text(&r.product, 32) }?;
    let subject = unsafe { text(&r.subject, 32) }?;
    let server_id = unsafe { text(&r.server_id, 32) }?;
    let url = unsafe { text(&r.server_url, 2048) }?;
    let ca = unsafe { text(&r.ca_path, TEXT_MAX) }?;
    match r.operation {
        10 => integrity::generate_key(Path::new(required(output)?), secret.as_bytes())?,
        11 => integrity::export_public(
            Path::new(required(key)?),
            Path::new(required(output)?),
            secret.as_bytes(),
        )?,
        12 => {
            result.bytes = integrity::sign_file(
                Path::new(required(input)?),
                Path::new(required(key)?),
                Path::new(required(output)?),
                secret.as_bytes(),
            )?
        }
        13 => {
            result.bytes = integrity::verify_file(
                Path::new(required(input)?),
                Path::new(required(document)?),
                Path::new(required(key)?),
            )?
        }
        14 | 16 => {
            let server = if r.operation == 16 {
                let mut id = [0; 16];
                hex::decode_to_slice(required(server_id)?, &mut id)
                    .map_err(|_| fail("Invalid server ID"))?;
                Some(id)
            } else {
                None
            };
            let c = integrity::issue_license(
                Path::new(required(key)?),
                Path::new(required(output)?),
                secret.as_bytes(),
                integrity::Issue {
                    product: required(product)?,
                    subject: required(subject)?,
                    days: r.days,
                    server,
                },
            )?;
            result.id = c.id;
            result.id_kind = 3;
            result.bytes = c.expires;
        }
        15 | 17 => {
            let path = Path::new(required(document)?);
            let public = Path::new(required(key)?);
            let v = if r.operation == 15 {
                integrity::verify_offline_license(
                    path,
                    public,
                    required(product)?,
                    required(subject)?,
                )?
            } else {
                let client =
                    ManagedClient::connect(required(url)?, Path::new(required(ca)?), secret)?;
                client.verify_online_license(
                    path,
                    public,
                    required(product)?,
                    required(subject)?,
                )?
            };
            result.id = v.claims.id;
            result.id_kind = 3;
            result.bytes = v.claims.expires;
        }
        _ => return Err(fail("Unsupported signing operation")),
    }
    Ok(())
}
#[no_mangle]
pub extern "C" fn kryptolith_signing_abi_version() -> u32 {
    1
}

/// # Safety
/// Same request/result/error-buffer requirements as kryptolith_run.
#[no_mangle]
pub unsafe extern "C" fn kryptolith_signing_run(
    r: *const KSigningRequest,
    out: *mut KResult,
    err: *mut u8,
    cap: usize,
) -> i32 {
    if err.is_null() || !(1..=4096).contains(&cap) {
        return 3;
    }
    unsafe { ptr::write(err, 0) };
    if r.is_null() || out.is_null() || !r.is_aligned() || !out.is_aligned() {
        unsafe { write_error(err, cap, "Invalid signing request/result pointer") };
        return 3;
    }
    let r = unsafe { &*r };
    unsafe { ptr::write(out, KResult::default()) };
    if r.abi_version != 1 || r.reserved != 0 || !(10..=17).contains(&r.operation) {
        unsafe { write_error(err, cap, "Unsupported signing ABI or operation") };
        return 3;
    }
    let mut result = KResult::default();
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        execute_signing(r, &mut result)
    })) {
        Ok(Ok(())) => {
            unsafe { ptr::write(out, result) };
            0
        }
        Ok(Err(e)) => {
            unsafe { write_error(err, cap, &e.to_string()) };
            1
        }
        Err(_) => {
            unsafe { write_error(err, cap, "Unexpected signing error") };
            1
        }
    }
}

/// Additive device ABI v1. The legacy file and signing ABIs remain unchanged.
#[repr(C)]
pub struct KDeviceRequest {
    pub abi_version: u32,
    pub operation: u32,
    pub days: u32,
    pub reserved: u32,
    pub key: KSlice,
    pub document: KSlice,
    pub device_public: KSlice,
    pub locator: KSlice,
    pub provider: KSlice,
    pub output: KSlice,
    pub credential: KSlice,
    pub token: KSlice,
    pub product: KSlice,
    pub subject: KSlice,
    pub server_id: KSlice,
    pub server_url: KSlice,
    pub ca_path: KSlice,
}
#[repr(C)]
#[derive(Default)]
pub struct KDeviceResult {
    pub expires: u64,
    pub device_id: [u8; 32],
    pub license_id: [u8; 16],
    pub id_kind: u8,
    pub reserved: [u8; 7],
}
unsafe fn execute_device(r: &KDeviceRequest, result: &mut KDeviceResult) -> io::Result<()> {
    use kryptolith_device as device;
    use kryptolith_integrity as integrity;
    let key = unsafe { text(&r.key, TEXT_MAX) }?;
    let document = unsafe { text(&r.document, TEXT_MAX) }?;
    let device_public = unsafe { text(&r.device_public, TEXT_MAX) }?;
    let locator = unsafe { text(&r.locator, TEXT_MAX) }?;
    let provider = unsafe { text(&r.provider, 32) }?;
    let output = unsafe { text(&r.output, TEXT_MAX) }?;
    let secret = Zeroizing::new(unsafe { text(&r.credential, 1024) }?.to_owned());
    let token = Zeroizing::new(unsafe { text(&r.token, 1024) }?.to_owned());
    let product = unsafe { text(&r.product, 32) }?;
    let subject = unsafe { text(&r.subject, 32) }?;
    let server_id = unsafe { text(&r.server_id, 32) }?;
    let url = unsafe { text(&r.server_url, 2048) }?;
    let ca = unsafe { text(&r.ca_path, TEXT_MAX) }?;
    match r.operation {
        20 => device::generate_software(Path::new(required(output)?), secret.as_bytes())?,
        21 => {
            let signer = device::create_windows_device(required(locator)?)?;
            result.device_id = signer.public().id();
            result.id_kind = 4;
        }
        22 => {
            let signer =
                device::open_provider(required(provider)?, required(locator)?, secret.as_bytes())?;
            result.device_id = device::export_public(&*signer, Path::new(required(output)?))?;
            result.id_kind = 4;
        }
        23 | 24 => {
            let server = if r.operation == 24 {
                let mut b = [0; 16];
                hex::decode_to_slice(required(server_id)?, &mut b)
                    .map_err(|_| fail("Invalid server ID"))?;
                Some(b)
            } else {
                None
            };
            let public = device::read_public(Path::new(required(device_public)?))?;
            let c = integrity::issue_bound_license(
                Path::new(required(key)?),
                Path::new(required(output)?),
                secret.as_bytes(),
                integrity::Issue {
                    product: required(product)?,
                    subject: required(subject)?,
                    days: r.days,
                    server,
                },
                &public,
            )?;
            result.device_id = public.id();
            result.license_id = c.id;
            result.expires = c.expires;
            result.id_kind = 3;
        }
        25 | 26 => {
            let signer =
                device::open_provider(required(provider)?, required(locator)?, secret.as_bytes())?;
            let path = Path::new(required(document)?);
            let public = Path::new(required(key)?);
            let v = if r.operation == 25 {
                integrity::verify_bound_offline(
                    path,
                    public,
                    required(product)?,
                    required(subject)?,
                    &*signer,
                )?
            } else {
                ManagedClient::connect(required(url)?, Path::new(required(ca)?), token)?
                    .verify_bound_online(
                        path,
                        public,
                        required(product)?,
                        required(subject)?,
                        &*signer,
                    )?
            };
            result.device_id = signer.public().id();
            result.license_id = v.claims.id;
            result.expires = v.claims.expires;
            result.id_kind = 3;
        }
        _ => return Err(fail("Unsupported device operation")),
    }
    Ok(())
}
#[no_mangle]
pub extern "C" fn kryptolith_device_abi_version() -> u32 {
    1
}
/// # Safety
/// Caller must observe the same pointer/length and non-overlap contract as kryptolith_run.
#[no_mangle]
pub unsafe extern "C" fn kryptolith_device_run(
    r: *const KDeviceRequest,
    out: *mut KDeviceResult,
    err: *mut u8,
    cap: usize,
) -> i32 {
    if err.is_null() || !(1..=4096).contains(&cap) {
        return 3;
    }
    unsafe { ptr::write(err, 0) };
    if r.is_null() || out.is_null() || !r.is_aligned() || !out.is_aligned() {
        unsafe { write_error(err, cap, "Invalid device request/result pointer") };
        return 3;
    }
    let r = unsafe { &*r };
    unsafe { ptr::write(out, KDeviceResult::default()) };
    if r.abi_version != 1 || r.reserved != 0 || !(20..=26).contains(&r.operation) {
        unsafe { write_error(err, cap, "Unsupported device ABI or operation") };
        return 3;
    }
    let mut result = KDeviceResult::default();
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        execute_device(r, &mut result)
    })) {
        Ok(Ok(())) => {
            unsafe { ptr::write(out, result) };
            0
        }
        Ok(Err(e)) => {
            unsafe { write_error(err, cap, &e.to_string()) };
            1
        }
        Err(_) => {
            unsafe { write_error(err, cap, "Unexpected device SDK error") };
            1
        }
    }
}

#[repr(C)]
pub struct KKmsRequest {
    pub abi_version: u32,
    pub operation: u32,
    pub expected_version: u32,
    pub reserved: u32,
    pub server_url: KSlice,
    pub ca_path: KSlice,
    pub token: KSlice,
}
#[no_mangle]
pub extern "C" fn kryptolith_kms_abi_version() -> u32 {
    1
}
/// # Safety
/// Caller provides aligned request and valid non-overlapping input/output buffers.
/// json_cap must equal MAX_RESPONSE+1, including the terminating NUL.
#[no_mangle]
pub unsafe extern "C" fn kryptolith_kms_run(
    r: *const KKmsRequest,
    json: *mut u8,
    json_cap: usize,
    err: *mut u8,
    err_cap: usize,
) -> i32 {
    if err.is_null() || !(1..=4096).contains(&err_cap) {
        return 3;
    }
    unsafe {
        ptr::write(err, 0);
    }
    if json.is_null()
        || json_cap != kryptolith_kms::MAX_RESPONSE + 1
        || r.is_null()
        || !r.is_aligned()
    {
        unsafe {
            write_error(err, err_cap, "Invalid KMS buffers");
        }
        return 3;
    }
    unsafe {
        ptr::write(json, 0);
    }
    let r = unsafe { &*r };
    if r.abi_version != 1 || r.reserved != 0 || !(30..=32).contains(&r.operation) {
        unsafe {
            write_error(err, err_cap, "Unsupported KMS ABI or operation");
        }
        return 3;
    }
    let action = catch_unwind(AssertUnwindSafe(|| -> io::Result<Vec<u8>> {
        let url = unsafe { text(&r.server_url, 2048) }?;
        let ca = unsafe { text(&r.ca_path, TEXT_MAX) }?;
        let token = Zeroizing::new(unsafe { text(&r.token, 64) }?.to_owned());
        let client = kryptolith_protocol::KmsClient::connect(
            required(url)?,
            Path::new(required(ca)?),
            token,
        )?;
        let bytes = match r.operation {
            30 => serde_json::to_vec(&client.status()?),
            31 => serde_json::to_vec(&client.audit()?),
            32 => serde_json::to_vec(&client.rotate(i64::from(r.expected_version))?),
            _ => unreachable!(),
        }
        .map_err(|_| fail("KMS response serialization failed"))?;
        if bytes.len() >= json_cap {
            return Err(fail("KMS response too large"));
        }
        Ok(bytes)
    }));
    match action {
        Ok(Ok(bytes)) => {
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), json, bytes.len());
                ptr::write(json.add(bytes.len()), 0);
            }
            0
        }
        Ok(Err(e)) => {
            unsafe {
                write_error(err, err_cap, &e.to_string());
            }
            1
        }
        Err(_) => {
            unsafe {
                write_error(err, err_cap, "Internal KMS error");
            }
            1
        }
    }
}

/// Verification/staging ABI only. Release signing and trust initialization
/// deliberately remain in the offline CLI.
#[repr(C)]
pub struct KUpdateRequest {
    pub abi_version: u32,
    pub operation: u32,
    pub state: KSlice,
    pub manifest: KSlice,
    pub payload: KSlice,
    pub signature1: KSlice,
    pub signature2: KSlice,
    pub signature3: KSlice,
    pub destination: KSlice,
}
#[no_mangle]
pub extern "C" fn kryptolith_update_abi_version() -> u32 {
    1
}
/// # Safety
/// Caller supplies aligned valid request and readable/writable disjoint buffers.
/// json_cap must be 65537 bytes (including NUL).
#[no_mangle]
pub unsafe extern "C" fn kryptolith_update_run(
    r: *const KUpdateRequest,
    json: *mut u8,
    json_cap: usize,
    err: *mut u8,
    err_cap: usize,
) -> i32 {
    if err.is_null() || !(1..=4096).contains(&err_cap) {
        return 3;
    }
    unsafe { ptr::write(err, 0) };
    if r.is_null()
        || !r.is_aligned()
        || json.is_null()
        || json_cap != kryptolith_update::MAX_RESPONSE + 1
    {
        unsafe { write_error(err, err_cap, "Invalid update buffers") };
        return 3;
    }
    unsafe { ptr::write(json, 0) };
    let r = unsafe { &*r };
    if r.abi_version != 1 || !(40..=43).contains(&r.operation) {
        unsafe { write_error(err, err_cap, "Unsupported update ABI or operation") };
        return 3;
    }
    let action = catch_unwind(AssertUnwindSafe(
        || -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let state = Path::new(required(unsafe { text(&r.state, TEXT_MAX) }?)?);
            let value = match r.operation {
                40 => serde_json::to_value(kryptolith_update::status(state)?)?,
                41 | 42 => {
                    let manifest = Path::new(required(unsafe { text(&r.manifest, TEXT_MAX) }?)?);
                    let payload = Path::new(required(unsafe { text(&r.payload, TEXT_MAX) }?)?);
                    let mut sigs = vec![
                        std::path::PathBuf::from(required(unsafe {
                            text(&r.signature1, TEXT_MAX)
                        }?)?),
                        std::path::PathBuf::from(required(unsafe {
                            text(&r.signature2, TEXT_MAX)
                        }?)?),
                    ];
                    let third = unsafe { text(&r.signature3, TEXT_MAX) }?;
                    if !third.is_empty() {
                        sigs.push(third.into())
                    }
                    let report = if r.operation == 41 {
                        kryptolith_update::check(state, manifest, payload, &sigs)?
                    } else {
                        kryptolith_update::stage(
                            state,
                            manifest,
                            payload,
                            &sigs,
                            Path::new(required(unsafe { text(&r.destination, TEXT_MAX) }?)?),
                        )?
                    };
                    serde_json::to_value(report)?
                }
                43 => serde_json::to_value(kryptolith_update::verify_staged(
                    state,
                    Path::new(required(unsafe { text(&r.destination, TEXT_MAX) }?)?),
                )?)?,
                _ => unreachable!(),
            };
            let b = serde_json::to_vec(&value)?;
            if b.len() >= json_cap {
                return Err(fail("Update response too large").into());
            }
            Ok(b)
        },
    ));
    match action {
        Ok(Ok(bytes)) => {
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), json, bytes.len());
                ptr::write(json.add(bytes.len()), 0)
            };
            0
        }
        Ok(Err(e)) => {
            unsafe { write_error(err, err_cap, &e.to_string()) };
            1
        }
        Err(_) => {
            unsafe { write_error(err, err_cap, "Internal update error") };
            1
        }
    }
}
