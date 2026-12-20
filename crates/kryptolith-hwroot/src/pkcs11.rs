//! Minimal native PKCS#11 v2.40 function-list adapter, Linux LP64/ILP32 C ABI.
//! Loads only a locally chosen trusted absolute module. No key management or
//! secret/private attribute reads. Module runs in this process and is trusted.
use super::*;
use std::{
    ffi::{c_ulong, c_void, CString},
    os::unix::ffi::OsStrExt,
    ptr,
    sync::Mutex,
};
type U = c_ulong;
type R = U;
type F = unsafe extern "C" fn();
type Init = unsafe extern "C" fn(*mut c_void) -> R;
type Open = unsafe extern "C" fn(
    U,
    U,
    *mut c_void,
    Option<unsafe extern "C" fn(U, U, *mut c_void) -> R>,
    *mut U,
) -> R;
type Close = unsafe extern "C" fn(U) -> R;
type Login = unsafe extern "C" fn(U, U, *mut u8, U) -> R;
type Attr = unsafe extern "C" fn(U, U, *mut Attribute, U) -> R;
type FindInit = unsafe extern "C" fn(U, *mut Attribute, U) -> R;
type Find = unsafe extern "C" fn(U, *mut U, U, *mut U) -> R;
type CryptInit = unsafe extern "C" fn(U, *mut Mechanism, U) -> R;
type Crypt = unsafe extern "C" fn(U, *mut u8, U, *mut u8, *mut U) -> R;
#[repr(C)]
struct Attribute {
    kind: U,
    value: *mut c_void,
    len: U,
}
#[repr(C)]
struct Mechanism {
    kind: U,
    param: *mut c_void,
    len: U,
}
#[repr(C)]
struct Oaep {
    hash_alg: U,
    mgf: U,
    source: U,
    data: *mut c_void,
    len: U,
}
// ABI prefix through C_Decrypt, in standard CK_FUNCTION_LIST order.
// Unused entries retain C function pointer slots, never invoked.
#[repr(C)]
struct Functions {
    major: u8,
    minor: u8,
    initialize: Option<Init>,
    finalize: Option<Init>,
    _info_to_pin: [Option<F>; 10],
    open: Option<Open>,
    close: Option<Close>,
    _session_state: [Option<F>; 4],
    login: Option<Login>,
    logout: Option<Close>,
    _object_ops: [Option<F>; 4],
    attr: Option<Attr>,
    _set_attr: Option<F>,
    find_init: Option<FindInit>,
    find: Option<Find>,
    find_final: Option<Close>,
    encrypt_init: Option<CryptInit>,
    encrypt: Option<Crypt>,
    _encrypt_more: [Option<F>; 2],
    decrypt_init: Option<CryptInit>,
    decrypt: Option<Crypt>,
}
type List = unsafe extern "C" fn(*mut *const Functions) -> R;
static LOCK: Mutex<()> = Mutex::new(());
fn ok(rv: R) -> Result<()> {
    if rv == 0 {
        Ok(())
    } else {
        Err(fail(&format!("PKCS#11 operation failed (CK_RV 0x{rv:x})")))
    }
}
fn required<T>(f: Option<T>) -> Result<T> {
    f.ok_or_else(|| fail("PKCS#11 required function not supported"))
}
struct Module {
    handle: *mut c_void,
}
impl Module {
    fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file() {
            return Err(fail(
                "Select a trusted absolute regular PKCS#11 module path (no symlink)",
            ));
        }
        let p = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: explicit locally trusted C library, path NUL-terminated.
        let handle = unsafe { libc::dlopen(p.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Err(fail("PKCS#11 module load failed"));
        }
        Ok(Self { handle })
    }
    fn functions(&self) -> Result<&Functions> {
        // SAFETY: PKCS#11 module specified by operator supplies the standard C symbol.
        let p = unsafe { libc::dlsym(self.handle, c"C_GetFunctionList".as_ptr()) };
        if p.is_null() {
            return Err(fail("PKCS#11 C_GetFunctionList missing"));
        }
        let call: List = unsafe { std::mem::transmute(p) };
        let mut f = ptr::null();
        ok(unsafe { call(&mut f) })?;
        if f.is_null() || !f.is_aligned() {
            return Err(fail("Invalid PKCS#11 function list"));
        }
        // Verify v2.40+ / compatible v3 prefix before using full prefix.
        let major = unsafe { *(f.cast::<u8>()) };
        let minor = unsafe { *f.cast::<u8>().add(1) };
        if !((major == 2 && minor >= 40) || major == 3) {
            return Err(fail("Require PKCS#11 v2.40 or compatible v3 function list"));
        }
        Ok(unsafe { &*f })
    }
}
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.handle);
        }
    }
}
struct Initialized<'a> {
    f: &'a Functions,
}
impl Drop for Initialized<'_> {
    fn drop(&mut self) {
        if let Some(finalize) = self.f.finalize {
            unsafe {
                finalize(ptr::null_mut());
            }
        }
    }
}
struct Session<'a> {
    f: &'a Functions,
    s: U,
    logged: bool,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.logged {
            if let Some(logout) = self.f.logout {
                unsafe {
                    logout(self.s);
                }
            }
        }
        if let Some(close) = self.f.close {
            unsafe {
                close(self.s);
            }
        }
    }
}
impl Session<'_> {
    fn find(&self, class: U, id: &[u8]) -> Result<U> {
        let mut class = class;
        let mut key_type: U = 0;
        let mut id = id.to_vec();
        let mut template = [
            Attribute {
                kind: 0,
                value: (&mut class as *mut U).cast(),
                len: std::mem::size_of::<U>() as U,
            },
            Attribute {
                kind: 0x100,
                value: (&mut key_type as *mut U).cast(),
                len: std::mem::size_of::<U>() as U,
            },
            Attribute {
                kind: 0x102,
                value: id.as_mut_ptr().cast(),
                len: id.len() as U,
            },
        ];
        let init = required(self.f.find_init)?;
        let find = required(self.f.find)?;
        let done = required(self.f.find_final)?;
        ok(unsafe { init(self.s, template.as_mut_ptr(), template.len() as U) })?;
        // Some modules return one result per FindObjects call even when max > 1.
        let attempt = (|| -> Result<U> {
            let mut first = 0;
            let mut total = 0usize;
            for _ in 0..3 {
                let mut handles = [0; 2];
                let mut count = 0;
                ok(unsafe { find(self.s, handles.as_mut_ptr(), 2, &mut count) })?;
                if count > 2 {
                    return Err(fail("PKCS#11 invalid search count"));
                }
                if count == 0 {
                    break;
                }
                if total == 0 {
                    first = handles[0]
                }
                total += count as usize;
                if total > 1 {
                    return Err(fail("PKCS#11 object ID is ambiguous"));
                }
            }
            if total != 1 || first == 0 {
                return Err(fail("PKCS#11 object not found"));
            }
            Ok(first)
        })();
        let finish = ok(unsafe { done(self.s) });
        let h = attempt?;
        finish?;
        Ok(h)
    }
    fn get(&self, object: U, kind: U, max: usize) -> Result<Vec<u8>> {
        let get = required(self.f.attr)?;
        let mut a = Attribute {
            kind,
            value: ptr::null_mut(),
            len: 0,
        };
        ok(unsafe { get(self.s, object, &mut a, 1) })?;
        if a.len == 0 || a.len > max as U {
            return Err(fail("PKCS#11 attribute missing or too large"));
        }
        let mut data = vec![0u8; a.len as usize];
        let cap = data.len();
        a.value = data.as_mut_ptr().cast();
        ok(unsafe { get(self.s, object, &mut a, 1) })?;
        if a.len as usize != cap {
            return Err(fail("PKCS#11 attribute changed length"));
        }
        Ok(data)
    }
    fn flag(&self, object: U, kind: U, expected: bool) -> Result<()> {
        if self.get(object, kind, 1)?.as_slice() != [u8::from(expected)] {
            return Err(fail(
                "PKCS#11 required key security attribute not satisfied",
            ));
        }
        Ok(())
    }
    fn identity(&self, id: &[u8]) -> Result<(U, U, [u8; 32], usize)> {
        let public = self.find(2, id)?;
        let private = self.find(3, id)?;
        // CKA_TOKEN, PRIVATE, SENSITIVE, DECRYPT, LOCAL, NEVER_EXTRACTABLE,
        // ALWAYS_SENSITIVE true; CKA_EXTRACTABLE false. Public encryption required.
        self.flag(public, 1, true)?;
        self.flag(public, 0x104, true)?;
        for attr in [1, 2, 0x103, 0x105, 0x163, 0x164, 0x165] {
            self.flag(private, attr, true)?
        }
        self.flag(private, 0x162, false)?;
        let n = self.get(public, 0x120, 512)?;
        let e = self.get(public, 0x122, 4)?;
        if !matches!(n.len(), 256 | 384 | 512)
            || n[0] & 0x80 == 0
            || n[n.len() - 1] & 1 == 0
            || e.as_slice() != [1, 0, 1]
        {
            return Err(fail("Require RSA 2048/3072/4096, exponent 65537"));
        }
        // Public portions of both objects must match; never request private exponent/value.
        if self.get(private, 0x120, 512)? != n || self.get(private, 0x122, 4)? != e {
            return Err(fail("PKCS#11 public/private key mismatch"));
        }
        let fp = public_fingerprint(&n, &e);
        Ok((public, private, fp, n.len()))
    }
    fn crypt(
        &self,
        key: U,
        input: &[u8],
        decrypt: bool,
        size: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if (decrypt && input.len() != size) || (!decrypt && input.len() != 64) {
            return Err(fail("PKCS#11 RSA input length mismatch"));
        }
        // Explicit CKM_RSA_PKCS_OAEP, CKM_SHA256, CKG_MGF1_SHA256,
        // CKZ_DATA_SPECIFIED with empty label. Context is inside encrypted payload.
        let mut param = Oaep {
            hash_alg: 0x250,
            mgf: 2,
            source: 1,
            data: ptr::null_mut(),
            len: 0,
        };
        let mut mechanism = Mechanism {
            kind: 9,
            param: (&mut param as *mut Oaep).cast(),
            len: std::mem::size_of::<Oaep>() as U,
        };
        let (init, op) = if decrypt {
            (required(self.f.decrypt_init)?, required(self.f.decrypt)?)
        } else {
            (required(self.f.encrypt_init)?, required(self.f.encrypt)?)
        };
        ok(unsafe { init(self.s, &mut mechanism, key) })?;
        let mut source = Zeroizing::new(input.to_vec());
        let mut output = Zeroizing::new(vec![0u8; size]);
        let mut len = size as U;
        ok(unsafe {
            op(
                self.s,
                source.as_mut_ptr(),
                source.len() as U,
                output.as_mut_ptr(),
                &mut len,
            )
        })?;
        if len as usize != if decrypt { 64 } else { size } {
            return Err(fail("PKCS#11 unexpected RSA result length"));
        }
        output.truncate(len as usize);
        Ok(output)
    }
}
fn public_fingerprint(n: &[u8], e: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Kryptolith PKCS11 RSA public v1\0");
    h.update((n.len() as u16).to_be_bytes());
    h.update(n);
    h.update((e.len() as u16).to_be_bytes());
    h.update(e);
    h.finalize().into()
}
fn id(s: &str) -> Result<Vec<u8>> {
    if s.is_empty()
        || s.len() > 128
        || s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fail("Object ID must be 1..64 bytes of lowercase hex"));
    }
    Ok(hex::decode(s)?)
}
fn session<T>(
    module: &Path,
    slot: u64,
    pin: &str,
    f: impl FnOnce(&Session<'_>) -> Result<T>,
) -> Result<T> {
    if pin.is_empty() || pin.len() > 256 || pin.as_bytes().contains(&0) {
        return Err(fail("Invalid PKCS#11 user PIN"));
    }
    let slot = U::try_from(slot)?;
    let _guard = LOCK
        .lock()
        .map_err(|_| fail("PKCS#11 module lock poisoned"))?;
    let module = Module::load(module)?;
    let functions = module.functions()?;
    // Exclusive initialization in this process. No sharing/stealing initialized sessions.
    let init = required(functions.initialize)?;
    required(functions.finalize)?;
    ok(unsafe { init(ptr::null_mut()) })?;
    let _initialized = Initialized { f: functions };
    let open = required(functions.open)?;
    required(functions.close)?;
    required(functions.logout)?;
    let mut s = 0;
    ok(unsafe { open(slot, 4, ptr::null_mut(), None, &mut s) })?;
    if s == 0 {
        return Err(fail("Invalid PKCS#11 session handle"));
    }
    let mut session = Session {
        f: functions,
        s,
        logged: false,
    };
    let mut pin = Zeroizing::new(pin.as_bytes().to_vec());
    let login = required(functions.login)?;
    ok(unsafe { login(s, 1, pin.as_mut_ptr(), pin.len() as U) })?;
    session.logged = true;
    f(&session)
}
pub fn inspect(
    module: &Path,
    slot: u64,
    object_id: &str,
    pin: Zeroizing<String>,
) -> Result<[u8; 32]> {
    let id = id(object_id)?;
    session(module, slot, &pin, |s| Ok(s.identity(&id)?.2))
}
pub struct Pkcs11 {
    module: PathBuf,
    slot: u64,
    id: Vec<u8>,
    binding: Binding,
    pin: Zeroizing<String>,
}
impl Pkcs11 {
    pub fn new(
        module: PathBuf,
        slot: u64,
        object_id: &str,
        expected: [u8; 32],
        pin: Zeroizing<String>,
    ) -> Result<Self> {
        let id = id(object_id)?;
        let binding = Binding {
            kind: Kind::Pkcs11,
            fingerprint: expected,
        }
        .validate()?;
        // Defer hardware login until actual operation (PIN remains only in memory).
        if !module.is_absolute() {
            return Err(fail("PKCS#11 module path must be absolute"));
        }
        Ok(Self {
            module,
            slot,
            id,
            binding,
            pin,
        })
    }
    fn rsa(&self, input: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
        session(&self.module, self.slot, &self.pin, |s| {
            let (public, private, fp, size) = s.identity(&self.id)?;
            if fp != self.binding.fingerprint {
                return Err(fail("PKCS#11 public key fingerprint mismatch"));
            }
            s.crypt(if decrypt { private } else { public }, input, decrypt, size)
        })
    }
}
impl RootProtector for Pkcs11 {
    fn binding(&self) -> Binding {
        self.binding
    }
    fn wrap(&self, plain: &[u8; 64]) -> Result<Vec<u8>> {
        Ok(self.rsa(plain, false)?.to_vec())
    }
    fn unwrap(&self, cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.rsa(cipher, true)
    }
}
