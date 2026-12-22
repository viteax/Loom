use crate::wide;
use std::{
    collections::HashMap,
    ffi::{c_char, c_void},
    ptr::null,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    thread,
    time::Duration,
};

const SYSTEM32_ONLY: u32 = 0x800;
const FIELD_LIMIT: u32 = 64 << 10;
const RETRY: Duration = Duration::from_millis(100);
const FAILED: i32 = 0x8000_4005_u32 as i32;
const INVALID_WINDOW: i32 = 0x8007_0578_u32 as i32;

type Guid = [u32; 4];

#[repr(C)]
struct ClientData {
    version: u32,
    length: u32,
    json: *const u8,
    hash: *const u16,
}

#[repr(C)]
struct Options {
    version: u32,
    timeout: u32,
    credential_count: u32,
    credentials: *const c_void,
    extension_count: u32,
    extensions: *const c_void,
    attachment: u32,
    user_verification: u32,
    flags: u32,
    app_id: *const u16,
    app_id_used: *mut i32,
    cancellation: *const Guid,
    allowed: *const c_void,
}

#[repr(C)]
struct Credential {
    version: u32,
    id_length: u32,
    id: *const u8,
    kind: *const u16,
}

#[repr(C)]
struct RawAssertion {
    version: u32,
    authenticator_length: u32,
    authenticator: *const u8,
    signature_length: u32,
    signature: *const u8,
    credential: Credential,
    user_length: u32,
    user: *const u8,
}

type VersionFn = unsafe extern "system" fn() -> u32;
type CancellationFn = unsafe extern "system" fn(*mut Guid) -> i32;
type CancelFn = unsafe extern "system" fn(*const Guid) -> i32;
type AssertFn = unsafe extern "system" fn(*mut c_void, *const u16, *const ClientData, *const Options, *mut *mut RawAssertion) -> i32;
type FreeFn = unsafe extern "system" fn(*mut RawAssertion);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *const c_void;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn IsWindow(window: *mut c_void) -> i32;
}

struct Api {
    version: VersionFn,
    cancellation: CancellationFn,
    cancel: CancelFn,
    assert: AssertFn,
    free: FreeFn,
}

#[derive(Debug, PartialEq)]
pub struct Assertion {
    pub credential: Vec<u8>,
    pub authenticator: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Vec<u8>,
}

pub struct Request {
    pub window: usize,
    pub relying_party: String,
    pub client_data: String,
    pub user_verification: u32,
    pub timeout: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Open(Guid),
    Cancelled(Guid),
}

static REQUESTS: Mutex<Option<HashMap<u32, State>>> = Mutex::new(None);

fn requests() -> MutexGuard<'static, Option<HashMap<u32, State>>> {
    REQUESTS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let module = LoadLibraryExW(wide("webauthn.dll").as_ptr(), std::ptr::null_mut(), SYSTEM32_ONLY);
        if module.is_null() {
            return None;
        }
        let find = |name: &std::ffi::CStr| Some(GetProcAddress(module, name.as_ptr())).filter(|address| !address.is_null());
        Some(Api {
            version: std::mem::transmute::<*const c_void, VersionFn>(find(c"WebAuthNGetApiVersionNumber")?),
            cancellation: std::mem::transmute::<*const c_void, CancellationFn>(find(c"WebAuthNGetCancellationId")?),
            cancel: std::mem::transmute::<*const c_void, CancelFn>(find(c"WebAuthNCancelCurrentOperation")?),
            assert: std::mem::transmute::<*const c_void, AssertFn>(find(c"WebAuthNAuthenticatorGetAssertion")?),
            free: std::mem::transmute::<*const c_void, FreeFn>(find(c"WebAuthNFreeAssertion")?),
        })
    })
    .as_ref()
}

pub fn version() -> u32 {
    api().map_or(0, |api| unsafe { (api.version)() })
}

unsafe fn copy(data: *const u8, length: u32) -> Option<Vec<u8>> {
    if length == 0 {
        return Some(Vec::new());
    }
    if data.is_null() || length > FIELD_LIMIT {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(data, length as usize) }.to_vec())
}

unsafe fn read(raw: &RawAssertion) -> Option<Assertion> {
    unsafe {
        Some(Assertion {
            credential: copy(raw.credential.id, raw.credential.id_length)?,
            authenticator: copy(raw.authenticator, raw.authenticator_length)?,
            signature: copy(raw.signature, raw.signature_length)?,
            user: copy(raw.user, raw.user_length)?,
        })
    }
}

fn perform(api: &Api, request: &Request, cancellation: &Guid) -> Result<Assertion, i32> {
    let window = request.window as *mut c_void;
    if unsafe { IsWindow(window) } == 0 {
        return Err(INVALID_WINDOW);
    }
    let (relying_party, hash) = (wide(&request.relying_party), wide("SHA-256"));
    let client = ClientData {
        version: 1,
        length: u32::try_from(request.client_data.len()).map_err(|_| FAILED)?,
        json: request.client_data.as_ptr(),
        hash: hash.as_ptr(),
    };
    let options = Options {
        version: 4,
        timeout: request.timeout,
        credential_count: 0,
        credentials: null(),
        extension_count: 0,
        extensions: null(),
        attachment: 0,
        user_verification: request.user_verification,
        flags: 0,
        app_id: null(),
        app_id_used: std::ptr::null_mut(),
        cancellation,
        allowed: null(),
    };
    let mut raw: *mut RawAssertion = std::ptr::null_mut();
    unsafe {
        let status = (api.assert)(window, relying_party.as_ptr(), &client, &options, &mut raw);
        if raw.is_null() {
            return Err(if status < 0 { status } else { FAILED });
        }
        let assertion = read(&*raw);
        (api.free)(raw);
        if status < 0 { Err(status) } else { assertion.ok_or(FAILED) }
    }
}

pub fn assert(id: u32, request: Request, reply: impl FnOnce(Result<Assertion, i32>) + Send + 'static) -> bool {
    let Some(api) = api() else { return false };
    let mut cancellation = Guid::default();
    if unsafe { (api.cancellation)(&mut cancellation) } < 0 {
        return false;
    }
    {
        let mut requests = requests();
        let open = requests.get_or_insert_default();
        if open.contains_key(&id) {
            return false;
        }
        open.insert(id, State::Open(cancellation));
    }
    let started = thread::Builder::new().name("passkey".into()).spawn(move || {
        let is_open = matches!(requests().as_ref().and_then(|open| open.get(&id)), Some(State::Open(_)));
        let result = if is_open { perform(api, &request, &cancellation) } else { Err(FAILED) };
        if let Some(open) = requests().as_mut() {
            open.remove(&id);
        }
        reply(result);
    });
    if started.is_err() {
        if let Some(open) = requests().as_mut() {
            open.remove(&id);
        }
    }
    started.is_ok()
}

pub fn cancel(id: u32) {
    let Some(api) = api() else { return };
    let cancellation = {
        let mut requests = requests();
        match requests.as_mut().and_then(|open| open.get_mut(&id)) {
            Some(state @ State::Open(_)) => {
                let State::Open(guid) = *state else { return };
                *state = State::Cancelled(guid);
                guid
            }
            _ => return,
        }
    };
    let _ = thread::Builder::new().name("passkey-cancel".into()).spawn(move || {
        while requests().as_ref().is_some_and(|open| open.get(&id) == Some(&State::Cancelled(cancellation))) {
            unsafe { (api.cancel)(&cancellation) };
            thread::sleep(RETRY);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{mem::offset_of, sync::mpsc};

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
    }

    fn request(window: usize) -> Request {
        Request {
            window,
            relying_party: "telegram.org".into(),
            client_data: r#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://telegram.org","crossOrigin":false}"#.into(),
            user_verification: 2,
            timeout: 20_000,
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn layout_matches_the_windows_header() {
        assert_eq!((size_of::<ClientData>(), offset_of!(ClientData, hash)), (24, 16));
        assert_eq!((size_of::<Options>(), offset_of!(Options, attachment), offset_of!(Options, cancellation), offset_of!(Options, allowed)), (88, 40, 72, 80));
        assert_eq!((offset_of!(RawAssertion, signature), offset_of!(RawAssertion, credential), offset_of!(RawAssertion, user)), (24, 32, 64));
    }

    #[test]
    fn a_missing_window_is_refused_without_a_prompt() {
        let (send, receive) = mpsc::channel();
        assert!(assert(1, request(0), move |result| send.send(result).unwrap()));
        assert_eq!(receive.recv_timeout(Duration::from_secs(10)).unwrap(), Err(INVALID_WINDOW));
        cancel(1);
    }

    #[test]
    fn broken_fields_are_not_read() {
        unsafe {
            assert_eq!(copy(null(), 0), Some(Vec::new()));
            assert_eq!(copy(null(), 4), None);
            assert_eq!(copy([1_u8, 2, 3].as_ptr(), 3), Some(vec![1, 2, 3]));
            assert_eq!(copy([1_u8].as_ptr(), FIELD_LIMIT + 1), None);
        }
    }

    #[test]
    fn a_real_prompt_can_be_cancelled() {
        if std::env::var_os("LOOM_PASSKEY_SMOKE").is_none() {
            return;
        }
        let (send, receive) = mpsc::channel();
        assert!(version() > 0);
        assert!(assert(2, request(unsafe { GetForegroundWindow() } as usize), move |result| send.send(result).unwrap()));
        thread::sleep(Duration::from_secs(2));
        assert!(receive.try_recv().is_err());
        cancel(2);
        let result = receive.recv_timeout(Duration::from_secs(10)).unwrap();
        println!("cancelled with {:#010x}", result.as_ref().unwrap_err());
        assert!(result.is_err());
    }
}
