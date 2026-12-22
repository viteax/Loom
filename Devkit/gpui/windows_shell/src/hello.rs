use crate::library::Library;
use std::{
    collections::HashMap,
    ffi::c_void,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    thread,
};
use windows::{
    Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier},
    Win32::{
        Devices::BiometricFramework::{WINBIO_IDENTITY, WINBIO_UNIT_SCHEMA},
        Foundation::{CloseHandle, HANDLE, HWND},
        Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::{
            Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken},
            WinRT::IUserConsentVerifierInterop,
        },
        UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
    },
    core::{HSTRING, factory},
};
use windows_future::IAsyncOperation;

pub const FAILED: i32 = -1;
const CANCELED: i32 = UserConsentVerificationResult::Canceled.0;
const FACTORS: [u32; 3] = [0x02, 0x08, 0x10];
const SID_IDENTITY: u32 = 3;

type EnumerateFn = unsafe extern "system" fn(u32, *mut *mut WINBIO_UNIT_SCHEMA, *mut usize) -> i32;
type EnrolledFn = unsafe extern "system" fn(*const WINBIO_IDENTITY, *mut u32) -> i32;
type FreeFn = unsafe extern "system" fn(*const c_void) -> i32;

struct Biometrics {
    enumerate: EnumerateFn,
    enrolled: EnrolledFn,
    free: FreeFn,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct State {
    pub availability: i32,
    pub present: u32,
    pub enrolled: u32,
}

enum Prompt {
    Starting,
    Cancelled,
    Open(IAsyncOperation<UserConsentVerificationResult>),
}

static PROMPTS: Mutex<Option<HashMap<u32, Prompt>>> = Mutex::new(None);

fn prompts() -> MutexGuard<'static, Option<HashMap<u32, Prompt>>> {
    PROMPTS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn biometrics() -> Option<&'static Biometrics> {
    static BIOMETRICS: OnceLock<Option<Biometrics>> = OnceLock::new();
    BIOMETRICS
        .get_or_init(|| unsafe {
            let library = Library::open("winbio.dll")?;
            Some(Biometrics {
                enumerate: std::mem::transmute::<*const c_void, EnumerateFn>(library.find(c"WinBioEnumBiometricUnits")?),
                enrolled: std::mem::transmute::<*const c_void, EnrolledFn>(library.find(c"WinBioGetEnrolledFactors")?),
                free: std::mem::transmute::<*const c_void, FreeFn>(library.find(c"WinBioFree")?),
            })
        })
        .as_ref()
}

fn present(biometrics: &Biometrics, factor: u32) -> bool {
    let mut units: *mut WINBIO_UNIT_SCHEMA = std::ptr::null_mut();
    let mut count = 0;
    unsafe {
        let status = (biometrics.enumerate)(factor, &mut units, &mut count);
        if !units.is_null() {
            (biometrics.free)(units.cast());
        }
        status >= 0 && count > 0
    }
}

fn identity() -> Option<WINBIO_IDENTITY> {
    let mut identity = WINBIO_IDENTITY::default();
    let mut storage = [0_u64; 32];
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut length = 0;
        let read = GetTokenInformation(token, TokenUser, Some(storage.as_mut_ptr().cast()), size_of_val(&storage) as u32, &mut length);
        let _ = CloseHandle(token);
        read.ok()?;
        let sid = (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let size = GetLengthSid(sid);
        let data = &mut identity.Value.AccountSid.Data;
        if size as usize > data.len() {
            return None;
        }
        std::ptr::copy_nonoverlapping(sid.0.cast::<u8>(), data.as_mut_ptr(), size as usize);
        identity.Value.AccountSid.Size = size;
    }
    identity.Type = SID_IDENTITY;
    Some(identity)
}

fn enrolled(biometrics: &Biometrics) -> u32 {
    let Some(identity) = identity() else { return 0 };
    let mut factors = 0;
    if unsafe { (biometrics.enrolled)(&identity, &mut factors) } < 0 { 0 } else { factors }
}

fn read() -> State {
    let availability = UserConsentVerifier::CheckAvailabilityAsync().and_then(|operation| operation.join()).map_or(FAILED, |availability| availability.0);
    let Some(biometrics) = biometrics() else { return State { availability, present: 0, enrolled: 0 } };
    let present = FACTORS.into_iter().filter(|factor| present(biometrics, *factor)).sum();
    State { availability, present, enrolled: enrolled(biometrics) }
}

pub fn state(reply: impl FnOnce(State) + Send + 'static) -> bool {
    thread::Builder::new().name("hello-state".into()).spawn(move || reply(read())).is_ok()
}

fn own_window() -> Option<HWND> {
    unsafe {
        let window = GetForegroundWindow();
        let mut process = 0;
        GetWindowThreadProcessId(window, Some(&mut process));
        (process == GetCurrentProcessId()).then_some(window)
    }
}

fn perform(id: u32, message: &str, window: HWND) -> i32 {
    let open = || unsafe {
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        interop.RequestVerificationForWindowAsync::<IAsyncOperation<UserConsentVerificationResult>>(window, &HSTRING::from(message))
    };
    let Ok(operation) = open() else { return FAILED };
    let previous = prompts().as_mut().and_then(|open| open.insert(id, Prompt::Open(operation.clone())));
    if matches!(previous, Some(Prompt::Cancelled)) {
        let _ = operation.Cancel();
    }
    operation.join().map_or(FAILED, |result| result.0)
}

fn verify_in(id: u32, message: String, window: Option<HWND>, reply: impl FnOnce(i32) + Send + 'static) -> bool {
    {
        let mut prompts = prompts();
        let open = prompts.get_or_insert_default();
        if open.contains_key(&id) {
            return false;
        }
        open.insert(id, Prompt::Starting);
    }
    let window = window.map(|window| window.0 as usize);
    let started = thread::Builder::new().name("hello".into()).spawn(move || {
        let is_cancelled = matches!(prompts().as_ref().and_then(|open| open.get(&id)), Some(Prompt::Cancelled));
        let result = match window {
            _ if is_cancelled => CANCELED,
            Some(window) => perform(id, &message, HWND(window as *mut c_void)),
            None => FAILED,
        };
        if let Some(open) = prompts().as_mut() {
            open.remove(&id);
        }
        reply(result);
    });
    if started.is_err() {
        if let Some(open) = prompts().as_mut() {
            open.remove(&id);
        }
    }
    started.is_ok()
}

pub fn verify(id: u32, message: String, reply: impl FnOnce(i32) + Send + 'static) -> bool {
    verify_in(id, message, own_window(), reply)
}

pub fn cancel(id: u32) {
    let operation = {
        let mut prompts = prompts();
        match prompts.as_mut().and_then(|open| open.get_mut(&id)) {
            Some(Prompt::Open(operation)) => Some(operation.clone()),
            Some(prompt) => {
                *prompt = Prompt::Cancelled;
                None
            }
            None => None,
        }
    };
    if let Some(operation) = operation {
        let _ = operation.Cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    const WAIT: Duration = Duration::from_secs(10);

    #[test]
    fn the_state_comes_from_windows() {
        let (send, receive) = mpsc::channel();
        assert!(state(move |state| send.send(state).unwrap()));
        let state = receive.recv_timeout(WAIT).unwrap();
        println!("{state:?}");
        assert!((0..=4).contains(&state.availability));
        assert_eq!(state.present & !0x1a, 0);
    }

    #[test]
    fn the_account_is_read_from_the_process() {
        let identity = identity().unwrap();
        let (size, revision) = unsafe { (identity.Value.AccountSid.Size, identity.Value.AccountSid.Data[0]) };
        assert_eq!((identity.Type, revision), (SID_IDENTITY, 1));
        assert!((8..=68).contains(&size));
    }

    #[test]
    fn nothing_is_asked_without_an_own_window() {
        let (send, receive) = mpsc::channel();
        assert!(verify_in(1, "Test".into(), None, move |result| send.send(result).unwrap()));
        assert_eq!(receive.recv_timeout(WAIT).unwrap(), FAILED);
        cancel(1);
    }

    #[test]
    fn a_device_without_windows_hello_answers_without_a_prompt() {
        let (send, receive) = mpsc::channel();
        assert!(state(move |state| send.send(state).unwrap()));
        if receive.recv_timeout(WAIT).unwrap().availability != 1 {
            return;
        }
        let (send, receive) = mpsc::channel();
        assert!(verify_in(2, "Test".into(), Some(unsafe { GetForegroundWindow() }), move |result| send.send(result).unwrap()));
        let result = receive.recv_timeout(WAIT).unwrap();
        println!("result {result}");
        assert_eq!(result, UserConsentVerificationResult::DeviceNotPresent.0);
    }
}
