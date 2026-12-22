use crate::wide;
use std::ffi::{CStr, c_char, c_void};

const SYSTEM32_ONLY: u32 = 0x800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *const c_void;
}

pub struct Library(*mut c_void);

impl Library {
    pub fn open(name: &str) -> Option<Self> {
        let module = unsafe { LoadLibraryExW(wide(name).as_ptr(), std::ptr::null_mut(), SYSTEM32_ONLY) };
        (!module.is_null()).then_some(Self(module))
    }

    pub fn find(&self, name: &CStr) -> Option<*const c_void> {
        let address = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        (!address.is_null()).then_some(address)
    }
}
