#![allow(unsafe_code)]

pub mod hello;
mod library;
pub mod passkeys;

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHParseDisplayName(
        name: *const u16,
        bind_context: *mut c_void,
        pidl: *mut *mut c_void,
        attributes_in: u32,
        attributes_out: *mut u32,
    ) -> i32;
    fn SHOpenFolderAndSelectItems(
        folder: *const c_void,
        count: u32,
        items: *const *const c_void,
        flags: u32,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(value: *mut c_void);
}

fn wide(path: &str) -> Vec<u16> {
    OsStr::new(path).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn reveal(folder: &str, files: &[String]) -> bool {
    unsafe {
        let folder_wide = wide(folder);
        let mut folder_pidl: *mut c_void = std::ptr::null_mut();
        if SHParseDisplayName(
            folder_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut folder_pidl,
            0,
            std::ptr::null_mut(),
        ) < 0
            || folder_pidl.is_null()
        {
            return false;
        }
        let mut allocated: Vec<*mut c_void> = Vec::new();
        let mut items: Vec<*const c_void> = Vec::new();
        for file in files {
            let file_wide = wide(file);
            let mut pidl: *mut c_void = std::ptr::null_mut();
            if SHParseDisplayName(
                file_wide.as_ptr(),
                std::ptr::null_mut(),
                &mut pidl,
                0,
                std::ptr::null_mut(),
            ) >= 0
                && !pidl.is_null()
            {
                allocated.push(pidl);
                items.push(pidl);
            }
        }
        let result = if items.is_empty() {
            SHOpenFolderAndSelectItems(folder_pidl, 0, std::ptr::null(), 0)
        } else {
            SHOpenFolderAndSelectItems(folder_pidl, items.len() as u32, items.as_ptr(), 0)
        };
        for pidl in allocated {
            CoTaskMemFree(pidl);
        }
        CoTaskMemFree(folder_pidl);
        result >= 0
    }
}
