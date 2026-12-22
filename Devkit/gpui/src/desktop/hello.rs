use loom_win32_shell::hello;
use safer_ffi::prelude::*;

#[ffi_export]
pub fn loom_hello_state(id: u32, reply: extern "C" fn(u32, i32, u32, u32)) -> bool {
    hello::state(move |state| reply(id, state.availability, state.present, state.enrolled))
}

#[ffi_export]
pub fn loom_hello_verify(id: u32, message: char_p::Ref<'_>, reply: extern "C" fn(u32, i32)) -> bool {
    hello::verify(id, message.to_str().to_owned(), move |result| reply(id, result))
}

#[ffi_export]
pub fn loom_hello_cancel(id: u32) {
    hello::cancel(id);
}
