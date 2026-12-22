use loom_win32_shell::passkeys::{self, Assertion, Request};
use safer_ffi::prelude::*;

type Reply = extern "C" fn(u32, i32, char_p::Raw);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fields(assertion: &Assertion) -> String {
    [&assertion.credential, &assertion.authenticator, &assertion.signature, &assertion.user].map(|field| hex(field)).join("\n")
}

fn send(reply: Reply, id: u32, status: i32, text: String) {
    if let Ok(text) = char_p::Box::try_from(text) {
        reply(id, status, text.as_ref().into());
    }
}

#[ffi_export]
pub fn loom_passkey_version() -> u32 {
    passkeys::version()
}

#[ffi_export]
pub fn loom_passkey_assert(id: u32, window: u64, relying_party: char_p::Ref<'_>, client_data: char_p::Ref<'_>, user_verification: u32, timeout: u32, reply: Reply) -> bool {
    let Ok(window) = usize::try_from(window) else { return false };
    let request = Request {
        window,
        relying_party: relying_party.to_str().to_owned(),
        client_data: client_data.to_str().to_owned(),
        user_verification,
        timeout,
    };
    passkeys::assert(id, request, move |result| match result {
        Ok(assertion) => send(reply, id, 0, fields(&assertion)),
        Err(status) => send(reply, id, status, String::new()),
    })
}

#[ffi_export]
pub fn loom_passkey_cancel(id: u32) {
    passkeys::cancel(id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_sent_as_lines_of_hex() {
        let assertion = Assertion { credential: vec![0, 255], authenticator: vec![16], signature: vec![], user: vec![0x32, 0x3a] };
        assert_eq!(fields(&assertion), "00ff\n10\n\n323a");
    }
}
