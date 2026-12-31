// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shows a line on the login screen through the PAM conversation function,
//! see `pam_conv(3)`.

use libc::{c_char, c_int, c_void};
use std::ffi::CString;

use crate::login::Notice;

const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;

#[repr(C)]
pub struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
pub struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

#[repr(C)]
pub struct PamConv {
    conv: Option<ConvFn>,
    appdata_ptr: *mut c_void,
}

/// Show `notice`. A program that cannot show it does not stop the login.
///
/// # Safety
/// `conv` must be null or the `PAM_CONV` item of the running transaction.
pub unsafe fn show(conv: *const PamConv, notice: &Notice) {
    let (msg_style, text) = match notice {
        Notice::Info(t) => (PAM_TEXT_INFO, t),
        Notice::Error(t) => (PAM_ERROR_MSG, t),
    };
    // SAFETY: the caller passes null or a valid pointer.
    let Some(conv) = (unsafe { conv.as_ref() }) else {
        return;
    };
    let (Some(call), Ok(text)) = (conv.conv, CString::new(text.as_str())) else {
        return;
    };
    let message = PamMessage {
        msg_style,
        msg: text.as_ptr(),
    };
    let mut messages: *const PamMessage = &message;
    let mut response: *mut PamResponse = std::ptr::null_mut();
    // SAFETY: one message, valid during the call. The program allocates the
    // answer with malloc and leaves freeing it to the module.
    unsafe {
        call(1, &mut messages, &mut response, conv.appdata_ptr);
        if !response.is_null() {
            libc::free((*response).resp.cast());
            libc::free(response.cast());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    /// What a login program does: notes the message, answers like `su`.
    unsafe extern "C" fn program(
        n: c_int,
        messages: *mut *const PamMessage,
        response: *mut *mut PamResponse,
        appdata: *mut c_void,
    ) -> c_int {
        assert_eq!(n, 1);
        // SAFETY: called by `show` with the pointers from the test below.
        unsafe {
            let m = &**messages;
            let seen = &mut *appdata.cast::<Vec<(c_int, String)>>();
            let text = CStr::from_ptr(m.msg).to_str().unwrap().to_string();
            seen.push((m.msg_style, text));
            *response = libc::calloc(1, size_of::<PamResponse>()).cast();
            (**response).resp = libc::strdup(c"".as_ptr());
        }
        0
    }

    #[test]
    fn notices_reach_the_login_program() {
        let mut seen: Vec<(c_int, String)> = Vec::new();
        let conv = PamConv {
            conv: Some(program),
            appdata_ptr: (&raw mut seen).cast(),
        };
        // SAFETY: `conv` and `seen` live until the end of the test.
        unsafe {
            show(&conv, &Notice::Info("Touch".into()));
            show(&conv, &Notice::Error("No".into()));
        }
        assert_eq!(seen, [(4, "Touch".into()), (3, "No".into())]);
    }

    #[test]
    fn a_program_without_a_screen_is_no_problem() {
        let conv = PamConv {
            conv: None,
            appdata_ptr: std::ptr::null_mut(),
        };
        // SAFETY: null and a valid struct are both allowed.
        unsafe {
            show(std::ptr::null(), &Notice::Info("x".into()));
            show(&conv, &Notice::Info("x".into()));
        }
    }
}
