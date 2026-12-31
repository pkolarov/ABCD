// SPDX-License-Identifier: MIT OR Apache-2.0
//! Linux-PAM C entry points exported from `pam_dds.so`.
//!
//! These functions follow the Linux-PAM module ABI.  The PAM framework
//! dlopen-loads `pam_dds.so` and calls into these entry points; the PAM
//! utility functions (`pam_get_item`, etc.) are resolved from the calling
//! process which already has `libpam` loaded.

use libc::{c_char, c_int, c_void};
use std::ffi::{CStr, CString};

use crate::conversation::{self, PamConv};
use crate::login::{self, LoginResult};
use crate::parse_module_args;

// ─── PAM constants (Linux-PAM / POSIX) ───────────────────────────────────────

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_SYSTEM_ERR: c_int = 4;

/// `pam_get_item(3)` item identifier for the username.
const PAM_USER: c_int = 2;
/// `pam_get_item(3)` item identifier for the machine the person is at. `sshd`
/// sets it; it is missing for a login at this machine.
const PAM_RHOST: c_int = 4;
/// `pam_get_item(3)` item identifier for the conversation function.
const PAM_CONV: c_int = 5;
/// Flag: the program wants no messages on the screen.
const PAM_SILENT: c_int = 0x8000;

// ─── PAM runtime symbols provided by the calling framework ───────────────────
//
// When `pam_dds.so` is dlopen-loaded by the PAM framework, the symbols
// below are provided by the already-loaded `libpam.so` in the calling
// process.  We declare them as `extern "C"` without a `#[link]` attribute
// so that the build succeeds without a compile-time dependency on
// `libpam-dev`; the dynamic linker resolves them at load time.

unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
}

/// Opaque PAM handle type — only ever used behind a raw pointer.
#[repr(C)]
pub struct PamHandle {
    _opaque: [u8; 0],
}

// ─── internal helpers ─────────────────────────────────────────────────────────

/// Read `PAM_USER` or `PAM_RHOST` from the PAM stack.
///
/// Returns `None` if it is not set or empty.
fn get_pam_text(pamh: *const PamHandle, item: c_int) -> Option<String> {
    let mut text_ptr: *const c_void = std::ptr::null();
    let ret = unsafe { pam_get_item(pamh, item, &mut text_ptr) };
    if ret != PAM_SUCCESS || text_ptr.is_null() {
        return None;
    }
    // SAFETY: PAM guarantees the pointer is a valid NUL-terminated C string
    // for the lifetime of the PAM transaction.
    let c_str = unsafe { CStr::from_ptr(text_ptr as *const c_char) };
    Some(c_str.to_string_lossy().into_owned()).filter(|t| !t.is_empty())
}

/// How to talk to the person; null when the program has no conversation.
fn get_conversation(pamh: *const PamHandle) -> *const PamConv {
    let mut conv: *const c_void = std::ptr::null();
    let ret = unsafe { pam_get_item(pamh, PAM_CONV, &mut conv) };
    if ret == PAM_SUCCESS {
        conv.cast()
    } else {
        std::ptr::null()
    }
}

/// Write the detail for the administrator to the system log.
fn log(line: &str) {
    if let Ok(line) = CString::new(format!("pam_dds: {line}")) {
        // SAFETY: fixed format and valid NUL-terminated strings.
        unsafe {
            libc::syslog(
                libc::LOG_AUTHPRIV | libc::LOG_NOTICE,
                c"%s".as_ptr(),
                line.as_ptr(),
            );
        }
    }
}

/// Convert the raw `argc`/`argv` arguments forwarded by the PAM framework
/// into a Rust `Vec<&str>` for [`parse_module_args`].
unsafe fn collect_pam_args(argc: c_int, argv: *const *const c_char) -> Vec<String> {
    (0..argc as usize)
        .filter_map(|i| {
            let ptr = unsafe { *argv.add(i) };
            if ptr.is_null() {
                return None;
            }
            let cs = unsafe { CStr::from_ptr(ptr) };
            cs.to_str().ok().map(|s| s.to_owned())
        })
        .collect()
}

// ─── PAM entry points ─────────────────────────────────────────────────────────

/// `pam_sm_authenticate(3)` — verify the user's identity.
///
/// Flow:
/// 1. Read the username from the PAM stack.
/// 2. Resolve the `dds-pam-helper` binary (from the `helper=` arg or
///    a fixed search path list).
/// 3. Invoke the helper with `--node-sock` and `--user` arguments.
/// 4. Parse the helper's stdout as [`crate::HelperOutcome`] JSON.
/// 5. Return `PAM_SUCCESS` only when `ok == true` **and** the helper's
///    `authorized_user` equals `PAM_USER` (F4, 2026-09-07 review: the node
///    authorized this DDS subject for exactly this Unix account);
///    `PAM_AUTH_ERR` otherwise.
#[unsafe(no_mangle)]
#[allow(clippy::not_unsafe_ptr_arg_deref)] // PAM ABI: extern "C" entry points cannot be unsafe fn
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    let raw_args: Vec<String> = unsafe { collect_pam_args(argc, argv) };
    let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let module_args = parse_module_args(&arg_refs);

    let Some(username) = get_pam_text(pamh, PAM_USER) else {
        return PAM_AUTH_ERR;
    };

    let conv = if flags & PAM_SILENT == 0 {
        get_conversation(pamh)
    } else {
        std::ptr::null()
    };
    let result = login::log_in(
        &module_args,
        &username,
        get_pam_text(pamh, PAM_RHOST).is_some(),
        login::HELPER_LIMIT,
        // SAFETY: null or this transaction's PAM_CONV item.
        &mut |notice| unsafe { conversation::show(conv, &notice) },
        &mut log,
    );
    match result {
        LoginResult::Allowed => PAM_SUCCESS,
        LoginResult::Denied => PAM_AUTH_ERR,
        LoginResult::Broken => PAM_SYSTEM_ERR,
    }
}

/// `pam_sm_setcred(3)` — establish/delete credentials after authentication.
///
/// DDS sessions are managed by `dds-node`; no additional credential
/// material needs to be placed in the PAM environment by this module.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

/// `pam_sm_acct_mgmt(3)` — check whether the account is valid and currently
/// permitted to access the service.
///
/// The DDS policy is evaluated at session-assertion time inside `dds-node`.
/// Account-management checks are therefore deferred to that evaluation; this
/// stub returns `PAM_SUCCESS` so the PAM stack continues normally.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}
