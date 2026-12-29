//! Windows users and access lists, for the modules that restrict files and
//! pipes to this user.

use std::io::{self, Error};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A security descriptor made from SDDL text.
pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(crate) fn parse(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call;
        // `descriptor` is a valid out-pointer; the size output is optional.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Valid for as long as `self`.
    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion in `parse`, and freed only here.
        unsafe { LocalFree(self.0) };
    }
}

/// The user this process runs as, like `S-1-5-21-…-1001`.
pub(crate) fn user_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo-handle is always valid; `token` is a valid
    // out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(Error::last_os_error());
    }
    // A TOKEN_USER and the SID it points to, at most 68 bytes. Of u64s,
    // so that it is aligned for the pointer inside.
    let mut buffer = [0u64; 32];
    let mut length = 0;
    // SAFETY: `token` was just opened for this; `buffer` is valid for
    // the size passed with it, and `length` is a valid out-pointer.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        )
    };
    let result = if read == 0 {
        Err(Error::last_os_error())
    } else {
        // SAFETY: the call filled `buffer` with a TOKEN_USER, for which
        // it is large enough and aligned.
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        // SAFETY: the SID points into `buffer`.
        unsafe { sid_text(user.User.Sid) }
    };
    // SAFETY: opened above, and closed only here.
    unsafe { CloseHandle(token) };
    result
}

/// # Safety
/// `sid` must point to a valid SID.
pub(crate) unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: the caller vouches for `sid`; `text` is a valid out-pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: on success `text` is NUL-terminated.
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: `len` units were just read from it.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: allocated by the conversion and not used again.
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}
