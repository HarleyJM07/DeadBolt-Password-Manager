//! The two changes the app makes to the user's part of the Windows registry.

use std::io::{self, Error};
use std::ptr::null;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RegDeleteKeyW, RegSetKeyValueW,
};

/// Set the default value of `key` under `HKEY_CURRENT_USER`, creating it if
/// needed.
pub fn set_user_key(key: &str, value: &str) -> io::Result<()> {
    let (key, value) = (wide(key), wide(value));
    // SAFETY: `key` is NUL-terminated, a null name means the default value,
    // and `value` is valid for the size in bytes passed with it.
    check(unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            null(),
            REG_SZ,
            value.as_ptr().cast(),
            size_of_val(value.as_slice()) as u32,
        )
    })
}

/// Delete `key` under `HKEY_CURRENT_USER`, if it is there.
pub fn delete_user_key(key: &str) -> io::Result<()> {
    let key = wide(key);
    // SAFETY: `key` is NUL-terminated.
    match unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        status => check(status),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(status: WIN32_ERROR) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Error::from_raw_os_error(status as i32))
    }
}
