//! A hidden window that receives session-lock and suspend notifications.
//!
//! - `WM_WTSSESSION_CHANGE` / `WTS_SESSION_LOCK`: Win+L, lock screen, or a
//!   switch to another user. Needs `WTSRegisterSessionNotification`.
//! - `WM_POWERBROADCAST` / `PBT_APMSUSPEND`: about to sleep or hibernate.
//!   This is broadcast to top-level windows only, so the window can't be a
//!   message-only (`HWND_MESSAGE`) one; it is created but never shown.
//!
//! On Modern Standby machines there is no `PBT_APMSUSPEND`; the screen
//! turning off locks the session instead, which the first case catches.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::{OnceLock, mpsc};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, PBT_APMSUSPEND,
    RegisterClassW, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_EX_TOOLWINDOW,
    WS_OVERLAPPED, WTS_SESSION_LOCK,
};

use crate::{OsEvent, PlatformError};

type Callback = Box<dyn Fn(OsEvent) + Send + Sync>;

/// The window procedure has no user pointer to reach a closure through, so
/// the callback lives here. One watcher per process.
static CALLBACK: OnceLock<Callback> = OnceLock::new();

pub(crate) fn watch<F>(on_event: F) -> Result<(), PlatformError>
where
    F: Fn(OsEvent) + Send + Sync + 'static,
{
    CALLBACK
        .set(Box::new(on_event))
        .map_err(|_| PlatformError("already watching".into()))?;
    let (started, result) = mpsc::channel();
    std::thread::Builder::new()
        .name("os-lock-events".into())
        .spawn(move || match create_window() {
            Ok(()) => {
                let _ = started.send(Ok(()));
                pump_messages();
            }
            Err(e) => {
                let _ = started.send(Err(e));
            }
        })
        .map_err(|e| PlatformError(e.to_string()))?;
    result
        .recv()
        .map_err(|_| PlatformError("notification thread exited".into()))?
}

fn last_error(what: &str) -> PlatformError {
    PlatformError(format!("{what}: {}", std::io::Error::last_os_error()))
}

/// Must run on the thread that will pump the window's messages.
fn create_window() -> Result<(), PlatformError> {
    let class_name: Vec<u16> = "PasswordManagerOsEvents\0".encode_utf16().collect();

    // SAFETY: a null name asks for this executable's module handle; nothing
    // is retained.
    let instance = unsafe { GetModuleHandleW(null()) };
    let class = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        lpszClassName: class_name.as_ptr(),
        ..Default::default()
    };
    // SAFETY: `class` is fully initialised, and `class_name` is a
    // NUL-terminated UTF-16 string that outlives the call (Windows copies it).
    if unsafe { RegisterClassW(&class) } == 0 {
        return Err(last_error("RegisterClassW"));
    }
    // SAFETY: the class was registered above; every pointer argument is
    // either valid for the call or null where the API allows null.
    let hwnd: HWND = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            null(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        )
    };
    if hwnd.is_null() {
        return Err(last_error("CreateWindowExW"));
    }
    // SAFETY: `hwnd` is the live window just created on this thread.
    if unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } == 0 {
        return Err(last_error("WTSRegisterSessionNotification"));
    }
    Ok(())
}

/// Runs for the life of the process.
fn pump_messages() {
    // SAFETY: MSG is plain data; all-zero is a valid value.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: `msg` is a valid out-pointer; a null HWND means any window
        // on this thread.
        let got = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if got <= 0 {
            break; // WM_QUIT (0) or error (-1)
        }
        // SAFETY: `msg` was just filled in by GetMessageW.
        unsafe { DispatchMessageW(&msg) };
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(event) = classify(msg, wparam)
        && let Some(callback) = CALLBACK.get()
    {
        // A panic must not unwind into Windows.
        let _ = catch_unwind(AssertUnwindSafe(|| callback(event)));
    }
    // SAFETY: forwards exactly the arguments Windows passed in.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn classify(msg: u32, wparam: WPARAM) -> Option<OsEvent> {
    match msg {
        WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK as WPARAM => {
            Some(OsEvent::SessionLocked)
        }
        WM_POWERBROADCAST if wparam == PBT_APMSUSPEND as WPARAM => Some(OsEvent::Suspending),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::UI::WindowsAndMessaging::{PBT_APMRESUMEAUTOMATIC, WTS_SESSION_UNLOCK};

    use super::*;

    #[test]
    fn classifies_lock_and_suspend_only() {
        let w = |v: u32| v as WPARAM;
        assert_eq!(
            classify(WM_WTSSESSION_CHANGE, w(WTS_SESSION_LOCK)),
            Some(OsEvent::SessionLocked)
        );
        assert_eq!(classify(WM_WTSSESSION_CHANGE, w(WTS_SESSION_UNLOCK)), None);
        assert_eq!(
            classify(WM_POWERBROADCAST, w(PBT_APMSUSPEND)),
            Some(OsEvent::Suspending)
        );
        assert_eq!(classify(WM_POWERBROADCAST, w(PBT_APMRESUMEAUTOMATIC)), None);
    }
}
