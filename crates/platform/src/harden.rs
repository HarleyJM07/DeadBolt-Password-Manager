//! [`harden_process`]: keep other programs out of this process's memory.

/// Make this process harder to read from outside (SPEC.md §9). Call once,
/// first thing at startup.
///
/// Linux: marks the process non-dumpable, so a crash writes no core file
/// holding decrypted secrets and other processes of the same user can't
/// `ptrace` it or read `/proc/<pid>/mem` (root still can). Child processes
/// (the WebKit renderers) get their own setting when they `exec`.
///
/// Windows: other processes of the same user can no longer open this one to
/// read or change its memory (administrators can still get around it), and
/// Windows is asked to keep memory contents out of crash reports. If the
/// app was started as administrator, it also gives up the privilege to open
/// any process, so the web view processes it starts don't inherit it.
pub fn harden_process() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    #[cfg(windows)]
    {
        windows::limit_crash_reports();
        windows::drop_debug_privilege();
        windows::restrict_access()?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use std::io::Error;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
        LookupPrivilegeValueW, PSECURITY_DESCRIPTOR, SE_PRIVILEGE_REMOVED, SetKernelObjectSecurity,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Who may open this process, in SDDL:
    /// - SYSTEM (`SY`): everything.
    /// - The owner (`OW`), i.e. the user's own programs: 0x121001, which is
    ///   SYNCHRONIZE, READ_CONTROL, PROCESS_QUERY_LIMITED_INFORMATION and
    ///   PROCESS_TERMINATE. Enough to see it, wait for it and end it.
    ///
    /// Naming the owner matters: without an `OW` entry an owner may always
    /// rewrite the list, which would let any of the user's programs undo it.
    const ACCESS: &str = "D:P(A;;GA;;;SY)(A;;0x121001;;;OW)\0";

    pub(super) fn restrict_access() -> std::io::Result<()> {
        let sddl: Vec<u16> = ACCESS.encode_utf16().collect();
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
        // SAFETY: the pseudo-handle for this process is always valid, and
        // `descriptor` was just filled in.
        let set = unsafe {
            SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor)
        };
        let result = if set == 0 {
            Err(Error::last_os_error())
        } else {
            Ok(())
        };
        // SAFETY: allocated by the conversion above and not used again.
        unsafe { LocalFree(descriptor) };
        result
    }

    /// Remove SeDebugPrivilege, which overrides every process's access list.
    /// Only administrators have it, normally switched off, but .NET programs
    /// (PowerShell among them) switch it on and pass it to what they start.
    /// Best effort: without it there is nothing to remove.
    pub(super) fn drop_debug_privilege() {
        let name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
        let mut luid = LUID::default();
        // SAFETY: a null system name means this computer; `name` is
        // NUL-terminated and `luid` a valid out-pointer.
        if unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) } == 0 {
            return;
        }
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo-handle is always valid; `token` is a valid
        // out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) }
            == 0
        {
            return;
        }
        let remove = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_REMOVED,
            }],
        };
        // SAFETY: `token` was just opened with the right this needs, and is
        // closed only here; `remove` holds the one entry it declares; the
        // previous state is optional.
        unsafe {
            AdjustTokenPrivileges(token, 0, &remove, 0, null_mut(), null_mut());
            CloseHandle(token);
        }
    }

    /// Best effort: an administrator can still configure full crash dumps.
    pub(super) fn limit_crash_reports() {
        // SAFETY: neither call takes pointers; they only set process flags.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn harden_process_clears_the_dumpable_flag() {
        // In a child process: the test runner itself should stay dumpable.
        if std::env::var_os("PLATFORM_HARDEN_CHILD").is_some() {
            super::harden_process().unwrap();
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "harden::tests::harden_process_clears_the_dumpable_flag",
                "--nocapture",
            ])
            .env("PLATFORM_HARDEN_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        PROCESS_VM_WRITE,
    };

    const WRITE_DAC: u32 = 0x0004_0000;

    fn open(pid: u32, access: u32) -> std::io::Result<()> {
        // SAFETY: no pointers involved.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: just opened, and closed only here.
        unsafe { CloseHandle(handle) };
        Ok(())
    }

    /// The parent opens the child before and after it hardens itself.
    #[test]
    fn harden_process_keeps_other_processes_out() {
        if std::env::var_os("PLATFORM_HARDEN_CHILD").is_some() {
            let mut line = String::new();
            println!("\nstarted");
            std::io::stdin().read_line(&mut line).unwrap();
            super::harden_process().unwrap();
            println!("\nhardened");
            std::io::stdin().read_line(&mut line).unwrap();
            return;
        }
        // As an administrator the test may hold the privilege to open anything.
        super::windows::drop_debug_privilege();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "harden::tests::harden_process_keeps_other_processes_out",
                "--nocapture",
            ])
            .env("PLATFORM_HARDEN_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut input = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut wait_for = |text: &str| {
            assert!(lines.any(|l| l.unwrap() == text), "child said {text}");
        };

        wait_for("started");
        open(pid, PROCESS_VM_READ).expect("readable before hardening");
        input.write_all(b"\n").unwrap();
        wait_for("hardened");
        for (name, access) in [
            ("read memory", PROCESS_VM_READ),
            ("write memory", PROCESS_VM_WRITE),
            ("duplicate handles", PROCESS_DUP_HANDLE),
            ("rewrite the access list", WRITE_DAC),
        ] {
            let result = open(pid, access);
            let error = result.expect_err(name).raw_os_error();
            assert_eq!(error, Some(ERROR_ACCESS_DENIED as i32), "{name}");
        }
        open(pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("still visible");

        input.write_all(b"\n").unwrap();
        assert!(child.wait().unwrap().success());
    }
}
