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
/// Windows is asked to keep memory contents out of crash reports.
pub fn harden_process() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    #[cfg(windows)]
    {
        windows::limit_crash_reports();
        windows::restrict_access()?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use std::io::Error;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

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
        for access in [
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            PROCESS_DUP_HANDLE,
            WRITE_DAC,
        ] {
            let error = open(pid, access).expect_err("refused after hardening");
            assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
        }
        open(pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("still visible");

        input.write_all(b"\n").unwrap();
        assert!(child.wait().unwrap().success());
    }
}
