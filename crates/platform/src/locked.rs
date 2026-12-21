//! [`LockedBytes`]: memory for a secret that the OS keeps out of swap.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use zeroize::Zeroize;

/// Smallest page size of the supported systems. The OS rounds up.
const PAGE: usize = 4096;

/// `N` zeroed bytes, locked into RAM and wiped on drop.
///
/// Each value has pages of its own: locks don't nest, so unlocking one
/// secret would otherwise unlock its neighbours. That makes it wasteful, and
/// the OS limits how much can be locked, so it suits a handful of keys, not
/// bulk data. Hibernation still writes all of RAM to disk.
pub struct LockedBytes<const N: usize>(NonNull<[u8; N]>);

// SAFETY: the pointer is the only one to memory this value owns, and access
// goes through `&self` / `&mut self` like any owned buffer.
unsafe impl<const N: usize> Send for LockedBytes<N> {}
// SAFETY: as above; there is no interior mutability.
unsafe impl<const N: usize> Sync for LockedBytes<N> {}

impl<const N: usize> LockedBytes<N> {
    /// Fails if the OS won't lock more memory for this process.
    pub fn new() -> std::io::Result<Self> {
        const { assert!(N > 0 && N <= PAGE) };
        Ok(Self(os::allocate()?.cast()))
    }
}

impl<const N: usize> Deref for LockedBytes<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: points to at least a page of initialised (zeroed) memory
        // that stays mapped until drop; `u8` needs no alignment.
        unsafe { self.0.as_ref() }
    }
}

impl<const N: usize> DerefMut for LockedBytes<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `deref`, and `&mut self` makes the access unique.
        unsafe { self.0.as_mut() }
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
        // SAFETY: came from `allocate`, and nothing can use it after this.
        unsafe { os::free(self.0.cast()) };
    }
}

impl<const N: usize> fmt::Debug for LockedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedBytes(<redacted>)")
    }
}

#[cfg(unix)]
mod os {
    use std::ptr::{NonNull, null_mut};

    use rustix::mm::{MapFlags, ProtFlags, mlock, mmap_anonymous, munmap};

    use super::PAGE;

    /// A zeroed, locked page.
    pub(super) fn allocate() -> std::io::Result<NonNull<u8>> {
        let access = ProtFlags::READ | ProtFlags::WRITE;
        // SAFETY: a new private mapping at an address the kernel picks, so
        // it can't overlap anything.
        let page = unsafe { mmap_anonymous(null_mut(), PAGE, access, MapFlags::PRIVATE) }?;
        // SAFETY: the page was just mapped.
        if let Err(e) = unsafe { mlock(page, PAGE) } {
            // SAFETY: the page was just mapped and isn't used again.
            let _ = unsafe { munmap(page, PAGE) };
            return Err(e.into());
        }
        NonNull::new(page.cast()).ok_or_else(|| std::io::ErrorKind::OutOfMemory.into())
    }

    /// # Safety
    /// `page` must come from [`allocate`] and not be used again.
    pub(super) unsafe fn free(page: NonNull<u8>) {
        // SAFETY: guaranteed by the caller. Unmapping also unlocks.
        let _ = unsafe { munmap(page.as_ptr().cast(), PAGE) };
    }
}

#[cfg(windows)]
mod os {
    use std::io::Error;
    use std::ptr::{NonNull, null};

    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock,
    };

    use super::PAGE;

    /// A zeroed, locked page.
    pub(super) fn allocate() -> std::io::Result<NonNull<u8>> {
        // SAFETY: a new allocation at an address Windows picks.
        let page = unsafe { VirtualAlloc(null(), PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        let page = NonNull::new(page.cast::<u8>()).ok_or_else(Error::last_os_error)?;
        // SAFETY: the page was just committed.
        if unsafe { VirtualLock(page.as_ptr().cast(), PAGE) } == 0 {
            let error = Error::last_os_error();
            // SAFETY: just allocated, and not used again.
            unsafe { free(page) };
            return Err(error);
        }
        Ok(page)
    }

    /// # Safety
    /// `page` must come from [`allocate`] and not be used again.
    pub(super) unsafe fn free(page: NonNull<u8>) {
        // SAFETY: guaranteed by the caller. Freeing also unlocks; the size
        // must be 0 with MEM_RELEASE.
        unsafe { VirtualFree(page.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_zeroed_and_holds_data() {
        let mut a = LockedBytes::<32>::new().unwrap();
        let mut b = LockedBytes::<32>::new().unwrap();
        assert_eq!(*a, [0; 32]);
        a.fill(1);
        b.fill(2);
        assert_eq!((*a, *b), ([1; 32], [2; 32]));
        assert_eq!(format!("{a:?}"), "LockedBytes(<redacted>)");
        drop(a);
        assert_eq!(*b, [2; 32], "its own page");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_reports_it_locked() {
        /// The kernel's flags for the mapping holding `address`.
        fn flags(address: usize) -> Option<String> {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            let mut inside = false;
            for line in smaps.lines() {
                let range = line.split(' ').next().unwrap().split_once('-');
                let parse = |s| usize::from_str_radix(s, 16).ok();
                if let Some((Some(start), Some(end))) = range.map(|(s, e)| (parse(s), parse(e))) {
                    inside = (start..end).contains(&address);
                } else if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
                    return Some(format!("{flags} "));
                }
            }
            None
        }
        let locked = LockedBytes::<32>::new().unwrap();
        assert!(flags(locked.as_ptr() as usize).unwrap().contains(" lo "));
        let ordinary = Box::new([0u8; 32]);
        assert!(!flags(ordinary.as_ptr() as usize).unwrap().contains(" lo "));
    }
}
