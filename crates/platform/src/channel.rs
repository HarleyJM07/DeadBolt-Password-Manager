//! A private channel between programs of the same user on this computer
//! (SPEC.md §12): a Unix socket, or a named pipe on Windows. Never a network
//! port, which any website or other user could try to connect to.
//!
//! Both sides check that the other belongs to the same user. That says
//! nothing about which program it is.

use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use zeroize::Zeroizing;

/// Longer messages are refused before anything is allocated for them.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// Read one message; `None` if the other side has closed the channel.
pub fn read_message(from: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0; 4];
    let mut have = 0;
    while have < length.len() {
        match from.read(&mut length[have..]) {
            Ok(0) if have == 0 => return Ok(None),
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => have += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(too_long());
    }
    let mut message = Zeroizing::new(vec![0; length]);
    from.read_exact(&mut message)?;
    Ok(Some(message))
}

/// Send one message: its length as 32 bits in the computer's byte order,
/// like Chrome's native messaging, then its bytes.
pub fn write_message(to: &mut impl Write, message: &[u8]) -> io::Result<()> {
    if message.len() > MAX_MESSAGE {
        return Err(too_long());
    }
    to.write_all(&(message.len() as u32).to_ne_bytes())?;
    to.write_all(message)?;
    to.flush()
}

fn too_long() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "message too long")
}

/// Waits for programs to connect.
#[derive(Debug)]
pub struct Listener(os::Listener);

/// One end of an open channel. Closed when dropped.
#[derive(Debug)]
pub struct Connection(os::Stream);

impl Listener {
    /// On Linux, a socket in `dir`. On Windows, a pipe called `name`, since
    /// pipes aren't in folders.
    ///
    /// Only one program at a time may listen. The caller must make sure of
    /// that: on Linux, this takes over from another.
    pub fn bind(dir: &Path, name: &str) -> io::Result<Self> {
        os::Listener::bind(dir, name).map(Self)
    }

    /// Wait for the next program of this user to connect. After an error,
    /// it can be called again.
    pub fn accept(&mut self) -> io::Result<Connection> {
        self.0.accept().map(Connection)
    }
}

impl Connection {
    /// Connect to a [`Listener`] of this user.
    pub fn open(dir: &Path, name: &str) -> io::Result<Self> {
        os::connect(dir, name).map(Self)
    }

    /// Whether the other end has gone, without waiting.
    pub fn is_closed(&self) -> bool {
        os::is_closed(&self.0)
    }

    /// Let the program at the other end bring its window to the front.
    /// Windows only allows that if the program the user is using agrees.
    pub fn allow_to_front(&self) {
        #[cfg(windows)]
        os::allow_to_front(&self.0);
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    /// Nothing is held back. (Flushing a pipe on Windows would wait until
    /// the other side has read everything.)
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
mod os {
    use std::fs::{Permissions, remove_file, set_permissions};
    use std::io::{self, ErrorKind};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    pub(super) type Stream = UnixStream;

    #[derive(Debug)]
    pub(super) struct Listener(UnixListener);

    /// Short, because the whole path may only have 108 bytes.
    fn socket(dir: &Path) -> PathBuf {
        dir.join("channel.sock")
    }

    impl Listener {
        pub(super) fn bind(dir: &Path, _name: &str) -> io::Result<Self> {
            let path = socket(dir);
            // Left behind by a program that has ended.
            match remove_file(&path) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let listener = UnixListener::bind(&path)?;
            // Anyone who connects before this is refused by `same_user`.
            set_permissions(&path, Permissions::from_mode(0o600))?;
            Ok(Self(listener))
        }

        pub(super) fn accept(&mut self) -> io::Result<Stream> {
            same_user(self.0.accept()?.0)
        }
    }

    pub(super) fn connect(dir: &Path, _name: &str) -> io::Result<Stream> {
        same_user(UnixStream::connect(socket(dir))?)
    }

    pub(super) fn is_closed(stream: &Stream) -> bool {
        use rustix::io::Errno;
        use rustix::net::{RecvFlags, recv};

        let look = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        match recv(stream, &mut [0u8; 1], look) {
            Ok((read, _)) => read == 0,
            Err(e) => e != Errno::AGAIN && e != Errno::INTR,
        }
    }

    fn same_user(stream: UnixStream) -> io::Result<UnixStream> {
        let peer = rustix::net::sockopt::socket_peercred(&stream)?;
        if peer.uid != rustix::process::geteuid() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }
}

#[cfg(windows)]
mod os {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Error, ErrorKind};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        PeekNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    use crate::security::{Descriptor, sid_text, user_sid};

    const BUFFER: u32 = 4096;
    const BUSY_WAIT_MS: u32 = 1000;

    pub(super) type Stream = File;

    #[derive(Debug)]
    pub(super) struct Listener {
        name: Vec<u16>,
        /// The pipe the next program connects to. There is always one, so
        /// the name stays ours.
        next: File,
    }

    /// Pipe names are shared by all users of the computer.
    fn pipe(name: &str) -> io::Result<String> {
        Ok(format!(r"\\.\pipe\{name}.{}", user_sid()?))
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    impl Listener {
        pub(super) fn bind(_dir: &Path, name: &str) -> io::Result<Self> {
            let name = wide(&pipe(name)?);
            // Fails if anyone already has a pipe with this name.
            let next = create(&name, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
            Ok(Self { name, next })
        }

        pub(super) fn accept(&mut self) -> io::Result<Stream> {
            // SAFETY: `next` is an open pipe, made without FILE_FLAG_OVERLAPPED,
            // so no OVERLAPPED structure is needed.
            let connected = unsafe { ConnectNamedPipe(self.next.as_raw_handle(), null_mut()) };
            let result = match connected {
                0 => match Error::last_os_error() {
                    // It connected before we started to wait.
                    e if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => Ok(()),
                    // Such as: it connected and has already gone.
                    e => Err(e),
                },
                _ => Ok(()),
            };
            let used = std::mem::replace(&mut self.next, create(&self.name, 0)?);
            result.map(|()| used)
        }
    }

    /// A pipe that only this user may open, and only on this computer.
    fn create(name: &[u16], flags: u32) -> io::Result<File> {
        let user = user_sid()?;
        // The owner is what `connect` checks. It has to be named, since it
        // is the administrators group if the app runs as administrator.
        let descriptor = Descriptor::parse(&format!("O:{user}D:P(A;;GA;;;{user})"))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: `name` is NUL-terminated, and `attributes` and the
        // descriptor it points to outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::last_os_error());
        }
        // SAFETY: just created, and owned by nothing else.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) }.into())
    }

    pub(super) fn connect(_dir: &Path, name: &str) -> io::Result<Stream> {
        let name = pipe(name)?;
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                // The other side may see who we are, but not act as us.
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&name)
        };
        let stream = match open() {
            // The listener is about to make the next pipe.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                let name = wide(&name);
                // SAFETY: `name` is NUL-terminated.
                unsafe { WaitNamedPipeW(name.as_ptr(), BUSY_WAIT_MS) };
                open()?
            }
            other => other?,
        };
        // Another user may have made a pipe with this name first.
        if owner(&stream)? != user_sid()? {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }

    fn owner(stream: &File) -> io::Result<String> {
        let mut sid: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `stream` keeps its handle open during the call. The two
        // out-pointers are valid, and the others may be null.
        let status = unsafe {
            GetSecurityInfo(
                stream.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let text = if sid.is_null() {
            Err(ErrorKind::PermissionDenied.into())
        } else {
            // SAFETY: on success, `sid` points into `descriptor`.
            unsafe { sid_text(sid) }
        };
        // SAFETY: allocated by GetSecurityInfo and not used again.
        unsafe { LocalFree(descriptor) };
        text
    }

    pub(super) fn is_closed(stream: &File) -> bool {
        let mut waiting = 0;
        // SAFETY: `stream` keeps its handle open during the call, `waiting`
        // is a valid out-pointer, and the others may be null.
        unsafe {
            PeekNamedPipe(
                stream.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut waiting,
                null_mut(),
            ) == 0
        }
    }

    pub(super) fn allow_to_front(stream: &File) {
        let mut process = 0;
        // SAFETY: `stream` keeps its handle open during the call, and
        // `process` is a valid out-pointer.
        if unsafe { GetNamedPipeServerProcessId(stream.as_raw_handle(), &mut process) } != 0 {
            // SAFETY: takes no pointers. If refused, the window only blinks
            // in the taskbar.
            unsafe { AllowSetForegroundWindow(process) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::thread;

    use super::*;

    /// A folder and channel name that no other test uses.
    fn place(test: &str) -> (PathBuf, String) {
        let name = format!("deadbolt-test-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(&name);
        std::fs::create_dir(&dir).unwrap();
        (dir, name)
    }

    #[test]
    fn messages_survive_the_trip_and_bad_ones_are_refused() {
        let mut bytes = Vec::new();
        write_message(&mut bytes, b"one").unwrap();
        write_message(&mut bytes, b"").unwrap();
        write_message(&mut bytes, &[7; MAX_MESSAGE]).unwrap();
        let mut from = bytes.as_slice();
        for expected in [&b"one"[..], b"", &[7; MAX_MESSAGE]] {
            assert_eq!(*read_message(&mut from).unwrap().unwrap(), expected);
        }
        assert!(read_message(&mut from).unwrap().is_none(), "closed");

        assert!(write_message(&mut Vec::new(), &[0; MAX_MESSAGE + 1]).is_err());
        let refused = |bytes: &[u8]| read_message(&mut { bytes }).unwrap_err().kind();
        // Claims to be 4 GiB long.
        assert_eq!(refused(&[0xff; 4]), ErrorKind::InvalidData);
        assert_eq!(refused(&bytes[..2]), ErrorKind::UnexpectedEof);
        assert_eq!(refused(&bytes[..5]), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn several_programs_can_connect() {
        let (dir, name) = place("several");
        assert!(Connection::open(&dir, &name).is_err(), "nobody listens");
        let mut listener = Listener::bind(&dir, &name).unwrap();
        let server = thread::spawn(move || {
            // One that sends nothing doesn't keep the others waiting.
            let silent = listener.accept().unwrap();
            for _ in 0..3 {
                let mut connection = listener.accept().unwrap();
                while let Some(message) = read_message(&mut connection).unwrap() {
                    write_message(&mut connection, &message).unwrap();
                }
            }
            drop(silent);
        });
        let _silent = Connection::open(&dir, &name).unwrap();
        for i in 0..3 {
            let mut connection = Connection::open(&dir, &name).unwrap();
            for message in [vec![i; 10], vec![i; MAX_MESSAGE]] {
                write_message(&mut connection, &message).unwrap();
                let answer = read_message(&mut connection).unwrap().unwrap();
                assert!(*answer == message);
            }
        }
        server.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_program_that_leaves_at_once_does_not_stop_the_listener() {
        let (dir, name) = place("leaves");
        let mut listener = Listener::bind(&dir, &name).unwrap();
        let leaving = Connection::open(&dir, &name).unwrap();
        assert!(!leaving.is_closed());
        drop(leaving);
        if let Ok(mut gone) = listener.accept() {
            assert!(read_message(&mut gone).unwrap().is_none());
        }
        let mut client = Connection::open(&dir, &name).unwrap();
        write_message(&mut client, b"hi").unwrap();
        let mut connection = listener.accept().unwrap();
        assert_eq!(*read_message(&mut connection).unwrap().unwrap(), b"hi");
        assert!(!client.is_closed());
        drop(connection);
        assert!(client.is_closed());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_use_the_socket_and_a_stale_one_is_replaced() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, name) = place("socket");
        drop(Listener::bind(&dir, &name).unwrap());
        assert!(Connection::open(&dir, &name).is_err(), "left behind");
        let _listener = Listener::bind(&dir, &name).unwrap();
        let mode = std::fs::metadata(dir.join("channel.sock"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_taken_name_is_refused() {
        let (dir, name) = place("taken");
        let _first = Listener::bind(&dir, &name).unwrap();
        assert!(Listener::bind(&dir, &name).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
