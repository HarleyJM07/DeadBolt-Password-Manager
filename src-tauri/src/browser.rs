//! The local channel to other programs of this user (SPEC.md §12). For now
//! it only takes [`Request::Show`], from a second copy of DeadBolt or from
//! the browser extension's helper.
//!
//! Any program the user runs can connect, so no request may be trusted
//! because of where it comes from.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use browser_host::APP_ID;
use platform::channel::{Connection, Listener, read_message, write_message};
use serde::{Deserialize, Serialize};

/// More than a few browsers' worth. Each connection has a thread.
const MAX_CONNECTIONS: usize = 16;

/// Wait after a failure to accept, which might otherwise repeat at once.
const ACCEPT_RETRY: Duration = Duration::from_millis(200);

/// How long a running copy may take to answer.
const SHOW_TIMEOUT: Duration = Duration::from_secs(3);

/// Externally tagged, like the model's enums: serde would otherwise copy
/// the fields around, and requests will carry secrets. All variants have braces,
/// since Chrome only sends JSON objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    /// Bring DeadBolt's window up. An older or newer copy may send it, so it
    /// must keep its meaning.
    Show {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Answer {
    Done {},
    /// Not a request this version knows. The connection is closed.
    BadRequest {},
}

/// Managed by the app while it listens, so while starting DeadBolt again
/// brings its window up.
#[derive(Debug)]
pub struct Listening;

/// Listen until the process ends. Only for the copy that holds the instance
/// lock: it takes the channel over from any other. `show` brings the window
/// up.
pub fn listen(dir: PathBuf, show: impl Fn() + Send + Sync + 'static) -> io::Result<Listening> {
    listen_as(dir, APP_ID, show)
}

fn listen_as(
    dir: PathBuf,
    channel: &str,
    show: impl Fn() + Send + Sync + 'static,
) -> io::Result<Listening> {
    let mut listener = Listener::bind(&dir, channel)?;
    // Each connection holds a clone, so this also counts them.
    let show = Arc::new(show);
    thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok(connection) if Arc::strong_count(&show) <= MAX_CONNECTIONS => {
                    let show = Arc::clone(&show);
                    // Failing to start a thread or to answer only ends this
                    // connection.
                    let _ = thread::Builder::new().spawn(move || serve(connection, &*show));
                }
                Ok(_too_many) => {}
                Err(_) => thread::sleep(ACCEPT_RETRY),
            }
        }
    });
    Ok(Listening)
}

fn serve(mut connection: Connection, show: &dyn Fn()) -> io::Result<()> {
    while let Some(message) = read_message(&mut connection)? {
        let answer = match serde_json::from_slice(&message) {
            Ok(Request::Show {}) => {
                show();
                Answer::Done {}
            }
            Err(_) => Answer::BadRequest {},
        };
        write_message(&mut connection, &serde_json::to_vec(&answer)?)?;
        if matches!(answer, Answer::BadRequest {}) {
            break;
        }
    }
    Ok(())
}

/// Ask the running copy to bring its window up. False if it didn't answer,
/// for example because it is a version without the channel.
pub fn show_running_copy(dir: PathBuf) -> bool {
    show_running_copy_as(dir, APP_ID)
}

fn show_running_copy_as(dir: PathBuf, channel: &'static str) -> bool {
    let (done, answered) = mpsc::channel();
    // A hung copy never answers, and the channel has no timeouts.
    thread::spawn(move || done.send(request_show(&dir, channel)));
    matches!(answered.recv_timeout(SHOW_TIMEOUT), Ok(Ok(Answer::Done {})))
}

fn request_show(dir: &std::path::Path, channel: &str) -> io::Result<Answer> {
    let mut connection = Connection::open(dir, channel)?;
    connection.allow_to_front();
    write_message(&mut connection, &serde_json::to_vec(&Request::Show {})?)?;
    let answer = read_message(&mut connection)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(serde_json::from_slice(&answer)?)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn a_second_copy_brings_up_the_window_and_nothing_else_is_accepted() {
        const TEST_CHANNEL: &str = "deadbolt-test-show";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        assert!(!show_running_copy_as(path.clone(), TEST_CHANNEL));

        let shown = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&shown);
        listen_as(path.clone(), TEST_CHANNEL, move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert!(show_running_copy_as(path.clone(), TEST_CHANNEL));
        assert_eq!(shown.load(Ordering::SeqCst), 1);

        for bad in [
            &b""[..],
            b"show",
            b"\"show\"",
            b"{\"Show\":{}}",
            b"{\"unlock\":{}}",
            b"{\"show\":{\"extra\":1}}",
            b"[{\"show\":{}}]",
            b"{\"show\":{}} {\"show\":{}}",
            b"\xff",
        ] {
            let mut connection = Connection::open(&path, TEST_CHANNEL).unwrap();
            write_message(&mut connection, bad).unwrap();
            let answer = read_message(&mut connection).unwrap().unwrap();
            assert_eq!(*answer, b"{\"badRequest\":{}}", "{bad:?}");
            assert!(read_message(&mut connection).unwrap().is_none(), "closed");
        }
        assert_eq!(shown.load(Ordering::SeqCst), 1);
        assert!(show_running_copy_as(path, TEST_CHANNEL), "still listening");
    }
}
