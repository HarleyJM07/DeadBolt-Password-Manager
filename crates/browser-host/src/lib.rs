//! The helper between a browser and DeadBolt (SPEC.md §12). The browser
//! starts it through native messaging and talks to it over stdin and stdout;
//! it passes each message on to the running DeadBolt, and the answer back.
//!
//! It doesn't look at the messages, hold keys or open the vault: DeadBolt
//! makes every decision. It ends as soon as either side goes away, so that an
//! update can replace it.

use std::env;
use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;
use std::process::{ExitCode, exit};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::Duration;

use platform::channel::{Connection, read_message, write_message};
use zeroize::Zeroizing;

/// The app's identifier: names its data folder, the channel, and the helper
/// in the browser's settings. Never changes.
pub const APP_ID: &str = "io.github.harleyjm07.deadbolt";

/// The one answer that doesn't come from DeadBolt.
const NOT_RUNNING: &[u8] = b"{\"notRunning\":{}}";

/// How often to check that DeadBolt is still there while nothing happens.
const CHECK_INTERVAL: Duration = Duration::from_millis(500);

type Message = Zeroizing<Vec<u8>>;

pub fn run() -> ExitCode {
    // Not fatal, as in the app. There is nobody to tell.
    let _ = platform::harden_process();
    let (send, messages) = sync_channel(0);
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(Some(message)) = read_message(&mut stdin) {
            if send.send(message).is_err() {
                return;
            }
        }
        // The browser closed the connection, or sent something too long.
        // An answer still on its way has nowhere to go.
        exit(0);
    });
    let open = || Connection::open(&data_dir().ok_or(ErrorKind::NotFound)?, APP_ID);
    match relay(&messages, &mut io::stdout().lock(), open) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Pass messages on, one at a time, until either side goes away.
fn relay(
    messages: &Receiver<Message>,
    browser: &mut impl Write,
    open: impl FnOnce() -> io::Result<Connection>,
) -> io::Result<()> {
    let Ok(mut message) = messages.recv() else {
        return Ok(());
    };
    let Ok(mut app) = open() else {
        return write_message(browser, NOT_RUNNING);
    };
    // DeadBolt may have something to ask. The browser is in use, and this is
    // its child, so Windows accepts this from here.
    app.allow_to_front();
    loop {
        write_message(&mut app, &message)?;
        let answer = read_message(&mut app)?.ok_or(ErrorKind::UnexpectedEof)?;
        write_message(browser, &answer)?;
        drop(answer);
        message = loop {
            match messages.recv_timeout(CHECK_INTERVAL) {
                Ok(next) => break next,
                Err(RecvTimeoutError::Timeout) if !app.is_closed() => {}
                Err(_) => return Ok(()),
            }
        };
    }
}

/// Where the app keeps the channel. The same folder as Tauri's
/// `app_local_data_dir`; Windows pipes aren't in folders.
fn data_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return Some(PathBuf::new());
    }
    env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| Some(env::home_dir()?.join(".local/share")))
        .map(|dir| dir.join(APP_ID))
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use platform::channel::Listener;

    use super::*;

    fn message(text: &str) -> Message {
        Zeroizing::new(text.as_bytes().to_vec())
    }

    fn sent(mut bytes: &[u8]) -> Vec<String> {
        let mut texts = Vec::new();
        while let Some(m) = read_message(&mut bytes).unwrap() {
            texts.push(String::from_utf8(m.to_vec()).unwrap());
        }
        texts
    }

    #[test]
    fn says_so_when_deadbolt_is_not_running() {
        let (send, messages) = channel();
        send.send(message("{\"show\":{}}")).unwrap();
        let mut out = Vec::new();
        relay(&messages, &mut out, || Err(ErrorKind::NotFound.into())).unwrap();
        assert_eq!(sent(&out), ["{\"notRunning\":{}}"]);
    }

    #[test]
    fn passes_messages_on_and_ends_when_deadbolt_does() {
        let name = format!("deadbolt-test-relay-{}", std::process::id());
        let dir = env::temp_dir().join(&name);
        std::fs::create_dir(&dir).unwrap();
        let mut listener = Listener::bind(&dir, &name).unwrap();
        let app = thread::spawn(move || {
            let mut connection = listener.accept().unwrap();
            for _ in 0..2 {
                let mut m = read_message(&mut connection).unwrap().unwrap();
                m.extend_from_slice(b"!");
                write_message(&mut connection, &m).unwrap();
            }
        });
        let (send, messages) = channel();
        send.send(message("one")).unwrap();
        send.send(message("two")).unwrap();
        let mut out = Vec::new();
        // `send` is still open: it must notice that the app has gone.
        relay(&messages, &mut out, || Connection::open(&dir, &name)).unwrap();
        assert_eq!(sent(&out), ["one!", "two!"]);
        app.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
