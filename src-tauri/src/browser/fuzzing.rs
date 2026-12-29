//! Any bytes that a program sends over the channel, against the real code and
//! an open vault (`fuzz/fuzz_targets/browser_messages.rs`). Besides not
//! panicking, no conversation may get out more than the user allowed.
//!
//! The input's first byte says how the user and the surroundings behave (see
//! `Scene`). The rest is what is sent: one message per line, or with
//! [`RAW`], bytes that include the lengths. A fuzzer can't guess
//! the token and the IDs, so [`PLACEHOLDERS`] stand for them.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::{env, fs, process};

use platform::channel::{read_message, write_message};
use uuid::Uuid;
use vault_core::UnlockedVault;
use vault_core::crypto::KdfParams;
use vault_core::model::{EntryContent, EntryKind, Login};

use super::{Answer, Host, Peer, serve};
use crate::questions::Question;
use crate::state::{AppState, UnlockMethod};

const ALLOW: u8 = 1;
const RAW: u8 = 1 << 1;
/// What happens while the user is being asked.
const MEANWHILE: u8 = 0b11 << 2;
const MEANWHILE_LOCKED: u8 = 1 << 2;
const MEANWHILE_DISCONNECTED: u8 = 2 << 2;
const MEANWHILE_TURNED_OFF: u8 = 3 << 2;
const LOCKED: u8 = 1 << 4;
const TURNED_OFF: u8 = 1 << 5;
/// The other side no longer listens when the user is asked.
const GONE: u8 = 1 << 6;

const PLACEHOLDERS: [&str; 4] = ["<token>", "<shop>", "<bank>", "<trashed>"];

/// Title and site of each login; its username and password also start with
/// the title. The last one is in the Trash.
const LOGINS: [(&str, &str); 3] = [
    ("SHOP", "shop.example"),
    ("BANK", "bank.example"),
    ("TRASHED", "shop.example"),
];

/// The app with its vault, kept from one input to the next: creating a vault
/// takes long.
struct Setup {
    state: AppState,
    ids: [Uuid; 3],
    reopen: Box<dyn Fn() -> UnlockedVault + Send>,
}

fn vault_dir() -> PathBuf {
    env::temp_dir().join(format!("deadbolt-fuzz-{}", process::id()))
}

fn setup() -> Setup {
    let dir = vault_dir();
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fuzz.vault");
    let _ = fs::remove_file(&path);
    let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
    let mut session = UnlockedVault::create(&path, "pw", kdf, 0).unwrap();
    let ids = LOGINS.map(|(title, site)| {
        let login = Login {
            username: format!("{title}-user"),
            password: format!("{title}-password").as_str().into(),
            urls: vec![site.to_owned()],
        };
        let content = EntryContent::new(title, EntryKind::Login(login));
        let vault = session.vault_mut();
        vault.add_entry(content, None, Vec::new(), 1).unwrap()
    });
    session.vault_mut().trash_entry(ids[2], 2).unwrap();
    session.save().unwrap();
    // Opens it again without the slow password.
    let secret = [7; 32];
    let wrap = session.quick_unlock_wrap(&secret).unwrap();
    Setup {
        state: AppState::load(None, None, None, None),
        ids,
        reopen: Box::new(move || {
            UnlockedVault::open_with_quick_unlock(&path, &secret, &wrap, 0).unwrap()
        }),
    }
}

/// How one input goes.
struct Scene<'a> {
    state: &'a AppState,
    how: u8,
    /// Each question, and whether the user allowed it with nothing in the way.
    asked: Mutex<Vec<(Question, bool)>>,
    shown: AtomicUsize,
    /// From here on, nothing may be given out: locked, turned off, or the
    /// browser was disconnected.
    over: AtomicBool,
}

impl Host for Scene<'_> {
    fn state(&self) -> &AppState {
        self.state
    }

    fn show(&self) {
        self.shown.fetch_add(1, Ordering::SeqCst);
    }

    fn asking(&self, open: bool) {
        if !open {
            return;
        }
        let open = self.state.questions.open().expect("a question is open");
        let mut allowed = self.how & (ALLOW | GONE) == ALLOW;
        let connecting = matches!(open.question, Question::Connect { .. });
        match self.how & MEANWHILE {
            MEANWHILE_LOCKED => {
                self.state.lock();
                self.over.store(true, Ordering::SeqCst);
                allowed = false;
            }
            // Doesn't matter to a browser that only now connects.
            MEANWHILE_DISCONNECTED if !connecting => {
                self.state.browsers.disconnect_all().unwrap();
                self.over.store(true, Ordering::SeqCst);
                allowed = false;
            }
            MEANWHILE_TURNED_OFF => {
                self.state
                    .update_config(|c| c.browser_extension = false)
                    .unwrap();
                self.over.store(true, Ordering::SeqCst);
                allowed = false;
            }
            _ => {}
        }
        let mut asked = self.asked.lock().unwrap();
        asked.push((open.question, allowed));
        self.state.questions.answer(open.id, self.how & ALLOW != 0);
    }

    fn changed(&self) {}
}

/// The program at the other end.
struct Program<'a> {
    sends: &'a [u8],
    got: &'a mut Vec<u8>,
    /// How much it had got when it was over.
    got_before: &'a mut Option<usize>,
    scene: &'a Scene<'a>,
}

impl Read for Program<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sends.read(buf)
    }
}

impl Write for Program<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.scene.over.load(Ordering::SeqCst) {
            self.got_before.get_or_insert(self.got.len());
        }
        self.got.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Peer for Program<'_> {
    fn is_gone(&self) -> bool {
        self.scene.how & GONE != 0
    }
}

fn messages(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    while let Ok(Some(message)) = read_message(&mut bytes) {
        all.push(message.to_vec());
    }
    all
}

/// Serve one connection that sends `input`, and check everything it got.
/// Returns the answers.
pub fn converse(input: &[u8]) -> Vec<String> {
    static SETUP: OnceLock<Mutex<Setup>> = OnceLock::new();
    let Some((&how, sends)) = input.split_first() else {
        return Vec::new();
    };
    let setup = SETUP.get_or_init(|| Mutex::new(setup()));
    let setup = setup.lock().unwrap_or_else(PoisonError::into_inner);
    let state = &setup.state;

    state.browsers.disconnect_all().unwrap();
    if !state.is_unlocked() {
        let ticket = state.unlock_ticket();
        let method = UnlockMethod::Password;
        state.set_session((setup.reopen)(), method, ticket).unwrap();
    }
    state
        .update_config(|c| c.browser_extension = how & TURNED_OFF == 0)
        .unwrap();
    let (_, token) = state.browsers.connect("Fuzz".into(), 1).unwrap();
    if how & LOCKED != 0 {
        state.lock();
    }

    let ids = setup.ids.map(|id| id.to_string());
    let values = [token.expose(), &ids[0], &ids[1], &ids[2]];
    let sends = replace(sends, &values);
    let sends = if how & RAW != 0 {
        sends
    } else {
        let mut framed = Vec::new();
        for line in sends.split(|b| *b == b'\n') {
            // One that is too long isn't sent at all.
            let _ = write_message(&mut framed, line);
        }
        framed
    };

    let scene = Scene {
        state,
        how,
        asked: Mutex::default(),
        shown: AtomicUsize::new(0),
        over: AtomicBool::new(how & (LOCKED | TURNED_OFF) != 0),
    };
    let mut got = Vec::new();
    let mut got_before = None;
    let program = Program {
        sends: &sends,
        got: &mut got,
        got_before: &mut got_before,
        scene: &scene,
    };
    let _ = serve(program, &scene);

    let requests = messages(&sends);
    let answers = messages(&got);
    let whole: usize = answers.iter().map(|a| 4 + a.len()).sum();
    assert_eq!(whole, got.len(), "only whole messages");
    check(
        &scene,
        &requests,
        &answers,
        token.expose(),
        &setup.ids,
        got_before,
    );
    let text = |a: Vec<u8>| String::from_utf8(a).expect("JSON is text");
    answers.into_iter().map(text).collect()
}

fn replace(input: &[u8], values: &[&str; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((first, tail)) = rest.split_first() {
        let found = PLACEHOLDERS
            .iter()
            .zip(values)
            .find(|(name, _)| rest.starts_with(name.as_bytes()));
        if let Some((name, value)) = found {
            out.extend_from_slice(value.as_bytes());
            rest = &rest[name.len()..];
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// The rules, judged from what was sent, what came back and what the user was
/// asked, and not from what the code under test believes.
fn check(
    scene: &Scene<'_>,
    requests: &[Vec<u8>],
    answers: &[Vec<u8>],
    token: &str,
    ids: &[Uuid; 3],
    got_before: Option<usize>,
) {
    assert!(answers.len() <= requests.len(), "one answer per request");
    let asked = scene.asked.lock().unwrap();
    let allowed = |wanted: &dyn Fn(&Question) -> bool| asked.iter().any(|(q, ok)| *ok && wanted(q));
    let mut connected = false;
    // Asking for the window, or greeting in another version, may come first.
    let mut greeted = false;
    let mut windows = 0;
    let mut position = 0;
    for (i, (request, bytes)) in requests.iter().zip(answers).enumerate() {
        let over = got_before.is_some_and(|before| position >= before);
        position += 4 + bytes.len();
        let text = str::from_utf8(bytes).expect("JSON is text");
        assert!(!text.contains("TRASHED"), "nothing from the Trash");
        let answer: Answer = serde_json::from_slice(bytes).expect("a known answer");
        let sent: serde_json::Value = serde_json::from_slice(request).unwrap_or_default();
        assert!(
            !text.contains("-password") || matches!(answer, Answer::Filled { .. }),
            "passwords only when filling"
        );
        let kind = text[2..].split('"').next().expect("a name");
        match answer {
            Answer::Ready {} => {
                assert!(!over && !greeted, "greeted once");
                assert_eq!(sent["hello"]["token"], token, "only with the token");
                connected = true;
            }
            Answer::Connected { .. } => {
                assert!(!over && !connected);
                let name = sent["connect"]["browser"].as_str().expect("a name");
                assert!(
                    allowed(&|q| matches!(q, Question::Connect { browser } if browser == name)),
                    "only if the user agreed"
                );
                connected = true;
            }
            Answer::Logins { logins, .. } => {
                assert!(!over && connected && sent["match"].is_object());
                for login in logins {
                    assert!(ids[..2].contains(&login.id));
                }
                // The two have no site in common.
                assert!(!(text.contains("SHOP") && text.contains("BANK")));
            }
            Answer::Filled { username, password } => {
                assert!(!over && connected);
                let fill = &sent["fill"];
                let n = (0..2)
                    .find(|n| {
                        fill["login"].as_str().and_then(|id| id.parse().ok()) == Some(ids[*n])
                    })
                    .expect("one that isn't in the Trash");
                let (title, home) = LOGINS[n];
                assert!(
                    allowed(&|q| matches!(q, Question::Fill { title: t, site, .. }
                        if t == title && site.strip_prefix("www.").unwrap_or(site) == home)),
                    "only if the user agreed, on its own site"
                );
                // What it was asked for, and of this login.
                for (field, value, end) in [
                    ("username", username, "user"),
                    ("password", password, "password"),
                ] {
                    let value = value.as_ref().map(|v| v.expose().to_owned());
                    let wanted = fill[field] == true;
                    assert_eq!(value, wanted.then(|| format!("{title}-{end}")));
                }
            }
            Answer::Done {} => {
                assert!(sent["show"].is_object());
                windows += 1;
            }
            Answer::BadRequest {} => assert_eq!(i + 1, answers.len(), "closed after that"),
            _ => {}
        }
        greeted |= !matches!(kind, "done" | "otherVersion");
    }
    assert_eq!(windows, scene.shown.load(Ordering::SeqCst));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inputs that fuzzing starts from. A file's name starts with the last
    /// answer it must get.
    #[test]
    fn the_seeds_get_what_they_should() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fuzz/seeds/browser_messages"
        );
        let mut seen = 0;
        for file in fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let expected = name.split('-').next().unwrap();
            let answers = converse(&fs::read(&path).unwrap());
            let last = answers.last().unwrap();
            assert!(
                last.starts_with(&format!("{{\"{expected}\"")),
                "{name}: {answers:?}"
            );
            seen += 1;
        }
        assert!(seen > 0);
        let _ = fs::remove_dir_all(vault_dir());
    }
}
