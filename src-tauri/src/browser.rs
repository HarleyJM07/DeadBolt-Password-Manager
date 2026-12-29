//! The local channel to other programs of this user (SPEC.md §12): a second
//! copy of DeadBolt, which asks for the window, and the browser extension's
//! helper, which asks for logins.
//!
//! Any program the user runs can connect, so no request may be trusted
//! because of where it comes from. Everything but [`Request::Show`] needs the
//! setting to be on and the token of a connected browser, and the first use
//! of each login needs the user.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use browser_host::APP_ID;
use platform::channel::{Connection, Listener, MAX_MESSAGE, read_message, write_message};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;
use vault_core::model::Vault;
use vault_core::secret::SecretString;
use vault_core::site::{LoginMatch, Page};
use vault_core::unix_now;
use zeroize::Zeroizing;

use crate::error::ApiError;
use crate::questions::{Outcome, Question};
use crate::state::AppState;
use crate::tray;

/// Goes up when a change to the messages would confuse an older extension or
/// app. They update separately.
const PROTOCOL: u32 = 1;

/// More than a few browsers' worth. Each connection has a thread.
const MAX_CONNECTIONS: usize = 16;

/// Wait after a failure to accept, which might otherwise repeat at once.
const ACCEPT_RETRY: Duration = Duration::from_millis(200);

/// How long a running copy may take to answer.
const SHOW_TIMEOUT: Duration = Duration::from_secs(3);

/// How many logins a page gets at most, and how much of their names. Keeps
/// the answer below [`MAX_MESSAGE`] whatever they contain.
const MAX_LOGINS: usize = 40;
const MAX_NAME_CHARS: usize = 100;

/// Tells the UI that the open question, or the list of browsers, changed.
/// Carries nothing: the UI asks for what it needs.
const CHANGED_EVENT: &str = "browser-changed";

/// Externally tagged, like the model's enums: serde would otherwise copy
/// the fields around, and requests carry the token. All variants have braces,
/// since Chrome only sends JSON objects.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    /// Bring DeadBolt's window up. An older or newer copy may send it, so it
    /// must keep its meaning.
    Show {},
    /// Always first from a browser. Must keep its shape, so that any two
    /// versions can tell that they differ.
    Hello {
        version: u32,
        token: Option<SecretString>,
    },
    /// Ask the user to connect this browser.
    Connect { browser: String },
    /// The logins for a page, without their passwords.
    Match { page: String },
    /// One of them, with only the fields that the page has.
    Fill {
        page: String,
        login: Uuid,
        username: bool,
        password: bool,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Answer {
    Done {},
    /// Not a request this version knows, or not at this point. The
    /// connection is closed.
    BadRequest {},
    /// The versions differ; this is DeadBolt's.
    OtherVersion {
        version: u32,
    },
    /// The browser extension isn't turned on in Settings.
    TurnedOff {},
    /// The token is missing or wrong, or the browser was disconnected.
    NotConnected {},
    /// Connected, and the vault is open.
    Ready {},
    /// The vault is locked, or not ready to use.
    Locked {},
    Connected {
        token: SecretString,
    },
    Logins {
        logins: Vec<LoginName>,
        /// There are more than fit.
        more: bool,
    },
    /// Not an address that logins may be filled at.
    UnsafePage {},
    /// That login doesn't belong to the page.
    NoSuchLogin {},
    Filled {
        username: Option<SecretString>,
        password: Option<SecretString>,
    },
    /// The user said no.
    Denied {},
    /// The user didn't answer.
    Expired {},
    /// The user is being asked something else.
    Busy {},
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginName {
    id: Uuid,
    title: String,
    username: String,
}

/// The app around the channel.
trait Host: Send + Sync {
    fn state(&self) -> &AppState;
    /// Bring the window up.
    fn show(&self);
    /// A question opened (`true`), or is over.
    fn asking(&self, open: bool);
    /// The list of browsers changed.
    fn changed(&self);
}

struct AppHost {
    app: AppHandle,
    /// How the window was before the open question brought it up.
    before: Mutex<Before>,
}

#[derive(Clone, Copy)]
enum Before {
    Visible,
    Minimized,
    Hidden,
}

impl Host for AppHost {
    fn state(&self) -> &AppState {
        self.app.state::<AppState>().inner()
    }

    fn show(&self) {
        tray::show_window(&self.app);
    }

    fn asking(&self, open: bool) {
        let mut before = self.before.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(window) = self.app.get_webview_window("main") {
            if open {
                *before = if !window.is_visible().unwrap_or(true) {
                    Before::Hidden
                } else if window.is_minimized().unwrap_or(false) {
                    Before::Minimized
                } else {
                    Before::Visible
                };
                self.show();
            } else {
                // Back to the browser, if DeadBolt was out of the way.
                let _ = match *before {
                    Before::Visible => Ok(()),
                    Before::Minimized => window.minimize(),
                    Before::Hidden => window.hide(),
                };
            }
        }
        self.changed();
    }

    fn changed(&self) {
        let _ = self.app.emit(CHANGED_EVENT, ());
    }
}

/// Managed by the app while it listens, so while starting DeadBolt again
/// brings its window up.
#[derive(Debug)]
pub struct Listening;

/// Listen until the process ends. Only for the copy that holds the instance
/// lock: it takes the channel over from any other.
pub fn listen(dir: PathBuf, app: AppHandle) -> io::Result<Listening> {
    let before = Mutex::new(Before::Visible);
    listen_as(dir, APP_ID, AppHost { app, before })
}

fn listen_as(dir: PathBuf, channel: &str, host: impl Host + 'static) -> io::Result<Listening> {
    let mut listener = Listener::bind(&dir, channel)?;
    // Each connection holds a clone, so this also counts them.
    let host = Arc::new(host);
    thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok(connection) if Arc::strong_count(&host) <= MAX_CONNECTIONS => {
                    let host = Arc::clone(&host);
                    // Failing to start a thread or to answer only ends this
                    // connection.
                    let _ = thread::Builder::new().spawn(move || serve(connection, &*host));
                }
                Ok(_too_many) => {}
                Err(_) => thread::sleep(ACCEPT_RETRY),
            }
        }
    });
    Ok(Listening)
}

/// What the other side has shown so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Unknown,
    /// Speaks the same version, but has no valid token.
    Greeted,
    /// The browser with this ID. Checked again at each request, since it may
    /// be disconnected at any time.
    Browser(Uuid),
}

/// The other end of a connection.
trait Peer: Read + Write {
    fn is_gone(&self) -> bool;
}

impl Peer for Connection {
    fn is_gone(&self) -> bool {
        self.is_closed()
    }
}

fn serve(mut connection: impl Peer, host: &dyn Host) -> io::Result<()> {
    let mut caller = Caller::Unknown;
    while let Some(message) = read_message(&mut connection)? {
        let request = serde_json::from_slice(&message);
        drop(message);
        let before = caller;
        let answer = match request {
            Ok(request) => answer(request, &mut caller, host, &|| connection.is_gone()),
            Err(_) => Answer::BadRequest {},
        };
        if let Err(e) = send(&mut connection, &answer) {
            // Nobody has the token, so nobody can use the new connection.
            if let (Answer::Connected { .. }, Caller::Browser(id)) = (&answer, caller)
                && caller != before
            {
                let _ = host.state().browsers.disconnect(id);
                host.changed();
            }
            return Err(e);
        }
        if matches!(answer, Answer::BadRequest {}) {
            break;
        }
    }
    Ok(())
}

fn send(connection: &mut impl Write, answer: &Answer) -> io::Result<()> {
    // Room for all of it from the start: growing would leave copies behind.
    let mut message = Zeroizing::new(Vec::with_capacity(MAX_MESSAGE));
    serde_json::to_writer(&mut *message, answer)?;
    write_message(connection, &message)
}

fn answer(
    request: Request,
    caller: &mut Caller,
    host: &dyn Host,
    gone: &dyn Fn() -> bool,
) -> Answer {
    let state = host.state();
    let result = match (request, *caller) {
        (Request::Show {}, _) => {
            host.show();
            Ok(Answer::Done {})
        }
        (Request::Hello { version, .. }, Caller::Unknown) if version != PROTOCOL => {
            Ok(Answer::OtherVersion { version: PROTOCOL })
        }
        (Request::Hello { token, .. }, Caller::Unknown) => {
            let browser = token.and_then(|t| state.browsers.find(&t));
            *caller = browser.map_or(Caller::Greeted, Caller::Browser);
            check(state, *caller).and_then(|()| read(state, |_| Answer::Ready {}))
        }
        (Request::Connect { browser }, Caller::Greeted) if is_plain_name(&browser) => {
            connect(browser, caller, host, gone)
        }
        (Request::Match { page }, Caller::Greeted | Caller::Browser(_)) => {
            check(state, *caller).and_then(|()| find(state, &page))
        }
        (
            Request::Fill {
                page,
                login,
                username,
                password,
            },
            Caller::Greeted | Caller::Browser(_),
        ) if username || password => {
            let fields = Fields { username, password };
            fill(&page, login, fields, *caller, host, gone)
        }
        _ => Ok(Answer::BadRequest {}),
    };
    result.unwrap_or_else(|refusal| refusal)
}

/// Whether the caller may ask for logins.
fn check(state: &AppState, caller: Caller) -> Result<(), Answer> {
    if !state.config().browser_extension {
        return Err(Answer::TurnedOff {});
    }
    match caller {
        Caller::Browser(id) if state.browsers.is_connected(id) => Ok(()),
        _ => Err(Answer::NotConnected {}),
    }
}

/// Look something up in the open vault. Not activity: requests from a
/// browser must not keep the vault from locking.
fn read<T>(state: &AppState, f: impl FnOnce(&Vault) -> T) -> Result<T, Answer> {
    state
        .peek(|session| Ok(f(session.vault())))
        .map_err(|_: ApiError| Answer::Locked {})
}

/// Only shown to the user, who can't tell odd characters from real ones.
fn is_plain_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name.trim() == name
        && name.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

/// Ask the user. The question goes away if the vault is locked or the other
/// side goes away.
fn ask(question: Question, host: &dyn Host, gone: &dyn Fn() -> bool) -> Result<(), Answer> {
    let state = host.state();
    let ticket = state.unlock_ticket();
    let locked = || state.unlock_ticket() != ticket;
    let outcome = state.questions.ask(
        question,
        |open| host.asking(open),
        || !locked() && !gone() && state.config().browser_extension,
    );
    Err(match outcome {
        Outcome::Allowed => return Ok(()),
        Outcome::Denied => Answer::Denied {},
        Outcome::Expired => Answer::Expired {},
        Outcome::Busy => Answer::Busy {},
        Outcome::Dropped if locked() => Answer::Locked {},
        // Turned off, or nobody is listening.
        Outcome::Dropped => Answer::TurnedOff {},
    })
}

fn connect(
    browser: String,
    caller: &mut Caller,
    host: &dyn Host,
    gone: &dyn Fn() -> bool,
) -> Result<Answer, Answer> {
    let state = host.state();
    if !state.config().browser_extension {
        return Err(Answer::TurnedOff {});
    }
    // Only someone who could open the vault may give lasting access to it.
    read(state, |_| ())?;
    let question = Question::Connect {
        browser: browser.clone(),
    };
    ask(question, host, gone)?;
    let (id, token) = state
        .browsers
        .connect(browser, unix_now())
        .map_err(|_| Answer::NotConnected {})?;
    *caller = Caller::Browser(id);
    host.changed();
    Ok(Answer::Connected { token })
}

fn find(state: &AppState, page: &str) -> Result<Answer, Answer> {
    let page = Page::parse(page).ok_or(Answer::UnsafePage {})?;
    let mut found = read(state, |vault| vault.logins_for(&page))?;
    let more = found.len() > MAX_LOGINS;
    found.truncate(MAX_LOGINS);
    let short = |s: String| s.chars().take(MAX_NAME_CHARS).collect();
    let name = |m: LoginMatch| LoginName {
        id: m.id,
        title: short(m.title),
        username: short(m.username),
    };
    Ok(Answer::Logins {
        logins: found.into_iter().map(name).collect(),
        more,
    })
}

/// Which fields the page has.
#[derive(Clone, Copy)]
struct Fields {
    username: bool,
    password: bool,
}

fn fill(
    address: &str,
    id: Uuid,
    fields: Fields,
    caller: Caller,
    host: &dyn Host,
    gone: &dyn Fn() -> bool,
) -> Result<Answer, Answer> {
    let state = host.state();
    check(state, caller)?;
    let page = Page::parse(address).ok_or(Answer::UnsafePage {})?;
    let found = read(state, |vault| vault.logins_for(&page))?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or(Answer::NoSuchLogin {})?;
    if !state.browsers.is_allowed(id) {
        let question = Question::Fill {
            title: found.title,
            username: found.username,
            site: page.site(),
        };
        ask(question, host, gone)?;
        // The answer can take a while: it may have been disconnected since.
        check(state, caller)?;
        state.browsers.allow(id);
    }
    // Looked up again, since the entry may have changed too.
    read(state, |vault| {
        let login = vault.login_for(&page, id).ok_or(Answer::NoSuchLogin {})?;
        let given = |wanted: bool, value: &str| {
            (wanted && !value.is_empty()).then(|| SecretString::from(value))
        };
        Ok(Answer::Filled {
            username: given(fields.username, &login.username),
            password: given(fields.password, login.password.expose()),
        })
    })?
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

#[cfg(any(test, fuzzing))]
pub mod fuzzing;

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vault_core::UnlockedVault;
    use vault_core::crypto::KdfParams;
    use vault_core::model::{EntryContent, EntryKind, Login};

    use super::*;
    use crate::state::UnlockMethod;

    /// What the user does when asked.
    type User = Box<dyn Fn(&AppState, u64) + Send + Sync>;

    struct TestHost {
        state: AppState,
        user: User,
        shown: AtomicUsize,
        asked: Mutex<Vec<Question>>,
    }

    impl Host for Arc<TestHost> {
        fn state(&self) -> &AppState {
            &self.state
        }
        fn show(&self) {
            self.shown.fetch_add(1, Ordering::SeqCst);
        }
        fn asking(&self, open: bool) {
            if open {
                let open = self.state.questions.open().unwrap();
                self.asked.lock().unwrap().push(open.question);
                (self.user)(&self.state, open.id);
            }
        }
        fn changed(&self) {}
    }

    fn host(user: impl Fn(&AppState, u64) + Send + Sync + 'static) -> Arc<TestHost> {
        Arc::new(TestHost {
            state: AppState::load(None, None, None, None),
            user: Box::new(user),
            shown: AtomicUsize::new(0),
            asked: Mutex::default(),
        })
    }

    /// A turned-on extension, and a vault with a login for each site. The
    /// Trash holds one for each too.
    fn open_vault(host: &TestHost, dir: &Path, sites: &[&str]) -> Vec<Uuid> {
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let mut session = UnlockedVault::create(dir.join("v.vault"), "pw", kdf, 0).unwrap();
        let mut add = |site: &str| {
            let login = Login {
                username: format!("me@{site}"),
                password: format!("secret of {site}").as_str().into(),
                urls: vec![site.to_owned()],
            };
            let content = EntryContent::new(site, EntryKind::Login(login));
            session
                .vault_mut()
                .add_entry(content, None, Vec::new(), 1)
                .unwrap()
        };
        let trashed: Vec<Uuid> = sites.iter().map(|s| add(s)).collect();
        let ids = sites.iter().map(|s| add(s)).collect();
        for id in trashed {
            session.vault_mut().trash_entry(id, 2).unwrap();
        }
        let ticket = host.state.unlock_ticket();
        host.state
            .set_session(session, UnlockMethod::Password, ticket)
            .unwrap();
        host.state
            .update_config(|c| c.browser_extension = true)
            .unwrap();
        ids
    }

    /// One connection, without the channel.
    struct Browser<'a> {
        host: &'a Arc<TestHost>,
        caller: Caller,
    }

    impl<'a> Browser<'a> {
        fn new(host: &'a Arc<TestHost>) -> Self {
            let caller = Caller::Unknown;
            Self { host, caller }
        }

        fn connected(host: &'a Arc<TestHost>) -> Self {
            let (_, token) = host.state.browsers.connect("Test".into(), 1).unwrap();
            let mut browser = Self::new(host);
            browser.hello(Some(token));
            browser
        }

        fn ask(&mut self, request: Request) -> Answer {
            answer(request, &mut self.caller, self.host, &|| false)
        }

        fn hello(&mut self, token: Option<SecretString>) -> Answer {
            self.ask(Request::Hello {
                version: PROTOCOL,
                token,
            })
        }

        fn connect(&mut self, name: &str) -> Answer {
            self.ask(Request::Connect {
                browser: name.into(),
            })
        }

        fn find(&mut self, page: &str) -> Answer {
            self.ask(Request::Match { page: page.into() })
        }

        fn fill(&mut self, page: &str, login: Uuid) -> Answer {
            self.ask(Request::Fill {
                page: page.into(),
                login,
                username: true,
                password: true,
            })
        }
    }

    fn allow(state: &AppState, id: u64) {
        state.questions.answer(id, true);
    }

    fn filled(site: &str) -> Answer {
        Answer::Filled {
            username: Some(format!("me@{site}").as_str().into()),
            password: Some(format!("secret of {site}").as_str().into()),
        }
    }

    const SITE: &str = "example.com";
    const PAGE: &str = "https://example.com/login";

    #[test]
    fn a_browser_connects_once_and_each_login_is_allowed_once() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(allow);
        let ids = open_vault(&host, dir.path(), &[SITE, "other.example"]);
        let mut browser = Browser::new(&host);
        assert_eq!(browser.hello(None), Answer::NotConnected {});
        assert_eq!(browser.find(PAGE), Answer::NotConnected {});
        assert_eq!(browser.fill(PAGE, ids[0]), Answer::NotConnected {});
        let Answer::Connected { token } = browser.connect("Google Chrome") else {
            panic!("not connected");
        };

        let mut again = Browser::new(&host);
        assert_eq!(again.hello(Some(token)), Answer::Ready {});
        for browser in [&mut browser, &mut again] {
            let login = LoginName {
                id: ids[0],
                title: SITE.into(),
                username: format!("me@{SITE}"),
            };
            let logins = vec![login];
            assert_eq!(
                browser.find(PAGE),
                Answer::Logins {
                    logins,
                    more: false
                }
            );
            assert_eq!(browser.fill(PAGE, ids[0]), filled(SITE));
        }
        let asked = host.asked.lock().unwrap();
        let connect = Question::Connect {
            browser: "Google Chrome".into(),
        };
        let fill = Question::Fill {
            title: SITE.into(),
            username: format!("me@{SITE}"),
            site: SITE.into(),
        };
        assert_eq!(*asked, [connect, fill], "one question for both");
    }

    #[test]
    fn only_the_logins_of_the_page_and_only_the_fields_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(allow);
        let ids = open_vault(&host, dir.path(), &[SITE, "other.example"]);
        let mut browser = Browser::connected(&host);
        for (page, id) in [
            (PAGE, ids[1]),
            (PAGE, Uuid::new_v4()),
            ("https://example.com.evil.example", ids[0]),
        ] {
            assert_eq!(browser.fill(page, id), Answer::NoSuchLogin {}, "{page}");
        }
        for page in ["http://example.com", "https://example.com@evil.example", ""] {
            assert_eq!(browser.find(page), Answer::UnsafePage {}, "{page}");
            assert_eq!(browser.fill(page, ids[0]), Answer::UnsafePage {}, "{page}");
        }
        let trashed = host
            .state
            .with_session(|s| Ok(s.vault().trash().map(|e| e.id()).collect::<Vec<_>>()))
            .unwrap();
        assert_eq!(trashed.len(), 2);
        for id in trashed {
            assert_eq!(browser.fill(PAGE, id), Answer::NoSuchLogin {});
        }
        assert!(host.asked.lock().unwrap().is_empty(), "nothing to ask");

        let username_only = browser.ask(Request::Fill {
            page: PAGE.into(),
            login: ids[0],
            username: true,
            password: false,
        });
        let expected = Answer::Filled {
            username: Some(format!("me@{SITE}").as_str().into()),
            password: None,
        };
        assert_eq!(username_only, expected);
    }

    #[test]
    fn nothing_without_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(|state, id| state.questions.answer(id, false));
        let ids = open_vault(&host, dir.path(), &[SITE]);
        let mut new = Browser::new(&host);
        new.hello(None);
        assert_eq!(new.connect("Chrome"), Answer::Denied {});
        assert_eq!(new.find(PAGE), Answer::NotConnected {});
        assert!(host.state.browsers.list().is_empty());
        let mut browser = Browser::connected(&host);
        for _ in 0..2 {
            assert_eq!(browser.fill(PAGE, ids[0]), Answer::Denied {});
        }
        assert_eq!(host.asked.lock().unwrap().len(), 3, "asked each time");
    }

    #[test]
    fn nothing_while_locked_even_if_that_happens_during_the_question() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(|state, id| {
            state.lock();
            state.questions.answer(id, true);
        });
        let ids = open_vault(&host, dir.path(), &[SITE]);
        let (_, token) = host.state.browsers.connect("Test".into(), 1).unwrap();
        let mut browser = Browser::new(&host);
        assert_eq!(browser.hello(Some(token)), Answer::Ready {});
        assert_eq!(browser.fill(PAGE, ids[0]), Answer::Locked {});
        assert!(!host.state.browsers.is_allowed(ids[0]));

        host.state.browsers.allow(ids[0]);
        assert_eq!(browser.find(PAGE), Answer::Locked {});
        assert_eq!(browser.fill(PAGE, ids[0]), Answer::Locked {});
        let mut new = Browser::new(&host);
        new.hello(None);
        assert_eq!(new.connect("Chrome"), Answer::Locked {});
    }

    #[test]
    fn turning_it_off_or_disconnecting_works_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(|state, id| {
            // The user disconnects the browser instead, then allows it.
            for browser in state.browsers.list() {
                state.browsers.disconnect(browser.id).unwrap();
            }
            state.questions.answer(id, true);
        });
        let ids = open_vault(&host, dir.path(), &[SITE]);
        let mut browser = Browser::connected(&host);
        assert_eq!(browser.fill(PAGE, ids[0]), Answer::NotConnected {});
        assert!(!host.state.browsers.is_allowed(ids[0]));
        assert_eq!(browser.find(PAGE), Answer::NotConnected {});

        let mut browser = Browser::connected(&host);
        host.state.browsers.allow(ids[0]);
        host.state
            .update_config(|c| c.browser_extension = false)
            .unwrap();
        assert_eq!(browser.find(PAGE), Answer::TurnedOff {});
        assert_eq!(browser.fill(PAGE, ids[0]), Answer::TurnedOff {});
        let mut new = Browser::new(&host);
        assert_eq!(new.hello(None), Answer::TurnedOff {});
        assert_eq!(new.connect("Chrome"), Answer::TurnedOff {});
        assert_eq!(new.ask(Request::Show {}), Answer::Done {});
    }

    #[test]
    fn a_question_ends_when_the_browser_goes_away() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(allow);
        let ids = open_vault(&host, dir.path(), &[SITE]);
        let mut browser = Browser::connected(&host);
        let request = Request::Fill {
            page: PAGE.into(),
            login: ids[0],
            username: true,
            password: true,
        };
        let given = answer(request, &mut browser.caller, &host, &|| true);
        assert!(!matches!(given, Answer::Filled { .. }));
        assert!(!host.state.browsers.is_allowed(ids[0]));
    }

    #[test]
    fn requests_out_of_turn_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(allow);
        let ids = open_vault(&host, dir.path(), &[SITE]);
        let bad = Answer::BadRequest {};
        assert_eq!(Browser::new(&host).find(PAGE), bad);
        assert_eq!(Browser::new(&host).fill(PAGE, ids[0]), bad);
        assert_eq!(Browser::new(&host).connect("Chrome"), bad);
        let mut browser = Browser::connected(&host);
        assert_eq!(browser.hello(None), bad);
        assert_eq!(browser.connect("Chrome"), bad);
        let nothing = Request::Fill {
            page: PAGE.into(),
            login: ids[0],
            username: false,
            password: false,
        };
        assert_eq!(browser.ask(nothing), bad);
        for name in ["", " Chrome", "Chr\u{202e}ome", "Chrome\n", &"x".repeat(41)] {
            let mut new = Browser::new(&host);
            new.hello(None);
            assert_eq!(new.connect(name), bad, "{name:?}");
        }

        let mut newer = Browser::new(&host);
        let hello = Request::Hello {
            version: PROTOCOL + 1,
            token: None,
        };
        let version = PROTOCOL;
        assert_eq!(newer.ask(hello), Answer::OtherVersion { version });
        assert_eq!(newer.find(PAGE), bad);
    }

    #[test]
    fn the_longest_answer_fits_in_a_message() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(allow);
        open_vault(&host, dir.path(), &[]);
        host.state
            .with_session(|s| {
                for _ in 0..=MAX_LOGINS {
                    // Six bytes each in JSON.
                    let name = "\u{1}".repeat(500);
                    let login = Login {
                        username: name.clone(),
                        urls: vec![SITE.into()],
                        ..Login::default()
                    };
                    let content = EntryContent::new(name, EntryKind::Login(login));
                    s.vault_mut().add_entry(content, None, Vec::new(), 1)?;
                }
                Ok(())
            })
            .unwrap();
        let answer = Browser::connected(&host).find(PAGE);
        assert!(
            matches!(&answer, Answer::Logins { logins, more: true } if logins.len() == MAX_LOGINS)
        );
        assert!(serde_json::to_vec(&answer).unwrap().len() <= MAX_MESSAGE);
    }

    #[test]
    fn a_second_copy_brings_up_the_window_and_nothing_else_is_accepted() {
        const TEST_CHANNEL: &str = "deadbolt-test-show";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        assert!(!show_running_copy_as(path.clone(), TEST_CHANNEL));

        let host = host(allow);
        listen_as(path.clone(), TEST_CHANNEL, Arc::clone(&host)).unwrap();
        assert!(show_running_copy_as(path.clone(), TEST_CHANNEL));
        assert_eq!(host.shown.load(Ordering::SeqCst), 1);

        for bad in [
            &b""[..],
            b"show",
            b"\"show\"",
            b"{\"Show\":{}}",
            b"{\"unlock\":{}}",
            b"{\"show\":{\"extra\":1}}",
            b"[{\"show\":{}}]",
            b"{\"show\":{}} {\"show\":{}}",
            b"{\"match\":{\"page\":\"https://example.com\"}}",
            b"\xff",
        ] {
            let mut connection = Connection::open(&path, TEST_CHANNEL).unwrap();
            write_message(&mut connection, bad).unwrap();
            let answer = read_message(&mut connection).unwrap().unwrap();
            assert_eq!(*answer, b"{\"badRequest\":{}}", "{bad:?}");
            assert!(read_message(&mut connection).unwrap().is_none(), "closed");
        }
        assert_eq!(host.shown.load(Ordering::SeqCst), 1);
        assert!(show_running_copy_as(path, TEST_CHANNEL), "still listening");
    }
}
