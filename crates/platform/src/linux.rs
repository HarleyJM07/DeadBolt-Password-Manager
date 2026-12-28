//! systemd-logind over the system D-Bus.
//!
//! - `Manager.PrepareForSleep(true)`: about to suspend/hibernate.
//! - `Session.Lock`: someone asked logind to lock our session
//!   (`loginctl lock-session`).
//! - `Session.LockedHint` turning true: the desktop (GNOME, KDE, ...) locked
//!   the screen itself; they set this hint rather than sending `Lock`.
//!
//! logind is also asked to hold off sleep until we have reacted (a "delay
//! inhibitor"), or the machine could be asleep before the vault is locked.
//!
//! Every match rule requires the sender to be `org.freedesktop.login1`; the
//! bus only routes such signals from logind itself, so other programs can't
//! fake them.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;

use futures_util::StreamExt;
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream, OwnedFd, OwnedObjectPath, OwnedVariant};

use crate::{OsEvent, PlatformError};

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_IFACE: &str = "org.freedesktop.login1.Session";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

impl From<zbus::Error> for PlatformError {
    fn from(e: zbus::Error) -> Self {
        Self(e.to_string())
    }
}

pub(crate) async fn watch<F>(on_event: F) -> Result<(), PlatformError>
where
    F: Fn(OsEvent) + Send + Sync + 'static,
{
    let conn = Connection::system().await?;
    let session = own_session(&conn).await?;

    let signal = |iface: &'static str, member: &'static str, path: &OwnedObjectPath| {
        MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(LOGIN1)
            .interface(iface)
            .member(member)
            .path(path.clone())
            .build()
    };
    let manager = OwnedObjectPath::try_from(MANAGER_PATH)?;
    let rules = [
        signal(MANAGER_IFACE, "PrepareForSleep", &manager)?,
        signal(SESSION_IFACE, "Lock", &session)?,
        signal(PROPERTIES_IFACE, "PropertiesChanged", &session)?,
    ];

    let mut streams = Vec::with_capacity(rules.len());
    for rule in rules {
        streams.push(MessageStream::for_match_rule(rule, &conn, None).await?);
    }
    let mut messages = futures_util::stream::select_all(streams);
    // Sleep is held off for as long as this is open. Without it (refused by
    // policy, say) the signals still work, just without the guarantee.
    let mut delay = delay_sleep(&conn).await.ok();
    while let Some(message) = messages.next().await {
        let Ok(message) = message else { continue };
        if let Some(event) = classify(&message) {
            on_event(event);
        }
        match sleep_signal(&message) {
            Some(true) => delay = None, // done: let it sleep
            Some(false) => delay = delay_sleep(&conn).await.ok(),
            None => {}
        }
    }
    drop(delay);
    Err(PlatformError("the D-Bus connection closed".into()))
}

/// Ask logind to wait before sleeping until the returned descriptor is
/// closed, or its own time limit (5 s by default) is up.
async fn delay_sleep(conn: &Connection) -> Result<OwnedFd, PlatformError> {
    let reply = conn
        .call_method(
            Some(LOGIN1),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "Inhibit",
            &("sleep", "DeadBolt", "Locking the vault", "delay"),
        )
        .await?;
    Ok(reply.body().deserialize()?)
}

/// Our logind session: the one this process belongs to, or else the
/// user's graphical ("display") session.
async fn own_session(conn: &Connection) -> Result<OwnedObjectPath, PlatformError> {
    let by_pid = conn
        .call_method(
            Some(LOGIN1),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "GetSessionByPID",
            &std::process::id(),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>());
    if let Ok(path) = by_pid {
        return Ok(path);
    }
    // Not in a session (started by a service, say): use the user's
    // display session. `user/self` would need a session too, so look the
    // user up by UID instead.
    let uid = std::fs::metadata("/proc/self")
        .map_err(|e| PlatformError(e.to_string()))?
        .uid();
    let user: OwnedObjectPath = conn
        .call_method(
            Some(LOGIN1),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "GetUser",
            &uid,
        )
        .await?
        .body()
        .deserialize()?;
    let reply = conn
        .call_method(
            Some(LOGIN1),
            user.as_str(),
            Some(PROPERTIES_IFACE),
            "Get",
            &("org.freedesktop.login1.User", "Display"),
        )
        .await?;
    let value: OwnedVariant = reply.body().deserialize()?;
    let (_id, path): (String, OwnedObjectPath) = value
        .try_into()
        .map_err(|e: zbus::Error| PlatformError(e.to_string()))?;
    if path.as_str() == "/" {
        return Err(PlatformError("no logind session for this user".into()));
    }
    Ok(path)
}

/// Whether this is the sleep signal: `true` before sleeping, `false` after
/// waking.
fn sleep_signal(message: &Message) -> Option<bool> {
    let header = message.header();
    let is_sleep = header.interface()?.as_str() == MANAGER_IFACE
        && header.member()?.as_str() == "PrepareForSleep";
    is_sleep.then(|| message.body().deserialize().ok())?
}

/// Turn a matched logind signal into an event, if it is one.
fn classify(message: &Message) -> Option<OsEvent> {
    let header = message.header();
    let interface = header.interface()?.as_str();
    let member = header.member()?.as_str();
    match (interface, member) {
        (MANAGER_IFACE, "PrepareForSleep") => sleep_signal(message)?.then_some(OsEvent::Suspending),
        (SESSION_IFACE, "Lock") => Some(OsEvent::SessionLocked),
        (PROPERTIES_IFACE, "PropertiesChanged") => {
            let (iface, changed, _invalidated): (
                String,
                HashMap<String, OwnedVariant>,
                Vec<String>,
            ) = message.body().deserialize().ok()?;
            let locked = changed
                .get("LockedHint")
                .and_then(|v| bool::try_from(v).ok());
            (iface == SESSION_IFACE && locked == Some(true)).then_some(OsEvent::SessionLocked)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use zbus::Variant;

    use super::*;

    const SESSION: &str = "/org/freedesktop/login1/session/c1";

    fn signal<B>(path: &str, iface: &str, member: &str, body: &B) -> Message
    where
        B: serde::Serialize + zbus::DynamicType,
    {
        Message::signal(path, iface, member).build(body).unwrap()
    }

    fn props(iface: &str, changed: &[(&str, Variant<'_>)]) -> Message {
        let map: HashMap<&str, Variant<'_>> = changed.iter().cloned().collect();
        signal(
            SESSION,
            PROPERTIES_IFACE,
            "PropertiesChanged",
            &(iface, map, Vec::<String>::new()),
        )
    }

    #[test]
    fn sleep_only_on_the_way_down() {
        let m = |b: bool| signal(MANAGER_PATH, MANAGER_IFACE, "PrepareForSleep", &b);
        assert_eq!(classify(&m(true)), Some(OsEvent::Suspending));
        assert_eq!(classify(&m(false)), None);
        assert_eq!(sleep_signal(&m(true)), Some(true));
        assert_eq!(sleep_signal(&m(false)), Some(false));
        assert_eq!(
            sleep_signal(&signal(SESSION, SESSION_IFACE, "Lock", &())),
            None
        );
    }

    /// Needs a running logind: `cargo test -p platform -- --ignored logind`.
    #[tokio::test]
    #[ignore = "needs systemd-logind"]
    async fn logind_accepts_the_sleep_delay() {
        let conn = Connection::system().await.unwrap();
        let _delay = delay_sleep(&conn).await.unwrap();
        let list = std::process::Command::new("systemd-inhibit")
            .arg("--list")
            .output()
            .unwrap();
        let list = String::from_utf8_lossy(&list.stdout).into_owned();
        assert!(list.contains("DeadBolt"), "{list}");
    }

    #[test]
    fn lock_signal() {
        let m = signal(SESSION, SESSION_IFACE, "Lock", &());
        assert_eq!(classify(&m), Some(OsEvent::SessionLocked));
        let unlock = signal(SESSION, SESSION_IFACE, "Unlock", &());
        assert_eq!(classify(&unlock), None);
    }

    #[test]
    fn locked_hint() {
        let locked = props(SESSION_IFACE, &[("LockedHint", Variant::from(true))]);
        assert_eq!(classify(&locked), Some(OsEvent::SessionLocked));
        let unlocked = props(SESSION_IFACE, &[("LockedHint", Variant::from(false))]);
        assert_eq!(classify(&unlocked), None);
        let other = props(SESSION_IFACE, &[("IdleHint", Variant::from(true))]);
        assert_eq!(classify(&other), None);
        let wrong_iface = props("org.example.Other", &[("LockedHint", Variant::from(true))]);
        assert_eq!(classify(&wrong_iface), None);
    }
}
