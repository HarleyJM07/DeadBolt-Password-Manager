//! A minimal Secret Service client (freedesktop.org Secret Service API)
//! over the session D-Bus, using the zbus already used for logind rather
//! than a second D-Bus stack.
//!
//! Uses the `plain` session algorithm. The Secret Service has no per-app
//! access control: any process of this user can read the item directly,
//! so encrypting the transfer would not keep it from them.
//!
//! zbus keeps received message bytes in buffers it doesn't zeroize; our own
//! copy of the secret is zeroized.

use std::collections::HashMap;
use std::time::Duration;

use futures_util::StreamExt;
use zbus::message::Type;
use zbus::{Connection, MatchRule, MessageStream, OwnedObjectPath, OwnedVariant, Variant};
use zeroize::Zeroizing;

use super::{KeystoreError, KeystoreSecret};

const SECRETS: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";

/// Identifies our items. Placeholder app ID, like the rest (SPEC.md §12).
const SCHEMA: &str = "io.github.harleyjm07.deadbolt.QuickUnlock";
const SECRET_LEN: usize = 32;

/// How long the service gets to start and answer. D-Bus itself waits two
/// minutes for one that fails to start, and changing the password waits
/// for us. Only covers connecting: later calls may wait for the user.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `(session, parameters, value, content_type)`.
type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

impl From<zbus::Error> for KeystoreError {
    fn from(e: zbus::Error) -> Self {
        match &e {
            // No keyring daemon running or activatable.
            zbus::Error::FDO(fdo)
                if matches!(
                    **fdo,
                    zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_)
                ) =>
            {
                Self::Unavailable("No Secret Service (GNOME Keyring, KWallet) is running.".into())
            }
            _ => Self::Failed(e.to_string()),
        }
    }
}

pub(super) async fn available() -> bool {
    Client::connect().await.is_ok()
}

pub(super) async fn create(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    let mut secret = Zeroizing::new(vec![0u8; SECRET_LEN]);
    getrandom::fill(&mut secret).map_err(|e| KeystoreError::Failed(e.to_string()))?;
    let client = Client::connect().await?;
    client.store(vault_id, &secret).await?;
    Ok(secret)
}

pub(super) async fn get(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    let client = Client::connect().await?;
    let item = client
        .find(vault_id)
        .await?
        .ok_or(KeystoreError::NotFound)?;
    let (_session, _params, value, _type): Secret = client
        .call(item.as_str(), ITEM, "GetSecret", &client.session)
        .await?;
    let value = Zeroizing::new(value);
    if value.len() != SECRET_LEN {
        return Err(KeystoreError::Failed(
            "stored secret has the wrong length".into(),
        ));
    }
    Ok(value)
}

pub(super) async fn delete(vault_id: &str) -> Result<(), KeystoreError> {
    let client = Client::connect().await?;
    while let Some(item) = client.find(vault_id).await? {
        let prompt: OwnedObjectPath = client.call(item.as_str(), ITEM, "Delete", &()).await?;
        client.prompt(prompt).await?;
    }
    Ok(())
}

fn attributes(vault_id: &str) -> HashMap<&str, &str> {
    HashMap::from([("xdg:schema", SCHEMA), ("vault-id", vault_id)])
}

async fn within_timeout<T>(
    connecting: impl Future<Output = Result<T, KeystoreError>>,
) -> Result<T, KeystoreError> {
    tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .unwrap_or_else(|_| {
            Err(KeystoreError::Unavailable(
                "The Secret Service (GNOME Keyring, KWallet) isn't responding.".into(),
            ))
        })
}

struct Client {
    conn: Connection,
    session: OwnedObjectPath,
}

impl Client {
    async fn connect() -> Result<Self, KeystoreError> {
        within_timeout(async { Self::open_session(Connection::session().await?).await }).await
    }

    async fn open_session(conn: Connection) -> Result<Self, KeystoreError> {
        let reply = conn
            .call_method(
                Some(SECRETS),
                SERVICE_PATH,
                Some(SERVICE),
                "OpenSession",
                &("plain", Variant::from("")),
            )
            .await?;
        let (_output, session): (OwnedVariant, OwnedObjectPath) = reply.body().deserialize()?;
        Ok(Self { conn, session })
    }

    async fn call<B, R>(
        &self,
        path: &str,
        iface: &str,
        method: &str,
        body: &B,
    ) -> Result<R, KeystoreError>
    where
        B: serde::Serialize + zbus::DynamicType,
        R: for<'d> serde::Deserialize<'d> + zbus::Type,
    {
        let reply = self
            .conn
            .call_method(Some(SECRETS), path, Some(iface), method, body)
            .await?;
        Ok(reply.body().deserialize()?)
    }

    /// Run a prompt (unlock the keyring, confirm a deletion, ...) unless
    /// the operation needed none ("/"). Returns the prompt's result.
    async fn prompt(&self, prompt: OwnedObjectPath) -> Result<Option<OwnedVariant>, KeystoreError> {
        if prompt.as_str() == "/" {
            return Ok(None);
        }
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(SECRETS)
            .interface(PROMPT)
            .member("Completed")
            .path(prompt.clone())
            .build()?;
        // Subscribe before starting the prompt so Completed can't be missed.
        let mut completed = MessageStream::for_match_rule(rule, &self.conn, None).await?;
        let () = self.call(prompt.as_str(), PROMPT, "Prompt", &"").await?;
        let message = completed
            .next()
            .await
            .ok_or_else(|| KeystoreError::Failed("lost the Secret Service connection".into()))??;
        let (dismissed, result): (bool, OwnedVariant) = message.body().deserialize()?;
        if dismissed {
            return Err(KeystoreError::Cancelled);
        }
        Ok(Some(result))
    }

    /// The default collection ("login" keyring), created if missing.
    async fn default_collection(&self) -> Result<OwnedObjectPath, KeystoreError> {
        let path: OwnedObjectPath = self
            .call(SERVICE_PATH, SERVICE, "ReadAlias", &"default")
            .await?;
        if path.as_str() != "/" {
            return Ok(path);
        }
        let props = HashMap::from([(
            "org.freedesktop.Secret.Collection.Label",
            Variant::from("Login"),
        )]);
        let (path, prompt): (OwnedObjectPath, OwnedObjectPath) = self
            .call(
                SERVICE_PATH,
                SERVICE,
                "CreateCollection",
                &(props, "default"),
            )
            .await?;
        if path.as_str() != "/" {
            return Ok(path);
        }
        let result = self
            .prompt(prompt)
            .await?
            .ok_or_else(|| KeystoreError::Failed("no keyring was created".into()))?;
        OwnedObjectPath::try_from(result).map_err(|e| KeystoreError::Failed(e.to_string()))
    }

    async fn unlock(&self, objects: Vec<OwnedObjectPath>) -> Result<(), KeystoreError> {
        let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            self.call(SERVICE_PATH, SERVICE, "Unlock", &objects).await?;
        self.prompt(prompt).await.map(|_| ())
    }

    /// Our item for this vault, unlocked.
    async fn find(&self, vault_id: &str) -> Result<Option<OwnedObjectPath>, KeystoreError> {
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
            .call(SERVICE_PATH, SERVICE, "SearchItems", &attributes(vault_id))
            .await?;
        if let Some(item) = unlocked.into_iter().next() {
            return Ok(Some(item));
        }
        let Some(item) = locked.first().cloned() else {
            return Ok(None);
        };
        self.unlock(locked).await?;
        Ok(Some(item))
    }

    async fn store(&self, vault_id: &str, secret: &[u8]) -> Result<(), KeystoreError> {
        let collection = self.default_collection().await?;
        self.unlock(vec![collection.clone()]).await?;
        let label = format!(
            "DeadBolt quick unlock ({})",
            vault_id.get(..8).unwrap_or(vault_id)
        );
        let props = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Variant::from(label)),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(attributes(vault_id)),
            ),
        ]);
        // Borrowed, so no unzeroized copy of the secret is made here.
        let secret_struct = (
            self.session.as_ref(),
            &[] as &[u8],
            secret,
            "application/octet-stream",
        );
        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = self
            .call(
                collection.as_str(),
                COLLECTION,
                "CreateItem",
                &(props, secret_struct, true),
            )
            .await?;
        if item.as_str() == "/" {
            self.prompt(prompt).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service that accepts the call but never answers. The clock is
    /// paused, so the test doesn't really wait.
    #[tokio::test]
    async fn gives_up_on_a_silent_service() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::from_static_str("0123456789abcdef0123456789abcdef").unwrap();
        let (client, _silent) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(ours).p2p().build(),
            zbus::connection::Builder::unix_stream(theirs)
                .server(guid)
                .p2p()
                .build(),
        )
        .unwrap();

        tokio::time::pause();
        let result = within_timeout(Client::open_session(client)).await;
        assert!(matches!(result, Err(KeystoreError::Unavailable(_))));
    }
}
