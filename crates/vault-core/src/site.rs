//! Which logins belong to the page a browser shows (SPEC.md §12). A mistake
//! here hands a password to the wrong site, so when in doubt nothing matches.
//!
//! Addresses are parsed the way browsers do it. `url_host` in the model is
//! lenient, for display and search only.

use url::{Host, Url};

use crate::model::{Entry, EntryId, EntryKind, Login, Vault};

/// Longer addresses never match. Browsers allow more, but not in an origin.
const MAX_ADDRESS_LEN: usize = 2048;

/// The page to fill: always `https`, or `http` on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    host: Host<String>,
    port: u16,
    https: bool,
}

/// A login that belongs to a page, without its password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMatch {
    pub id: EntryId,
    pub title: String,
    pub username: String,
}

impl Page {
    /// `None` if no login may be filled at `address`, such as a page that
    /// anyone on the network could have changed on its way.
    pub fn parse(address: &str) -> Option<Self> {
        let (host, port, https) = parse_web_address(address)?;
        (https || is_this_computer(&host)).then_some(Self { host, port, https })
    }

    /// The page's host, with its port if that is an unusual one, to show.
    pub fn site(&self) -> String {
        let usual = if self.https { 443 } else { 80 };
        if self.port == usual {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Whether a login saved for the address `saved` belongs to this page.
    pub fn matches(&self, saved: &str) -> bool {
        let saved = saved.trim();
        let has_scheme = saved.contains("://");
        let with_scheme = if has_scheme {
            saved.to_owned()
        } else {
            // People save `localhost:3000` for what is an `http` page. Any
            // other page is `https`.
            let scheme = if self.https { "https" } else { "http" };
            format!("{scheme}://{saved}")
        };
        let Some((host, port, https)) = parse_web_address(&with_scheme) else {
            return false;
        };
        let same_port = match (https, self.https) {
            (true, false) => return false, // saved for https: never downgrade
            // The site moved to https since. Its usual port changed with it.
            (false, true) if port == 80 => self.port == 443,
            _ => port == self.port,
        };
        same_port && same_host(&host, &self.host)
    }
}

/// Host, port and whether it is `https`; `None` for anything but a plain web
/// address.
fn parse_web_address(address: &str) -> Option<(Host<String>, u16, bool)> {
    // Browsers drop tabs and line breaks, and read `\` as `/`. Nobody saves
    // such an address on purpose, and it can look like another one.
    if address.len() > MAX_ADDRESS_LEN || address.contains(|c: char| c.is_control() || c == '\\') {
        return None;
    }
    let url = Url::parse(address).ok()?;
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    // `https://bank.example@evil.example/` is a page of evil.example.
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let port = url.port_or_known_default()?;
    Some((url.host()?.to_owned(), port, https))
}

fn is_this_computer(host: &Host<String>) -> bool {
    match host {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(ip) => *ip == std::net::Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == std::net::Ipv6Addr::LOCALHOST,
    }
}

fn same_host(a: &Host<String>, b: &Host<String>) -> bool {
    match (a, b) {
        (Host::Domain(a), Host::Domain(b)) => without_www(a) == without_www(b),
        _ => a == b,
    }
}

/// `www.example.com` and `example.com` are run by the same people. Not so
/// for other subdomains: on `github.io`, say, everyone can have one.
fn without_www(host: &str) -> &str {
    match host.strip_prefix("www.") {
        Some(rest) if rest.trim_end_matches('.').contains('.') => rest,
        _ => host,
    }
}

impl Vault {
    /// The logins for `page`, by title. Never any from the Trash.
    pub fn logins_for(&self, page: &Page) -> Vec<LoginMatch> {
        let mut found: Vec<LoginMatch> = self
            .entries()
            .filter_map(|entry| {
                login_if_for(entry, page).map(|login| LoginMatch {
                    id: entry.id(),
                    title: entry.content().title.clone(),
                    username: login.username.clone(),
                })
            })
            .collect();
        found.sort_by_cached_key(|m| (m.title.to_lowercase(), m.username.to_lowercase(), m.id));
        found
    }

    /// The login `id`, only if it is one of [`Self::logins_for`] `page`.
    pub fn login_for(&self, page: &Page, id: EntryId) -> Option<&Login> {
        let entry = self.entries().find(|e| e.id() == id)?;
        login_if_for(entry, page)
    }
}

fn login_if_for<'a>(entry: &'a Entry, page: &Page) -> Option<&'a Login> {
    match &entry.content().kind {
        EntryKind::Login(login) if login.urls.iter().any(|u| page.matches(u)) => Some(login),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Card, EntryContent};

    #[test]
    fn a_site_is_shown_as_what_it_is() {
        for (page, site) in [
            ("https://Example.com/login", "example.com"),
            ("https://example.com:8443", "example.com:8443"),
            ("http://localhost:80", "localhost"),
            ("http://[::1]:3000", "[::1]:3000"),
            ("https://p\u{430}ypal.com", "xn--pypal-4ve.com"),
        ] {
            assert_eq!(Page::parse(page).unwrap().site(), site);
        }
    }

    fn matches(page: &str, saved: &str) -> bool {
        Page::parse(page).is_some_and(|p| p.matches(saved))
    }

    #[test]
    fn only_pages_nobody_can_tamper_with_on_the_way() {
        for page in [
            "https://example.com",
            "https://example.com:8443/login?x#y",
            "https://192.168.1.1",
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8080",
        ] {
            assert!(Page::parse(page).is_some(), "{page}");
        }
        for page in [
            "",
            "null", // the origin of a sandboxed page
            "example.com",
            "http://example.com",
            "http://192.168.1.1",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "https://user@example.com",
            "https://example.com\\@bank.example",
            "https://exa\nmple.com",
            "file:///home/me/login.html",
            "ftp://example.com",
            "javascript:alert(1)",
            "data:text/html,x",
            "blob:https://example.com/1",
            "chrome-extension://abcdef/popup.html",
            "https://",
        ] {
            assert!(Page::parse(page).is_none(), "{page:?}");
        }
        assert!(Page::parse(&format!("https://example.com/{}", "a".repeat(3000))).is_none());
    }

    #[test]
    fn the_same_site_matches() {
        for (page, saved) in [
            ("https://example.com", "https://example.com"),
            ("https://example.com/a?b#c", " https://EXAMPLE.com/login "),
            ("https://example.com", "example.com"),
            ("https://example.com", "example.com/login?next=/"),
            ("https://example.com", "http://example.com"),
            ("https://example.com", "https://example.com:443"),
            ("https://www.example.com", "example.com"),
            ("https://example.com", "https://www.example.com"),
            ("https://example.com:8443", "example.com:8443"),
            ("https://example.com:8443", "http://example.com:8443"),
            ("https://192.168.1.1", "192.168.1.1"),
            ("https://xn--mnchen-3ya.de", "https://münchen.de"),
            ("http://localhost:3000", "localhost:3000"),
            ("http://localhost:3000", "http://localhost:3000/login"),
            ("http://[::1]:8080", "http://[0:0:0:0:0:0:0:1]:8080"),
        ] {
            assert!(matches(page, saved), "{page} should match {saved:?}");
        }
    }

    #[test]
    fn other_sites_do_not_match() {
        for (page, saved) in [
            // Lookalikes and names inside other names.
            ("https://example.com.evil.net", "example.com"),
            ("https://evil-example.com", "example.com"),
            ("https://example.co", "example.com"),
            ("https://examp1e.com", "example.com"),
            ("https://xn--exmple-cua.com", "example.com"),
            ("https://evil.net/example.com", "example.com"),
            ("https://evil.net/?https://example.com", "example.com"),
            // Subdomains, either way round.
            ("https://login.example.com", "example.com"),
            ("https://example.com", "login.example.com"),
            ("https://alice.github.io", "bob.github.io"),
            ("https://alice.github.io", "github.io"),
            ("https://www.com", "com"),
            ("https://www2.example.com", "example.com"),
            ("https://www.www.example.com", "example.com"),
            // Another port can be another program.
            ("https://example.com:8443", "example.com"),
            ("https://example.com", "example.com:8443"),
            ("https://example.com:8443", "http://example.com"),
            ("http://localhost:3000", "localhost:4000"),
            ("http://localhost:3000", "localhost"),
            // Never from https to http.
            ("http://localhost:3000", "https://localhost:3000"),
            // The browser treats this as another host, with its own cookies.
            ("https://example.com.", "example.com"),
            // Different names of this computer.
            ("http://127.0.0.1:3000", "localhost:3000"),
            // Saved addresses that look like something they are not.
            ("https://evil.net", "https://example.com@evil.net"),
            ("https://evil.net", "example.com:pw@evil.net"),
            ("https://evil.net", "https://evil.net\\@example.com"),
            ("https://example.com", "https://evil.net\\@example.com"),
            ("https://evil.net", "https://evil\t.net"),
            // Not web addresses.
            ("https://example.com", ""),
            ("https://example.com", "*"),
            ("https://example.com", "https://"),
            ("https://example.com", "*.example.com"),
            ("https://example.com", "ftp://example.com"),
            ("https://example.com", "androidapp://example.com"),
            (
                "https://example.com",
                "javascript://example.com/%0aalert(1)",
            ),
            ("https://example.com", "GitHub password"),
        ] {
            assert!(!matches(page, saved), "{page} must not match {saved:?}");
        }
    }

    fn content(title: &str, kind: EntryKind) -> EntryContent {
        EntryContent {
            title: title.into(),
            favorite: false,
            notes: "".into(),
            custom_fields: Vec::new(),
            kind,
        }
    }

    fn login(username: &str, urls: &[&str]) -> EntryKind {
        EntryKind::Login(Login {
            username: username.into(),
            password: "hunter2".into(),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
        })
    }

    #[test]
    fn a_vault_gives_out_only_logins_of_that_page() {
        let mut vault = Vault::new();
        let mut add = |c| vault.add_entry(c, None, Vec::new(), 0).unwrap();
        let work = add(content("mail (work)", login("w", &["mail.example.com"])));
        let home = add(content(
            "Mail",
            login("h", &["old.example.com", "https://mail.example.com/inbox"]),
        ));
        let other = add(content("Mail elsewhere", login("e", &["mail.example.net"])));
        let nowhere = add(content("mail.example.com", login("n", &[])));
        let trashed = add(content("Old mail", login("o", &["mail.example.com"])));
        let card = add(content("Card", EntryKind::Card(Card::default())));
        vault.trash_entry(trashed, 1).unwrap();

        let page = Page::parse("https://mail.example.com").unwrap();
        let found = vault.logins_for(&page);
        let ids: Vec<_> = found.iter().map(|m| m.id).collect();
        assert_eq!(ids, [home, work], "by title, ignoring case");
        assert_eq!(found[0].username, "h");

        assert_eq!(vault.login_for(&page, work).unwrap().username, "w");
        for id in [other, nowhere, trashed, card, EntryId::nil()] {
            assert!(vault.login_for(&page, id).is_none());
        }
    }
}
