//! IPC-safe entry metadata and search (SPEC.md §3, §6).

use serde::Serialize;

use super::entry::{Entry, EntryId, EntryKind, EntryType, FolderId};

/// What the UI may know about an entry without revealing anything.
///
/// **Never add a secret field here.** This is the type list and search
/// commands send to the webview. Card numbers show only the last 4 digits,
/// and only when the number is long enough that 4 digits don't give it away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySummary {
    pub id: EntryId,
    pub entry_type: EntryType,
    pub title: String,
    /// Login: username. Card: brand and last 4. Identity: name or email.
    pub subtitle: String,
    /// Host of the first URL of a login.
    pub url_host: Option<String>,
    pub folder_id: Option<FolderId>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: u64,
    pub updated_at: u64,
    pub deleted_at: Option<u64>,
}

impl Entry {
    pub fn summary(&self) -> EntrySummary {
        let content = self.content();
        let (subtitle, url_host) = match &content.kind {
            EntryKind::Login(login) => (
                login.username.clone(),
                login.urls.first().and_then(|u| url_host(u)),
            ),
            EntryKind::Card(card) => {
                let last4 = card_last4(card.number.expose());
                let subtitle = match (card.brand.trim(), last4) {
                    ("", Some(l4)) => format!("•••• {l4}"),
                    (brand, Some(l4)) => format!("{brand} •••• {l4}"),
                    (brand, None) => brand.to_owned(),
                };
                (subtitle, None)
            }
            EntryKind::Identity(id) => {
                let name = [&id.first_name, &id.last_name]
                    .into_iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                (
                    if name.is_empty() {
                        id.email.clone()
                    } else {
                        name
                    },
                    None,
                )
            }
        };
        EntrySummary {
            id: self.id(),
            entry_type: content.kind.entry_type(),
            title: content.title.clone(),
            subtitle,
            url_host,
            folder_id: self.folder_id(),
            tags: self.tags().to_vec(),
            favorite: content.favorite,
            created_at: self.created_at(),
            updated_at: self.updated_at(),
            deleted_at: self.deleted_at(),
        }
    }

    /// Lowercased non-secret text that search matches against: title,
    /// subtitle, every URL host, and tags. (The folder name is added by the
    /// vault, which knows the folders.)
    pub(super) fn search_haystack(&self) -> Vec<String> {
        let summary = self.summary();
        let mut fields = vec![summary.title, summary.subtitle];
        if let EntryKind::Login(login) = &self.content().kind {
            fields.extend(login.urls.iter().filter_map(|u| url_host(u)));
        }
        fields.extend(summary.tags);
        fields.into_iter().map(|f| f.to_lowercase()).collect()
    }
}

/// The last 4 digits, if the number has at least 12 digits.
fn card_last4(number: &str) -> Option<String> {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= 12).then(|| digits[digits.len() - 4..].iter().collect())
}

/// Lowercased host of a URL-ish string: `https://user@Example.com:8443/x`
/// gives `example.com`. Scheme-less input (`example.com/login`) works too.
pub(crate) fn url_host(url: &str) -> Option<String> {
    let s = url.trim();
    let after_scheme = s.find("://").map_or(s, |i| &s[i + 3..]);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        // IPv6 literal: keep the brackets, drop the port.
        &host_port[..=host_port.find(']')?]
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_extraction() {
        let cases = [
            ("https://Example.com/login?x=1", Some("example.com")),
            ("https://user:pw@example.com:8443/a", Some("example.com")),
            ("example.com/login", Some("example.com")),
            ("  http://sub.example.org#frag ", Some("sub.example.org")),
            ("https://[::1]:8080/", Some("[::1]")),
            ("https:///nohost", None),
            ("", None),
        ];
        for (input, expected) in cases {
            assert_eq!(url_host(input).as_deref(), expected, "{input:?}");
        }
    }

    #[test]
    fn card_last4_only_for_full_numbers() {
        assert_eq!(card_last4("4111 1111 1111 1234").as_deref(), Some("1234"));
        assert_eq!(card_last4("1234"), None);
        assert_eq!(card_last4(""), None);
    }
}
