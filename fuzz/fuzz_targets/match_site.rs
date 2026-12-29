#![no_main]

use libfuzzer_sys::fuzz_target;
use url::Url;
use vault_core::site::Page;

fn host(address: &str) -> String {
    let url = Url::parse(address).expect("what matches must parse");
    let host = url.host_str().expect("and have a host").to_owned();
    host.strip_prefix("www.")
        .map_or(host.clone(), str::to_owned)
}

// Input: the page's address, a line break, the saved address. A match must
// mean the same host, on a page that a login may be filled in.
fuzz_target!(|data: &str| {
    let Some((address, saved)) = data.split_once('\n') else {
        return;
    };
    let Some(page) = Page::parse(address) else {
        return;
    };
    let url = Url::parse(address).expect("a page must parse");
    let name = url.host_str().expect("a page has a host");
    assert!(
        url.scheme() == "https"
            || url.scheme() == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(&name)
    );
    assert!(
        page.matches(&url.origin().ascii_serialization()),
        "its own address"
    );
    if page.matches(saved) {
        let saved = saved.trim();
        let saved = match saved.contains("://") {
            true => saved.to_owned(),
            false => format!("https://{saved}"),
        };
        assert_eq!(host(address), host(&saved));
        let url = Url::parse(&saved).expect("parsed above");
        assert!(url.username().is_empty() && url.password().is_none());
        assert!(!saved.contains('\\'));
    }
});
