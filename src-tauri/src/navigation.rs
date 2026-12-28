//! Keeps the web view on the app's own page. The Content Security Policy
//! doesn't cover navigation, so without this a compromised page could send
//! what it knows to any server by going to a URL that contains it.

use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Runtime, Url};

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("navigation")
        .on_navigation(|_, url| is_own_page(url, tauri::is_dev()))
        .build()
}

/// Whether `url` is where Tauri serves the bundled UI or, in development,
/// the Vite server (`devUrl` in `tauri.conf.json`).
fn is_own_page(url: &Url, dev: bool) -> bool {
    let origin = (url.scheme(), url.host_str(), url.port());
    let own = if cfg!(windows) {
        ("http", Some("tauri.localhost"), None)
    } else {
        ("tauri", Some("localhost"), None)
    };
    origin == own || (dev && origin == ("http", Some("localhost"), Some(5173)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(url: &str, dev: bool) -> bool {
        is_own_page(&url.parse().unwrap(), dev)
    }

    #[test]
    fn only_the_bundled_ui_is_allowed() {
        let own = if cfg!(windows) {
            "http://tauri.localhost/"
        } else {
            "tauri://localhost/"
        };
        assert!(allowed(own, false));
        assert!(allowed(&format!("{own}index.html?a#b"), false));
        for other in [
            "https://example.com/?stolen",
            "http://localhost/",
            "http://localhost:5173/",
            "http://tauri.localhost:8080/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost@example.com/",
            "tauri://example.com/",
            "file:///etc/passwd",
            "data:text/html,x",
            "mailto:someone@example.com?body=stolen",
            "about:blank",
        ] {
            assert!(!allowed(other, false), "{other}");
        }
    }

    #[test]
    fn the_dev_server_is_allowed_only_in_development() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let dev_url = config["build"]["devUrl"].as_str().unwrap();
        assert!(allowed(dev_url, true));
        assert!(!allowed(dev_url, false));
        assert!(!allowed("http://localhost:9999/", true));
    }
}
