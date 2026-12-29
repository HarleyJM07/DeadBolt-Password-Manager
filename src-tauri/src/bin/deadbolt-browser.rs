//! The helper that the browser starts. Built and packaged with the app; see
//! the `browser-host` crate.

// The browser talks to it over pipes, so it needs no console window.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    browser_host::run()
}
