//! "Keep running in the tray" (SPEC.md §12): closing the window hides it,
//! and an icon brings it back.

use tauri::menu::{MenuBuilder, MenuEvent};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Window, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

use crate::LOCKED_EVENT;
use crate::browser::Listening;
use crate::state::AppState;

const TRAY: &str = "main";
const OPEN: &str = "tray-open";
const LOCK: &str = "tray-lock";
const QUIT: &str = "tray-quit";

/// Add or remove the icon, to match the setting. Some Linux desktops have no
/// tray. DeadBolt then keeps running without an icon, and starting it again
/// brings the window back.
pub fn update(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if !handle.state::<AppState>().config().keep_running {
            handle.remove_tray_by_id(TRAY);
        } else if handle.tray_by_id(TRAY).is_none() {
            let _ = add(&handle);
        }
    });
}

fn add(app: &AppHandle) -> tauri::Result<()> {
    let menu = MenuBuilder::new(app)
        .text(OPEN, "Open DeadBolt")
        .text(LOCK, "Lock")
        .separator()
        .text(QUIT, "Quit")
        .build()?;
    let mut tray = TrayIconBuilder::with_id(TRAY)
        .title("DeadBolt")
        .tooltip("DeadBolt")
        .menu(&menu)
        .show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

pub fn on_menu(app: &AppHandle, event: MenuEvent) {
    match event.id().as_ref() {
        OPEN => show_window(app),
        LOCK => {
            if app.state::<AppState>().lock() {
                let _ = app.emit(LOCKED_EVENT, "tray");
            }
        }
        QUIT => app.exit(0),
        _ => {}
    }
}

pub fn on_click(app: &AppHandle, event: TrayIconEvent) {
    if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
    } = event
    {
        show_window(app);
    }
}

pub fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Hide the window instead of closing it, if the user chose that.
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    let WindowEvent::CloseRequested { api, .. } = event else {
        return;
    };
    let state = window.state::<AppState>();
    let config = state.config();
    // The tray icon may not be shown, so there must be another way back.
    let can_come_back = window.try_state::<Listening>().is_some();
    if !config.keep_running || !can_come_back || window.hide().is_err() {
        return;
    }
    api.prevent_close();
    if !config.keep_running_explained {
        // Failing to save it only means that this is said again.
        let _ = state.update_config(|c| c.keep_running_explained = true);
        window
            .dialog()
            .message(
                "DeadBolt is still running, and locks itself as before.\n\n\
                 Use its tray icon to open or quit it. If your desktop doesn't show one, start \
                 DeadBolt again to get the window back. You can turn this off in Settings.",
            )
            .title("DeadBolt")
            .kind(MessageDialogKind::Info)
            .show(|_| {});
    }
}
