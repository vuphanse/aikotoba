//! aikotoba menu-bar app.
//!
//! The app owns the open vault: it runs the same agent service as `aiko agent` (so the CLI,
//! the browser host and `ssh` all talk to it over the socket next to the vault) and shows a
//! small window for quick search, details, pairing approvals and settings.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod watch;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aikotoba_agent::protocol::{ErrorCode, LoginInput, Reply, Request, Secret};
use aikotoba_agent::{paths, Agent, Client, Service, ServiceOptions};
use aikotoba_core::import::parse_google_csv;
use aikotoba_core::{KdfParams, Vault};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
use zeroize::Zeroizing;

pub struct AppState {
    service: Arc<Mutex<Service>>,
    agent: Mutex<Option<Agent>>,
    vault: PathBuf,
}

fn lock(m: &Mutex<Service>) -> MutexGuard<'_, Service> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn reply_json(r: &Reply) -> Value {
    serde_json::to_value(r).unwrap_or_else(|e| json!({"type": "error", "code": "internal", "message": e.to_string()}))
}

/// Show the window on one view.
pub fn show_view(app: &AppHandle, view: &str) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
    let _ = app.emit("show-view", view);
}

fn toggle_search(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        if w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false) {
            let _ = w.hide();
            return;
        }
    }
    let locked = lock(&app.state::<AppState>().service).is_locked();
    show_view(app, if locked { "unlock" } else { "search" });
}

/// Register the quick-search shortcut from the settings, replacing the old one.
fn apply_hotkey(app: &AppHandle) -> Result<(), String> {
    let hotkey = lock(&app.state::<AppState>().service).settings().hotkey.clone();
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();
    if hotkey.trim().is_empty() {
        return Ok(());
    }
    gs.register(hotkey.as_str()).map_err(|e| format!("cannot use the shortcut \"{hotkey}\": {e}"))
}

// ---------- commands for the window ----------

/// An agent request from the window. Browser-only and shutdown requests are refused.
#[tauri::command]
async fn call(app: AppHandle, state: State<'_, AppState>, request: Value) -> Result<Value, String> {
    let req: Request = match serde_json::from_value(request) {
        Ok(r) => r,
        Err(e) => return Ok(reply_json(&Reply::error(ErrorCode::Invalid, format!("bad request: {e}")))),
    };
    if matches!(req, Request::Browser { .. } | Request::Shutdown) {
        return Ok(reply_json(&Reply::error(ErrorCode::Forbidden, "not allowed from the app window")));
    }
    let settings_change = matches!(req, Request::SetSettings { .. });
    let service = state.service.clone();
    // Touch ID can take a while; don't block the UI thread.
    let reply = tauri::async_runtime::spawn_blocking(move || lock(&service).handle(req))
        .await
        .map_err(|e| e.to_string())?;
    if settings_change && !matches!(reply, Reply::Error { .. }) {
        if let Err(m) = apply_hotkey(&app) {
            return Ok(reply_json(&Reply::error(ErrorCode::Invalid, m)));
        }
    }
    Ok(reply_json(&reply))
}

#[derive(Serialize)]
struct VaultInfo {
    exists: bool,
    path: String,
}

#[tauri::command]
fn vault_info(state: State<'_, AppState>) -> VaultInfo {
    VaultInfo { exists: state.vault.exists(), path: state.vault.display().to_string() }
}

#[derive(Serialize)]
struct Created {
    phrase: Vec<String>,
}

#[tauri::command]
async fn create_vault(state: State<'_, AppState>, password: String) -> Result<Created, String> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 12 {
        return Err("The master password needs at least 12 characters.".into());
    }
    if state.vault.exists() {
        return Err("A vault already exists.".into());
    }
    if let Some(dir) = state.vault.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let path = state.vault.clone();
    let pw = password.clone();
    let phrase = tauri::async_runtime::spawn_blocking(move || {
        let (vault, phrase) = Vault::create(&path, &pw, KdfParams::default()).map_err(|e| e.to_string())?;
        drop(vault); // release the file lock so the service can open it
        Ok::<_, String>(phrase.words().map(str::to_owned).collect::<Vec<_>>())
    })
    .await
    .map_err(|e| e.to_string())??;
    match lock(&state.service).handle(Request::Unlock { password: Secret::from(password) }) {
        Reply::Error { message, .. } => Err(message),
        _ => Ok(Created { phrase }),
    }
}

#[tauri::command]
async fn pick_csv(app: AppHandle) -> Option<String> {
    let file = app
        .dialog()
        .file()
        .set_title("Choose the CSV exported from Google Password Manager")
        .add_filter("CSV", &["csv"])
        .blocking_pick_file()?;
    file.into_path().ok().map(|p| p.display().to_string())
}

#[derive(Serialize)]
struct ImportResult {
    read: usize,
    skipped: usize,
    result: Value,
}

#[tauri::command]
async fn import_google(
    state: State<'_, AppState>,
    path: String,
    policy: aikotoba_agent::protocol::Policy,
    dry_run: bool,
    delete_file: bool,
) -> Result<ImportResult, String> {
    let file = std::fs::File::open(&path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let (logins, skipped) = parse_google_csv(std::io::BufReader::new(file)).map_err(|e| e.to_string())?;
    let read = logins.len();
    let logins = logins
        .into_iter()
        .map(|l| LoginInput {
            title: l.title,
            url: l.url,
            username: l.username,
            password: Secret::from(l.password),
            notes: l.notes.map(Secret::from),
        })
        .collect();
    let service = state.service.clone();
    let reply = tauri::async_runtime::spawn_blocking(move || {
        lock(&service).handle(Request::Import { logins, policy, dry_run })
    })
    .await
    .map_err(|e| e.to_string())?;
    if !dry_run && delete_file && !matches!(reply, Reply::Error { .. }) {
        std::fs::remove_file(&path).map_err(|e| format!("imported, but could not delete {path}: {e}"))?;
    }
    Ok(ImportResult { read, skipped, result: reply_json(&reply) })
}

/// Copy text the user chose (a generated password, a public key); cleared like any secret.
#[tauri::command]
fn copy_text(state: State<'_, AppState>, text: String) -> Result<u32, String> {
    let text = Zeroizing::new(text);
    lock(&state.service).copy_text(&text)
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let ok = (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() < 4096
        && !url.chars().any(|c| c.is_control() || c.is_whitespace());
    if !ok {
        return Err("only http and https addresses can be opened".into());
    }
    let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    std::process::Command::new(opener).arg(&url).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
fn hide_window(app: AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

// ---------- start-up ----------

fn vault_path() -> PathBuf {
    match std::env::var_os("AIKOTOBA_VAULT").filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => paths::default_vault().expect("no user data directory"),
    }
}

/// If `aiko agent` is running on our socket, ask it to stop so the app can take over.
fn take_over_socket(socket: &std::path::Path) -> Result<(), String> {
    if !aikotoba_agent::client::is_running(socket) {
        return Ok(());
    }
    let mut c = Client::connect(socket).map_err(|e| e.to_string())?;
    if let Ok(Reply::Error { .. }) = c.call(&Request::Shutdown) {
        return Err("aikotoba is already running.".into());
    }
    let start = Instant::now();
    while aikotoba_agent::client::is_running(socket) && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn main() {
    aikotoba_agent::server::disable_core_dumps();
    let vault = vault_path();
    let socket = paths::socket_for(&vault);
    if let Err(m) = take_over_socket(&socket) {
        eprintln!("{m}");
        std::process::exit(1);
    }
    let service = Service::new(&vault, ServiceOptions { allow_shutdown: false, ..Default::default() });
    let ssh = paths::ssh_socket_for(&vault);
    let agent = match Agent::start(service, &socket, Some(&ssh)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("cannot listen on {}: {e}", socket.display());
            std::process::exit(1);
        }
    };
    let service = agent.service.clone();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle_search(app);
                    }
                })
                .build(),
        )
        .manage(AppState { service: service.clone(), agent: Mutex::new(Some(agent)), vault })
        .invoke_handler(tauri::generate_handler![
            call,
            vault_info,
            create_vault,
            pick_csv,
            import_google,
            copy_text,
            open_url,
            hide_window,
            quit
        ])
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            let open = MenuItem::with_id(app, "open", "Open aikotoba", true, None::<&str>)?;
            let search = MenuItem::with_id(app, "search", "Quick search", true, None::<&str>)?;
            let pairing = MenuItem::with_id(app, "pairing", "Browsers…", true, None::<&str>)?;
            let lock_item = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit aikotoba", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(app, &[&open, &search, &pairing, &sep, &lock_item, &sep2, &quit_item])?;
            let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?;
            TrayIconBuilder::with_id("aikotoba")
                .icon_templated(icon)
                .tooltip("aikotoba")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" | "search" => toggle_search(app),
                    "pairing" => show_view(app, "pairing"),
                    "lock" => {
                        lock(&app.state::<AppState>().service).lock();
                        let _ = app.emit("locked", ());
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                        toggle_search(tray.app_handle());
                    }
                })
                .build(app)?;

            if let Err(m) = apply_hotkey(app.handle()) {
                eprintln!("{m}");
            }
            watch::start(app.handle().clone());
            if !app.state::<AppState>().vault.exists() {
                // First run: open the window on the create-a-vault screen.
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window only hides it; the app keeps running in the menu bar.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("cannot start aikotoba");

    app.run(|app, event| {
        if let RunEvent::Exit = event {
            if let Some(agent) = app.state::<AppState>().agent.lock().unwrap_or_else(|e| e.into_inner()).take() {
                agent.stop();
            }
        }
    });
}
