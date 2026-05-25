use anyhow::{Context, Result};
use arboard::Clipboard;
use ksni::blocking::{Handle as TrayHandle, TrayMethods};
use qbz_nfc_bridge::{normalize_nfc_url, resolved_label, QbzNfcEvent};
use slint::{CloseRequestResponse, ComponentHandle, SharedString, Weak};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Sender};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

mod i18n;
use i18n::Messages;

slint::include_modules!();

#[derive(Clone, Copy)]
enum ProbeAction {
    List,
    ReadUrl,
}

enum TrayCommand {
    Show,
    Hide,
    Quit,
}

fn main() -> Result<()> {
    let app = AppWindow::new().context("failed to create Slint window")?;
    let messages = i18n::catalog_for_env();
    apply_messages(&app, messages);
    let listening = Arc::new(AtomicBool::new(true));
    let exiting = Arc::new(AtomicBool::new(false));
    let probe_lock = Arc::new(Mutex::new(()));

    {
        let weak = app.as_weak();
        let probe_lock = probe_lock.clone();
        let messages = messages;
        app.on_test_reader_requested(move || {
            start_probe_task(
                weak.clone(),
                probe_lock.clone(),
                ProbeAction::List,
                messages,
            );
        });
    }

    {
        let weak = app.as_weak();
        let probe_lock = probe_lock.clone();
        let messages = messages;
        app.on_scan_requested(move || {
            start_probe_task(
                weak.clone(),
                probe_lock.clone(),
                ProbeAction::ReadUrl,
                messages,
            );
        });
    }

    {
        let listening = listening.clone();
        let weak = app.as_weak();
        let messages = messages;
        app.on_toggle_listening_requested(move || {
            let new_value = !listening.load(Ordering::Relaxed);
            listening.store(new_value, Ordering::Relaxed);
            update_ui(&weak, move |ui| {
                ui.set_listening(new_value);
                ui.set_log_text(if new_value {
                    messages.log_listen_resumed.into()
                } else {
                    messages.log_listen_paused.into()
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        let messages = messages;
        app.on_copy_last_url_requested(move |url| {
            let url = url.to_string();
            let result = Clipboard::new()
                .and_then(|mut clipboard| clipboard.set_text(url.clone()))
                .map(|_| format!("{}\n{url}", messages.log_clipboard_copied))
                .map_err(|err| format!("{}\n{err}", messages.log_clipboard_failed));
            update_ui(&weak, move |ui| {
                ui.set_log_text(result.unwrap_or_else(|err| err).into());
            });
        });
    }

    {
        let weak = app.as_weak();
        let messages = messages;
        app.on_dry_run_requested(move |url| {
            handle_url_validation(weak.clone(), url.to_string(), false, messages);
        });
    }

    {
        let weak = app.as_weak();
        let messages = messages;
        app.on_write_requested(move |url| {
            handle_url_validation(weak.clone(), url.to_string(), true, messages);
        });
    }

    {
        let weak = app.as_weak();
        let messages = messages;
        app.on_open_qbz_requested(move |url| {
            let url = url.to_string();
            update_ui(&weak, move |ui| {
                ui.set_log_text(format!("{}\n{url}", messages.log_qbz_pending).into());
            });
        });
    }

    let tray = match install_tray(app.as_weak(), exiting.clone()) {
        Ok(tray) => {
            app.set_log_text(messages.log_tray_ready.into());
            Some(tray)
        }
        Err(err) => {
            app.set_log_text(format!("{}\n{err:#}", messages.log_tray_unavailable).into());
            None
        }
    };
    let tray_available = tray.is_some();
    app.window().on_close_requested({
        let app = app.as_weak();
        let exiting = exiting.clone();
        move || {
            if exiting.load(Ordering::Relaxed) || !tray_available {
                exiting.store(true, Ordering::Relaxed);
                let _ = slint::quit_event_loop();
                CloseRequestResponse::HideWindow
            } else {
                if let Some(ui) = app.upgrade() {
                    let _ = ui.hide();
                    ui.set_log_text(messages.log_hidden_to_tray.into());
                }
                CloseRequestResponse::KeepWindowShown
            }
        }
    });

    start_listener(
        app.as_weak(),
        listening.clone(),
        exiting.clone(),
        probe_lock.clone(),
        messages,
    );
    app.show().context("failed to show Slint window")?;
    let _tray = tray;
    slint::run_event_loop_until_quit().context("Slint event loop failed")
}

fn handle_url_validation(
    weak: Weak<AppWindow>,
    url: String,
    write_requested: bool,
    messages: Messages,
) {
    match normalize_nfc_url(&url) {
        Ok(QbzNfcEvent::QobuzUrl { resolved, .. }) => {
            let (kind, id) = resolved_label(&resolved);
            let message = if write_requested {
                messages.log_write_blocked
            } else {
                messages.log_dry_run_ok
            };
            update_ui(&weak, move |ui| {
                ui.set_last_url(url.into());
                ui.set_resolved_kind(kind.into());
                ui.set_resolved_id(id.into());
                ui.set_log_text(message.into());
            });
        }
        Ok(other) => {
            update_ui(&weak, move |ui| {
                ui.set_log_text(format!("{} {other:?}", messages.log_non_qobuz_payload).into());
            });
        }
        Err(err) => {
            update_ui(&weak, move |ui| {
                ui.set_log_text(format!("{} {err}", messages.log_unsupported_url).into());
            });
        }
    }
}

fn start_probe_task(
    weak: Weak<AppWindow>,
    probe_lock: Arc<Mutex<()>>,
    action: ProbeAction,
    messages: Messages,
) {
    update_ui(&weak, |ui| {
        ui.set_busy(true);
        ui.set_log_text(messages.log_probe_running.into());
    });

    thread::spawn(move || {
        let result = run_probe_locked(&probe_lock, action);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(false);
                match result {
                    Ok(output) => apply_probe_output(&ui, action, output, messages),
                    Err(err) => {
                        ui.set_reader_status(messages.reader_error.into());
                        ui.set_reader_detail(messages.log_probe_error_detail.into());
                        ui.set_log_text(format!("{err:#}").into());
                    }
                }
            }
        });
    });
}

fn start_listener(
    weak: Weak<AppWindow>,
    listening: Arc<AtomicBool>,
    exiting: Arc<AtomicBool>,
    probe_lock: Arc<Mutex<()>>,
    messages: Messages,
) {
    thread::spawn(move || {
        let mut last_url = String::new();
        let mut miss_count = 0_u8;
        while !exiting.load(Ordering::Relaxed) {
            if !listening.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(250));
                continue;
            }

            let result = run_probe_locked(&probe_lock, ProbeAction::ReadUrl);
            match result {
                Ok(output) => {
                    if let Some(url) = extract_value(&output, "url=") {
                        miss_count = 0;
                        if url != last_url {
                            last_url = url;
                            let output = trim_log(output);
                            update_ui(&weak, move |ui| {
                                apply_probe_output(
                                    ui,
                                    ProbeAction::ReadUrl,
                                    output.to_string(),
                                    messages,
                                );
                            });
                        }
                    }
                }
                Err(err) => {
                    miss_count = miss_count.saturating_add(1);
                    if miss_count >= 3 {
                        last_url.clear();
                    }
                    let err = format!("{err:#}");
                    if !is_expected_poll_miss(&err) && miss_count >= 2 {
                        update_ui(&weak, move |ui| {
                            ui.set_reader_status(messages.reader_error.into());
                            ui.set_reader_detail(messages.reader_permission_hint.into());
                            ui.set_log_text(err.into());
                        });
                    }
                }
            }
            thread::sleep(Duration::from_millis(350));
        }
    });
}

fn run_probe_locked(probe_lock: &Arc<Mutex<()>>, action: ProbeAction) -> Result<String> {
    let _guard = probe_lock.lock().expect("probe lock poisoned");
    run_probe(action)
}

fn run_probe(action: ProbeAction) -> Result<String> {
    let script = probe_script_path();
    let mut command = Command::new("python3");
    command.arg(&script).arg("--transport").arg("libusb");
    match action {
        ProbeAction::List => {
            command.arg("list");
        }
        ProbeAction::ReadUrl => {
            command
                .arg("ntag-read-url")
                .arg("--mode")
                .arg("fast")
                .arg("--info-timeout")
                .arg("0.8");
        }
    }

    let output = command
        .output()
        .with_context(|| format!("failed to spawn {}", script.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let merged = if stderr.trim().is_empty() {
        stdout.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };
    if output.status.success() {
        Ok(merged)
    } else {
        anyhow::bail!("probe exited with {}\n{}", output.status, merged.trim());
    }
}

fn apply_probe_output(ui: &AppWindow, action: ProbeAction, output: String, messages: Messages) {
    match action {
        ProbeAction::List => {
            let found = output.lines().find(|line| line.starts_with("/dev/hidraw"));
            if let Some(device) = found {
                ui.set_reader_status(messages.reader_connected.into());
                ui.set_reader_detail(
                    format!("CYBDZKJ via {device}; libusb para operaciones").into(),
                );
            } else {
                ui.set_reader_status(messages.reader_not_found.into());
                ui.set_reader_detail(messages.reader_permission_hint.into());
            }
            ui.set_log_text(trim_log(output).into());
        }
        ProbeAction::ReadUrl => {
            if let Some(url) = extract_value(&output, "url=") {
                ui.set_last_url(url.clone().into());
                match normalize_nfc_url(&url) {
                    Ok(QbzNfcEvent::QobuzUrl { resolved, .. }) => {
                        let (kind, id) = resolved_label(&resolved);
                        ui.set_resolved_kind(kind.into());
                        ui.set_resolved_id(id.into());
                    }
                    _ => {
                        ui.set_resolved_kind("url".into());
                        ui.set_resolved_id("-".into());
                    }
                }
                ui.set_reader_status(messages.reader_tag_read.into());
            } else {
                ui.set_reader_status(messages.reader_no_ndef_url.into());
            }
            ui.set_log_text(trim_log(output).into());
        }
    }
}

fn extract_value(output: &str, prefix: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.strip_prefix(prefix)
            .map(|value| value.trim().to_string())
    })
}

fn trim_log(output: String) -> SharedString {
    const LIMIT: usize = 4_000;
    if output.len() <= LIMIT {
        return output.into();
    }
    let start = output.len().saturating_sub(LIMIT);
    format!("...\n{}", &output[start..]).into()
}

fn update_ui<F>(weak: &Weak<AppWindow>, f: F)
where
    F: FnOnce(&AppWindow) + Send + 'static,
{
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            f(&ui);
        }
    });
}

fn apply_messages(ui: &AppWindow, messages: Messages) {
    ui.set_ui_app_title(messages.app_title.into());
    ui.set_reader_status(messages.reader_status_initial.into());
    ui.set_reader_detail(messages.reader_detail_initial.into());
    ui.set_log_text(messages.log_ready.into());
    ui.set_ui_status_busy(messages.status_busy.into());
    ui.set_ui_status_listening(messages.status_listening.into());
    ui.set_ui_status_paused(messages.status_paused.into());
    ui.set_ui_section_reader(messages.section_reader.into());
    ui.set_ui_section_last_read(messages.section_last_read.into());
    ui.set_ui_section_write_url(messages.section_write_url.into());
    ui.set_ui_section_integration(messages.section_integration.into());
    ui.set_ui_section_log(messages.section_log.into());
    ui.set_ui_button_test(messages.button_test.into());
    ui.set_ui_button_read_tag(messages.button_read_tag.into());
    ui.set_ui_button_pause(messages.button_pause.into());
    ui.set_ui_button_listen(messages.button_listen.into());
    ui.set_ui_button_send_qbz(messages.button_send_qbz.into());
    ui.set_ui_button_copy_url(messages.button_copy_url.into());
    ui.set_ui_button_validate_url(messages.button_validate_url.into());
    ui.set_ui_button_write(messages.button_write.into());
}

fn is_expected_poll_miss(err: &str) -> bool {
    err.contains("no NTAG ready")
        || err.contains("could not identify NTAG")
        || err.contains("no NDEF URI TLV found")
        || err.contains("could not read a complete NDEF URI TLV")
}

fn install_tray(weak: Weak<AppWindow>, exiting: Arc<AtomicBool>) -> Result<TrayHandle<CybTray>> {
    let (tx, rx) = mpsc::channel::<TrayCommand>();
    thread::spawn(move || {
        while let Ok(command) = rx.recv() {
            match command {
                TrayCommand::Show => show_window(&weak),
                TrayCommand::Hide => hide_window(&weak),
                TrayCommand::Quit => {
                    exiting.store(true, Ordering::Relaxed);
                    let _ = slint::invoke_from_event_loop(|| {
                        let _ = slint::quit_event_loop();
                    });
                    break;
                }
            }
        }
    });

    CybTray { tx }
        .spawn()
        .context("failed to create StatusNotifierItem tray")
}

fn show_window(weak: &Weak<AppWindow>) {
    update_ui(weak, |ui| {
        let _ = ui.show();
    });
}

fn hide_window(weak: &Weak<AppWindow>) {
    update_ui(weak, |ui| {
        let _ = ui.hide();
    });
}

struct CybTray {
    tx: Sender<TrayCommand>,
}

impl ksni::Tray for CybTray {
    fn id(&self) -> String {
        "cyb-nfc-studio".into()
    }

    fn title(&self) -> String {
        "CYB NFC".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Hardware
    }

    fn icon_name(&self) -> String {
        "scanner".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![make_tray_icon()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "CYB NFC Studio".into(),
            description: "Escuchando tags NFC".into(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayCommand::Show);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;

        let show_tx = self.tx.clone();
        let hide_tx = self.tx.clone();
        let quit_tx = self.tx.clone();

        vec![
            StandardItem {
                label: "Mostrar CYB NFC Studio".into(),
                activate: Box::new(move |_| {
                    let _ = show_tx.send(TrayCommand::Show);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Ocultar ventana".into(),
                activate: Box::new(move |_| {
                    let _ = hide_tx.send(TrayCommand::Hide);
                }),
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: "Salir".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(move |_| {
                    let _ = quit_tx.send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

fn make_tray_icon() -> ksni::Icon {
    let width = 32;
    let height = 32;
    let mut argb = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        for x in 0..width {
            let dx = x as i32 - 16;
            let dy = y as i32 - 16;
            let inside = dx * dx + dy * dy <= 14 * 14;
            let ring = dx * dx + dy * dy <= 9 * 9;
            let color = if !inside {
                [0, 0, 0, 0]
            } else if ring {
                [255, 247, 248, 245]
            } else {
                [255, 29, 107, 79]
            };
            argb.extend_from_slice(&color);
        }
    }
    ksni::Icon {
        width: width as i32,
        height: height as i32,
        data: argb,
    }
}

fn probe_script_path() -> PathBuf {
    if let Ok(path) = std::env::var("CYB_NFC_PROBE") {
        return path.into();
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../cyb_nfc_probe.py")
}
