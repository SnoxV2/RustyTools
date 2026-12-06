//! Settings page: updates, log folder, log cleanup and "remove all traces".

use std::path::{Path, PathBuf};

use eframe::egui;

use super::{Event, Shared};
use crate::update::{self, Release, UpdateEvent};
use crate::{settings, theme, util};

#[derive(Default)]
pub(super) struct SettingsTab {
    /// "Delete all logs" two-step confirmation.
    delete_all_confirm: bool,
    /// "Remove all traces and quit" two-step confirmation.
    wipe_confirm: bool,
    /// "Reset settings to defaults" two-step confirmation.
    reset_confirm: bool,
    message: Option<String>,
    /// The latest release, once checked.
    release: Option<Release>,
    /// "Checking…" or "Installing…" while the update thread works.
    update_busy: Option<&'static str>,
    update_error: Option<String>,
    /// The updated program, to start in place of this one.
    restart: Option<PathBuf>,
}

impl SettingsTab {
    pub(super) fn on_update(&mut self, ev: UpdateEvent) {
        self.update_busy = None;
        match ev {
            UpdateEvent::Checked(Ok(release)) => self.release = Some(release),
            UpdateEvent::Installed(Ok(exe)) => self.restart = Some(exe),
            UpdateEvent::Checked(Err(e)) | UpdateEvent::Installed(Err(e)) => {
                self.update_error = Some(e)
            }
        }
    }

    /// After an install: saves the settings, starts the new program and
    /// closes this one.
    pub(super) fn restart_if_updated(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let Some(exe) = self.restart.take() else {
            return;
        };
        shared.save_config(true);
        match std::process::Command::new(&exe).spawn() {
            Ok(_) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(e) => {
                self.update_error = Some(format!(
                    "Updated, but the new version did not start ({e}): restart RustyTools."
                ))
            }
        }
    }

    /// Runs `work` in a thread; its event wakes the window when it is done.
    fn update_task(
        &mut self,
        label: &'static str,
        ctx: &egui::Context,
        shared: &Shared,
        work: impl FnOnce() -> UpdateEvent + Send + 'static,
    ) {
        self.update_busy = Some(label);
        self.update_error = None;
        let (tx, ctx) = (shared.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Event::Update(work()));
            ctx.request_repaint();
        });
    }

    fn update_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, shared: &Shared, busy: bool) {
        ui.label(egui::RichText::new("Updates").strong());
        let idle = self.update_busy.is_none();
        ui.horizontal(|ui| {
            ui.label(format!("Installed version: v{}", update::CURRENT));
            if ui
                .add_enabled(idle, egui::Button::new("🔄 Check for updates"))
                .clicked()
            {
                self.update_task("Checking…", ctx, shared, || {
                    UpdateEvent::Checked(update::check())
                });
            }
            if let Some(label) = self.update_busy {
                ui.spinner();
                ui.label(label);
            }
        });
        let mut install = false;
        if let Some(r) = &self.release {
            ui.add_space(4.0);
            if !r.is_newer() {
                ui.colored_label(
                    theme::OK,
                    format!("You have the latest version (v{}).", r.version),
                );
            } else {
                ui.colored_label(
                    theme::ACCENT,
                    format!("Version v{} is available.", r.version),
                );
                if !r.notes.is_empty() {
                    egui::CollapsingHeader::new("What's new")
                        .id_salt("update_notes")
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(180.0)
                                .show(ui, |ui| ui.label(&r.notes));
                        });
                }
                ui.horizontal(|ui| {
                    if r.asset.is_some() {
                        // A development build would replace itself with a release.
                        let allowed = !cfg!(debug_assertions);
                        install = ui
                            .add_enabled(
                                allowed && !busy && idle,
                                egui::Button::new("⬇ Install and restart"),
                            )
                            .on_disabled_hover_text(if allowed {
                                "Stop the running sessions first"
                            } else {
                                "Off in development builds"
                            })
                            .clicked();
                    }
                    if ui.button("Open download page").clicked() {
                        // Also opens web addresses, in the default browser.
                        util::open_in_file_manager(Path::new(&r.page));
                    }
                });
                if r.asset.is_none() {
                    ui.weak("No ready-made build for this system: update from the source code.");
                }
            }
        }
        if install {
            if let Some(asset) = self.release.take().and_then(|r| r.asset) {
                self.update_task("Installing…", ctx, shared, move || {
                    UpdateEvent::Installed(update::install(&asset))
                });
            }
        }
        if let Some(e) = &self.update_error {
            ui.add_space(4.0);
            ui.colored_label(theme::DANGER, e);
        }
        ui.weak(
            "Checks api.github.com only when you click. Install downloads this system's \
             build from GitHub, checks it against the SHA-256 GitHub publishes, replaces \
             this program and restarts it.",
        );
    }

    /// `busy`: a session is running and keeps its log files open, so
    /// deleting logs must wait for it to end.
    pub(super) fn on_exported(&mut self, message: String) {
        self.message = Some(message);
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared, busy: bool) {
        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                // The page outgrows a small window: let it scroll.
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        ui.heading("Settings");
                        ui.add_space(10.0);
                        self.update_ui(ui, ctx, shared, busy);

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(8.0);
                        self.log_folder_ui(ui, shared);

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("Danger zone")
                                .color(theme::DANGER)
                                .strong(),
                        );
                        self.delete_all_ui(ui, shared, busy);
                        ui.add_space(12.0);
                        self.wipe_ui(ui, ctx, shared, busy);

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.weak(format!(
                "Settings are saved automatically and persist across restarts.\nConfig file: {}",
                settings::config_path().display()
            ));
                        ui.add_space(6.0);
                        self.reset_ui(ui, shared, busy);
                        for msg in [&self.message, &shared.save_error].into_iter().flatten() {
                            ui.add_space(6.0);
                            ui.colored_label(theme::DANGER, msg);
                        }
                    });
            });
    }

    /// Every setting back to its default; log files are neither deleted nor moved.
    fn reset_ui(&mut self, ui: &mut egui::Ui, shared: &mut Shared, busy: bool) {
        if !self.reset_confirm {
            if ui
                .add_enabled(!busy, egui::Button::new("↺ Reset settings to defaults"))
                .on_hover_text("Log files are not deleted or moved")
                .on_disabled_hover_text("Stop the running sessions first")
                .clicked()
            {
                self.reset_confirm = true;
            }
            return;
        }
        let defaults = settings::AppConfig::default();
        ui.colored_label(
            theme::WARN,
            format!(
                "Reset every setting? The log folder becomes {} and the station ID the computer name. Existing log files stay where they are.",
                defaults.log_dir
            ),
        );
        ui.horizontal(|ui| {
            if ui.button("Yes, reset").clicked() {
                shared.config = defaults;
                shared.config_changed();
                self.message = None;
                self.reset_confirm = false;
            }
            if ui.button("Cancel").clicked() {
                self.reset_confirm = false;
            }
        });
    }

    fn log_folder_ui(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        ui.label("Station ID:");
        // Only shown while the field is empty, when the name is the hostname.
        let hostname = shared.config.station_name();
        if ui
            .add(
                egui::TextEdit::singleline(&mut shared.config.station_id)
                    .hint_text(hostname)
                    .margin(theme::TEXT_EDIT_MARGIN)
                    .desired_width(240.0),
            )
            .changed()
        {
            shared.config_changed();
        }
        ui.weak("Names this PC in log exports and in the Console. Empty: the computer name.");
        ui.add_space(10.0);
        ui.label("Log folder:");
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut shared.config.log_dir)
                        .margin(theme::TEXT_EDIT_MARGIN)
                        .desired_width(420.0),
                )
                .changed()
            {
                shared.config_changed();
            }
            if ui.button("📁 Browse…").clicked() {
                let mut dialog = rfd::FileDialog::new().set_title("Select log folder");
                let current = Path::new(&shared.config.log_dir);
                if current.is_dir() {
                    dialog = dialog.set_directory(current);
                }
                if let Some(folder) = dialog.pick_folder() {
                    shared.config.log_dir = folder.to_string_lossy().into_owned();
                    shared.config_changed();
                }
            }
            if ui.button("Open").clicked() {
                let path = Path::new(&shared.config.log_dir);
                let _ = std::fs::create_dir_all(path);
                util::open_in_file_manager(path);
            }
            if ui.button("📦 Export logs (zip)").clicked() && super::export_logs(shared) {
                self.message = Some("Exporting logs…".to_string());
            }
        });
        ui.weak(
            "Subfolders are created automatically inside the log folder. \
             Use the buttons below to jump straight to one.",
        );
        ui.add_space(10.0);
        ui.label("Open a log subfolder:");
        ui.horizontal_wrapped(|ui| {
            for (sub, label) in [
                ("ping", "📡 Ping"),
                ("traceroute", "\u{1F5FA} Traceroute"),
                ("dns", "🌐 DNS"),
                ("arp", "📇 ARP"),
                ("packet", "📨 Packet sender"),
                ("mtu", "📏 MTU test"),
                ("speedtest", "🚀 Speedtest"),
                ("netconfig", "🖧 Network config"),
                (util::IMPORTS, "📥 Imported PCs"),
            ] {
                if ui.button(label).clicked() {
                    match util::ensure_log_dir(&shared.config.log_dir, sub) {
                        Ok(path) => util::open_in_file_manager(&path),
                        Err(e) => self.message = Some(format!("cannot open {sub}/: {e}")),
                    }
                }
            }
        });
    }

    fn delete_all_ui(&mut self, ui: &mut egui::Ui, shared: &mut Shared, busy: bool) {
        ui.weak(
            "Delete every log file written by RustyTools, the imported PCs of the Console included. \
             Folders are removed only when empty.",
        );
        ui.add_space(4.0);
        if self.delete_all_confirm {
            ui.colored_label(
                theme::DANGER,
                format!("Really delete all logs in {}?", shared.config.log_dir),
            );
            ui.horizontal(|ui| {
                if ui.button("Yes, delete everything").clicked() {
                    shared.logs_message =
                        Some(match util::delete_log_dir(&shared.config.log_dir) {
                            Ok(()) => "All logs were deleted.".to_string(),
                            Err(e) => e,
                        });
                    self.delete_all_confirm = false;
                }
                if ui.button("Cancel").clicked() {
                    self.delete_all_confirm = false;
                }
            });
        } else {
            if ui
                .add_enabled(!busy, egui::Button::new("🗑 Delete all logs"))
                .on_disabled_hover_text("Stop the running sessions first")
                .clicked()
            {
                self.delete_all_confirm = true;
                shared.logs_message = None;
            }
            if let Some(msg) = &shared.logs_message {
                ui.add_space(4.0);
                ui.weak(msg.clone());
            }
        }
    }

    fn wipe_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, shared: &mut Shared, busy: bool) {
        ui.weak(
            "Quit and leave nothing on this computer: deletes the log files written by \
             RustyTools and its settings file. Other files are never touched.",
        );
        ui.add_space(4.0);
        if self.wipe_confirm {
            ui.colored_label(
                theme::DANGER,
                format!(
                    "Delete all logs in {} and {}, then quit?",
                    shared.config.log_dir,
                    settings::config_path().display()
                ),
            );
            ui.horizontal(|ui| {
                if ui.button("Yes, remove everything and quit").clicked() {
                    self.wipe_confirm = false;
                    match settings::remove_traces(&shared.config.log_dir) {
                        Ok(()) => {
                            // Nothing must rewrite the config we just deleted.
                            shared.discard_pending_save();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        Err(e) => self.message = Some(e),
                    }
                }
                if ui.button("Cancel").clicked() {
                    self.wipe_confirm = false;
                }
            });
        } else if ui
            .add_enabled(!busy, egui::Button::new("🔥 Remove all traces and quit"))
            .on_disabled_hover_text("Stop the running sessions first")
            .clicked()
        {
            self.wipe_confirm = true;
        }
    }
}
