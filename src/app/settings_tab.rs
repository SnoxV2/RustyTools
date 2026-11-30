//! Settings page: log folder, log cleanup and "remove all traces".

use std::path::Path;

use eframe::egui;

use super::Shared;
use crate::{settings, theme, util};

#[derive(Default)]
pub(super) struct SettingsTab {
    /// "Delete all logs" two-step confirmation.
    delete_all_confirm: bool,
    /// "Remove all traces and quit" two-step confirmation.
    wipe_confirm: bool,
    message: Option<String>,
}

impl SettingsTab {
    /// `busy`: a session is running and keeps its log files open, so
    /// deleting logs must wait for it to end.
    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared, busy: bool) {
        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.heading("Settings");
                ui.add_space(10.0);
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
                for msg in [&self.message, &shared.save_error].into_iter().flatten() {
                    ui.add_space(6.0);
                    ui.colored_label(theme::DANGER, msg);
                }
            });
    }

    fn log_folder_ui(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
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
            "Delete every log file written by RustyTools. Folders are removed only when empty.",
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
