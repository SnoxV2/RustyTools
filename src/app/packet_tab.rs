//! Packet sender page: UDP datagrams / TCP connections from a chosen source.

use std::collections::VecDeque;
use std::time::Duration;

use eframe::egui;

use super::{
    error_label, log_files_ui, multiline_input, push_capped, run_button, Shared, SourceUi,
};
use crate::packet::{self, PacketParams, PacketSession, Proto};
use crate::theme;

pub(super) struct PacketTab {
    target: String,
    port: u16,
    proto: Proto,
    payload: String,
    count: u32,
    interval_s: f32,
    session: Option<PacketSession>,
    log: VecDeque<String>,
    error: Option<String>,
    source: SourceUi,
}

impl Default for PacketTab {
    fn default() -> Self {
        PacketTab {
            target: String::new(),
            port: 80,
            proto: Proto::Udp,
            payload: String::new(),
            count: 1,
            interval_s: 1.0,
            session: None,
            log: VecDeque::new(),
            error: None,
            source: SourceUi::default(),
        }
    }
}

impl PacketTab {
    pub(super) fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_running())
    }

    pub(super) fn on_line(&mut self, line: String) {
        push_capped(&mut self.log, line, 2000);
    }

    fn start(&mut self, shared: &Shared) {
        self.error = None;
        let source = match self.source.config(&shared.ifaces) {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let params = PacketParams {
            target: self.target.clone(),
            port: self.port,
            proto: self.proto,
            payload: self.payload.clone().into_bytes(),
            count: self.count.max(1),
            interval: Duration::from_secs_f32(self.interval_s.max(0.1)),
            source,
        };
        match packet::start(params, &shared.config.log_dir, shared.tx.clone()) {
            Ok(session) => self.session = Some(session),
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let running = self.is_running();

        egui::SidePanel::left("packet_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| self.side_panel(ui, shared, running));

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                if self.log.is_empty() {
                    ui.label(
                        "Send UDP datagrams or open TCP connections to a destination, from the \
                     source interface or IP of your choice, and see what comes back.",
                    );
                    return;
                }
                let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::both()
                    .id_salt("packet_scroll")
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, self.log.len(), |ui, rows| {
                        for line in self.log.range(rows) {
                            if line.contains("ERROR:") {
                                ui.colored_label(
                                    theme::DANGER,
                                    egui::RichText::new(line).monospace(),
                                );
                            } else {
                                ui.monospace(line);
                            }
                        }
                    });
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared, running: bool) {
        ui.add_space(6.0);
        ui.heading("Packet sender");
        ui.add_space(6.0);
        ui.add_enabled_ui(!running, |ui| {
            ui.label("Destination (IP or FQDN):");
            ui.add(
                egui::TextEdit::singleline(&mut self.target)
                    .margin(theme::TEXT_EDIT_MARGIN)
                    .desired_width(f32::INFINITY)
                    .hint_text(egui::RichText::new("192.168.1.10").color(theme::HINT)),
            );
            ui.add_space(6.0);
            egui::Grid::new("packet_params")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label("Protocol:");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.proto, Proto::Udp, "UDP");
                        ui.selectable_value(&mut self.proto, Proto::Tcp, "TCP");
                    });
                    ui.end_row();
                    ui.label("Port:");
                    ui.add(egui::DragValue::new(&mut self.port).range(1..=65535));
                    ui.end_row();
                    ui.label("Count:");
                    ui.add(egui::DragValue::new(&mut self.count).range(1..=1000));
                    ui.end_row();
                    ui.label("Interval (s):");
                    super::seconds_field(ui, true, &mut self.interval_s, 3600.0);
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label("Payload (text, optional):");
        });
        multiline_input(ui, &mut self.payload, !running, 3, "hello");
        if self.proto == Proto::Tcp {
            ui.weak("Empty payload: only tests that the port accepts a connection.");
        }
        // Choosing the source is the point of this page: open by default.
        shared.advanced_source_ui(ui, "packet_source", &mut self.source, !running, true, None);
        ui.add_space(10.0);

        if run_button(ui, running, "▶ Send") {
            if running {
                if let Some(session) = &self.session {
                    session.stop();
                }
            } else {
                self.start(shared);
            }
        }
        error_label(ui, self.error.as_deref());

        ui.add_space(10.0);
        if ui.button("✖ Clear results").clicked() {
            self.log.clear();
        }
        shared.delete_logs_ui(ui, "packet", !running);
        if let Some(session) = &self.session {
            log_files_ui(ui, std::slice::from_ref(&session.log_file));
        }
    }
}
