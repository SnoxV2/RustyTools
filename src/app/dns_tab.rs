//! DNS page: compare answers from the system resolver and custom servers.

use std::net::IpAddr;
use std::path::PathBuf;

use eframe::egui;

use super::{
    error_label, log_files_ui, multiline_input, parse_targets, run_button, Shared, SourceUi,
};
use crate::dns::{self, DnsAnswer, DnsEvent};
use crate::theme;

/// Answers kept on screen while monitoring (the CSV keeps them all).
const MAX_MONITOR_ROWS: usize = 500;

#[derive(Default)]
pub(super) struct DnsTab {
    targets_text: String,
    results: Vec<DnsAnswer>,
    running: bool,
    error: Option<String>,
    log_file: Option<PathBuf>,
    /// Repeat the queries until stopped (monitoring mode).
    monitor: bool,
    session: Option<dns::DnsSession>,
    source: SourceUi,
    /// Servers the system resolver queried during the last run.
    system_servers: Option<Vec<IpAddr>>,
}

impl DnsTab {
    pub(super) fn is_busy(&self) -> bool {
        self.running
    }

    pub(super) fn on_event(&mut self, ev: DnsEvent) {
        match ev {
            DnsEvent::SystemServers(ips) => self.system_servers = Some(ips),
            DnsEvent::Answer(answer) => {
                self.results.push(answer);
                if self.monitor && self.results.len() > MAX_MONITOR_ROWS {
                    let extra = self.results.len() - MAX_MONITOR_ROWS;
                    self.results.drain(..extra);
                }
            }
            DnsEvent::Done => {
                self.running = false;
                self.session = None;
            }
        }
    }

    fn start(&mut self, shared: &Shared) {
        self.error = None;
        let mut custom = Vec::new();
        let mut bad = Vec::new();
        for line in shared.config.dns_custom_servers.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            match t.parse::<IpAddr>() {
                Ok(ip) => custom.push(ip),
                Err(_) => bad.push(t.to_string()),
            }
        }
        if !bad.is_empty() {
            self.error = Some(format!("Invalid DNS server address: {}", bad.join(", ")));
            return;
        }
        let source = match self.source.config(&shared.ifaces) {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let params = dns::DnsParams {
            targets: parse_targets(&self.targets_text),
            rtype: shared.config.dns_record_type.clone(),
            use_system: shared.config.dns_use_system,
            custom,
            source,
            repeat: self.monitor.then(|| {
                std::time::Duration::from_secs_f32(shared.config.dns_monitor_interval_s.max(1.0))
            }),
        };
        match dns::start(params, &shared.config.log_dir, shared.tx.clone()) {
            Ok(session) => {
                self.log_file = Some(session.log_file.clone());
                self.session = Some(session);
                self.running = true;
            }
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        egui::SidePanel::left("dns_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| self.side_panel(ui, shared));

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                if self.results.is_empty() {
                    ui.label(
                        "Run a lookup to compare answers from the system resolver and/or \
                     custom DNS servers (public resolvers, local AD, …).",
                    );
                    return;
                }
                egui::ScrollArea::both()
                    .id_salt("dns_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.results_table(ui));
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        let running = self.running;
        ui.add_space(6.0);
        ui.heading("DNS lookup");
        ui.add_space(6.0);
        ui.label("Names or IPs (one per line, IP = reverse lookup):");
        multiline_input(
            ui,
            &mut self.targets_text,
            !running,
            6,
            "google.com\nsrv-ad01.mydomain.local\n192.168.1.10",
        );
        ui.add_space(6.0);

        let cfg = &mut shared.config;
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.label("Record type:");
            egui::ComboBox::from_id_salt("dns_rtype")
                .selected_text(&cfg.dns_record_type)
                .show_ui(ui, |ui| {
                    for t in dns::RECORD_TYPES {
                        changed |= ui
                            .selectable_value(&mut cfg.dns_record_type, t.to_string(), t)
                            .changed();
                    }
                });
        });
        changed |= ui
            .checkbox(&mut cfg.dns_use_system, "Use system DNS")
            .changed();
        if let Some(ips) = &self.system_servers {
            let list: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
            ui.weak(format!("System servers: {}", list.join(", ")))
                .on_hover_text("DNS servers of the active interfaces, queried by \"system\"");
        }
        ui.label("Custom DNS servers (one per line):");
        changed |= multiline_input(
            ui,
            &mut cfg.dns_custom_servers,
            true,
            4,
            "8.8.8.8\n1.1.1.1\n192.168.1.5",
        )
        .changed();
        if changed {
            shared.config_changed();
        }
        shared.advanced_source_ui(
            ui,
            "dns_source",
            &mut self.source,
            !running,
            false,
            Some("Applies to custom DNS servers only."),
        );
        ui.add_space(10.0);

        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.monitor, "Monitor every")
                    .on_hover_text(
                        "Repeat the queries until stopped and log every answer to a CSV,                          so that DNS failures show in the Console next to ping losses.",
                    );
                if ui
                    .add(
                        egui::DragValue::new(&mut shared.config.dns_monitor_interval_s)
                            .range(1.0..=3600.0)
                            .suffix(" s"),
                    )
                    .changed()
                {
                    shared.config_changed();
                }
            });
        });
        let monitoring = running && self.monitor;
        ui.add_enabled_ui(!running || monitoring, |ui| {
            if run_button(ui, monitoring, "🔍 Resolve") {
                match &self.session {
                    Some(session) if monitoring => session.stop(),
                    _ => self.start(shared),
                }
            }
        });
        if running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if monitoring {
                    "monitoring…"
                } else {
                    "resolving…"
                });
            });
        }
        error_label(ui, self.error.as_deref());

        ui.add_space(10.0);
        if ui.button("✖ Clear results").clicked() {
            self.results.clear();
        }
        shared.delete_logs_ui(ui, "dns", !running);
        if let Some(path) = &self.log_file {
            log_files_ui(ui, std::slice::from_ref(path));
        }
    }

    fn results_table(&self, ui: &mut egui::Ui) {
        egui::Grid::new("dns_results")
            .striped(true)
            .min_col_width(60.0)
            .show(ui, |ui| {
                for header in ["Time", "Query", "Type", "Server", "Duration", "Answer"] {
                    ui.strong(header);
                }
                ui.end_row();
                for answer in &self.results {
                    ui.label(&answer.timestamp);
                    ui.label(&answer.query);
                    ui.label(&answer.rtype);
                    ui.label(&answer.server);
                    ui.label(format!("{:.1} ms", answer.duration_ms));
                    match &answer.error {
                        Some(e) => {
                            ui.colored_label(theme::DANGER, e);
                        }
                        None => {
                            ui.label(answer.records.join("\n"));
                        }
                    }
                    ui.end_row();
                }
            });
    }
}
