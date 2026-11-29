//! MTU test page: path MTU and TCP MSS toward the internet exit.

use std::time::Duration;

use eframe::egui;

use super::{error_label, fmt_ms, log_files_ui, run_button, seconds_field, Shared, SourceUi};
use crate::mtu::{self, MtuEvent, MtuParams, MtuResult, MtuSession, ProbeOutcome};
use crate::theme;

struct ProbeRow {
    payload: u16,
    attempt: u8,
    outcome: ProbeOutcome,
}

#[derive(Default)]
pub(super) struct MtuTab {
    session: Option<MtuSession>,
    status: String,
    probes: Vec<ProbeRow>,
    result: Option<Result<MtuResult, String>>,
    error: Option<String>,
    source: SourceUi,
}

impl MtuTab {
    pub(super) fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_running())
    }

    pub(super) fn on_event(&mut self, ev: MtuEvent) {
        match ev {
            MtuEvent::Status(message) => self.status = message,
            MtuEvent::Probe {
                payload,
                attempt,
                outcome,
            } => self.probes.push(ProbeRow {
                payload,
                attempt,
                outcome,
            }),
            MtuEvent::Done(result) => {
                self.status.clear();
                self.result = Some(result);
            }
        }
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
        let cfg = &shared.config;
        let params = MtuParams {
            target: cfg.mtu_target.clone(),
            max_mtu: cfg.mtu_max,
            attempts: cfg.mtu_attempts,
            timeout: Duration::from_secs_f32(cfg.mtu_timeout_s.max(0.1)),
            source,
        };
        match mtu::start(params, &cfg.log_dir, shared.tx.clone()) {
            Ok(session) => {
                self.session = Some(session);
                self.probes.clear();
                self.result = None;
                self.status = "starting…".to_string();
            }
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let running = self.is_running();

        egui::SidePanel::left("mtu_side")
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| self.side_panel(ui, shared, running));

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("mtu_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| self.results(ui, running));
        });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared, running: bool) {
        ui.add_space(6.0);
        ui.heading("MTU test");
        ui.add_space(4.0);
        ui.weak(
            "Pings with Don't Fragment set and a growing size find the largest packet \
             that reaches the target unfragmented: the path MTU, and the TCP MSS to use.",
        );
        ui.add_space(8.0);

        let cfg = &mut shared.config;
        let mut changed = false;
        ui.label("Target beyond your internet exit:");
        changed |= ui
            .add_enabled(
                !running,
                egui::TextEdit::singleline(&mut cfg.mtu_target)
                    .margin(theme::TEXT_EDIT_MARGIN)
                    .desired_width(f32::INFINITY)
                    .hint_text(egui::RichText::new("1.1.1.1").color(theme::HINT)),
            )
            .changed();
        ui.add_space(6.0);
        egui::Grid::new("mtu_params").num_columns(2).show(ui, |ui| {
            ui.label("Maximum MTU (bytes):");
            changed |= ui
                .add_enabled(
                    !running,
                    egui::DragValue::new(&mut cfg.mtu_max).range(mtu::MTU_RANGE),
                )
                .on_hover_text("1500 for Ethernet; up to 9000 to test jumbo frames")
                .changed();
            ui.end_row();
            ui.label("Attempts per size:");
            changed |= ui
                .add_enabled(
                    !running,
                    egui::DragValue::new(&mut cfg.mtu_attempts).range(1..=10),
                )
                .on_hover_text(
                    "A size counts as too big only when every attempt is refused or \
                     unanswered: an occasional loss is not taken for a too-big packet",
                )
                .changed();
            ui.end_row();
            ui.label("Timeout (s):");
            changed |= seconds_field(ui, !running, &mut cfg.mtu_timeout_s, 10.0);
            ui.end_row();
        });
        if changed {
            shared.config_changed();
        }
        shared.advanced_source_ui(ui, "mtu_source", &mut self.source, !running, false, None);
        ui.add_space(10.0);

        if run_button(ui, running, "▶ Start test") {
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
        if ui
            .add_enabled(!running, egui::Button::new("✖ Clear results"))
            .on_disabled_hover_text("Stop the running test first")
            .clicked()
        {
            self.probes.clear();
            self.result = None;
        }
        shared.delete_logs_ui(ui, "mtu", !running);
        if let Some(session) = &self.session {
            log_files_ui(ui, std::slice::from_ref(&session.log_file));
        }
    }

    fn results(&self, ui: &mut egui::Ui, running: bool) {
        ui.add_space(4.0);
        if running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(&self.status);
            });
            ui.add_space(8.0);
        }
        match &self.result {
            Some(Ok(result)) => result_card(ui, result),
            Some(Err(e)) => {
                ui.colored_label(theme::DANGER, e);
            }
            None if self.probes.is_empty() && !running => {
                ui.label(
                    "Start a test toward an address beyond your internet exit (1.1.1.1, \
                     8.8.8.8, a server of yours…) to find the largest packet your \
                     connection carries without fragmentation, and the matching TCP MSS.",
                );
                return;
            }
            None => {}
        }
        if !self.probes.is_empty() {
            ui.add_space(12.0);
            ui.heading("Probes");
            ui.add_space(4.0);
            probes_table(ui, &self.probes);
        }
    }
}

fn result_card(ui: &mut egui::Ui, r: &MtuResult) {
    egui::Frame::default()
        .fill(theme::BG_SURFACE)
        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                big_value(ui, "Path MTU", r.mtu, r.reached_max);
                ui.add_space(36.0);
                big_value(ui, "TCP MSS (IPv4)", r.mss_v4(), r.reached_max);
            });
            ui.add_space(6.0);
            ui.label(mtu::mtu_hint(r.mtu, r.reached_max));
            ui.add_space(6.0);
            ui.weak(format!(
                "Largest ICMP payload: {} bytes + {} bytes of IPv4/ICMP headers. TCP MSS \
                 = MTU − 40 (IPv4) or {} bytes for IPv6 (MTU − 60) if the IPv6 path has \
                 the same MTU. {} probes sent to {}.",
                r.payload,
                mtu::ICMP_OVERHEAD,
                r.mss_v6(),
                r.probes,
                r.ip
            ));
            if !r.reached_max {
                ui.add_space(6.0);
                ui.weak(format!(
                    "On the router: WAN MTU {} and TCP MSS clamping to {}.",
                    r.mtu,
                    r.mss_v4()
                ));
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.weak("Check by hand:");
                ui.monospace(mtu::manual_check(r.ip, r.payload));
                ui.weak("replies;");
                ui.monospace(mtu::manual_check(r.ip, r.payload + 1));
                ui.weak(if r.reached_max {
                    "probes beyond the tested maximum."
                } else {
                    "is refused."
                });
            });
        });
}

fn big_value(ui: &mut egui::Ui, label: &str, value: u16, at_least: bool) {
    ui.vertical(|ui| {
        ui.colored_label(theme::TEXT_MUTED, label);
        let prefix = if at_least { "≥ " } else { "" };
        ui.label(
            egui::RichText::new(format!("{prefix}{value} bytes"))
                .family(egui::FontFamily::Name(theme::ZILLA_BOLD.into()))
                .size(30.0)
                .color(theme::ORANGE),
        );
    });
}

fn probes_table(ui: &mut egui::Ui, probes: &[ProbeRow]) {
    egui::Grid::new("mtu_probes")
        .striped(true)
        .min_col_width(60.0)
        .spacing(egui::vec2(16.0, 5.0))
        .show(ui, |ui| {
            for header in ["#", "Packet", "Payload", "Attempt", "Result", "RTT"] {
                ui.strong(header);
            }
            ui.end_row();
            for (i, p) in probes.iter().enumerate() {
                ui.label((i + 1).to_string());
                ui.label(format!("{} bytes", p.payload + mtu::ICMP_OVERHEAD));
                ui.weak(p.payload.to_string());
                ui.weak(p.attempt.to_string());
                match p.outcome {
                    ProbeOutcome::Reply(rtt) => {
                        ui.colored_label(theme::OK, "fits");
                        ui.label(fmt_ms(rtt));
                    }
                    ProbeOutcome::TooBig => {
                        ui.colored_label(theme::WARN, "too big");
                        ui.weak("—");
                    }
                    ProbeOutcome::Timeout => {
                        ui.colored_label(theme::TEXT_MUTED, "no reply");
                        ui.weak("—");
                    }
                }
                ui.end_row();
            }
        });
}
