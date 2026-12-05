//! Traceroute page: MTR-style live per-hop statistics.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use eframe::egui;

use super::{
    error_label, fmt_ms_opt, log_files_ui, loss_color, multiline_input, parse_targets, run_button,
    seconds_field, Shared, SourceUi, Stats,
};
use crate::theme;
use crate::traceroute::{self, HopInfo, ProbeStatus, TraceEvent, TraceParams, TraceSession};

/// Statistics of one hop address.
#[derive(Default)]
struct HopStats {
    stats: Stats,
    prev_rtt: Option<Duration>,
}

struct TraceTargetState {
    target: String,
    status: String,
    /// The current path.
    hops: Vec<HopInfo>,
    /// Per address, so the history survives a re-discovery that renumbers
    /// the hops.
    stats: HashMap<IpAddr, HopStats>,
    hostnames: HashMap<IpAddr, String>,
}

impl TraceTargetState {
    fn new(target: &str, status: &str) -> Self {
        TraceTargetState {
            target: target.to_string(),
            status: status.to_string(),
            hops: Vec::new(),
            stats: HashMap::new(),
            hostnames: HashMap::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct TraceTab {
    targets_text: String,
    session: Option<TraceSession>,
    targets: Vec<TraceTargetState>,
    error: Option<String>,
    source: SourceUi,
}

impl TraceTab {
    pub(super) fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_running())
    }

    pub(super) fn on_event(&mut self, ev: TraceEvent) {
        let target_name = match &ev {
            TraceEvent::Status { target, .. }
            | TraceEvent::Hops { target, .. }
            | TraceEvent::Hostname { target, .. }
            | TraceEvent::Sample { target, .. } => target,
        };
        // Every target of the session is listed by start(); an event for an
        // unknown one comes from a finished session (results cleared).
        let Some(state) = self.targets.iter_mut().find(|s| &s.target == target_name) else {
            return;
        };

        match ev {
            TraceEvent::Status { message, .. } => state.status = message,
            TraceEvent::Hops { hops, .. } => state.hops = hops,
            TraceEvent::Hostname { ip, name, .. } => {
                state.hostnames.insert(ip, name);
            }
            TraceEvent::Sample { ip, status, .. } => {
                let hop = state.stats.entry(ip).or_default();
                match status {
                    ProbeStatus::Ok { rtt } => {
                        let jitter = hop.prev_rtt.map(|p| rtt.abs_diff(p));
                        hop.prev_rtt = Some(rtt);
                        hop.stats.record_ok(rtt, jitter);
                    }
                    ProbeStatus::Timeout => hop.stats.record_timeout(),
                    ProbeStatus::Error(msg) => hop.stats.record_error(&msg),
                }
            }
        }
    }

    fn start(&mut self, shared: &Shared) {
        self.error = None;
        let targets = parse_targets(&self.targets_text);
        if targets.is_empty() {
            self.error = Some("Enter at least one target (IP or FQDN).".to_string());
            return;
        }
        let source = match self.source.config(&shared.ifaces) {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.targets = targets
            .iter()
            .map(|t| TraceTargetState::new(t, "starting…"))
            .collect();
        let cfg = &shared.config;
        let params = TraceParams {
            max_hops: cfg.trace_max_hops.max(1),
            probe_interval: Duration::from_secs_f32(cfg.trace_interval_s.max(0.1)),
            probe_timeout: Duration::from_secs_f32(cfg.trace_timeout_s.max(0.1)),
            resolve_names: cfg.trace_resolve_names,
            source,
        };
        match traceroute::start(targets, params, &cfg.log_dir, shared.tx.clone()) {
            Ok(session) => self.session = Some(session),
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let running = self.is_running();
        if !running {
            self.session = None;
        }

        egui::SidePanel::left("trace_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| self.side_panel(ui, shared, running));

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                if self.targets.is_empty() {
                    ui.label(
                        "Start a trace to see the path to each target with live per-hop \
                     loss and latency statistics (WinMTR / PingPlotter style).",
                    );
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("trace_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for state in &self.targets {
                            target_table(ui, state, running);
                        }
                    });
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared, running: bool) {
        ui.add_space(6.0);
        ui.heading("Trace (MTR-style)");
        ui.add_space(6.0);
        ui.label("Targets (one IP or FQDN per line):");
        multiline_input(
            ui,
            &mut self.targets_text,
            !running,
            8,
            "8.8.8.8\ngoogle.com",
        );
        ui.add_space(6.0);

        let cfg = &mut shared.config;
        let mut changed = false;
        egui::Grid::new("trace_params")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Max hops:");
                changed |= ui
                    .add_enabled(
                        !running,
                        egui::DragValue::new(&mut cfg.trace_max_hops).range(1..=64),
                    )
                    .changed();
                ui.end_row();
                ui.label("Probe interval (s):");
                changed |= seconds_field(ui, !running, &mut cfg.trace_interval_s, 3600.0);
                ui.end_row();
                ui.label("Probe timeout (s):");
                changed |= seconds_field(ui, !running, &mut cfg.trace_timeout_s, 60.0);
                ui.end_row();
            });
        changed |= ui
            .add_enabled(
                !running,
                egui::Checkbox::new(&mut cfg.trace_resolve_names, "Resolve hop hostnames"),
            )
            .changed();
        if changed {
            shared.config_changed();
        }
        shared.advanced_source_ui(ui, "trace_source", &mut self.source, !running, false, None);
        ui.add_space(10.0);

        if run_button(ui, running, "▶ Start") {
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
            .on_disabled_hover_text("Stop the running session first")
            .clicked()
        {
            self.targets.clear();
        }
        shared.delete_logs_ui(ui, "traceroute", !running);
        if let Some(session) = &self.session {
            log_files_ui(ui, &session.log_files);
        }
    }
}

/// Header + per-hop table of one target.
fn target_table(ui: &mut egui::Ui, state: &TraceTargetState, running: bool) {
    ui.horizontal(|ui| {
        ui.heading(&state.target);
        if running {
            ui.spinner();
        }
        ui.weak(&state.status);
    });
    ui.add_space(2.0);
    egui::Grid::new(format!("mtr_{}", state.target))
        .striped(true)
        .min_col_width(52.0)
        .show(ui, |ui| {
            for header in [
                "Hop",
                "Host",
                "Loss",
                "Received/Sent",
                "Last",
                "Avg",
                "Best",
                "Worst",
                "Jitter",
            ] {
                ui.strong(header);
            }
            ui.end_row();
            let stats: Vec<Option<&Stats>> = state
                .hops
                .iter()
                .map(|info| {
                    info.ip
                        .and_then(|ip| state.stats.get(&ip))
                        .map(|h| &h.stats)
                })
                .collect();
            let losses: Vec<Option<f64>> = stats
                .iter()
                .map(|s| s.filter(|s| s.sent > 0).map(Stats::loss_pct))
                .collect();
            let rows = state.hops.iter().zip(stats).zip(carried_loss(&losses));
            for ((info, stats), carried) in rows {
                let hostname = info.ip.and_then(|ip| state.hostnames.get(&ip));
                hop_row(ui, info, hostname, stats, carried);
                ui.end_row();
            }
        });
    ui.add_space(12.0);
    ui.separator();
}

fn hop_row(
    ui: &mut egui::Ui,
    info: &HopInfo,
    hostname: Option<&String>,
    stats: Option<&Stats>,
    carried: Option<f64>,
) {
    ui.label(info.hop.to_string());
    let host = match (info.ip, hostname) {
        (Some(ip), Some(name)) => format!("{name} ({ip})"),
        (Some(ip), None) => ip.to_string(),
        (None, _) => "*".to_string(),
    };
    if info.is_destination {
        ui.strong(format!("{host}  ⏵ destination"));
    } else {
        ui.label(host);
    }
    if info.ip.is_none() {
        for _ in 0..7 {
            ui.label("—");
        }
        return;
    }
    // A hop that was just discovered has no probe result yet.
    let empty = Stats::default();
    let stats = stats.unwrap_or(&empty);
    let loss = stats.loss_pct();
    match carried {
        // Loss that does not reach the next hops: the router limits its
        // ICMP replies.
        Some(c) if loss - c >= 1.0 => {
            ui.colored_label(theme::TEXT_MUTED, format!("{loss:.1} % (rate-limited?)"))
                .on_hover_text(
                    "This loss does not carry on to the next hops, so traffic through \
                     this router is fine: it limits the ICMP replies it sends. Real loss \
                     shows on every hop after it, up to the destination.",
                );
        }
        _ => {
            ui.colored_label(loss_color(loss), format!("{loss:.1} %"));
        }
    }
    ui.label(format!("{}/{}", stats.received, stats.sent));
    ui.label(fmt_ms_opt(stats.last_rtt));
    ui.label(fmt_ms_opt(stats.avg_rtt()));
    ui.label(fmt_ms_opt(stats.min_rtt));
    ui.label(fmt_ms_opt(stats.max_rtt));
    ui.label(fmt_ms_opt(stats.avg_jitter()));
}

/// For each hop, the loss that carries on to every later hop (the minimum
/// from this hop to the destination). Real loss at a router also hits all
/// the hops behind it; loss seen only at one intermediate hop is that router
/// rate-limiting its own ICMP replies. Silent hops (`None`) are skipped.
fn carried_loss(losses: &[Option<f64>]) -> Vec<Option<f64>> {
    let mut min_after = f64::INFINITY;
    let mut out: Vec<Option<f64>> = losses
        .iter()
        .rev()
        .map(|loss| {
            loss.map(|l| {
                min_after = min_after.min(l);
                min_after
            })
        })
        .collect();
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_only_on_an_intermediate_hop_is_not_carried() {
        // Hop 2 drops replies (rate limit), hop 3 silent, destination fine.
        let carried = carried_loss(&[Some(0.0), Some(40.0), None, Some(0.0)]);
        assert_eq!(carried, vec![Some(0.0), Some(0.0), None, Some(0.0)]);

        // Real loss from hop 2 onwards carries to the destination.
        let carried = carried_loss(&[Some(0.0), Some(12.0), Some(15.0), Some(10.0)]);
        assert_eq!(carried, vec![Some(0.0), Some(10.0), Some(10.0), Some(10.0)]);
    }
}
