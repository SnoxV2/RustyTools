//! Ping page: continuous multi-target ping with live statistics and a
//! latency graph.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use eframe::egui;
use egui_plot::{Legend, Line, MarkerShape, Plot, PlotPoints, Points};

use super::{
    error_label, fmt_mmss, fmt_ms, fmt_ms_opt, log_files_ui, loss_color, multiline_input,
    parse_targets, push_capped, run_button, seconds_field, status_label, Shared, SourceUi, Stats,
};
use crate::ping::{self, PingSession, PingStatus};
use crate::theme;

/// One color per target, in the statistics table and on the graph.
const PALETTE: [egui::Color32; 10] = [
    egui::Color32::from_rgb(0x4f, 0xc3, 0xf7),
    egui::Color32::from_rgb(0xff, 0xb7, 0x4d),
    egui::Color32::from_rgb(0x81, 0xc7, 0x84),
    egui::Color32::from_rgb(0xe5, 0x73, 0x73),
    egui::Color32::from_rgb(0xba, 0x68, 0xc8),
    egui::Color32::from_rgb(0xff, 0xd5, 0x4f),
    egui::Color32::from_rgb(0x4d, 0xb6, 0xac),
    egui::Color32::from_rgb(0xa1, 0x88, 0x7f),
    egui::Color32::from_rgb(0x90, 0xa4, 0xae),
    egui::Color32::from_rgb(0xf0, 0x62, 0x92),
];

/// Graph points kept per target (2 hours at the default 1 s interval).
const MAX_SAMPLES: usize = 7200;

/// One probe outcome on the latency graph.
#[derive(Clone, Copy)]
enum Sample {
    /// Round-trip time in ms.
    Rtt(f64),
    Lost,
    /// Larger than the path MTU with Don't Fragment set.
    TooBig,
}

struct PingTargetState {
    target: String,
    ip: Option<IpAddr>,
    stats: Stats,
    /// (seconds since session start, outcome)
    samples: VecDeque<(f64, Sample)>,
}

impl PingTargetState {
    fn new(target: &str) -> Self {
        PingTargetState {
            target: target.to_string(),
            ip: None,
            stats: Stats::default(),
            samples: VecDeque::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct PingTab {
    targets_text: String,
    session: Option<PingSession>,
    started: Option<Instant>,
    targets: Vec<PingTargetState>,
    log: VecDeque<String>,
    error: Option<String>,
    source: SourceUi,
}

impl PingTab {
    pub(super) fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_running())
    }

    pub(super) fn on_event(&mut self, ev: ping::PingEvent) {
        // Probe send time, not the time this frame happened to read the event.
        let x = self
            .started
            .map(|s| ev.at.saturating_duration_since(s).as_secs_f64())
            .unwrap_or(0.0);
        let index = match self.targets.iter().position(|s| s.target == ev.target) {
            Some(i) => i,
            None => {
                self.targets.push(PingTargetState::new(&ev.target));
                self.targets.len() - 1
            }
        };
        let state = &mut self.targets[index];
        if state.ip.is_none() {
            state.ip = ev.ip;
        }

        let line = match &ev.status {
            PingStatus::Ok { rtt, jitter } => {
                state.stats.record_ok(*rtt, *jitter);
                state
                    .samples
                    .push_back((x, Sample::Rtt(rtt.as_secs_f64() * 1000.0)));
                format!(
                    "[{}] {:<24} seq={:<5} RTT={}{}",
                    ev.timestamp,
                    ev.target,
                    ev.seq,
                    fmt_ms(*rtt),
                    jitter
                        .map(|j| format!("  jitter={}", fmt_ms(j)))
                        .unwrap_or_default()
                )
            }
            PingStatus::Timeout => {
                state.stats.record_timeout();
                state.samples.push_back((x, Sample::Lost));
                format!(
                    "[{}] {:<24} seq={:<5} TIMEOUT (packet loss)",
                    ev.timestamp, ev.target, ev.seq
                )
            }
            PingStatus::TooBig => {
                state.stats.record_too_big();
                state.samples.push_back((x, Sample::TooBig));
                format!(
                    "[{}] {:<24} seq={:<5} TOO BIG (larger than the path MTU, fragmentation needed)",
                    ev.timestamp, ev.target, ev.seq
                )
            }
            PingStatus::Error(msg) => {
                // seq 0: the target never got probed (resolution failure).
                if ev.seq > 0 {
                    state.stats.record_error(msg);
                } else {
                    state.stats.record_setup_error(msg);
                }
                format!("[{}] {:<24} ERROR: {msg}", ev.timestamp, ev.target)
            }
        };
        while state.samples.len() > MAX_SAMPLES {
            state.samples.pop_front();
        }
        push_capped(&mut self.log, line, 2000);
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
        self.targets = targets.iter().map(|t| PingTargetState::new(t)).collect();
        self.log.clear();
        let cfg = &shared.config;
        let params = ping::PingParams {
            targets,
            interval: Duration::from_secs_f32(cfg.ping_interval_s.max(0.1)),
            timeout: Duration::from_secs_f32(cfg.ping_timeout_s.max(0.1)),
            echo: ping::EchoOptions {
                size: cfg.ping_size,
                dont_fragment: cfg.ping_dont_fragment,
            },
            source,
        };
        // Before the threads start, so no probe lands before the graph origin.
        self.started = Some(Instant::now());
        match ping::start(params, &cfg.log_dir, shared.tx.clone()) {
            Ok(session) => self.session = Some(session),
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let running = self.is_running();
        if !running {
            self.session = None;
        }

        egui::SidePanel::left("ping_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| self.side_panel(ui, shared, running));

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("ping_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.results(ui, ctx));
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared, running: bool) {
        ui.add_space(6.0);
        ui.heading("Continuous ping");
        ui.add_space(6.0);
        ui.label("Targets (one IP or FQDN per line):");
        multiline_input(
            ui,
            &mut self.targets_text,
            !running,
            8,
            "8.8.8.8\ngoogle.com\nsrv-ad01.mydomain.local",
        );
        ui.add_space(6.0);

        let cfg = &mut shared.config;
        let mut changed = false;
        egui::Grid::new("ping_params")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Interval (s):");
                changed |= seconds_field(ui, !running, &mut cfg.ping_interval_s, 3600.0);
                ui.end_row();
                ui.label("Timeout (s):");
                changed |= seconds_field(ui, !running, &mut cfg.ping_timeout_s, 60.0);
                ui.end_row();
                ui.label("Packet size (bytes):");
                changed |= ui
                    .add_enabled(
                        !running,
                        // 65500: the largest ICMP payload Windows accepts.
                        egui::DragValue::new(&mut cfg.ping_size).range(0..=65500),
                    )
                    .on_hover_text("ICMP payload size, like ping -l (Windows) or ping -s (Unix)")
                    .changed();
                ui.end_row();
            });
        changed |= ui
            .add_enabled(
                !running,
                egui::Checkbox::new(
                    &mut cfg.ping_dont_fragment,
                    "Don't fragment (path MTU test)",
                ),
            )
            .changed();
        if cfg.ping_dont_fragment {
            // IPv4 header (20) + ICMP header (8) on top of the payload.
            ui.weak(format!(
                "IPv4 packet: {} bytes. A 1500-byte MTU allows a payload of 1472.",
                u32::from(cfg.ping_size) + 28
            ));
        }
        if changed {
            shared.config_changed();
        }
        shared.advanced_source_ui(ui, "ping_source", &mut self.source, !running, false, None);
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
        if ui.button("✖ Clear results").clicked() {
            for state in &mut self.targets {
                state.stats = Stats::default();
                state.samples.clear();
            }
            if !running {
                self.targets.clear();
            }
            self.log.clear();
        }
        shared.delete_logs_ui(ui, "ping", !running);
        if let Some(session) = &self.session {
            log_files_ui(ui, &session.log_files);
        }
    }

    fn results(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(4.0);
        ui.heading("Statistics");
        ui.add_space(4.0);
        egui::ScrollArea::horizontal()
            .id_salt("ping_stats_scroll")
            .show(ui, |ui| self.stats_table(ui));

        ui.add_space(12.0);
        ui.heading("Latency");
        ui.add_space(4.0);
        // Capped to ~half the window so the stats stay prominent and the page
        // keeps breathing room below.
        let plot_height = (ctx.screen_rect().height() * 0.48).clamp(200.0, 440.0);
        self.latency_plot(ui, plot_height);

        ui.add_space(12.0);
        egui::CollapsingHeader::new("Event log")
            .default_open(false)
            .show(ui, |ui| {
                if ui.button("Clear").clicked() {
                    self.log.clear();
                }
                // show_rows only lays out the visible lines (the log holds 2000).
                let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::vertical()
                    .id_salt("ping_log_scroll")
                    .stick_to_bottom(true)
                    .max_height(180.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_height, self.log.len(), |ui, rows| {
                        for line in self.log.range(rows) {
                            ui.monospace(line);
                        }
                    });
            });
        ui.add_space(16.0);
    }

    fn stats_table(&self, ui: &mut egui::Ui) {
        // Only an MTU test produces "too big" replies: no column otherwise.
        let show_too_big = self.targets.iter().any(|s| s.stats.too_big > 0);
        egui::Grid::new("ping_stats")
            .striped(true)
            .min_col_width(56.0)
            .spacing(egui::vec2(14.0, 6.0))
            .show(ui, |ui| {
                for header in ["Target", "IP", "Sent", "Recv"] {
                    ui.strong(header);
                }
                if show_too_big {
                    ui.strong("Too big").on_hover_text(
                        "Probes refused as larger than the path MTU (Don't Fragment set). \
                         They are answers, not packet loss.",
                    );
                }
                for header in ["Loss", "Last", "Min", "Avg", "Max", "Jitter", "Status"] {
                    ui.strong(header);
                }
                ui.end_row();
                for (i, state) in self.targets.iter().enumerate() {
                    ui.colored_label(PALETTE[i % PALETTE.len()], &state.target);
                    ui.label(
                        state
                            .ip
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| "—".into()),
                    );
                    ui.label(state.stats.sent.to_string());
                    ui.label(state.stats.received.to_string());
                    if show_too_big {
                        ui.colored_label(theme::WARN, state.stats.too_big.to_string());
                    }
                    let loss = state.stats.loss_pct();
                    ui.colored_label(loss_color(loss), format!("{loss:.1} %"));
                    ui.label(fmt_ms_opt(state.stats.last_rtt));
                    ui.label(fmt_ms_opt(state.stats.min_rtt));
                    ui.label(fmt_ms_opt(state.stats.avg_rtt()));
                    ui.label(fmt_ms_opt(state.stats.max_rtt));
                    ui.label(fmt_ms_opt(state.stats.avg_jitter()));
                    status_label(ui, &state.stats.last_status);
                    ui.end_row();
                }
            });
    }

    /// One colored line per target, broken at each probe without an RTT;
    /// red crosses for packet loss, amber diamonds for "too big".
    fn latency_plot(&self, ui: &mut egui::Ui, height: f32) {
        let mut series: Vec<Vec<Vec<[f64; 2]>>> = Vec::new();
        let mut losses: Vec<[f64; 2]> = Vec::new();
        let mut too_big: Vec<[f64; 2]> = Vec::new();
        for state in &self.targets {
            let mut segments: Vec<Vec<[f64; 2]>> = Vec::new();
            let mut current: Vec<[f64; 2]> = Vec::new();
            for &(x, sample) in &state.samples {
                let markers = match sample {
                    Sample::Rtt(ms) => {
                        current.push([x, ms]);
                        continue;
                    }
                    Sample::Lost => &mut losses,
                    Sample::TooBig => &mut too_big,
                };
                markers.push([x, 0.0]);
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
            }
            if !current.is_empty() {
                segments.push(current);
            }
            series.push(segments);
        }

        Plot::new("ping_plot")
            .legend(Legend::default())
            .include_y(0.0)
            .height(height)
            .x_axis_formatter(|mark, _range| fmt_mmss(mark.value))
            .label_formatter(|name, value| {
                if name.is_empty() {
                    format!("{} — {:.1} ms", fmt_mmss(value.x), value.y)
                } else {
                    format!("{name}\n{} — {:.1} ms", fmt_mmss(value.x), value.y)
                }
            })
            .show(ui, |plot_ui| {
                for (i, segments) in series.into_iter().enumerate() {
                    let color = PALETTE[i % PALETTE.len()];
                    let name = &self.targets[i].target;
                    for segment in segments {
                        plot_ui.line(Line::new(PlotPoints::from(segment)).color(color).name(name));
                    }
                }
                if !losses.is_empty() {
                    plot_ui.points(
                        Points::new(PlotPoints::from(losses))
                            .color(theme::DANGER)
                            .shape(MarkerShape::Cross)
                            .radius(5.0_f32)
                            .name("packet loss"),
                    );
                }
                if !too_big.is_empty() {
                    plot_ui.points(
                        Points::new(PlotPoints::from(too_big))
                            .color(theme::WARN)
                            .shape(MarkerShape::Diamond)
                            .radius(4.0_f32)
                            .name("too big (path MTU)"),
                    );
                }
            });
    }
}
