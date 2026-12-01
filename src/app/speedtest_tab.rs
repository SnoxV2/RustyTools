//! Speedtest page: download, upload and latency through an iperf3 server.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use eframe::egui;
use egui_plot::{Legend, Line, Plot, PlotPoints};

use super::{error_label, fmt_ms_opt, log_files_ui, run_button, Shared};
use crate::speedtest::{
    self, Latency, Phase, Server, ServerSession, SpeedEvent, SpeedParams, SpeedResult,
    SpeedSession, UdpStats, DURATION_S, FR_SERVERS, STREAMS, UDP_MBPS,
};
use crate::{theme, util};

/// `speed_server` value of the custom choice.
const CUSTOM: &str = "custom";
const ALL_IFACES: &str = "All interfaces";

/// One finished test of this session.
struct HistoryRow {
    time: String,
    result: SpeedResult,
}

#[derive(Default)]
pub(super) struct SpeedTab {
    session: Option<SpeedSession>,
    status: String,
    /// Parts that failed in the last test (their status lines), shown with the result.
    failures: Vec<String>,
    download: Vec<[f64; 2]>,
    upload: Vec<[f64; 2]>,
    result: Option<Result<SpeedResult, String>>,
    history: Vec<HistoryRow>,
    error: Option<String>,
    /// Server mode, with the addresses to give the other PC and one line per test served.
    server: Option<ServerSession>,
    server_addrs: Vec<String>,
    served: Vec<String>,
    server_error: Option<String>,
    /// Interface the server listens on, by name; `None` = all of them.
    listen_iface: Option<String>,
}

impl SpeedTab {
    pub(super) fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_running())
    }

    fn server_running(&self) -> bool {
        self.server.as_ref().is_some_and(|s| s.is_running())
    }

    /// A test or the server is running.
    pub(super) fn is_busy(&self) -> bool {
        self.is_running() || self.server_running()
    }

    pub(super) fn on_event(&mut self, ev: SpeedEvent) {
        match ev {
            SpeedEvent::Status(message) => {
                if message.contains(" failed: ") {
                    self.failures.push(message.clone());
                }
                self.status = message;
            }
            SpeedEvent::Server(name) => self.status = format!("Server: {name}"),
            SpeedEvent::Sample { phase, t, bps } => {
                let series = match phase {
                    Phase::Download => &mut self.download,
                    Phase::Upload => &mut self.upload,
                };
                // An Auto retry on another server restarts the phase at 0.
                if series.last().is_some_and(|p| t < p[0]) {
                    series.clear();
                }
                series.push([t, bps / 1e6]);
            }
            SpeedEvent::Done(result) => {
                self.status.clear();
                if let Ok(r) = &result {
                    self.history.insert(
                        0,
                        HistoryRow {
                            time: util::now_str(),
                            result: r.clone(),
                        },
                    );
                }
                self.result = Some(result);
            }
            SpeedEvent::Served(line) => {
                self.served
                    .insert(0, format!("{}  {line}", util::now_str()));
                self.served.truncate(20);
            }
        }
    }

    fn start(&mut self, shared: &Shared) {
        self.error = None;
        let cfg = &shared.config;
        let server = match cfg.speed_server.as_str() {
            CUSTOM => Server::Custom(cfg.speed_iperf_server.trim().to_string()),
            // A host no longer in the list falls back to Auto.
            host => FR_SERVERS
                .iter()
                .find(|s| s.1 == host)
                .map_or(Server::Auto, |s| Server::Public(s.1)),
        };
        let params = SpeedParams {
            server,
            streams: cfg.speed_streams,
            duration: Duration::from_secs(cfg.speed_duration_s.into()),
            udp_mbps: cfg.speed_udp.then_some(cfg.speed_udp_mbps),
            bidir: cfg.speed_bidir,
        };
        match speedtest::start(params, &cfg.log_dir, shared.tx.clone()) {
            Ok(session) => {
                self.session = Some(session);
                self.download.clear();
                self.upload.clear();
                self.result = None;
                self.failures.clear();
                self.status = "starting…".to_string();
            }
            Err(e) => self.error = Some(e),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        let running = self.is_running();

        egui::SidePanel::left("speed_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(true)
            .default_width(290.0)
            .width_range(190.0..=440.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("speed_side_scroll")
                    .show(ui, |ui| {
                        self.side_panel(ui, shared, running);
                        self.server_ui(ui, shared);
                    });
            });

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                // Both ways: the history table is wider than a narrow window.
                egui::ScrollArea::both()
                    .id_salt("speed_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.results(ui, running));
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared, running: bool) {
        ui.add_space(6.0);
        ui.heading("Speedtest");
        ui.add_space(4.0);
        ui.weak(
            "Measures download, upload and latency with iperf3, against a public \
             French server or your own.",
        );
        ui.add_space(8.0);

        let cfg = &mut shared.config;
        let mut changed = false;
        ui.label("iperf3 server:");
        let label = |value: &str| match value {
            "" => "Auto (French public servers)".to_string(),
            CUSTOM => "Custom server…".to_string(),
            host => FR_SERVERS
                .iter()
                .find(|s| s.1 == host)
                .map_or_else(|| host.to_string(), |s| format!("{} — {}", s.0, s.1)),
        };
        let choices = std::iter::once("")
            .chain(FR_SERVERS.iter().map(|s| s.1))
            .chain(std::iter::once(CUSTOM));
        ui.add_enabled_ui(!running, |ui| {
            egui::ComboBox::from_id_salt("speed_server")
                .width(ui.available_width())
                .selected_text(label(&cfg.speed_server))
                .show_ui(ui, |ui| {
                    for value in choices {
                        changed |= ui
                            .selectable_value(
                                &mut cfg.speed_server,
                                value.to_string(),
                                label(value),
                            )
                            .changed();
                    }
                });
        });
        if cfg.speed_server == CUSTOM {
            changed |= ui
                .add_enabled(
                    !running,
                    egui::TextEdit::singleline(&mut cfg.speed_iperf_server)
                        .margin(theme::TEXT_EDIT_MARGIN)
                        .desired_width(f32::INFINITY)
                        .hint_text(egui::RichText::new("host or host:port").color(theme::HINT)),
                )
                .changed();
        }
        ui.add_space(6.0);
        let duration = (*DURATION_S.start() as u8)..=(*DURATION_S.end() as u8);
        egui::Grid::new("speed_params")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Parallel streams:");
                changed |= ui
                    .add_enabled(
                        !running,
                        egui::DragValue::new(&mut cfg.speed_streams).range(STREAMS),
                    )
                    .changed();
                ui.end_row();
                ui.label("Duration per direction (s):");
                changed |= ui
                    .add_enabled(
                        !running,
                        egui::DragValue::new(&mut cfg.speed_duration_s).range(duration),
                    )
                    .changed();
                ui.end_row();
                ui.label("Protocol:");
                ui.add_enabled_ui(!running, |ui| {
                    ui.horizontal(|ui| {
                        changed |= ui.radio_value(&mut cfg.speed_udp, false, "TCP").changed();
                        changed |= ui.radio_value(&mut cfg.speed_udp, true, "UDP").changed();
                    });
                });
                ui.end_row();
                if cfg.speed_udp {
                    ui.label("UDP rate (Mbit/s):");
                    changed |= ui
                        .add_enabled(
                            !running,
                            egui::DragValue::new(&mut cfg.speed_udp_mbps).range(UDP_MBPS),
                        )
                        .on_hover_text("Total per direction, split over the streams")
                        .changed();
                    ui.end_row();
                }
            });
        changed |= ui
            .add_enabled(
                !running,
                egui::Checkbox::new(&mut cfg.speed_bidir, "Download and upload at once"),
            )
            .on_hover_text(
                "Both directions in a single run (iperf3 --bidir): shows a link \
                 or a router that cannot do both at full speed.",
            )
            .changed();
        if cfg.speed_udp {
            ui.weak(
                "UDP sends at a fixed rate and measures loss and jitter. Public \
                 servers often block it: best between two RustyTools.",
            );
        }
        if changed {
            shared.config_changed();
        }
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
            self.download.clear();
            self.upload.clear();
            self.result = None;
            self.failures.clear();
            self.history.clear();
        }
        shared.delete_logs_ui(ui, "speedtest", !running);
        if let Some(session) = &self.session {
            log_files_ui(ui, std::slice::from_ref(&session.log_file));
        }
    }

    /// Server mode: lets another PC test its speed to this one.
    fn server_ui(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        let running = self.server_running();
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        ui.strong("Server mode");
        ui.weak(
            "Lets another PC with RustyTools (or any iperf3 client) measure its \
             speed to this one.",
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Port:");
            let port = egui::DragValue::new(&mut shared.config.speed_server_port).range(1..=65535);
            if ui.add_enabled(!running, port).changed() {
                shared.config_changed();
            }
        });
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal(|ui| {
                ui.label("Listen on:");
                if ui
                    .small_button("🔄")
                    .on_hover_text("Refresh interface list")
                    .clicked()
                {
                    shared.ifaces = super::gather_ifaces();
                }
            });
        });
        // Only interfaces with an IPv4 address: the server listens on IPv4.
        let ifaces: Vec<_> = shared
            .ifaces
            .iter()
            .filter_map(|c| {
                let ip = c.source.addrs.iter().find(|a| a.is_ipv4())?;
                Some((c.source.name.as_str(), c.label.as_str(), *ip))
            })
            .collect();
        ui.add_enabled_ui(!running, |ui| {
            let selected = match &self.listen_iface {
                None => ALL_IFACES.to_string(),
                Some(name) => ifaces
                    .iter()
                    .find(|c| c.0 == name)
                    .map_or_else(|| format!("{name} (unavailable)"), |c| c.1.to_string()),
            };
            egui::ComboBox::from_id_salt("speed_listen")
                .width(ui.available_width())
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.listen_iface, None, ALL_IFACES);
                    for (name, label, _) in &ifaces {
                        ui.selectable_value(&mut self.listen_iface, Some(name.to_string()), *label);
                    }
                });
        });
        ui.add_space(6.0);
        if run_button(ui, running, "▶ Start server") {
            if let (true, Some(server)) = (running, &self.server) {
                server.stop();
            } else {
                let chosen: Result<Option<IpAddr>, String> = match &self.listen_iface {
                    None => Ok(None),
                    Some(name) => ifaces
                        .iter()
                        .find(|c| c.0 == name)
                        .map(|c| Some(c.2))
                        .ok_or_else(|| {
                            format!("Interface {name} is no longer available: choose another one.")
                        }),
                };
                let port = shared.config.speed_server_port;
                let addr = |ip: IpAddr| match port {
                    speedtest::IPERF_PORT => ip.to_string(),
                    _ => format!("{ip}:{port}"),
                };
                let started = chosen.and_then(|ip| {
                    let any = Ipv4Addr::UNSPECIFIED.into();
                    speedtest::start_server(ip.unwrap_or(any), port, shared.tx.clone())
                        .map(|server| (server, ip))
                });
                match started {
                    Ok((server, ip)) => {
                        self.server = Some(server);
                        self.server_error = None;
                        // The address(es) the other PC can use.
                        self.server_addrs = match ip {
                            Some(ip) => vec![addr(ip)],
                            None => local_ipv4()
                                .into_iter()
                                .map(|(ip, name)| format!("{}  ({name})", addr(ip.into())))
                                .collect(),
                        };
                    }
                    Err(e) => self.server_error = Some(e),
                }
            }
        }
        error_label(ui, self.server_error.as_deref());
        if running {
            ui.add_space(6.0);
            ui.label("On the other PC, choose \"Custom server…\" and enter:");
            if self.server_addrs.is_empty() {
                ui.weak("(no network address found)");
            }
            for addr in &self.server_addrs {
                ui.monospace(addr);
            }
            ui.add_space(4.0);
            ui.weak(
                "If Windows asks, allow RustyTools through the firewall, or the \
                 other PC cannot connect.",
            );
        }
        for line in &self.served {
            ui.weak(line);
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
            Some(Ok(result)) => {
                result_card(ui, result);
                for failure in &self.failures {
                    ui.colored_label(theme::WARN, failure);
                }
            }
            Some(Err(e)) => {
                ui.colored_label(theme::DANGER, e);
            }
            None if self.history.is_empty() && !running => {
                ui.label(
                    "Start a test to measure your download and upload speed and your \
                     latency. Auto picks the first free public French iperf3 server; \
                     you can also choose one, or enter your own.",
                );
                return;
            }
            None => {}
        }
        if !self.download.is_empty() || !self.upload.is_empty() {
            ui.add_space(12.0);
            self.plot(ui);
        }
        if !self.history.is_empty() {
            ui.add_space(12.0);
            ui.heading("This session");
            ui.add_space(4.0);
            history_table(ui, &self.history);
        }
    }

    fn plot(&self, ui: &mut egui::Ui) {
        Plot::new("speed_plot")
            .legend(Legend::default())
            .include_y(0.0)
            .height(220.0)
            .x_axis_label("seconds")
            .y_axis_label("Mbit/s")
            .label_formatter(|name, value| {
                format!("{name}\n{:.1} s — {:.1} Mbit/s", value.x, value.y)
            })
            .show(ui, |plot_ui| {
                plot_ui.line(
                    Line::new(PlotPoints::from(self.download.clone()))
                        .color(theme::ACCENT)
                        .name("Download"),
                );
                plot_ui.line(
                    Line::new(PlotPoints::from(self.upload.clone()))
                        .color(theme::OK)
                        .name("Upload"),
                );
            });
    }
}

fn result_card(ui: &mut egui::Ui, r: &SpeedResult) {
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let values = |ui: &mut egui::Ui| {
            let down = details(r.latency, r.download_latency, r.download_udp);
            big_value(ui, "↓ Download", fmt_mbps(r.download_bps), &down);
            let up = details(r.latency, r.upload_latency, r.upload_udp);
            big_value(ui, "↑ Upload", fmt_mbps(r.upload_bps), &up);
            big_value(ui, "Latency (idle)", fmt_latency(r.latency), &[]);
        };
        // Side by side when there is room, stacked in a narrow window.
        if ui.available_width() > 560.0 {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 36.0;
                values(ui);
            });
        } else {
            values(ui);
        }
        ui.add_space(6.0);
        ui.weak(format!("{} — server: {}", r.test, r.server));
    });
}

/// The small lines under a direction: its latency under load and its UDP
/// figures, in the warning color when they point at a problem.
fn details(
    idle: Option<Latency>,
    loaded: Option<Latency>,
    udp: Option<UdpStats>,
) -> Vec<(String, egui::Color32)> {
    let mut out = Vec::new();
    if let Some(l) = loaded {
        let mut text = format!("under load {}", fmt_ms_opt(Some(l.median)));
        let mut color = theme::TEXT_MUTED;
        if let Some(i) = idle {
            let extra = l.median.as_secs_f64() * 1000.0 - i.median.as_secs_f64() * 1000.0;
            text += &format!(" ({extra:+.0} ms)");
            // A queue filling up on the way (bufferbloat) is felt from about here.
            if extra >= 30.0 {
                color = theme::WARN;
            }
        }
        out.push((text, color));
    }
    if let Some(u) = udp {
        let mut text = format!(
            "loss {:.2}% · jitter {:.2} ms",
            u.loss_pct(),
            u.jitter.as_secs_f64() * 1000.0
        );
        if let Some(n) = u.out_of_order.filter(|&n| n > 0) {
            text += &format!(" · {n} out of order");
        }
        // Voice and video suffer from about 1% loss.
        let color = if u.loss_pct() >= 1.0 {
            theme::WARN
        } else {
            theme::TEXT_MUTED
        };
        out.push((text, color));
    }
    out
}

fn big_value(ui: &mut egui::Ui, label: &str, value: String, details: &[(String, egui::Color32)]) {
    ui.vertical(|ui| {
        ui.add(egui::Label::new(egui::RichText::new(label).color(theme::TEXT_MUTED)).extend());
        ui.add(
            egui::Label::new(
                egui::RichText::new(value)
                    .family(egui::FontFamily::Name(theme::INTER_SEMIBOLD.into()))
                    .size(30.0)
                    .color(theme::ACCENT),
            )
            .extend(),
        );
        for (text, color) in details {
            ui.add(egui::Label::new(egui::RichText::new(text).color(*color)).extend());
        }
    });
}

/// "845 Mbit/s" at 100 and above, "93.4 Mbit/s" below, "—" when not measured.
fn fmt_mbps(bps: Option<f64>) -> String {
    match bps.map(|b| b / 1e6) {
        None => "—".to_string(),
        Some(m) if m >= 100.0 => format!("{m:.0} Mbit/s"),
        Some(m) => format!("{m:.1} Mbit/s"),
    }
}

/// "12.3 ms ±1.4", or "—".
fn fmt_latency(l: Option<Latency>) -> String {
    match l {
        None => "—".to_string(),
        Some(l) => format!(
            "{} ±{:.1}",
            fmt_ms_opt(Some(l.median)),
            l.jitter.as_secs_f64() * 1000.0
        ),
    }
}

/// A direction in the history: its speed, and its UDP loss.
fn fmt_direction(bps: Option<f64>, udp: Option<UdpStats>) -> String {
    match (bps, udp) {
        (Some(_), Some(u)) => format!("{} ({:.2}% loss)", fmt_mbps(bps), u.loss_pct()),
        _ => fmt_mbps(bps),
    }
}

fn history_table(ui: &mut egui::Ui, rows: &[HistoryRow]) {
    egui::Grid::new("speed_history")
        .striped(true)
        .min_col_width(60.0)
        .spacing(egui::vec2(16.0, 5.0))
        .show(ui, |ui| {
            for header in [
                "Time",
                "Server",
                "Test",
                "↓",
                "↑",
                "Latency",
                "Under load ↓ / ↑",
            ] {
                ui.strong(header);
            }
            ui.end_row();
            for row in rows {
                let r = &row.result;
                ui.label(&row.time);
                ui.weak(&r.server);
                ui.weak(&r.test);
                ui.label(fmt_direction(r.download_bps, r.download_udp));
                ui.label(fmt_direction(r.upload_bps, r.upload_udp));
                ui.label(fmt_latency(r.latency));
                let ms = |l: Option<Latency>| fmt_ms_opt(l.map(|l| l.median));
                ui.label(format!(
                    "{} / {}",
                    ms(r.download_latency),
                    ms(r.upload_latency)
                ));
                ui.end_row();
            }
        });
}

/// This PC's IPv4 addresses that another PC can reach, with the interface name.
fn local_ipv4() -> Vec<(Ipv4Addr, String)> {
    let mut out = Vec::new();
    for itf in netdev::get_interfaces() {
        if !itf.is_up() || itf.is_loopback() {
            continue;
        }
        // On Windows `name` is the adapter GUID; the friendly name is "Wi-Fi".
        let name = itf.friendly_name.as_deref().unwrap_or(&itf.name);
        for net in &itf.ipv4 {
            if !net.addr().is_link_local() {
                out.push((net.addr(), name.to_string()));
            }
        }
    }
    out
}
