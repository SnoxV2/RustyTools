//! Network configuration page: interfaces, DNS and routing table.

use std::time::{Duration, Instant};

use eframe::egui;

use super::{raw_output, Event, Shared};
use crate::netconfig::{self, IfaceInfo, NetReport, RouteEntry};
use crate::theme;

pub(super) struct NetTab {
    report: Option<NetReport>,
    message: Option<String>,
    auto: bool,
    last_refresh: Instant,
    loading: bool,
}

impl Default for NetTab {
    fn default() -> Self {
        NetTab {
            report: None,
            message: None,
            auto: false,
            last_refresh: Instant::now(),
            loading: false,
        }
    }
}

impl NetTab {
    pub(super) fn is_busy(&self) -> bool {
        self.loading
    }

    pub(super) fn wants_periodic_refresh(&self) -> bool {
        self.auto
    }

    pub(super) fn on_report(&mut self, report: NetReport) {
        self.report = Some(report);
        self.loading = false;
        self.last_refresh = Instant::now();
    }

    /// Gathers the report in a background thread: the system tools take
    /// ~100 ms, which would freeze the window on every refresh.
    fn refresh(&mut self, shared: &Shared) {
        if self.loading {
            return;
        }
        self.loading = true;
        let tx = shared.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Event::NetConfig(netconfig::gather()));
        });
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, shared: &mut Shared) {
        if self.report.is_none()
            || (self.auto && self.last_refresh.elapsed() >= Duration::from_secs(3))
        {
            self.refresh(shared);
        }

        egui::SidePanel::left("net_side")
            .frame(crate::theme::side_panel_frame())
            .resizable(false)
            .exact_width(300.0)
            .show(ctx, |ui| {
                ui.set_max_width(272.0);
                self.side_panel(ui, shared);
            });

        egui::CentralPanel::default()
            .frame(crate::theme::central_frame())
            .show(ctx, |ui| {
                ui.add_space(4.0);
                let Some(report) = &self.report else { return };
                egui::ScrollArea::both()
                    .id_salt("net_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| report_ui(ui, report));
            });
    }

    fn side_panel(&mut self, ui: &mut egui::Ui, shared: &mut Shared) {
        ui.add_space(6.0);
        ui.heading("Network config");
        ui.add_space(8.0);
        if ui
            .add_sized(
                [ui.available_width(), 30.0],
                egui::Button::new("🔄 Refresh"),
            )
            .clicked()
        {
            self.refresh(shared);
            self.message = None;
        }
        if ui.checkbox(&mut self.auto, "Auto-refresh (3 s)").changed() {
            self.last_refresh = Instant::now();
        }
        ui.add_space(10.0);
        if ui
            .add_sized(
                [ui.available_width(), 28.0],
                egui::Button::new("💾 Export report"),
            )
            .clicked()
        {
            if let Some(report) = &self.report {
                self.message = Some(match netconfig::export(report, &shared.config.log_dir) {
                    Ok(path) => format!("Report exported: {}", path.display()),
                    Err(e) => format!("Export failed: {e}"),
                });
            }
        }
        ui.add_space(10.0);
        shared.delete_logs_ui(ui, "netconfig", true);
        if let Some(msg) = &self.message {
            ui.add_space(4.0);
            ui.label(msg.clone());
        }
    }
}

fn key(ui: &mut egui::Ui, k: &str) {
    ui.colored_label(theme::TEXT_MUTED, k);
}

fn report_ui(ui: &mut egui::Ui, report: &NetReport) {
    ui.heading("Overview");
    ui.add_space(4.0);
    egui::Grid::new("net_summary")
        .num_columns(2)
        .spacing(egui::vec2(18.0, 6.0))
        .show(ui, |ui| {
            key(ui, "Hostname");
            ui.strong(&report.hostname);
            ui.end_row();
            key(ui, "Domain");
            ui.label(report.domain.as_deref().unwrap_or("(none)"));
            ui.end_row();
            if report.dns_servers.is_empty() {
                key(ui, "DNS servers");
                ui.weak("(none detected)");
                ui.end_row();
            }
            // One per row: a joined list runs off the window.
            for (i, server) in report.dns_servers.iter().enumerate() {
                key(ui, if i == 0 { "DNS servers" } else { "" });
                ui.monospace(server);
                ui.end_row();
            }
            key(ui, "Generated");
            ui.weak(crate::util::display_time(&report.generated_at));
            ui.end_row();
        });
    ui.add_space(12.0);

    let (up, down): (Vec<&IfaceInfo>, Vec<&IfaceInfo>) =
        report.interfaces.iter().partition(|i| i.is_up);
    ui.heading(format!("Active interfaces ({})", up.len()));
    ui.add_space(4.0);
    for itf in &up {
        iface_ui(ui, itf);
    }
    if up.is_empty() {
        ui.weak("(none up)");
    }
    if !down.is_empty() {
        ui.add_space(12.0);
        ui.heading(
            egui::RichText::new(format!("Inactive interfaces ({})", down.len()))
                .color(theme::TEXT_MUTED),
        );
        ui.add_space(4.0);
        for itf in &down {
            iface_ui(ui, itf);
        }
    }

    ui.add_space(12.0);
    ui.heading("Routing table");
    ui.add_space(4.0);
    if report.routes.is_empty() {
        raw_output(ui, &report.routes_raw);
    } else {
        let (v6, v4): (Vec<&RouteEntry>, Vec<&RouteEntry>) =
            report.routes.iter().partition(|r| r.is_ipv6);
        if !v4.is_empty() {
            ui.label(egui::RichText::new("IPv4").strong());
            routes_grid(ui, "routes_v4", &v4);
        }
        if !v6.is_empty() {
            ui.add_space(8.0);
            ui.label(egui::RichText::new("IPv6").strong());
            routes_grid(ui, "routes_v6", &v6);
        }
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Raw output")
            .default_open(false)
            .show(ui, |ui| raw_output(ui, &report.routes_raw));
    }

    for (title, content) in &report.raw_sections {
        egui::CollapsingHeader::new(format!("Raw output: {title}"))
            .default_open(false)
            .show(ui, |ui| raw_output(ui, content));
    }
}

fn iface_ui(ui: &mut egui::Ui, itf: &IfaceInfo) {
    let dot = if itf.is_up { theme::OK } else { theme::DANGER };
    let name_color = if itf.is_default {
        theme::ACCENT
    } else if !itf.is_up {
        theme::TEXT_MUTED
    } else {
        theme::TEXT
    };
    let id = ui.make_persistent_id(format!("itf_{}", itf.name));
    egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, itf.is_up)
        .show_header(ui, |ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 4.5, dot);
            // On Windows `name` is the adapter GUID: the readable name is the
            // title, the GUID goes to the body.
            let title = itf.friendly_name.as_deref().unwrap_or(&itf.name);
            ui.label(egui::RichText::new(title).color(name_color).size(15.0));
            if itf.is_default {
                ui.colored_label(theme::ACCENT, "default route");
            }
        })
        .body(|ui| {
            match itf.friendly_name.as_ref().filter(|f| *f != &itf.name) {
                Some(_) => ui.weak(format!("{} · {}", itf.if_type, itf.name)),
                None => ui.weak(&itf.if_type),
            };
            ui.add_space(2.0);
            egui::Grid::new(format!("itf_grid_{}", itf.name))
                .num_columns(2)
                // Same label column on every interface so values line up.
                .min_col_width(60.0)
                .spacing(egui::vec2(18.0, 5.0))
                .show(ui, |ui| {
                    let mut row = |k: &str, v: &str| {
                        key(ui, k);
                        ui.monospace(v);
                        ui.end_row();
                    };
                    if let Some(mac) = &itf.mac {
                        row("MAC", mac);
                    }
                    for ip in &itf.ipv4 {
                        row("IPv4", ip);
                    }
                    for ip in &itf.ipv6 {
                        row("IPv6", ip);
                    }
                    if let Some(gw) = &itf.gateway {
                        row("Gateway", gw);
                    }
                    for server in &itf.dns {
                        row("DNS", server);
                    }
                });
        });
}

fn routes_grid(ui: &mut egui::Ui, id: &str, rows: &[&RouteEntry]) {
    egui::ScrollArea::horizontal().id_salt(id).show(ui, |ui| {
        egui::Grid::new(format!("{id}_grid"))
            .striped(true)
            .spacing(egui::vec2(16.0, 5.0))
            .show(ui, |ui| {
                for h in ["Destination", "Gateway", "Interface", "Info"] {
                    ui.strong(h);
                }
                ui.end_row();
                for r in rows {
                    ui.monospace(&r.destination);
                    ui.monospace(&r.gateway);
                    ui.label(&r.interface);
                    ui.weak(&r.info);
                    ui.end_row();
                }
            });
    });
}
